//! Lines and the chain that holds them.
//!
//! ```text
//! lines/<number of the erasure>    the line, and the link the chain ended with before it
//! chain/<20 digits>                digest of the former link, digest of the line, time
//! anchor/<20 digits>               the last link that was cleaned away, see `cleaner.rs`
//! ```
//!
//! Every object is written once and signed. A line without a link was never confirmed: the server
//! stopped between the two writes. Whoever comes next, a repeat or a reader, gives it its link.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, SubsecRound, Utc};
use oxi_auth_core::erasure::{
    Code, ErasureJournal, JournalEntry, JournalError, JournalLine, JournalPage, LineError, Receipt,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::bucket::{Bucket, Created, Object, StorageError};
use crate::sealed::{self, damaged, digest};
use crate::settings::SigningKeys;

pub(crate) const LINES: &str = "lines/";
pub(crate) const CHAIN: &str = "chain/";
pub(crate) const ANCHORS: &str = "anchor/";

/// Links in one page of a reader.
const PAGE: usize = 100;
/// How many servers may be faster than this one before it gives up and is asked again.
const ATTEMPTS: u32 = 100;

const DAMAGED: Code = Code::fixed("journal_damaged");
const ANOTHER_LINE: Code = Code::fixed("journal_has_another_line");
const NOT_A_LINE: Code = Code::fixed("journal_line_unreadable");
const FOREIGN_CURSOR: Code = Code::fixed("journal_cursor_unknown");

/// The erasure journal of a project in an S3-compatible storage. See the README of this crate.
#[derive(Clone)]
pub struct S3Journal {
    pub(crate) bucket: Bucket,
    pub(crate) keys: SigningKeys,
    /// Where the chain ended when this server looked last. Appends of one server go one by one.
    head: Arc<Mutex<Head>>,
}

/// The end of the chain, or of a part of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Head {
    /// Zero before the first link.
    pub seq: u64,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct StoredLine {
    /// The link the chain ended with. The link of this line can only come later.
    pub(crate) after: u64,
    pub(crate) line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Link {
    pub(crate) seq: u64,
    pub(crate) former: String,
    pub erasure: Uuid,
    line: String,
    pub stored_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Anchor {
    pub seq: u64,
    pub digest: String,
    pub complete_since: DateTime<Utc>,
}

/// Something at this place is not what the journal has written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Damage {
    pub place: String,
    pub why: LineError,
}

/// Reading goes wrong in two ways: the storage does not answer, or it answers with something else.
pub(crate) enum Trouble {
    Storage(StorageError),
    Damage(Damage),
}

impl From<StorageError> for Trouble {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<Damage> for Trouble {
    fn from(damage: Damage) -> Self {
        Self::Damage(damage)
    }
}

impl From<Trouble> for JournalError {
    fn from(trouble: Trouble) -> Self {
        match trouble {
            Trouble::Storage(error) => error.into(),
            Trouble::Damage(_) => {
                // Names of objects contain numbers of erasures, so the event does not name one.
                tracing::error!(
                    name: "erasure_journal_damaged",
                    target: "oxi_auth.erasure",
                    error_category = "internal",
                    "somebody has changed the erasure journal; reading it names the place"
                );
                Self { code: DAMAGED }
            }
        }
    }
}

impl From<Damage> for JournalEntry {
    fn from(Damage { place, why }: Damage) -> Self {
        Self::Unreadable { place, why }
    }
}

impl Head {
    /// Digest the next link has to repeat. `None` when the link at this place could not be read.
    fn digest(&self) -> Option<&str> {
        (self.seq == 0 || !self.digest.is_empty()).then_some(self.digest.as_str())
    }

    const fn unreadable(seq: u64) -> Self {
        Self {
            seq,
            digest: String::new(),
        }
    }

    fn to_cursor(&self) -> String {
        format!("{}-{}", self.seq, self.digest)
    }

    fn from_cursor(cursor: &str) -> Option<Self> {
        let (seq, digest) = cursor.split_once('-')?;
        let seq = seq.parse::<u64>().ok().filter(|seq| *seq < u64::MAX)?;
        Some(Self {
            seq,
            digest: digest.to_owned(),
        })
    }
}

impl From<Anchor> for Head {
    fn from(anchor: Anchor) -> Self {
        Self {
            seq: anchor.seq,
            digest: anchor.digest,
        }
    }
}

pub(crate) fn damage(place: impl Into<String>, why: impl fmt::Display) -> Damage {
    Damage {
        place: place.into(),
        why: damaged(why),
    }
}

pub(crate) fn numbered(folder: &str, seq: u64) -> String {
    format!("{folder}{seq:020}")
}

pub(crate) fn number_of(folder: &str, place: &str) -> Result<u64, Damage> {
    place
        .strip_prefix(folder)
        .and_then(|digits| digits.parse().ok())
        .filter(|seq| *seq > 0 && *seq < u64::MAX && numbered(folder, *seq) == place)
        .ok_or_else(|| damage(place, "the journal gives no such names"))
}

pub(crate) fn next_seq(seq: u64) -> Result<u64, Damage> {
    seq.checked_add(1)
        .ok_or_else(|| damage(numbered(CHAIN, seq), "the chain sequence overflowed"))
}

impl S3Journal {
    pub(crate) fn new(bucket: Bucket, keys: SigningKeys) -> Self {
        Self {
            bucket,
            keys,
            head: Arc::default(),
        }
    }

    async fn text(&self, object: &Object) -> Result<String, Trouble> {
        let version = untouched(object)?;
        Ok(self.bucket.text(&object.place, version).await?)
    }

    pub(crate) fn unseal<T: serde::de::DeserializeOwned>(
        &self,
        place: &str,
        text: &str,
    ) -> Result<T, Damage> {
        sealed::open(&self.keys, place, text).map_err(|why| Damage {
            place: place.to_owned(),
            why,
        })
    }

    /// Up to where the journal was cleaned (strict; used by `Cleaner`).
    pub(crate) async fn anchor(&self) -> Result<Option<Anchor>, Trouble> {
        let (anchors, _) = self.bucket.list(ANCHORS, None, usize::MAX).await?;
        let Some(last) = anchors.last() else {
            return Ok(None);
        };
        let text = self.text(last).await?;
        let anchor: Anchor = self.unseal(&last.place, &text)?;
        if numbered(ANCHORS, anchor.seq) != last.place {
            return Err(damage(&last.place, "it names another link").into());
        }
        Ok(Some(anchor))
    }

    /// Anchor read that respects an explicit operator damage acknowledgement.
    async fn readable_anchor(&self) -> Result<Option<Anchor>, Trouble> {
        let (anchors, _) = self.bucket.list(ANCHORS, None, usize::MAX).await?;
        let Some(last) = anchors.last() else {
            return Ok(None);
        };
        let Some(text) = self.read_object_text(last).await? else {
            return Ok(None);
        };
        match self.unseal::<Anchor>(&last.place, &text) {
            Ok(anchor) if numbered(ANCHORS, anchor.seq) == last.place => Ok(Some(anchor)),
            Ok(_) => {
                if self
                    .is_acknowledged_break(&last.place, last.versions(), last.hidden())
                    .await?
                {
                    Ok(None)
                } else {
                    Err(damage(&last.place, "it names another link").into())
                }
            }
            Err(err) => {
                if self
                    .is_acknowledged_break(&last.place, last.versions(), last.hidden())
                    .await?
                {
                    Ok(None)
                } else {
                    Err(err.into())
                }
            }
        }
    }

    /// Check a link against the one before it (strict; used by `Cleaner`).
    pub(crate) async fn link(
        &self,
        object: &Object,
        former: Option<&str>,
    ) -> Result<(Link, Head), Trouble> {
        let text = self.text(object).await?;
        let link: Link = self.unseal(&object.place, &text)?;
        if numbered(CHAIN, link.seq) != object.place {
            return Err(damage(&object.place, "it has another number inside").into());
        }
        if former.is_some_and(|former| former != link.former) {
            return Err(damage(&object.place, "it does not continue the link before it").into());
        }
        let head = Head {
            seq: link.seq,
            digest: digest(&text),
        };
        Ok((link, head))
    }

    /// Check a link while respecting an explicit operator damage acknowledgement.
    /// Returns `Ok(None)` only when the exact observed state was acknowledged as `BreakRecorded`.
    async fn readable_link(
        &self,
        object: &Object,
        former: Option<&str>,
    ) -> Result<Option<(Link, Head)>, Trouble> {
        let Some(text) = self.read_object_text(object).await? else {
            return Ok(None);
        };
        let parsed = self.unseal::<Link>(&object.place, &text).and_then(|link| {
            if numbered(CHAIN, link.seq) != object.place {
                return Err(damage(&object.place, "it has another number inside"));
            }
            if former.is_some_and(|former| former != link.former) {
                return Err(damage(
                    &object.place,
                    "it does not continue the link before it",
                ));
            }
            let head = Head {
                seq: link.seq,
                digest: digest(&text),
            };
            Ok((link, head))
        });
        match parsed {
            Ok(read) => Ok(Some(read)),
            Err(err) => {
                if self
                    .is_acknowledged_break(&object.place, object.versions(), object.hidden())
                    .await?
                {
                    Ok(None)
                } else {
                    Err(err.into())
                }
            }
        }
    }

    async fn find_existing(&self, place: &str, why: &str) -> Result<Object, Trouble> {
        if let Some(object) = self.bucket.find(place).await? {
            return Ok(object);
        }
        // Confirm once after a `PreconditionFailed` in case the storage listing lagged behind the
        // concurrent write that triggered it.
        tokio::task::yield_now().await;
        self.bucket
            .find(place)
            .await?
            .ok_or_else(|| damage(place, why).into())
    }

    async fn stored_line(&self, erasure: Uuid) -> Result<StoredLine, Trouble> {
        let place = format!("{LINES}{erasure}");
        let object = self.bucket.find(&place).await?;
        let object = object.ok_or_else(|| damage(&place, "the line is gone"))?;
        let text = self.text(&object).await?;
        Ok(self.unseal(&place, &text)?)
    }

    async fn readable_stored_line_existing(
        &self,
        erasure: Uuid,
    ) -> Result<Option<StoredLine>, Trouble> {
        let place = format!("{LINES}{erasure}");
        let object = match self.bucket.find(&place).await? {
            Some(object) => object,
            None => {
                tokio::task::yield_now().await;
                match self.bucket.find(&place).await? {
                    Some(object) => object,
                    None => {
                        return if self.is_acknowledged_break(&place, 0, false).await? {
                            Ok(None)
                        } else {
                            Err(damage(&place, "the line is gone").into())
                        };
                    }
                }
            }
        };
        let Some(text) = self.read_object_text(&object).await? else {
            return Ok(None);
        };
        match self.unseal::<StoredLine>(&place, &text) {
            Ok(stored) => Ok(Some(stored)),
            Err(err) => {
                if self
                    .is_acknowledged_break(&place, object.versions(), object.hidden())
                    .await?
                {
                    Ok(None)
                } else {
                    Err(err.into())
                }
            }
        }
    }

    /// The line behind a link (strict; used by `Cleaner`).
    pub(crate) async fn line_of(&self, link: &Link) -> Result<JournalLine, Trouble> {
        let stored = self.stored_line(link.erasure).await?;
        let place = format!("{LINES}{}", link.erasure);
        if digest(&stored.line) != link.line {
            return Err(damage(&place, "it is not the line of its link").into());
        }
        let line = JournalLine::from_json(&stored.line).map_err(|why| Damage { place, why })?;
        Ok(line)
    }

    async fn readable_line_of(&self, link: &Link) -> Result<Option<JournalLine>, Trouble> {
        let place = format!("{LINES}{}", link.erasure);
        let Some(object) = self.bucket.find(&place).await? else {
            return if self.is_acknowledged_break(&place, 0, false).await? {
                Ok(None)
            } else {
                Err(damage(&place, "the line is gone").into())
            };
        };
        let Some(text) = self.read_object_text(&object).await? else {
            return Ok(None);
        };
        let parsed = self.unseal::<StoredLine>(&place, &text).and_then(|stored| {
            if digest(&stored.line) != link.line {
                return Err(damage(&place, "it is not the line of its link"));
            }
            JournalLine::from_json(&stored.line).map_err(|why| Damage {
                place: place.clone(),
                why,
            })
        });
        match parsed {
            Ok(line) => Ok(Some(line)),
            Err(err) => {
                if self
                    .is_acknowledged_break(&place, object.versions(), object.hidden())
                    .await?
                {
                    Ok(None)
                } else {
                    Err(err.into())
                }
            }
        }
    }

    async fn check_line_end(&self, stored: &StoredLine, head: &Head) -> Result<(), Trouble> {
        if stored.after > head.seq
            && let Some(missing) = self
                .first_unacknowledged_missing_link(head.seq, stored.after + 1)
                .await?
        {
            return Err(damage(numbered(CHAIN, missing), "the end of the chain is gone").into());
        }
        Ok(())
    }

    /// Links from `first` on, without an unacknowledged gap or modification.
    async fn links_from(&self, first: u64) -> Result<Vec<Object>, Trouble> {
        let before = numbered(CHAIN, first.saturating_sub(1));
        let mut confirmed = false;
        loop {
            let (links, _) = self.bucket.list(CHAIN, Some(&before), usize::MAX).await?;
            let mut gap = None;
            let mut expected = Some(first);
            for object in &links {
                let Some(next) = expected else {
                    return Err(damage(&object.place, "the chain sequence overflowed").into());
                };
                let seq = number_of(CHAIN, &object.place)?;
                if seq != next
                    && let Some(missing) = self
                        .first_unacknowledged_missing_link(next.saturating_sub(1), seq)
                        .await?
                {
                    gap = Some(damage(numbered(CHAIN, missing), "the link is gone"));
                    break;
                }
                if object.untouched().is_none()
                    && self
                        .find_acknowledgement(&object.place, object.versions(), object.hidden())
                        .await?
                        .is_none()
                {
                    return Err(
                        damage(&object.place, "somebody wrote over it or deleted it").into(),
                    );
                }
                expected = seq.checked_add(1);
            }
            match gap {
                None => return Ok(links),
                Some(err) if confirmed => return Err(err.into()),
                Some(_) => {
                    confirmed = true;
                    tokio::task::yield_now().await;
                }
            }
        }
    }

    /// Where the chain ends now. `known` is where it ended before.
    async fn find_head(&self, known: &Head) -> Result<Head, Trouble> {
        let cleaned = self.readable_anchor().await?.map(Head::from);
        if let Some(cleaned) = cleaned.filter(|cleaned| cleaned.seq >= known.seq) {
            let links = self.links_from(next_seq(cleaned.seq)?).await?;
            return self.end_of(&links, cleaned).await;
        }
        if known.seq == 0 {
            let links = self.links_from(1).await?;
            return self.end_of(&links, Head::default()).await;
        }
        // The last known link too: its loss would show nowhere else until somebody reads.
        let links = self.links_from(known.seq).await?;
        if links.is_empty() {
            let place = numbered(CHAIN, known.seq);
            return if self.is_acknowledged_break(&place, 0, false).await? {
                Ok(Head::unreadable(known.seq))
            } else {
                Err(damage(place, "the end of the chain is gone").into())
            };
        }
        let Some(first) = links.first() else {
            return Ok(known.clone());
        };
        let first_seq = number_of(CHAIN, &first.place)?;
        let rest = if first_seq == known.seq {
            links.get(1..).unwrap_or_default()
        } else {
            &links[..]
        };
        self.end_of(rest, known.clone()).await
    }

    /// Every link holds the one before it, so a reader checks the way to the last one.
    async fn end_of(&self, links: &[Object], from: Head) -> Result<Head, Trouble> {
        match links.last() {
            Some(last) => match self.readable_link(last, None).await? {
                Some((_, head)) => Ok(head),
                None => Ok(Head::unreadable(number_of(CHAIN, &last.place)?)),
            },
            None => Ok(from),
        }
    }

    /// The link of an erasure among those after `after`, if it has one.
    async fn find_link(&self, erasure: Uuid, after: u64) -> Result<Option<Link>, Trouble> {
        let after = numbered(CHAIN, after);
        let mut confirmed = false;
        let links = loop {
            let (links, _) = self.bucket.list(CHAIN, Some(&after), usize::MAX).await?;
            let mut gap = None;
            let mut expected: Option<u64> = None;
            for object in &links {
                let seq = number_of(CHAIN, &object.place)?;
                if let Some(next) = expected
                    && seq != next
                {
                    gap = Some(damage(numbered(CHAIN, next), "the link is gone"));
                    break;
                }
                untouched(object)?;
                expected = Some(next_seq(seq)?);
            }
            match gap {
                None => break links,
                Some(damage) if confirmed => return Err(damage.into()),
                Some(_) => {
                    confirmed = true;
                    tokio::task::yield_now().await;
                }
            }
        };
        for object in &links {
            if let Some((link, _)) = self.readable_link(object, None).await?
                && link.erasure == erasure
            {
                return Ok(Some(link));
            }
        }
        Ok(None)
    }

    /// Give a line its link, or find the one somebody else has given it meanwhile. Every erasure
    /// seen along the way is recorded in `linked`, when given.
    async fn give_link(
        &self,
        head: &mut Head,
        erasure: Uuid,
        line: &str,
        mut linked: Option<&mut BTreeSet<Uuid>>,
    ) -> Result<Link, Trouble> {
        for _ in 0..ATTEMPTS {
            let link = Link {
                seq: next_seq(head.seq)?,
                former: head.digest.clone(),
                erasure,
                line: line.to_owned(),
                stored_at: Utc::now().trunc_subsecs(3),
            };
            let place = numbered(CHAIN, link.seq);
            let text =
                sealed::seal(&self.keys, &place, &link).map_err(|why| damage(&place, why))?;
            let written = digest(&text);
            if self.bucket.create(&place, text).await? == Created::New {
                *head = Head {
                    seq: link.seq,
                    digest: written,
                };
                if let Some(linked) = linked.as_deref_mut() {
                    linked.insert(erasure);
                }
                return Ok(link);
            }
            // Another server took this place, or the answer to this very write was lost.
            let object = self.find_existing(&place, "the link is gone").await?;
            match self.readable_link(&object, head.digest()).await? {
                Some((taken, next)) => {
                    *head = next;
                    if let Some(linked) = linked.as_deref_mut() {
                        linked.insert(taken.erasure);
                    }
                    if taken.erasure == erasure {
                        return Ok(taken);
                    }
                }
                None => {
                    *head = Head::unreadable(link.seq);
                }
            }
        }
        Err(StorageError::Busy.into())
    }

    /// Give every line without a link its link: the server that wrote it stopped before the link.
    async fn settle(&self) -> Result<Vec<Damage>, JournalError> {
        match self.settle_or_stop().await {
            Ok(()) => Ok(Vec::new()),
            Err(Trouble::Storage(error)) => Err(error.into()),
            Err(Trouble::Damage(damage)) => Ok(vec![damage]),
        }
    }

    /// Nothing is linked to a damaged chain: what is wrong with it has to stay visible.
    async fn settle_or_stop(&self) -> Result<(), Trouble> {
        let mut head = self.head.lock().await;
        // Others may be writing. The lines come before the links: a line of this list has its link
        // in the next one, or gets it later than the end found here, where `give_link` meets it.
        let (lines, _) = self.bucket.list(LINES, None, usize::MAX).await?;
        let (links, _) = self.bucket.list(CHAIN, None, usize::MAX).await?;
        let cleaned = self
            .readable_anchor()
            .await?
            .map(Head::from)
            .unwrap_or_default();
        let mut linked = BTreeSet::new();
        // A cleaning that stopped halfway leaves the end of what it was removing, so the chain may
        // start before the anchor, and never later than right after it.
        let mut before: Option<Head> = None;
        for object in &links {
            let seq = number_of(CHAIN, &object.place)?;
            let from = match before {
                Some(before) => before,
                None if cleaned.seq.checked_add(1) == Some(seq) => cleaned.clone(),
                None => Head::unreadable(seq.saturating_sub(1).min(cleaned.seq)),
            };
            let mut former = from.digest();
            let expected = next_seq(from.seq)?;
            if seq != expected {
                if let Some(missing) = self
                    .first_unacknowledged_missing_link(from.seq, seq)
                    .await?
                {
                    return Err(damage(numbered(CHAIN, missing), "the link is gone").into());
                }
                former = None;
            }
            match self.readable_link(object, former).await? {
                Some((link, now)) => {
                    if now.seq == cleaned.seq && now.digest != cleaned.digest {
                        return Err(damage(&object.place, "it does not match the anchor").into());
                    }
                    linked.insert(link.erasure);
                    before = Some(now);
                }
                None => {
                    before = Some(Head::unreadable(seq));
                }
            }
        }
        let mut end = before
            .filter(|end| end.seq > cleaned.seq)
            .unwrap_or(cleaned);
        if end.seq < head.seq {
            if let Some(missing) = self
                .first_unacknowledged_missing_link(end.seq, next_seq(head.seq)?)
                .await?
            {
                return Err(
                    damage(numbered(CHAIN, missing), "the end of the chain is gone").into(),
                );
            }
            end = Head::unreadable(head.seq);
        }
        *head = end;
        let mut waiting = Vec::new();
        for object in &lines {
            let erasure = object
                .place
                .strip_prefix(LINES)
                .and_then(|n| n.parse().ok());
            let erasure: Uuid =
                erasure.ok_or_else(|| damage(&object.place, "the journal gives no such names"))?;
            if linked.contains(&erasure) {
                continue;
            }
            let Some(stored) = self.readable_stored_line_existing(erasure).await? else {
                continue;
            };
            self.check_line_end(&stored, &head).await?;
            waiting.push((erasure, digest(&stored.line)));
        }
        for (erasure, line) in waiting {
            if linked.contains(&erasure) {
                continue;
            }
            self.give_link(&mut head, erasure, &line, Some(&mut linked))
                .await?;
        }
        Ok(())
    }

    /// What a reader gets for one link, and where the reader stands after it.
    async fn entry(
        &self,
        object: &Object,
        from: &Head,
    ) -> Result<(Vec<JournalEntry>, Head), StorageError> {
        let mut entries = Vec::new();
        let seq = match number_of(CHAIN, &object.place) {
            Ok(seq) => seq,
            Err(damage) => return Ok((vec![damage.into()], from.clone())),
        };
        let mut former = from.digest();
        let expected = match next_seq(from.seq) {
            Ok(expected) => expected,
            Err(damage) => return Ok((vec![damage.into()], from.clone())),
        };
        if seq != expected {
            match self.first_unacknowledged_missing_link(from.seq, seq).await {
                Ok(Some(missing)) => {
                    entries.push(
                        damage(
                            numbered(CHAIN, missing),
                            format!("links before {seq} are gone"),
                        )
                        .into(),
                    );
                }
                Ok(None) => {}
                Err(Trouble::Storage(error)) => return Err(error),
                Err(Trouble::Damage(damage)) => entries.push(damage.into()),
            }
            former = None;
        }
        let (link, head) = match self.readable_link(object, former).await {
            Ok(Some(read)) => read,
            Ok(None) => return Ok((entries, Head::unreadable(seq))),
            Err(Trouble::Storage(error)) => return Err(error),
            Err(Trouble::Damage(damage)) => {
                entries.push(damage.into());
                return Ok((entries, Head::unreadable(seq)));
            }
        };
        match self.readable_line_of(&link).await {
            Ok(Some(line)) => entries.push(JournalEntry::Line(line)),
            Ok(None) => {}
            Err(Trouble::Storage(error)) => return Err(error),
            Err(Trouble::Damage(damage)) => entries.push(damage.into()),
        }
        Ok((entries, head))
    }
}

impl ErasureJournal for S3Journal {
    async fn append(&self, line: &JournalLine) -> Result<Receipt, JournalError> {
        let text = line.to_json().map_err(|_| not_a_line())?;
        let receipt = |link: Link| {
            Ok(Receipt {
                erasure: line.erasure(),
                line: line.digest().map_err(|_| not_a_line())?,
                stored_at: link.stored_at,
            })
        };
        let mut head = self.head.lock().await;
        let known = head.clone();
        *head = self.find_head(&known).await?;
        let stored = StoredLine {
            after: head.seq,
            line: text.clone(),
        };
        let place = format!("{LINES}{}", line.erasure());
        let sealed = sealed::seal(&self.keys, &place, &stored).map_err(|_| not_a_line())?;
        if self.bucket.create(&place, sealed).await? == Created::Exists {
            let before = self
                .readable_stored_line_existing(line.erasure())
                .await?
                .ok_or_else(|| {
                    Trouble::Damage(damage(&place, "the line was acknowledged as broken"))
                })?;
            if before.line != text {
                return Err(JournalError { code: ANOTHER_LINE });
            }
            // Another server may have written it after this one looked for the end of the chain.
            if before.after > head.seq {
                let known = head.clone();
                *head = self.find_head(&known).await?;
                if before.after > head.seq {
                    tokio::task::yield_now().await;
                    let known = head.clone();
                    *head = self.find_head(&known).await?;
                }
            }
            self.check_line_end(&before, &head).await?;
            if let Some(link) = self.find_link(line.erasure(), before.after).await? {
                return receipt(link);
            }
            // Links that came after the search are met one by one in `give_link`.
        }
        let link = self
            .give_link(&mut head, line.erasure(), &digest(&text), None)
            .await?;
        receipt(link)
    }

    async fn read(&self, cursor: Option<&str>) -> Result<JournalPage, JournalError> {
        let mut entries: Vec<JournalEntry> = Vec::new();
        let mut from = Head::default();
        if let Some(cursor) = cursor {
            from = Head::from_cursor(cursor).ok_or(JournalError {
                code: FOREIGN_CURSOR,
            })?;
        } else {
            entries.extend(self.settle().await?.into_iter().map(JournalEntry::from));
        }
        let anchor = match self.readable_anchor().await {
            Ok(anchor) => anchor,
            Err(Trouble::Storage(error)) => return Err(error.into()),
            Err(Trouble::Damage(damage)) => {
                entries.push(damage.into());
                None
            }
        };
        let complete_since = anchor.as_ref().map(|anchor| anchor.complete_since);
        if let Some(cleaned) = anchor.map(Head::from).filter(|head| head.seq > from.seq) {
            from = cleaned;
        }
        let after = numbered(CHAIN, from.seq);
        let (links, more) = self.bucket.list(CHAIN, Some(&after), PAGE).await?;
        for object in links.iter().take(PAGE) {
            let (found, next) = self.entry(object, &from).await?;
            entries.extend(found);
            from = next;
        }
        Ok(JournalPage {
            entries,
            next: (more || links.len() > PAGE).then(|| from.to_cursor()),
            complete_since,
        })
    }
}

/// The version the journal has written, when there is no other one.
pub(crate) fn untouched(object: &Object) -> Result<&str, Damage> {
    object
        .untouched()
        .ok_or_else(|| damage(&object.place, "somebody wrote over it or deleted it"))
}

fn not_a_line() -> JournalError {
    JournalError { code: NOT_A_LINE }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_and_link_at_u64_max_are_refused_before_overflow() {
        let max_cursor = format!("{}-deadbeef", u64::MAX);
        assert!(Head::from_cursor(&max_cursor).is_none());
        let max_place = numbered(CHAIN, u64::MAX);
        assert!(number_of(CHAIN, &max_place).is_err());
    }
}
