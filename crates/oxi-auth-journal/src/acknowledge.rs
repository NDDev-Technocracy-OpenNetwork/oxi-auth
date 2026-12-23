//! Explicit operator acknowledgement of a damaged journal place.
//!
//! The journal never ignores damage on its own. When an incident leaves an extra object version
//! under Object Lock `COMPLIANCE` or breaks a link, a human inspects the bucket and records a
//! signed, immutable [`AcknowledgedDamage`] bound to that exact `(place, observed_versions,
//! observed_hidden)` state. Any later modification changes the state and stops the journal again.

use chrono::{DateTime, SubsecRound, Utc};
use oxi_auth_core::erasure::{JournalLine, LineError};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::bucket::{Created, Object, StorageError};
use crate::journal::{
    ANCHORS, Anchor, CHAIN, LINES, Link, S3Journal, StoredLine, Trouble, damage, number_of,
    numbered, untouched,
};
use crate::sealed::{self, digest};

pub(crate) const ACKNOWLEDGED: &str = "acknowledged/";
const MAX_NOTE_BYTES: usize = 256;

/// How a human operator accepted observed damage at one place in the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DamageDisposition {
    /// The bucket kept the original signed first version intact despite an extra version or delete
    /// marker (for example under Object Lock `COMPLIANCE`); readers use that exact version.
    FirstVersionPreserved,
    /// The object is missing or its first version cannot be verified; readers and writers record
    /// the break at this exact place and continue with everything else.
    BreakRecorded,
}

/// Signed immutable operator record accepting one observed damage state at `place`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcknowledgedDamage {
    pub place: String,
    pub observed_versions: usize,
    pub observed_hidden: bool,
    pub disposition: DamageDisposition,
    pub accepted_version: Option<String>,
    pub note: String,
    pub acknowledged_at: DateTime<Utc>,
}

/// Why an operator acknowledgement request was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AcknowledgeError {
    #[error(
        "invalid journal place `{0}`: expected chain/<20 digits>, lines/<uuid>, or anchor/<20 digits>"
    )]
    InvalidPlace(String),
    #[error("note must be non-empty, at most 256 bytes, and contain no control characters")]
    InvalidNote,
    #[error("the object at `{0}` is intact; refusing to acknowledge damage that is not present")]
    NotDamaged(String),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error("cannot seal or verify damage acknowledgement: {0}")]
    Damaged(LineError),
}

enum PlaceKind {
    Chain(u64),
    Line(Uuid),
    Anchor(u64),
}

fn validate_place(place: &str) -> Result<PlaceKind, AcknowledgeError> {
    if place.starts_with(CHAIN) {
        let seq = number_of(CHAIN, place)
            .map_err(|_| AcknowledgeError::InvalidPlace(place.to_owned()))?;
        return Ok(PlaceKind::Chain(seq));
    }
    if place.starts_with(ANCHORS) {
        let seq = number_of(ANCHORS, place)
            .map_err(|_| AcknowledgeError::InvalidPlace(place.to_owned()))?;
        return Ok(PlaceKind::Anchor(seq));
    }
    if let Some(raw_id) = place.strip_prefix(LINES)
        && let Ok(id) = raw_id.parse::<Uuid>()
        && format!("{LINES}{id}") == place
    {
        return Ok(PlaceKind::Line(id));
    }
    Err(AcknowledgeError::InvalidPlace(place.to_owned()))
}

pub(crate) fn ack_place(place: &str, observed_versions: usize, observed_hidden: bool) -> String {
    let state = if observed_hidden { "hidden" } else { "visible" };
    format!(
        "{ACKNOWLEDGED}{}/v{observed_versions}-{state}",
        digest(place)
    )
}

impl S3Journal {
    /// Explicitly record a human operator's acknowledgement of observed damage at `place`.
    ///
    /// Refuses intact objects (`AcknowledgeError::NotDamaged`). If an extra version or delete
    /// marker was written over an intact signed first version (e.g. under Object Lock
    /// `COMPLIANCE`), binds the acknowledgement to that exact first version so readers replay it
    /// while still stopping on any subsequent version.
    pub async fn acknowledge_damage(
        &self,
        place: &str,
        note: &str,
        now: DateTime<Utc>,
    ) -> Result<AcknowledgedDamage, AcknowledgeError> {
        let kind = validate_place(place)?;
        let note = note.trim();
        if note.is_empty() || note.len() > MAX_NOTE_BYTES || note.chars().any(char::is_control) {
            return Err(AcknowledgeError::InvalidNote);
        }

        let object = self.bucket.find(place).await?;
        let (observed_versions, observed_hidden, disposition, accepted_version) = match object {
            None => {
                // Never allow pre-acknowledging non-existent anchors or chain slots at or beyond
                // the current end of the chain.
                match &kind {
                    PlaceKind::Anchor(_) => {
                        return Err(AcknowledgeError::NotDamaged(place.to_owned()));
                    }
                    PlaceKind::Chain(seq) => {
                        let max_seq = self.highest_chain_seq().await?;
                        if *seq >= max_seq {
                            return Err(AcknowledgeError::NotDamaged(place.to_owned()));
                        }
                    }
                    PlaceKind::Line(_) => {}
                }
                (0, false, DamageDisposition::BreakRecorded, None)
            }
            Some(obj) => {
                let first_intact = match obj.first_version() {
                    Some(version) => {
                        self.verify_version_semantics(&kind, place, version).await?
                            && self.verify_chain_relations(&kind, place, version).await?
                    }
                    None => false,
                };
                if obj.untouched().is_some() {
                    if first_intact {
                        return Err(AcknowledgeError::NotDamaged(place.to_owned()));
                    }
                    (
                        obj.versions(),
                        obj.hidden(),
                        DamageDisposition::BreakRecorded,
                        None,
                    )
                } else if first_intact {
                    (
                        obj.versions(),
                        obj.hidden(),
                        DamageDisposition::FirstVersionPreserved,
                        obj.first_version().map(str::to_owned),
                    )
                } else {
                    (
                        obj.versions(),
                        obj.hidden(),
                        DamageDisposition::BreakRecorded,
                        None,
                    )
                }
            }
        };

        let record = AcknowledgedDamage {
            place: place.to_owned(),
            observed_versions,
            observed_hidden,
            disposition,
            accepted_version,
            note: note.to_owned(),
            acknowledged_at: now.trunc_subsecs(3),
        };
        let record_place = ack_place(place, observed_versions, observed_hidden);
        let text =
            sealed::seal(&self.keys, &record_place, &record).map_err(AcknowledgeError::Damaged)?;
        match self.bucket.create(&record_place, text).await? {
            Created::New => {
                tracing::warn!(
                    name: "erasure_journal_damage_acknowledged",
                    target: "oxi_auth.erasure",
                    error_category = "internal",
                    "operator explicitly recorded an acknowledgement for erasure journal damage"
                );
                Ok(record)
            }
            Created::Exists => {
                let existing = self
                    .find_acknowledgement(place, observed_versions, observed_hidden)
                    .await
                    .map_err(|trouble| match trouble {
                        Trouble::Storage(err) => AcknowledgeError::Storage(err),
                        Trouble::Damage(damage) => AcknowledgeError::Damaged(damage.why),
                    })?;
                existing.ok_or_else(|| {
                    AcknowledgeError::Damaged(LineError::Damaged(
                        "existing damage acknowledgement disappeared".to_owned(),
                    ))
                })
            }
        }
    }

    /// Look up a signed, untouched operator acknowledgement matching the exact observed state.
    pub(crate) async fn find_acknowledgement(
        &self,
        place: &str,
        observed_versions: usize,
        observed_hidden: bool,
    ) -> Result<Option<AcknowledgedDamage>, Trouble> {
        let record_place = ack_place(place, observed_versions, observed_hidden);
        let Some(object) = self.bucket.find(&record_place).await? else {
            return Ok(None);
        };
        let version = untouched(&object).map_err(|_| {
            damage(
                &record_place,
                "somebody wrote over or deleted the damage acknowledgement",
            )
        })?;
        let text = self.bucket.text(&record_place, version).await?;
        let record: AcknowledgedDamage = self.unseal(&record_place, &text)?;
        if record.place != place
            || record.observed_versions != observed_versions
            || record.observed_hidden != observed_hidden
        {
            return Err(damage(
                &record_place,
                "damage acknowledgement does not match its place and observed state",
            )
            .into());
        }
        Ok(Some(record))
    }

    pub(crate) async fn is_acknowledged_break(
        &self,
        place: &str,
        observed_versions: usize,
        observed_hidden: bool,
    ) -> Result<bool, Trouble> {
        Ok(matches!(
            self.find_acknowledgement(place, observed_versions, observed_hidden)
                .await?,
            Some(ack) if ack.disposition == DamageDisposition::BreakRecorded
        ))
    }

    /// Read an object's text. Zero extra S3 requests when the object is untouched; consults
    /// `acknowledged/` ONLY when extra versions or delete markers are present.
    ///
    /// Returns `Ok(None)` when the exact damaged state was explicitly acknowledged as
    /// [`DamageDisposition::BreakRecorded`].
    pub(crate) async fn read_object_text(
        &self,
        object: &Object,
    ) -> Result<Option<String>, Trouble> {
        if let Some(version) = object.untouched() {
            return Ok(Some(self.bucket.text(&object.place, version).await?));
        }
        let Some(ack) = self
            .find_acknowledgement(&object.place, object.versions(), object.hidden())
            .await?
        else {
            return Err(damage(&object.place, "somebody wrote over it or deleted it").into());
        };
        match ack.disposition {
            DamageDisposition::FirstVersionPreserved => {
                let Some(version) = ack
                    .accepted_version
                    .as_deref()
                    .filter(|accepted| Some(*accepted) == object.first_version())
                else {
                    return Err(damage(
                        &object.place,
                        "acknowledged first version no longer matches bucket state",
                    )
                    .into());
                };
                Ok(Some(self.bucket.text(&object.place, version).await?))
            }
            DamageDisposition::BreakRecorded => Ok(None),
        }
    }

    /// Check whether every missing chain link in `(from_exclusive, to_exclusive)` has an explicit
    /// `BreakRecorded` acknowledgement. Returns `Ok(Some(seq))` on the first unacknowledged gap.
    pub(crate) async fn first_unacknowledged_missing_link(
        &self,
        from_exclusive: u64,
        to_exclusive: u64,
    ) -> Result<Option<u64>, Trouble> {
        for seq in (from_exclusive + 1)..to_exclusive {
            if !self
                .is_acknowledged_break(&numbered(CHAIN, seq), 0, false)
                .await?
            {
                return Ok(Some(seq));
            }
        }
        Ok(None)
    }

    /// Highest sequence number present under `chain/` (0 if empty).
    async fn highest_chain_seq(&self) -> Result<u64, AcknowledgeError> {
        let (links, _) = self.bucket.list(CHAIN, None, usize::MAX).await?;
        let max_seq = links
            .iter()
            .filter_map(|obj| number_of(CHAIN, &obj.place).ok())
            .max()
            .unwrap_or(0);
        Ok(max_seq)
    }

    async fn verify_version_semantics(
        &self,
        kind: &PlaceKind,
        place: &str,
        version: &str,
    ) -> Result<bool, AcknowledgeError> {
        let text = self.bucket.text(place, version).await?;
        Ok(match kind {
            PlaceKind::Chain(seq) => sealed::open::<Link>(&self.keys, place, &text)
                .is_ok_and(|link| link.seq == *seq && numbered(CHAIN, link.seq) == place),
            PlaceKind::Anchor(seq) => sealed::open::<Anchor>(&self.keys, place, &text)
                .is_ok_and(|anchor| anchor.seq == *seq && numbered(ANCHORS, anchor.seq) == place),
            PlaceKind::Line(erasure) => sealed::open::<StoredLine>(&self.keys, place, &text)
                .is_ok_and(|stored| {
                    JournalLine::from_json(&stored.line)
                        .is_ok_and(|line| line.erasure() == *erasure)
                }),
        })
    }

    /// For an untouched object whose signature and JSON parse cleanly, check whether it still
    /// contradicts its neighbour in the chain (e.g. forged from another chain).
    async fn verify_chain_relations(
        &self,
        kind: &PlaceKind,
        place: &str,
        version: &str,
    ) -> Result<bool, AcknowledgeError> {
        let PlaceKind::Chain(seq) = kind else {
            return Ok(true);
        };
        let text = self.bucket.text(place, version).await?;
        let Ok(link) = sealed::open::<Link>(&self.keys, place, &text) else {
            return Ok(false);
        };
        if *seq == 1 {
            if !link.former.is_empty() {
                return Ok(false);
            }
        } else {
            let prev_place = numbered(CHAIN, seq - 1);
            if let Some(prev_obj) = self.bucket.find(&prev_place).await?
                && let Some(prev_ver) = prev_obj.first_version()
            {
                let prev_text = self.bucket.text(&prev_place, prev_ver).await?;
                if digest(&prev_text) != link.former {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}
