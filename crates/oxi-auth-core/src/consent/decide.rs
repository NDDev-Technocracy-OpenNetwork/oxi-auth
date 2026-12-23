//! Accept, withdraw, claim, and the question what is still to be accepted.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use thiserror::Error;
use uuid::Uuid;

use super::document::{Document, DocumentKey, Version};
use super::dossier::{Dossier, DossierId, Entry, Speaker, Statement};
use super::pending::{Pending, PendingSecret};
use super::refusal::Refusal;
use super::words::Language;
use crate::code::Code;

/// A person accepts one document. Several documents on one screen are several requests: each is
/// accepted on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acceptance {
    /// Made when the screen is shown, so that a retry carries the same one.
    pub request: Uuid,
    /// Number of the version that was shown.
    pub version: i64,
    pub language: Language,
    pub method: Code,
    pub speaker: Speaker,
}

impl Acceptance {
    /// Check that what was shown still counts, and write down exactly that.
    pub(super) fn statement(
        &self,
        document: &Document,
        now: DateTime<Utc>,
    ) -> Result<Statement, Refusal> {
        let version = document
            .version(self.version)
            .ok_or(Refusal::NoSuchVersion)?;
        if version.number < document.oldest_that_counts(now) {
            let current = document.current(now).map_or(version.number, |v| v.number);
            return Err(Refusal::OutdatedVersion { current });
        }
        let text = version.text(&self.language).ok_or(Refusal::NoSuchText)?;
        Ok(Statement::Accepted {
            version: version.number,
            language: text.language.clone(),
            digest: text.digest,
            lasts_until: version.ends_at(now),
        })
    }

    /// Whether a recorded statement is what this request asks for.
    pub(super) fn says(
        &self,
        document: &DocumentKey,
        method: &Code,
        statement: &Statement,
        asked_about: &DocumentKey,
    ) -> bool {
        let same_text = matches!(statement, Statement::Accepted { version, language, .. }
            if *version == self.version && *language == self.language);
        same_text && document == asked_about && *method == self.method
    }
}

/// A person takes a consent back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawalRequest {
    pub request: Uuid,
    pub method: Code,
    pub speaker: Speaker,
}

/// What the project says about taking this consent back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WithdrawalRule {
    Optional,
    /// Without it the project cannot serve the person.
    Mandatory,
    /// Something is not finished yet: `unpaid_loans`.
    NotNow(Code),
}

/// Rows of a decision. A repeated one has nothing to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rows {
    pub entries: Vec<Entry>,
    pub repeated: bool,
}

/// The two cases are different types of answer: the project cannot miss that it has to act.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Withdrawal {
    /// There is no consent to take back.
    NothingStands,
    Optional(Rows),
    /// Recorded, and the project now decides what becomes of the account.
    Mandatory(Rows),
}

/// How much a document matters in this place and for this person. The project says it every time:
/// the module does not know who is a child and what a law asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Weight {
    Mandatory,
    Optional,
}

/// Whose word counts. When both must agree, as for a teenager, the document is demanded twice: once
/// from each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhoseWord {
    Person,
    Representative,
    Anyone,
}

impl WhoseWord {
    const fn counts(self, speaker: &Speaker) -> bool {
        matches!(
            (self, speaker),
            (Self::Anyone, _)
                | (Self::Person, Speaker::Person)
                | (Self::Representative, Speaker::Representative { .. })
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Demand {
    pub document: DocumentKey,
    pub weight: Weight,
    pub whose: WhoseWord,
}

/// Why the document is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    NeverAccepted,
    Withdrawn,
    /// Accepted, but the project asks to accept the newer text.
    NewVersion,
    /// The term of the consent or of the representative is over.
    Ended,
    /// Accepted by somebody whose word is not enough here.
    OtherSpeaker,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask<'a> {
    pub document: &'a DocumentKey,
    /// The version to show, with all its languages.
    pub version: &'a Version,
    pub whose: WhoseWord,
    pub why: Why,
}

/// What a person still has to accept, for the sign-in screen.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Due<'a> {
    pub mandatory: Vec<Ask<'a>>,
    pub optional: Vec<Ask<'a>>,
}

impl Due<'_> {
    pub fn lets_in(&self) -> bool {
        self.mandatory.is_empty()
    }
}

/// The settings ask for a document nobody has published. The sign-in stops: to let people in
/// without a consent that was forgotten is worse.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("document `{}` is asked for but not published", .0.code)]
pub struct NotPublished(pub DocumentKey);

/// The entries that pass. When none is left, this is why.
fn narrow(
    mut entries: Vec<&Entry>,
    why: Why,
    passes: impl Fn(&Entry) -> bool,
) -> Result<Vec<&Entry>, Why> {
    entries.retain(|entry| passes(entry));
    if entries.is_empty() {
        Err(why)
    } else {
        Ok(entries)
    }
}

/// Consents of one person: the dossier they write to, and those of the records joined to them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consents {
    own: Dossier,
    joined: Vec<Dossier>,
}

impl Consents {
    /// Nothing moves when two records are joined: the dossiers are read together, and after the
    /// merge is undone they are read apart again.
    pub fn new(own: Dossier, mut joined: Vec<Dossier>) -> Self {
        let mut seen = BTreeSet::from([own.id()]);
        joined.retain(|dossier| seen.insert(dossier.id()));
        Self { own, joined }
    }

    /// Somebody who has not said anything yet, for the screen of a newcomer.
    pub fn nobody() -> Self {
        Self::new(Dossier::empty(DossierId::generate()), Vec::new())
    }

    /// Everything that was said, oldest first.
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        let mut entries: Vec<&Entry> = self.dossiers().flat_map(Dossier::entries).collect();
        entries.sort_by_key(|entry| entry.at);
        entries.into_iter()
    }

    fn dossiers(&self) -> impl Iterator<Item = &Dossier> {
        std::iter::once(&self.own).chain(&self.joined)
    }

    fn withdrawals<'a>(&'a self, key: &DocumentKey) -> Vec<&'a Entry> {
        self.dossiers()
            .flat_map(|dossier| dossier.about(key))
            .filter(|entry| entry.is_withdrawal())
            .collect()
    }

    /// Entries of this request, one in every dossier it was written to.
    fn known(&self, request: Uuid) -> Vec<&Entry> {
        self.dossiers()
            .flat_map(Dossier::entries)
            .filter(|entry| entry.request == request)
            .collect()
    }

    /// Entries that say the same under the same request. A record joined later may have used the key
    /// for something else, which does not make a true repeat a false one.
    fn repeated(
        &self,
        request: Uuid,
        same: impl Fn(&Entry) -> bool,
    ) -> Result<Option<Vec<&Entry>>, Refusal> {
        let mut known = self.known(request);
        if known.is_empty() {
            return Ok(None);
        }
        known.retain(|entry| same(entry));
        if known.is_empty() {
            Err(Refusal::RequestTaken)
        } else {
            Ok(Some(known))
        }
    }

    fn check_speaker(&self, speaker: &Speaker, now: DateTime<Utc>) -> Result<(), Refusal> {
        if let Speaker::Representative { dossier, .. } = speaker
            && self.dossiers().any(|own| own.id() == *dossier)
        {
            return Err(Refusal::OwnRepresentative);
        }
        if speaker.may_speak(now) {
            Ok(())
        } else {
            Err(Refusal::RepresentationEnded)
        }
    }

    /// Record that the document was accepted.
    pub fn accept(
        &self,
        document: &Document,
        asked: &Acceptance,
        now: DateTime<Utc>,
    ) -> Result<Rows, Refusal> {
        let key = document.key();
        let same = |entry: &Entry| {
            entry.speaker == asked.speaker
                && asked.says(&entry.document, &entry.method, &entry.statement, key)
        };
        if let Some(known) = self.repeated(asked.request, same)? {
            return Ok(Rows {
                entries: known.into_iter().take(1).cloned().collect(),
                repeated: true,
            });
        }
        self.check_speaker(&asked.speaker, now)?;
        let statement = asked.statement(document, now)?;
        let ahead = self
            .withdrawals(key)
            .into_iter()
            .filter(|withdrawal| withdrawal.dossier != self.own.id() && withdrawal.at >= now);
        if let Some(until) = ahead.map(|withdrawal| withdrawal.at).max() {
            return Err(Refusal::ClockBehind { until });
        }
        Ok(Rows {
            entries: vec![Entry {
                dossier: self.own.id(),
                number: self.own.next_number(),
                request: asked.request,
                document: key.clone(),
                at: now,
                linked_at: None,
                method: asked.method.clone(),
                speaker: asked.speaker.clone(),
                statement,
            }],
            repeated: false,
        })
    }

    /// Take a consent back. The row goes to every dossier where the consent stands by itself, so it
    /// stays taken back for both records if their merge is undone.
    pub fn withdraw(
        &self,
        document: &DocumentKey,
        asked: &WithdrawalRequest,
        rule: &WithdrawalRule,
        now: DateTime<Utc>,
    ) -> Result<Withdrawal, Refusal> {
        let answer = |entries, repeated| match rule {
            WithdrawalRule::Mandatory => Withdrawal::Mandatory(Rows { entries, repeated }),
            _ => Withdrawal::Optional(Rows { entries, repeated }),
        };
        let same = |entry: &Entry| {
            entry.is_withdrawal()
                && entry.document == *document
                && entry.method == asked.method
                && entry.speaker == asked.speaker
        };
        if let Some(known) = self.repeated(asked.request, same)? {
            return Ok(answer(known.into_iter().cloned().collect(), true));
        }
        self.check_speaker(&asked.speaker, now)?;
        let entries: Vec<Entry> = self
            .dossiers()
            .filter(|dossier| {
                let own: Vec<&Entry> = dossier
                    .about(document)
                    .filter(|e| e.is_withdrawal())
                    .collect();
                !dossier.standing(document, &own).is_empty()
            })
            .map(|dossier| Entry {
                dossier: dossier.id(),
                number: dossier.next_number(),
                request: asked.request,
                document: document.clone(),
                at: now,
                linked_at: None,
                method: asked.method.clone(),
                speaker: asked.speaker.clone(),
                statement: Statement::Withdrawn,
            })
            .collect();
        match rule {
            _ if entries.is_empty() => Ok(Withdrawal::NothingStands),
            WithdrawalRule::NotNow(reason) => Err(Refusal::WithdrawalNotNow {
                reason: reason.clone(),
            }),
            _ => Ok(answer(entries, false)),
        }
    }

    /// Give this person what they accepted before they had an account for `organization` (or
    /// project-wide documents). The caller deletes the pending rows in the same transaction.
    ///
    /// The time stays the one when it was accepted, so a later withdrawal is not undone by it.
    pub fn claim(
        &self,
        pending: &Pending,
        secret: &PendingSecret,
        organization: Uuid,
        now: DateTime<Utc>,
    ) -> Result<Vec<Entry>, Refusal> {
        if !pending.opens_with(secret)
            || pending.is_over(now)
            || pending.entries.iter().any(|entry| {
                entry
                    .document
                    .organization
                    .is_some_and(|org| org != organization)
            })
        {
            return Err(Refusal::NothingPending);
        }
        let waiting = pending
            .entries
            .iter()
            .filter(|entry| self.known(entry.request).is_empty());
        Ok((self.own.next_number()..)
            .zip(waiting)
            .map(|(number, entry)| Entry {
                dossier: self.own.id(),
                number,
                request: entry.request,
                document: entry.document.clone(),
                at: entry.at,
                linked_at: Some(now),
                method: entry.method.clone(),
                speaker: Speaker::Person,
                statement: entry.statement.clone(),
            })
            .collect())
    }

    /// The acceptance that holds now, or why there is none.
    fn holding<'a>(
        &'a self,
        document: &Document,
        whose: WhoseWord,
        now: DateTime<Utc>,
    ) -> Result<&'a Entry, Why> {
        let key = document.key();
        let accepted = |entry: &&Entry| !entry.is_withdrawal();
        if !self
            .dossiers()
            .flat_map(|d| d.about(key))
            .any(|e| accepted(&e))
        {
            return Err(Why::NeverAccepted);
        }
        let withdrawals = self.withdrawals(key);
        let standing = self
            .dossiers()
            .flat_map(|dossier| dossier.standing(key, &withdrawals))
            .collect();
        let oldest = document.oldest_that_counts(now);
        let left = narrow(standing, Why::Withdrawn, |_| true)?;
        let left = narrow(
            left,
            Why::NewVersion,
            |entry| matches!(entry.statement, Statement::Accepted { version, .. } if version >= oldest),
        )?;
        let left = narrow(left, Why::Ended, |entry| {
            let lasts = matches!(entry.statement, Statement::Accepted { lasts_until, .. }
                if lasts_until.is_none_or(|end| now < end));
            lasts && entry.speaker.may_speak(now)
        })?;
        let left = narrow(left, Why::OtherSpeaker, |entry| {
            whose.counts(&entry.speaker)
        })?;
        left.into_iter()
            .max_by_key(|entry| entry.at)
            .ok_or(Why::NeverAccepted)
    }

    /// The acceptance a project may rely on right now, for example before it sends an advertisement.
    pub fn acceptance<'a>(
        &'a self,
        document: &Document,
        whose: WhoseWord,
        now: DateTime<Utc>,
    ) -> Option<&'a Entry> {
        self.holding(document, whose, now).ok()
    }

    /// What this person still has to accept. A document that comes into force later is not asked for
    /// yet, but may be accepted in advance.
    pub fn due<'a>(
        &self,
        demands: &'a [Demand],
        documents: &'a [Document],
        now: DateTime<Utc>,
    ) -> Result<Due<'a>, NotPublished> {
        let mut due = Due::default();
        for demand in demands {
            let document = documents
                .iter()
                .find(|document| *document.key() == demand.document)
                .filter(|document| !document.versions().is_empty())
                .ok_or_else(|| NotPublished(demand.document.clone()))?;
            let Some(version) = document.current(now) else {
                continue;
            };
            if let Err(why) = self.holding(document, demand.whose, now) {
                let ask = Ask {
                    document: &demand.document,
                    version,
                    whose: demand.whose,
                    why,
                };
                match demand.weight {
                    Weight::Mandatory => due.mandatory.push(ask),
                    Weight::Optional => due.optional.push(ask),
                }
            }
        }
        Ok(due)
    }
}
