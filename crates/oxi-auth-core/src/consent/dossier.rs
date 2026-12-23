//! What was said, and the dossier it is kept in.

use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use super::document::DocumentKey;
use super::words::{Language, TextDigest};
use crate::code::Code;

/// Random number that holds the statements of one person together.
///
/// It is not made from the number of the person: whoever knows that number, and any secret besides,
/// still cannot compute this one. The only way from one to the other is the row [`Link`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DossierId(Uuid);

impl DossierId {
    /// Version 4 on purpose: version 7 would tell when the person came.
    pub fn generate() -> Self {
        Self(Uuid::new_v4())
    }

    pub const fn from_uuid(id: Uuid) -> Self {
        Self(id)
    }

    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }
}

/// With the number of a person next to it in a log, the erasure would be undone.
impl fmt::Debug for DossierId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DossierId(..)")
    }
}

/// Whose dossier it is. The only place where a person and consents meet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub person: Uuid,
    pub dossier: DossierId,
}

/// Links to delete when these people are erased: the person and everybody joined to them.
///
/// Statements stay. Those the person made for a child stay in the dossier of the child, and the
/// number of the representative in them leads to nobody.
pub fn links_to_delete(links: &[Link], erased: &[Uuid]) -> Vec<Link> {
    links
        .iter()
        .filter(|link| erased.contains(&link.person))
        .copied()
        .collect()
}

/// Who spoke.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum Speaker {
    /// The person the dossier is about.
    Person,
    /// Somebody who decides for them.
    Representative {
        /// Dossier of the representative.
        dossier: DossierId,
        /// Why they may, a code of the project: `parent`, `guardian`. Neither papers nor text.
        basis: Code,
        /// The first moment they no longer may. The day a child grows up is a birthday, so take
        /// the end of its month.
        until: DateTime<Utc>,
    },
}

impl Speaker {
    pub(super) fn may_speak(&self, now: DateTime<Utc>) -> bool {
        match self {
            Self::Person => true,
            Self::Representative { until, .. } => now < *until,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "what", rename_all = "snake_case")]
pub enum Statement {
    Accepted {
        version: i64,
        /// Language of the text that was shown.
        language: Language,
        /// The text itself, not only its version: the row proves it without the table of documents.
        digest: TextDigest,
        /// The first moment it no longer lasts.
        lasts_until: Option<DateTime<Utc>>,
    },
    /// Takes back every earlier acceptance of the document, whatever its version.
    Withdrawn,
}

/// One row of the ledger. Never changes and never goes away.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub dossier: DossierId,
    /// Order within the dossier: 1, 2, 3. The clock may go back, this does not.
    pub number: i64,
    /// Key of the request, the same in every retry.
    pub request: Uuid,
    pub document: DocumentKey,
    /// When it was said.
    pub at: DateTime<Utc>,
    /// Set when it was said before there was an account: when the account got it.
    pub linked_at: Option<DateTime<Utc>>,
    /// How it was said, a code of the project: `checkbox_web`, `button_app`, `paper`.
    pub method: Code,
    #[serde(flatten)]
    pub speaker: Speaker,
    #[serde(flatten)]
    pub statement: Statement,
}

impl Entry {
    pub const fn is_withdrawal(&self) -> bool {
        matches!(self.statement, Statement::Withdrawn)
    }

    /// Whether this acceptance was taken back by a withdrawal of the same document.
    ///
    /// Within a dossier the order of writing decides. The order says nothing about what was accepted
    /// before the account, or about another dossier of the same person: there the time decides, and
    /// at the same moment the withdrawal wins.
    fn taken_back_by(&self, withdrawal: &Self) -> bool {
        let same_dossier = self.dossier == withdrawal.dossier;
        let written_later = same_dossier && withdrawal.number > self.number;
        let order_is_enough = same_dossier && self.linked_at.is_none();
        written_later || (!order_is_enough && withdrawal.at >= self.at)
    }
}

/// Everything one dossier holds, oldest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dossier {
    id: DossierId,
    entries: Vec<Entry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("rows of the consent dossier are missing or belong to another one")]
pub struct BrokenDossier;

impl Dossier {
    /// A dossier nobody has written to yet. The caller stores its [`Link`].
    pub const fn empty(id: DossierId) -> Self {
        Self {
            id,
            entries: Vec::new(),
        }
    }

    /// Read a dossier. A missing row could be a withdrawal, so a gap is an error.
    pub fn load(id: DossierId, mut entries: Vec<Entry>) -> Result<Self, BrokenDossier> {
        entries.sort_by_key(|entry| entry.number);
        let whole = (1..).zip(&entries).all(|(n, e)| e.number == n);
        let own = entries.iter().all(|entry| entry.dossier == id);
        let requests: BTreeSet<Uuid> = entries.iter().map(|entry| entry.request).collect();
        if whole && own && requests.len() == entries.len() {
            Ok(Self { id, entries })
        } else {
            Err(BrokenDossier)
        }
    }

    pub const fn id(&self) -> DossierId {
        self.id
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub(super) fn next_number(&self) -> i64 {
        self.entries
            .last()
            .map_or(1, |last| last.number.saturating_add(1))
    }

    pub(super) fn about<'a>(&'a self, key: &DocumentKey) -> impl Iterator<Item = &'a Entry> {
        self.entries.iter().filter(move |e| e.document == *key)
    }

    /// Acceptances of the document that none of these withdrawals takes back.
    pub(super) fn standing<'a>(
        &'a self,
        key: &DocumentKey,
        withdrawals: &[&Entry],
    ) -> Vec<&'a Entry> {
        self.about(key)
            .filter(|entry| !entry.is_withdrawal())
            .filter(|entry| !withdrawals.iter().any(|w| entry.taken_back_by(w)))
            .collect()
    }
}
