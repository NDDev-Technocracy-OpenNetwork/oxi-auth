//! What the storage knows about a person before a merge or its undo, as plain rows.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::rights::{MemberRows, PersonStatus};

/// What a person signs in with, apart from credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntranceKind {
    Email,
    Phone,
    /// An account at Google, Apple and the like.
    External,
}

/// An address or an external account of a person.
///
/// The value of a row never changes in place: another address is another row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntranceRow {
    pub id: Uuid,
    pub kind: EntranceKind,
    /// The person has proven that it is theirs. External accounts always are.
    pub verified: bool,
    pub primary: bool,
    /// It came from a joined record and does not sign in by itself.
    pub former: bool,
}

/// What an address left by a joined record does at sign-in. The project decides.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FormerEntrances {
    /// A hint goes to the address: a forgotten mailbox is not a second way in.
    #[default]
    Hint,
    SignIn,
}

impl FormerEntrances {
    /// Whether the entrance signs in, receives codes and restores access.
    pub fn lets_in(self, entrance: &EntranceRow) -> bool {
        entrance.verified && (!entrance.former || self == Self::SignIn)
    }
}

/// Ways in that really work for this record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignIn {
    /// A password, a code or an external account alone is enough.
    pub one_step: bool,
    /// A second step is asked after every way but a passkey.
    pub two_steps: bool,
    pub passkey: bool,
}

/// How hard it is to enter: as hard as the easiest way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Strength {
    /// There is no way in.
    Closed,
    OneStep,
    /// Two steps or a passkey.
    Strong,
}

impl SignIn {
    pub fn strength(&self) -> Strength {
        if self.one_step {
            Strength::OneStep
        } else if self.two_steps || self.passkey {
            Strength::Strong
        } else {
            Strength::Closed
        }
    }
}

/// What an organization demands of its member, beside the status of the membership. Of two joined
/// memberships the stricter demand stays: otherwise the roles of one would work under the easier
/// conditions of the other.
///
/// A new demand is a new field here and a new [`Limit`](super::Limit). The storage has a test that
/// compares its columns with the rules of a merge, so none is forgotten.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub second_factor: bool,
    pub only_from_trusted: bool,
    pub recovery_pending_since: Option<DateTime<Utc>>,
}

/// The membership of a person in one organization, ended ones included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipRow {
    pub id: Uuid,
    /// When somebody last set the status, also to the same one.
    pub status_changed_at: DateTime<Utc>,
    pub limits: Limits,
    pub rows: MemberRows,
}

/// Everything about one record that a merge looks at. Rows may come in any order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonRecord {
    pub id: Uuid,
    pub status: PersonStatus,
    /// When somebody last set the status, also to the same one.
    pub status_changed_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub sign_in: SignIn,
    pub entrances: Vec<EntranceRow>,
    pub memberships: Vec<MembershipRow>,
}

/// One merge in the history, without its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeLink {
    pub merge: Uuid,
    /// Grows with every merge.
    pub number: u64,
    pub kept: Uuid,
    pub gone: Uuid,
    pub undone: bool,
}

/// A person with every record joined into theirs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joined {
    /// The record that stayed.
    pub kept: Uuid,
    /// Joined into it, directly or through others, sorted.
    pub absorbed: Vec<Uuid>,
}

/// Who is erased together with `person`, whichever of the records is named.
///
/// The erasure journal holds all these numbers: a copy of the database made before the merge does
/// not know the link yet.
pub fn joined_records(person: Uuid, links: &[MergeLink]) -> Joined {
    let live = || links.iter().filter(|link| !link.undone);
    let mut kept = person;
    // The number of steps is limited, so damaged links cannot make it run forever.
    for _ in links {
        match live().find(|link| link.gone == kept) {
            Some(link) => kept = link.kept,
            None => break,
        }
    }
    let mut absorbed: Vec<Uuid> = Vec::new();
    let mut next = vec![kept];
    while let Some(owner) = next.pop() {
        for link in live().filter(|link| link.kept == owner) {
            if link.gone != kept && !absorbed.contains(&link.gone) {
                absorbed.push(link.gone);
                next.push(link.gone);
            }
        }
    }
    absorbed.sort_unstable();
    Joined { kept, absorbed }
}

/// Why this record is the better one to stay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeepReason {
    /// Not a hint but a rule: the other way round the merge is refused.
    StrongerSignIn,
    MoreEntrances,
    MoreMemberships,
    Older,
}

/// Proposes which record stays. The person may choose the other one unless the sign-in is weaker.
pub fn suggest_kept(one: &PersonRecord, other: &PersonRecord) -> (Uuid, KeepReason) {
    let verified = |record: &PersonRecord| {
        let entrances = record.entrances.iter();
        entrances.filter(|row| row.verified && !row.former).count()
    };
    let pick = |first: bool| if first { one.id } else { other.id };
    let (strong, weak) = (one.sign_in.strength(), other.sign_in.strength());
    if strong != weak {
        return (pick(strong > weak), KeepReason::StrongerSignIn);
    }
    let counts = (verified(one), verified(other));
    if counts.0 != counts.1 {
        return (pick(counts.0 > counts.1), KeepReason::MoreEntrances);
    }
    let counts = (one.memberships.len(), other.memberships.len());
    if counts.0 != counts.1 {
        return (pick(counts.0 > counts.1), KeepReason::MoreMemberships);
    }
    let older = (one.created_at, one.id) < (other.created_at, other.id);
    (pick(older), KeepReason::Older)
}
