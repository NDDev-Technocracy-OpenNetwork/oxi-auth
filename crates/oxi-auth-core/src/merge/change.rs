//! Changes of a merge with the values before and after, and the stored record of a merge.
//!
//! A [`MergeRecord`] lives in the database for as long as the records it joined. It carries the
//! number of its format, and a change that this version cannot read stays in it untouched.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::record::{EntranceKind, Limits};
use crate::rights::{MembershipStatus, PersonStatus};

/// The format of [`MergeRecord`] this version writes, and the newest one it undoes.
pub const MERGE_RECORD_FORMAT: u32 = 1;

/// A value before and after a merge.
///
/// A project keeps the same pairs for its own fields, so that one rule decides what returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Moved<T> {
    pub before: T,
    pub after: T,
}

impl<T: Clone + PartialEq> Moved<T> {
    pub fn is_changed(&self) -> bool {
        self.before != self.after
    }

    /// The way back, if the field still holds what the merge has put there. `None` means that
    /// somebody changed it later, and the later change wins.
    pub fn undo(&self, current: &T) -> Option<Self> {
        (*current == self.after).then(|| Self {
            before: self.after.clone(),
            after: self.before.clone(),
        })
    }
}

/// The new `status_changed_at`: a status that stays the same was not touched.
pub(super) fn stamped<S: PartialEq>(
    status: &Moved<S>,
    before: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Moved<DateTime<Utc>> {
    let after = if status.before == status.after {
        before
    } else {
        now
    };
    Moved { before, after }
}

/// States of a person that a merge can write or restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonState {
    Active,
    Blocked,
    Merged,
}

impl PersonState {
    pub(super) fn of(status: PersonStatus) -> Option<Self> {
        match status {
            PersonStatus::Active => Some(Self::Active),
            PersonStatus::Blocked => Some(Self::Blocked),
            PersonStatus::Merged => Some(Self::Merged),
            PersonStatus::Leaving | PersonStatus::Erased | PersonStatus::Unrecognized => None,
        }
    }
}

impl From<PersonState> for PersonStatus {
    fn from(state: PersonState) -> Self {
        match state {
            PersonState::Active => Self::Active,
            PersonState::Blocked => Self::Blocked,
            PersonState::Merged => Self::Merged,
        }
    }
}

/// States of a membership that a merge can write or restore, the most restrictive last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipState {
    Active,
    Suspended,
    Ended,
}

impl MembershipState {
    pub(super) fn of(status: MembershipStatus) -> Option<Self> {
        match status {
            MembershipStatus::Active => Some(Self::Active),
            MembershipStatus::Suspended => Some(Self::Suspended),
            MembershipStatus::Ended => Some(Self::Ended),
            MembershipStatus::Absent | MembershipStatus::Unrecognized => None,
        }
    }
}

impl From<MembershipState> for MembershipStatus {
    fn from(state: MembershipState) -> Self {
        match state {
            MembershipState::Active => Self::Active,
            MembershipState::Suspended => Self::Suspended,
            MembershipState::Ended => Self::Ended,
        }
    }
}

/// One row to write. Holds numbers and states, never an address or a name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    PersonStatus {
        person: Uuid,
        status: Moved<PersonState>,
        /// `status_changed_at`. It returns together with the status, so that an undo does not look
        /// like a later change to an earlier merge.
        changed_at: Moved<DateTime<Utc>>,
    },
    Entrance {
        id: Uuid,
        kind: EntranceKind,
        person: Moved<Uuid>,
        former: Moved<bool>,
        primary: Moved<bool>,
    },
    /// The whole membership goes over with every role, addition and deny on it.
    MembershipOwner {
        id: Uuid,
        organization: Uuid,
        person: Moved<Uuid>,
    },
    MembershipStatus {
        id: Uuid,
        organization: Uuid,
        status: Moved<MembershipState>,
        changed_at: Moved<DateTime<Utc>>,
    },
    /// A demand on the membership that stays, recorded also when it stays the same: a later one is
    /// told by it.
    MembershipLimit {
        id: Uuid,
        organization: Uuid,
        limit: Limit,
    },
    /// A given role goes over to the other membership in the same organization.
    AssignmentOwner {
        id: Uuid,
        organization: Uuid,
        membership: Moved<Uuid>,
    },
    /// A personal addition or deny goes over.
    PersonalOwner {
        id: Uuid,
        organization: Uuid,
        membership: Moved<Uuid>,
    },
    /// Written by another version. It is kept as it is, and the merge cannot be undone here.
    #[serde(untagged)]
    Unrecognized(serde_json::Value),
}

/// One demand of an organization before and after a merge, see [`Limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "limit", rename_all = "snake_case")]
pub enum Limit {
    SecondFactor { required: Moved<bool> },
    OnlyFromTrusted { required: Moved<bool> },
    RecoveryPending { since: Moved<Option<DateTime<Utc>>> },
}

fn stricter_pending(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(first), Some(second)) => Some(first.min(second)),
        (Some(only), None) | (None, Some(only)) => Some(only),
        (None, None) => None,
    }
}

impl Limit {
    /// Every demand of the membership that stays, the stricter of two.
    pub(super) fn joined(kept: &Limits, gone: &Limits) -> [Self; 3] {
        let Limits {
            second_factor,
            only_from_trusted,
            recovery_pending_since,
        } = *kept;
        [
            Self::SecondFactor {
                required: Moved {
                    before: second_factor,
                    after: second_factor || gone.second_factor,
                },
            },
            Self::OnlyFromTrusted {
                required: Moved {
                    before: only_from_trusted,
                    after: only_from_trusted || gone.only_from_trusted,
                },
            },
            Self::RecoveryPending {
                since: Moved {
                    before: recovery_pending_since,
                    after: stricter_pending(recovery_pending_since, gone.recovery_pending_since),
                },
            },
        ]
    }

    /// The way back for both memberships as they are now, the one that stays first. A demand made
    /// after the merge was meant for the whole person: it stays, and the other gets it too.
    pub(super) fn back(&self, kept: &Limits, gone: &Limits) -> [Option<Self>; 2] {
        match self {
            Self::SecondFactor { required } => {
                let (own, theirs) = (kept.second_factor, gone.second_factor);
                let undone = required.undo(&own).filter(Moved::is_changed);
                let later = own && !required.after && !theirs;
                [
                    undone.map(|required| Self::SecondFactor { required }),
                    later.then_some(Self::SecondFactor {
                        required: Moved {
                            before: theirs,
                            after: own,
                        },
                    }),
                ]
            }
            Self::OnlyFromTrusted { required } => {
                let (own, theirs) = (kept.only_from_trusted, gone.only_from_trusted);
                let undone = required.undo(&own).filter(Moved::is_changed);
                let later = own && !required.after && !theirs;
                [
                    undone.map(|required| Self::OnlyFromTrusted { required }),
                    later.then_some(Self::OnlyFromTrusted {
                        required: Moved {
                            before: theirs,
                            after: own,
                        },
                    }),
                ]
            }
            Self::RecoveryPending { since } => {
                let (own, theirs) = (kept.recovery_pending_since, gone.recovery_pending_since);
                let undone = since.undo(&own).filter(Moved::is_changed);
                let target_for_gone = match own {
                    Some(t) if own != since.after => stricter_pending(theirs, Some(t)),
                    _ => theirs,
                };
                let propagated = (target_for_gone != theirs).then_some(Self::RecoveryPending {
                    since: Moved {
                        before: theirs,
                        after: target_for_gone,
                    },
                });
                [
                    undone.map(|since| Self::RecoveryPending { since }),
                    propagated,
                ]
            }
        }
    }

    pub(super) fn apply(&self, limits: &mut Limits) {
        match self {
            Self::SecondFactor { required } => limits.second_factor = required.after,
            Self::OnlyFromTrusted { required } => limits.only_from_trusted = required.after,
            Self::RecoveryPending { since } => limits.recovery_pending_since = since.after,
        }
    }

    pub fn is_changed(&self) -> bool {
        match self {
            Self::SecondFactor { required } | Self::OnlyFromTrusted { required } => {
                required.is_changed()
            }
            Self::RecoveryPending { since } => since.is_changed(),
        }
    }
}

/// A row that a change is about, for events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "row", rename_all = "snake_case")]
pub enum Binding {
    Entrance { id: Uuid, kind: EntranceKind },
    Membership { id: Uuid, organization: Uuid },
    Assignment { id: Uuid, organization: Uuid },
    Personal { id: Uuid, organization: Uuid },
}

impl Binding {
    /// Organization the row belongs to, or `None` for person-level entrances.
    pub const fn organization(&self) -> Option<Uuid> {
        match *self {
            Self::Entrance { .. } => None,
            Self::Membership { organization, .. }
            | Self::Assignment { organization, .. }
            | Self::Personal { organization, .. } => Some(organization),
        }
    }
}

impl Change {
    /// Organization the change touches, or `None` for person-level rows.
    pub const fn organization(&self) -> Option<Uuid> {
        match *self {
            Self::PersonStatus { .. } | Self::Entrance { .. } | Self::Unrecognized(_) => None,
            Self::MembershipOwner { organization, .. }
            | Self::MembershipStatus { organization, .. }
            | Self::MembershipLimit { organization, .. }
            | Self::AssignmentOwner { organization, .. }
            | Self::PersonalOwner { organization, .. } => Some(organization),
        }
    }

    /// `None` for the state of a person and for what this version cannot read.
    pub fn binding(&self) -> Option<Binding> {
        match *self {
            Self::PersonStatus { .. } | Self::Unrecognized(_) => None,
            Self::Entrance { id, kind, .. } => Some(Binding::Entrance { id, kind }),
            Self::MembershipOwner {
                id, organization, ..
            }
            | Self::MembershipStatus {
                id, organization, ..
            }
            | Self::MembershipLimit {
                id, organization, ..
            } => Some(Binding::Membership { id, organization }),
            Self::AssignmentOwner {
                id, organization, ..
            } => Some(Binding::Assignment { id, organization }),
            Self::PersonalOwner {
                id, organization, ..
            } => Some(Binding::Personal { id, organization }),
        }
    }

    /// A state recorded only to notice later changes of it does not have to be written.
    pub fn is_changed(&self) -> bool {
        match self {
            Self::PersonStatus { status, .. } => status.is_changed(),
            Self::MembershipStatus { status, .. } => status.is_changed(),
            Self::MembershipLimit { limit, .. } => limit.is_changed(),
            _ => true,
        }
    }
}

/// Who asked for the merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum MergedBy {
    Themself,
    Administrator {
        person: Uuid,
    },
    Operator {
        key: Uuid,
    },
    /// Written by another version. Kept as it is, and the merge cannot be undone here.
    #[serde(untagged)]
    Unrecognized(serde_json::Value),
}

impl<'de> Deserialize<'de> for MergedBy {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(tag = "by", rename_all = "snake_case", deny_unknown_fields)]
        enum Known {
            // Struct variant so `deny_unknown_fields` rejects extra fields from newer versions.
            Themself {},
            Administrator { person: Uuid },
            Operator { key: Uuid },
        }

        let value = serde_json::Value::deserialize(deserializer)?;
        Ok(match serde_json::from_value::<Known>(value.clone()) {
            Ok(Known::Themself {}) => Self::Themself,
            Ok(Known::Administrator { person }) => Self::Administrator { person },
            Ok(Known::Operator { key }) => Self::Operator { key },
            Err(_) => Self::Unrecognized(value),
        })
    }
}

/// A role or a personal row that worked at the moment of the merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownRow {
    pub id: Uuid,
    /// A personal deny, not a role and not an addition.
    pub deny: bool,
    pub expires_at: Option<DateTime<Utc>>,
}

/// An organization where both records had a membership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedOrganization {
    pub organization: Uuid,
    pub kept_membership: Uuid,
    pub gone_membership: Uuid,
    /// Working rows of both memberships. Whatever is not in this list, or works longer than
    /// here, was given to the joined person.
    pub rows: Vec<KnownRow>,
}

impl SharedOrganization {
    /// The row was made or prolonged after the merge.
    pub(super) fn is_later(&self, id: Uuid, expires_at: Option<DateTime<Utc>>) -> bool {
        let known = self.rows.iter().find(|row| row.id == id);
        known.is_none_or(|known| match (known.expires_at, expires_at) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(was), Some(is)) => is > was,
        })
    }
}

/// Everything needed to undo a merge and to erase the people it joined.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeRecord {
    pub format: u32,
    pub id: Uuid,
    /// Grows with every merge.
    pub number: u64,
    pub kept: Uuid,
    pub gone: Uuid,
    /// `gone` and everybody joined into it before, sorted.
    pub absorbed: Vec<Uuid>,
    pub by: MergedBy,
    pub merged_at: DateTime<Utc>,
    /// The merge can be undone until this moment, the moment itself excluded.
    pub undo_until: DateTime<Utc>,
    pub changes: Vec<Change>,
    pub shared: Vec<SharedOrganization>,
}

/// What stops working at once. The storage closes it in the same transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(tag = "close", rename_all = "snake_case")]
pub enum Closing {
    /// Every session of the person: `security_epoch` grows.
    Sessions { person: Uuid },
    /// Sent codes and links, started enrollments.
    Codes { person: Uuid },
    /// Work handed to agents, for good. `None` means in every organization.
    Delegations {
        person: Uuid,
        organization: Option<Uuid>,
    },
}

impl Closing {
    pub(super) fn everything_of(person: Uuid) -> [Self; 3] {
        [
            Self::Sessions { person },
            Self::Codes { person },
            Self::Delegations {
                person,
                organization: None,
            },
        ]
    }
}
