//! What the storage knows about one person in one organization, as plain rows.

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use super::catalog::Performer;
use super::place::PlacePath;

/// State of the person as a whole. A status this version does not know gives no access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PersonStatus {
    Active,
    Blocked,
    /// Asked to be erased and may still come back. Nothing is open to them meanwhile.
    Leaving,
    Merged,
    Erased,
    Unrecognized,
}

impl PersonStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Blocked => "blocked",
            Self::Leaving => "leaving",
            Self::Merged => "merged",
            Self::Erased => "erased",
            Self::Unrecognized => "unrecognized",
        }
    }
}

impl From<&str> for PersonStatus {
    fn from(code: &str) -> Self {
        match code {
            "active" => Self::Active,
            "blocked" => Self::Blocked,
            "leaving" => Self::Leaving,
            "merged" => Self::Merged,
            "erased" => Self::Erased,
            _ => Self::Unrecognized,
        }
    }
}

/// State of the membership in the organization. A status this version does not know gives no access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MembershipStatus {
    /// The person has never been a member here.
    Absent,
    Active,
    Suspended,
    Ended,
    Unrecognized,
}

impl MembershipStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Ended => "ended",
            Self::Unrecognized => "unrecognized",
        }
    }
}

impl From<&str> for MembershipStatus {
    fn from(code: &str) -> Self {
        match code {
            "active" => Self::Active,
            "suspended" => Self::Suspended,
            "ended" => Self::Ended,
            _ => Self::Unrecognized,
        }
    }
}

/// Who holds the roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    Person,
    Service,
}

impl From<Holder> for Performer {
    fn from(holder: Holder) -> Self {
        match holder {
            Holder::Person => Self::Person,
            Holder::Service => Self::Service,
        }
    }
}

/// How long a row works.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Term {
    /// The row works until this moment, the moment itself excluded. `None` means without an end.
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl Term {
    pub fn is_live(&self, at: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|end| at < end)
    }

    /// Lives at least as long as `other`.
    pub(super) fn outlasts(&self, other: &Self) -> bool {
        match (self.expires_at, other.expires_at) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(own), Some(theirs)) => theirs <= own,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleRow {
    pub id: Uuid,
    /// The owner role gives every permission of the catalog, also of the next one. Its list is not read.
    pub is_owner: bool,
    pub permissions: Vec<String>,
}

/// A role given to the person at a place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssignmentRow {
    pub id: Uuid,
    pub role: RoleRow,
    pub place: PlacePath,
    pub term: Term,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonalEffect {
    Add,
    Deny,
}

/// One permission added to the person or taken away from them at a place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalRow {
    pub id: Uuid,
    pub permission: String,
    pub effect: PersonalEffect,
    pub place: PlacePath,
    pub term: Term,
}

/// Everything about one person in one organization.
///
/// For somebody who is not a member the storage returns [`MembershipStatus::Absent`] and no rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRows {
    pub person_id: Uuid,
    pub holder: Holder,
    /// The organization, that is the root of its places.
    pub root: Uuid,
    pub person: PersonStatus,
    pub membership: MembershipStatus,
    pub assignments: Vec<AssignmentRow>,
    pub personal: Vec<PersonalRow>,
}

impl MemberRows {
    pub fn is_active(&self) -> bool {
        self.person == PersonStatus::Active && self.membership == MembershipStatus::Active
    }

    /// Owner rows that work at `at`. An owner role anywhere but at the root gives nothing.
    pub fn owner_rows(&self, at: DateTime<Utc>) -> impl Iterator<Item = &AssignmentRow> {
        self.assignments.iter().filter(move |row| {
            row.role.is_owner
                && row.term.is_live(at)
                && row.place.is_root()
                && row.place.root() == self.root
        })
    }
}

/// What a person handed to an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationRow {
    pub id: Uuid,
    /// The person the agent acts for.
    pub person_id: Uuid,
    pub place: PlacePath,
    pub permissions: Vec<String>,
    pub term: Term,
}
