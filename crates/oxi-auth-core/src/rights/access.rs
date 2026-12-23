//! Answers of the calculation: one for the caller, one for the journal.

use std::fmt;

use serde::Serialize;
use uuid::Uuid;

use super::catalog::Performer;
use super::rows::{MembershipStatus, PersonStatus};
use crate::error::{AuthError, AuthResult};

/// The answer to one question about one permission at one place.
///
/// There is deliberately no conversion to `bool`: whoever refuses must have the reason at hand.
#[must_use = "an answer that nobody looks at protects nothing"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
    Allowed(Source),
    Denied(Denial),
}

impl Access {
    /// The refusal as an error, for a caller that goes on only when it is allowed.
    pub fn granted(self) -> AuthResult<Source> {
        match self {
            Self::Allowed(source) => Ok(source),
            Self::Denied(denial) => Err(AuthError::Denied(denial)),
        }
    }
}

/// What gave the permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum Source {
    Owner {
        assignment: Uuid,
    },
    Role {
        assignment: Uuid,
        role: Uuid,
    },
    Personal {
        row: Uuid,
    },
    /// Operator, by this key. Nothing gave it: see [`super::check_operator`].
    Operator {
        key: Uuid,
    },
}

/// A refusal with two faces.
///
/// It cannot be serialized as a whole, so details of the journal do not slip into a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial(pub(super) DenialCause);

/// What the caller may know. A foreign place and a place that does not exist look the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DenialAnswer {
    PlaceNotFound,
    AccountInactive,
    DelegationInactive,
    PlaceClosed,
    PermissionMissing,
    ConfirmationRequired,
    /// The project has a special rule for this very subject.
    SubjectRefused,
}

impl DenialAnswer {
    /// Stable code for a response.
    pub const fn code(self) -> &'static str {
        match self {
            Self::PlaceNotFound => "not_found",
            Self::AccountInactive => "account_inactive",
            Self::DelegationInactive => "delegation_inactive",
            Self::PlaceClosed => "place_closed",
            Self::PermissionMissing => "permission_missing",
            Self::ConfirmationRequired => "step_up_required",
            Self::SubjectRefused => "subject_refused",
        }
    }
}

/// Only what the caller may know.
impl fmt::Display for Denial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.for_caller() {
            DenialAnswer::PlaceNotFound => "there is no such place",
            DenialAnswer::AccountInactive => "the account does not work here",
            DenialAnswer::DelegationInactive => "the delegation has ended",
            DenialAnswer::PlaceClosed => "work at this place is suspended",
            DenialAnswer::PermissionMissing => "the permission is missing",
            DenialAnswer::ConfirmationRequired => "fresh step-up authentication required",
            DenialAnswer::SubjectRefused => "a rule about this subject says no",
        })
    }
}

/// What really happened, for the journal and the screen of roles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "cause", rename_all = "snake_case")]
pub enum DenialCause {
    /// This version does not know the permission.
    UnknownPermission {
        permission: String,
    },
    UnknownPlace {
        place: Uuid,
    },
    OtherOrganization {
        place: Uuid,
    },
    NotMember {
        status: MembershipStatus,
    },
    PersonInactive {
        status: PersonStatus,
    },
    MembershipInactive {
        status: MembershipStatus,
    },
    /// Expired, revoked, or given by another person or in another organization.
    DelegationInactive {
        delegation: Uuid,
    },
    /// `place` is the topmost closed place on the way.
    PlaceClosed {
        place: Uuid,
    },
    NotForPerformer {
        performer: Performer,
    },
    NotDelegated {
        delegation: Uuid,
        permission: String,
    },
    /// A personal deny. `denied` is the permission it names, the asked one may come with it.
    Forbidden {
        row: Uuid,
        denied: String,
    },
    NotGranted {
        permission: String,
    },
    ConfirmationRequired {
        permission: String,
    },
    RefusedByRule {
        rule: String,
        reason: String,
    },
    RuleFailed {
        error: String,
    },
}

impl Denial {
    pub fn for_caller(&self) -> DenialAnswer {
        match &self.0 {
            DenialCause::UnknownPlace { .. }
            | DenialCause::OtherOrganization { .. }
            | DenialCause::NotMember { .. } => DenialAnswer::PlaceNotFound,
            DenialCause::PersonInactive { .. } | DenialCause::MembershipInactive { .. } => {
                DenialAnswer::AccountInactive
            }
            DenialCause::DelegationInactive { .. } => DenialAnswer::DelegationInactive,
            DenialCause::PlaceClosed { .. } => DenialAnswer::PlaceClosed,
            DenialCause::UnknownPermission { .. }
            | DenialCause::NotForPerformer { .. }
            | DenialCause::NotDelegated { .. }
            | DenialCause::Forbidden { .. }
            | DenialCause::NotGranted { .. } => DenialAnswer::PermissionMissing,
            DenialCause::ConfirmationRequired { .. } => DenialAnswer::ConfirmationRequired,
            DenialCause::RefusedByRule { .. } | DenialCause::RuleFailed { .. } => {
                DenialAnswer::SubjectRefused
            }
        }
    }

    /// What really happened in one word, for the journal.
    pub const fn cause_code(&self) -> &'static str {
        self.0.code()
    }

    /// Details only for the journal and for people who manage roles, never for the refused one.
    pub fn for_journal(&self) -> &DenialCause {
        &self.0
    }
}

impl DenialCause {
    /// The same word as in the serialized cause.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnknownPermission { .. } => "unknown_permission",
            Self::UnknownPlace { .. } => "unknown_place",
            Self::OtherOrganization { .. } => "other_organization",
            Self::NotMember { .. } => "not_member",
            Self::PersonInactive { .. } => "person_inactive",
            Self::MembershipInactive { .. } => "membership_inactive",
            Self::DelegationInactive { .. } => "delegation_inactive",
            Self::PlaceClosed { .. } => "place_closed",
            Self::NotForPerformer { .. } => "not_for_performer",
            Self::NotDelegated { .. } => "not_delegated",
            Self::Forbidden { .. } => "forbidden",
            Self::NotGranted { .. } => "not_granted",
            Self::ConfirmationRequired { .. } => "confirmation_required",
            Self::RefusedByRule { .. } => "refused_by_rule",
            Self::RuleFailed { .. } => "rule_failed",
        }
    }
}
