//! Why a merge or its undo is refused: one answer for the caller, one for the journal.

use chrono::{DateTime, Utc};
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

use super::draft::Unsettled;
use super::policy::ConfirmFrom;
use super::record::Strength;
use crate::rights::{self, PersonStatus};

/// A refusal with two faces.
///
/// It cannot be serialized as a whole: the reason may name an organization that the caller must
/// not learn about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal(pub(super) RefusalCause);

/// What the caller may know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalAnswer {
    /// The rights are not enough. Says neither where nor which.
    RightsMissing,
    /// Blocked and suspended people are merged by an administrator.
    AdministratorNeeded,
    /// A fresh and complete sign-in to the record is missing.
    ProofNeeded,
    /// Swap the records or turn on the second step at the one that stays.
    SwapOrStrengthenSignIn,
    /// What was asked to stay an entrance was not proven right now or would weaken the sign-in.
    EntranceNotAllowed,
    /// Take away the personal deny first, or do not make the person an owner.
    OwnerWithDeny,
    TooLarge,
    NotPossible,
    UndoExpired,
    /// A later merge of one of the two is undone first.
    UndoLaterMergeFirst {
        merge: Uuid,
    },
    AlreadyUndone,
    /// This version is too old for the stored record.
    UpdateNeeded,
}

/// What really happened, for the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "cause", rename_all = "snake_case")]
pub enum RefusalCause {
    SameRecord,
    /// Merged, erased or in a state this version does not know.
    RecordClosed {
        record: Uuid,
        status: PersonStatus,
    },
    /// The rows contradict each other or do not belong to a person.
    BrokenRows {
        record: Uuid,
    },
    TooLarge {
        rows: usize,
        most: usize,
    },
    WeakerSignIn {
        kept: Strength,
        gone: Strength,
    },
    ProofMissing {
        record: Uuid,
    },
    ProofTooWeak {
        record: Uuid,
    },
    EntranceNotProven {
        entrance: Uuid,
    },
    EntranceWeakens {
        entrance: Uuid,
    },
    AdministratorNeeded,
    /// An administrator does not merge their own records as an administrator.
    OwnRecord,
    /// The record has no membership that works or is suspended, so nobody manages it.
    OutsideAdministration {
        record: Uuid,
    },
    NoRightsIn {
        organization: Uuid,
    },
    Rights {
        organization: Uuid,
        refusal: rights::Refusal,
    },
    OwnerHasDeny {
        organization: Uuid,
        row: Uuid,
    },
    UnknownFormat {
        format: u32,
    },
    /// `change` is the name of the change, if there is one.
    UnknownChange {
        change: Option<String>,
    },
    /// `by` is the name of the actor, if there is one.
    UnknownActor {
        by: Option<String>,
    },
    /// The history does not know this merge, or the rows belong to other people.
    WrongRecord,
    AlreadyUndone,
    LaterMerge {
        merge: Uuid,
    },
    Expired {
        until: DateTime<Utc>,
    },
}

impl RefusalAnswer {
    /// The same word as in the serialized answer.
    pub fn code(&self) -> &'static str {
        match self {
            Self::RightsMissing => "rights_missing",
            Self::AdministratorNeeded => "administrator_needed",
            Self::ProofNeeded => "proof_needed",
            Self::SwapOrStrengthenSignIn => "swap_or_strengthen_sign_in",
            Self::EntranceNotAllowed => "entrance_not_allowed",
            Self::OwnerWithDeny => "owner_with_deny",
            Self::TooLarge => "too_large",
            Self::NotPossible => "not_possible",
            Self::UndoExpired => "undo_expired",
            Self::UndoLaterMergeFirst { .. } => "undo_later_merge_first",
            Self::AlreadyUndone => "already_undone",
            Self::UpdateNeeded => "update_needed",
        }
    }
}

/// Why nothing was joined or separated.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MergeError {
    #[error("the merge is refused: {}", .0.for_caller().code())]
    Refused(Refusal),
    /// The data changed after the plan was shown. Ask for the plan and show it again.
    #[error("the data has changed since the plan was shown")]
    Outdated,
    #[error("the holder of a record has to confirm the plan")]
    NeedsConfirmation(ConfirmFrom),
    /// The rule of the project said no. Its words go to the caller, so it names nobody.
    #[error("{reason}")]
    RefusedByRule { rule: String, reason: String },
    /// The rule of the project could not answer. The text goes to the journal.
    #[error("the merge rule failed")]
    RuleFailed { error: String },
}

impl MergeError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Refused(refusal) => refusal.for_caller().code(),
            Self::Outdated => "plan_outdated",
            Self::NeedsConfirmation(_) => "confirmation_needed",
            Self::RefusedByRule { .. } => "refused_by_rule",
            Self::RuleFailed { .. } => "merge_rule_failed",
        }
    }
}

impl From<Unsettled> for MergeError {
    fn from(unsettled: Unsettled) -> Self {
        match unsettled {
            Unsettled::Outdated(_) => Self::Outdated,
            Unsettled::NeedsConfirmation(from) => Self::NeedsConfirmation(from),
            Unsettled::RefusedByRule { rule, reason } => Self::RefusedByRule { rule, reason },
            Unsettled::RuleFailed { error } => Self::RuleFailed { error },
        }
    }
}

impl Refusal {
    pub fn for_caller(&self) -> RefusalAnswer {
        match &self.0 {
            RefusalCause::OwnRecord
            | RefusalCause::OutsideAdministration { .. }
            | RefusalCause::NoRightsIn { .. }
            | RefusalCause::Rights { .. } => RefusalAnswer::RightsMissing,
            RefusalCause::AdministratorNeeded => RefusalAnswer::AdministratorNeeded,
            RefusalCause::ProofMissing { .. } | RefusalCause::ProofTooWeak { .. } => {
                RefusalAnswer::ProofNeeded
            }
            RefusalCause::WeakerSignIn { .. } => RefusalAnswer::SwapOrStrengthenSignIn,
            RefusalCause::EntranceNotProven { .. } | RefusalCause::EntranceWeakens { .. } => {
                RefusalAnswer::EntranceNotAllowed
            }
            RefusalCause::OwnerHasDeny { .. } => RefusalAnswer::OwnerWithDeny,
            RefusalCause::TooLarge { .. } => RefusalAnswer::TooLarge,
            RefusalCause::SameRecord
            | RefusalCause::RecordClosed { .. }
            | RefusalCause::BrokenRows { .. }
            | RefusalCause::WrongRecord => RefusalAnswer::NotPossible,
            RefusalCause::UnknownFormat { .. }
            | RefusalCause::UnknownChange { .. }
            | RefusalCause::UnknownActor { .. } => RefusalAnswer::UpdateNeeded,
            RefusalCause::AlreadyUndone => RefusalAnswer::AlreadyUndone,
            RefusalCause::LaterMerge { merge } => {
                RefusalAnswer::UndoLaterMergeFirst { merge: *merge }
            }
            RefusalCause::Expired { .. } => RefusalAnswer::UndoExpired,
        }
    }

    /// Details only for the journal, never for the refused one.
    pub fn for_journal(&self) -> &RefusalCause {
        &self.0
    }
}

impl From<RefusalCause> for Refusal {
    fn from(cause: RefusalCause) -> Self {
        Self(cause)
    }
}
