//! Why a command was not carried out: one answer for the caller, one for the journal.

use serde::Serialize;
use uuid::Uuid;

use super::rows::AcceptedState;
use crate::rights::{Denial, DenialAnswer, DenialCause};

/// A refused command. Cannot be serialized as a whole, like [`Denial`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection(pub(super) RejectionCause);

/// What the caller may know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "rejection", rename_all = "snake_case")]
pub enum RejectionAnswer {
    /// Ended, replaced, expired or never this agent's.
    DelegationInactive,
    AccessDenied {
        answer: DenialAnswer,
    },
    /// The state has moved on. `last` is where to start again.
    StaleParent {
        last: Option<AcceptedState>,
    },
    /// The key of the command has already been used for something else.
    CommandConflict,
    AgentUnavailable,
    TermInPast,
    NothingDelegated,
    UnknownPermissions {
        permissions: Vec<String>,
    },
    ConfirmationRequired {
        permissions: Vec<String>,
    },
    DelegationNotFound,
    NotForAgents,
    /// The states the reader knows are not the ones that were accepted.
    ChainDiffers {
        last: Option<AcceptedState>,
    },
    Internal,
}

impl RejectionAnswer {
    /// Stable code for a response. A missing right has the same words as everywhere else.
    pub fn code(&self) -> &'static str {
        match self {
            Self::DelegationInactive => "delegation_inactive",
            Self::AccessDenied { answer } => answer.code(),
            Self::StaleParent { .. } => "stale_parent",
            Self::CommandConflict => "command_conflict",
            Self::AgentUnavailable => "agent_unavailable",
            Self::TermInPast => "term_in_past",
            Self::NothingDelegated => "nothing_delegated",
            Self::UnknownPermissions { .. } => "unknown_permissions",
            Self::ConfirmationRequired { .. } => "step_up_required",
            Self::DelegationNotFound => "delegation_not_found",
            Self::NotForAgents => "not_for_agents",
            Self::ChainDiffers { .. } => "chain_differs",
            Self::Internal => "internal",
        }
    }
}

/// What really happened, for the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "cause", rename_all = "snake_case")]
pub enum RejectionCause {
    /// Ended or replaced. `last_generation` tells how far the subject has gone.
    DelegationEnded {
        delegation: Uuid,
        last_generation: i64,
    },
    DelegationExpired {
        delegation: Uuid,
    },
    /// The delegation works, but for another agent.
    OtherAgent {
        delegation: Uuid,
        agent: Uuid,
    },
    AccessDenied {
        answer: DenialAnswer,
        denial: DenialCause,
    },
    StaleParent {
        last: Option<AcceptedState>,
    },
    /// The key belongs to the receipt with this number.
    CommandTaken {
        receipt: i64,
    },
    /// The id belongs to a delegation with other content.
    DelegationIdTaken {
        delegation: Uuid,
    },
    AgentUnavailable {
        agent: Uuid,
    },
    TermInPast,
    NothingDelegated,
    UnknownPermissions {
        permissions: Vec<String>,
    },
    ConfirmationRequired {
        permissions: Vec<String>,
    },
    DelegationNotFound {
        delegation: Uuid,
    },
    NotForAgents,
    ChainDiffers {
        last: Option<AcceptedState>,
    },
    /// The caller loaded the row of another command.
    WrongRow,
    /// The caller did not ask about the rights of an agent whose delegation works.
    RightsNotAsked,
    /// The next number does not fit: 9 223 372 036 854 775 807 were used.
    NumbersExhausted,
}

impl RejectionCause {
    /// What happened in one word, for the audit log.
    pub fn code(&self) -> &'static str {
        match self {
            Self::DelegationEnded { .. } => "delegation_ended",
            Self::DelegationExpired { .. } => "delegation_expired",
            Self::OtherAgent { .. } => "other_agent",
            Self::AccessDenied { denial, .. } => denial.code(),
            Self::StaleParent { .. } => "stale_parent",
            Self::CommandTaken { .. } => "command_taken",
            Self::DelegationIdTaken { .. } => "delegation_id_taken",
            Self::AgentUnavailable { .. } => "agent_unavailable",
            Self::TermInPast => "term_in_past",
            Self::NothingDelegated => "nothing_delegated",
            Self::UnknownPermissions { .. } => "unknown_permissions",
            Self::ConfirmationRequired { .. } => "confirmation_required",
            Self::DelegationNotFound { .. } => "delegation_not_found",
            Self::NotForAgents => "not_for_agents",
            Self::ChainDiffers { .. } => "chain_differs",
            Self::WrongRow => "wrong_row",
            Self::RightsNotAsked => "rights_not_asked",
            Self::NumbersExhausted => "numbers_exhausted",
        }
    }

    /// They were not allowed to. The rest is a mistake or a late command.
    pub const fn is_about_rights(&self) -> bool {
        matches!(
            self,
            Self::DelegationEnded { .. }
                | Self::DelegationExpired { .. }
                | Self::OtherAgent { .. }
                | Self::AccessDenied { .. }
                | Self::ConfirmationRequired { .. }
                | Self::NotForAgents
        )
    }

    /// The permission of the command itself was missing.
    pub const fn is_missing_permission(&self) -> bool {
        matches!(self, Self::AccessDenied { .. })
    }
}

impl From<&Denial> for RejectionCause {
    fn from(denial: &Denial) -> Self {
        Self::AccessDenied {
            answer: denial.for_caller(),
            denial: denial.for_journal().clone(),
        }
    }
}

impl Rejection {
    pub fn for_caller(&self) -> RejectionAnswer {
        match &self.0 {
            RejectionCause::DelegationEnded { .. }
            | RejectionCause::DelegationExpired { .. }
            | RejectionCause::OtherAgent { .. } => RejectionAnswer::DelegationInactive,
            RejectionCause::AccessDenied { answer, .. } => {
                RejectionAnswer::AccessDenied { answer: *answer }
            }
            RejectionCause::StaleParent { last } => RejectionAnswer::StaleParent { last: *last },
            RejectionCause::CommandTaken { .. } | RejectionCause::DelegationIdTaken { .. } => {
                RejectionAnswer::CommandConflict
            }
            RejectionCause::AgentUnavailable { .. } => RejectionAnswer::AgentUnavailable,
            RejectionCause::TermInPast => RejectionAnswer::TermInPast,
            RejectionCause::NothingDelegated => RejectionAnswer::NothingDelegated,
            RejectionCause::UnknownPermissions { permissions } => {
                RejectionAnswer::UnknownPermissions {
                    permissions: permissions.clone(),
                }
            }
            RejectionCause::ConfirmationRequired { permissions } => {
                RejectionAnswer::ConfirmationRequired {
                    permissions: permissions.clone(),
                }
            }
            RejectionCause::DelegationNotFound { .. } => RejectionAnswer::DelegationNotFound,
            RejectionCause::NotForAgents => RejectionAnswer::NotForAgents,
            RejectionCause::ChainDiffers { last } => RejectionAnswer::ChainDiffers { last: *last },
            RejectionCause::WrongRow
            | RejectionCause::RightsNotAsked
            | RejectionCause::NumbersExhausted => RejectionAnswer::Internal,
        }
    }

    pub fn for_journal(&self) -> &RejectionCause {
        &self.0
    }
}
