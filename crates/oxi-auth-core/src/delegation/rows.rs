//! What the storage keeps about delegations and receipts, as plain rows.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use super::actor::Actor;
use super::keys::{CommandKey, StateKey, SubjectKey};

/// Whether the agent may work. A status this version does not know stops it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Active,
    Disabled,
    Unrecognized,
}

impl From<&str> for AgentStatus {
    fn from(code: &str) -> Self {
        match code {
            "active" => Self::Active,
            "disabled" => Self::Disabled,
            _ => Self::Unrecognized,
        }
    }
}

impl AgentStatus {
    /// As it is stored.
    pub fn code(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Unrecognized => "unrecognized",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgentRow {
    pub id: Uuid,
    pub organization: Uuid,
    pub status: AgentStatus,
    /// How many times the agent has been disabled. Only grows, and orders the events about it.
    pub times_disabled: i64,
}

/// An accepted state with its place in the chain.
///
/// The key alone is not enough: a subject may return to an earlier state, and a late result
/// that started from the first visit must not pass for one that started from the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AcceptedState {
    /// The first accepted state has number 1, and no number is skipped.
    pub number: i64,
    pub state: StateKey,
}

/// Why a delegation ended before its term. An ended delegation never works again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EndReason {
    Replaced {
        by: Uuid,
    },
    Revoked,
    AgentDisabled,
    PlaceSuspended,
    MembershipSuspended,
    MembershipEnded,
    PersonBlocked,
    /// The record of the person was joined into another one, or suspended together with it.
    PersonMerged,
    /// A merge was undone, and the rights the work rested on were split.
    PersonsSeparated,
    /// A newer release wrote it. The delegation has ended all the same.
    Unrecognized,
}

impl EndReason {
    /// As it is stored and told to the project.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Replaced { .. } => "replaced",
            Self::Revoked => "revoked",
            Self::AgentDisabled => "agent_disabled",
            Self::PlaceSuspended => "place_suspended",
            Self::MembershipSuspended => "membership_suspended",
            Self::MembershipEnded => "membership_ended",
            Self::PersonBlocked => "person_blocked",
            Self::PersonMerged => "person_merged",
            Self::PersonsSeparated => "persons_separated",
            Self::Unrecognized => "unrecognized",
        }
    }

    /// `replaced_by` is the delegation that took the place of this one.
    pub fn from_stored(code: &str, replaced_by: Option<Uuid>) -> Self {
        match (code, replaced_by) {
            ("replaced", Some(by)) => Self::Replaced { by },
            ("revoked", None) => Self::Revoked,
            ("agent_disabled", None) => Self::AgentDisabled,
            ("place_suspended", None) => Self::PlaceSuspended,
            ("membership_suspended", None) => Self::MembershipSuspended,
            ("membership_ended", None) => Self::MembershipEnded,
            ("person_blocked", None) => Self::PersonBlocked,
            ("person_merged", None) => Self::PersonMerged,
            ("persons_separated", None) => Self::PersonsSeparated,
            _ => Self::Unrecognized,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Ending {
    pub at: DateTime<Utc>,
    #[serde(flatten)]
    pub reason: EndReason,
}

/// One delegation of one subject to one agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    /// Chosen by whoever asks for the delegation, so a retry is recognized by it.
    pub id: Uuid,
    pub subject: SubjectKey,
    pub generation: i64,
    /// The person the agent acts for.
    pub delegator: Uuid,
    pub agent: Uuid,
    pub permissions: BTreeSet<String>,
    pub issued_at: DateTime<Utc>,
    /// The delegation works until this moment, the moment itself excluded.
    pub expires_at: DateTime<Utc>,
    /// The last accepted state at the start, whoever brought it.
    pub starts_from: Option<AcceptedState>,
    pub ended: Option<Ending>,
}

/// An accepted result. Receipts of one subject are only added, one after another.
///
/// The row is enough to catch up without asking anything else: where it stands in the chain,
/// what it started from, what it brought and who brought it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Receipt {
    pub subject: SubjectKey,
    pub number: i64,
    pub command: CommandKey,
    /// `None` only in the first receipt.
    pub parent: Option<AcceptedState>,
    pub result: StateKey,
    pub actor: Actor,
    pub accepted_at: DateTime<Utc>,
}

impl Receipt {
    pub fn accepted(&self) -> AcceptedState {
        AcceptedState {
            number: self.number,
            state: self.result,
        }
    }
}
