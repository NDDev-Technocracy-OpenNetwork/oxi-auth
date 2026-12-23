//! What the project is told. An event carries numbers, never content.

use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::{Builder, Uuid};

use super::keys::SubjectKey;
use super::rows::{AcceptedState, EndReason};

/// One thing that happened. Written in the same transaction as the change itself.
///
/// Delivery may repeat and mix the order. Repeats share the `id`; of two events about one
/// subject the one with the greater generation is the later one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Event {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    #[serde(flatten)]
    pub what: EventKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum EventKind {
    DelegationIssued {
        subject: SubjectKey,
        delegation: Uuid,
        generation: i64,
        delegator: Uuid,
        agent: Uuid,
        /// For a timer of the project: no event comes when the term is over.
        expires_at: DateTime<Utc>,
        /// What must be applied before the agent starts.
        starts_from: Option<AcceptedState>,
    },
    DelegationReplaced {
        subject: SubjectKey,
        delegation: Uuid,
        generation: i64,
        by: Uuid,
    },
    DelegationRevoked {
        subject: SubjectKey,
        delegation: Uuid,
        generation: i64,
        /// Never [`EndReason::Replaced`]: that is an event of its own.
        #[serde(flatten)]
        reason: EndReason,
    },
    AgentDisabled {
        organization: Uuid,
        agent: Uuid,
        times_disabled: i64,
    },
}

impl EventKind {
    /// The same word as in the serialized event.
    pub fn code(&self) -> &'static str {
        match self {
            Self::DelegationIssued { .. } => "delegation_issued",
            Self::DelegationReplaced { .. } => "delegation_replaced",
            Self::DelegationRevoked { .. } => "delegation_revoked",
            Self::AgentDisabled { .. } => "agent_disabled",
        }
    }

    pub fn organization(&self) -> Uuid {
        match self {
            Self::DelegationIssued { subject, .. }
            | Self::DelegationReplaced { subject, .. }
            | Self::DelegationRevoked { subject, .. } => subject.organization(),
            Self::AgentDisabled { organization, .. } => *organization,
        }
    }
}

impl Event {
    /// The number follows from what happened, not from the clock: a delegation is issued once
    /// and ends once, and an agent counts how many times it was disabled.
    pub(super) fn new(at: DateTime<Utc>, what: EventKind) -> Self {
        let (kind, about, time) = match &what {
            EventKind::DelegationIssued { delegation, .. } => ("issued", delegation, 0),
            EventKind::DelegationReplaced { delegation, .. }
            | EventKind::DelegationRevoked { delegation, .. } => ("ended", delegation, 0),
            EventKind::AgentDisabled {
                agent,
                times_disabled,
                ..
            } => ("disabled", agent, *times_disabled),
        };
        let digest = Sha256::new()
            .chain_update(b"oxi-auth/delegation-event/")
            .chain_update(about.as_bytes())
            .chain_update(time.to_be_bytes())
            .chain_update(kind.as_bytes())
            .finalize();
        let mut bytes = [0; 16];
        for (byte, from) in bytes.iter_mut().zip(digest) {
            *byte = from;
        }
        Self {
            id: Builder::from_custom_bytes(bytes).into_uuid(),
            at,
            what,
        }
    }
}
