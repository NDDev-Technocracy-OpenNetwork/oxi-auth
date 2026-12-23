//! DTOs for agents, work handed to them, and receipts for its results.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::delegation::{
    AcceptedState, Actor, CommandKey, Delegation, EndReason, KeyError, Receipt, StateKey,
    SubjectName,
};
use crate::ports::StoredAgent;

/// A new agent. Its id is in the path.
#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
pub struct AddAgentRequest {
    /// 1 to 100 characters, for the people who choose an agent.
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct AgentView {
    pub id: Uuid,
    pub name: String,
    /// Whether it may be given work.
    pub active: bool,
}

impl From<StoredAgent> for AgentView {
    fn from(agent: StoredAgent) -> Self {
        Self {
            id: agent.row.id,
            name: agent.name,
            active: agent.row.status == crate::delegation::AgentStatus::Active,
        }
    }
}

/// Whether the command changed anything. A repeated one does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ChangedResponse {
    pub changed: bool,
}

/// What the work is about, named by the project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct WorkSubject {
    pub place_id: Uuid,
    /// 1 to 64 lowercase letters, digits, `.`, `_` or `-`, such as `trial`.
    pub kind: String,
    /// 1 to 128 letters, digits, `.`, `:`, `_` or `-`. Never made from personal data.
    pub id: String,
}

impl WorkSubject {
    /// Validate `kind` and `id` against the strict subject-key character and length rules.
    pub fn validate(&self) -> Result<(), KeyError> {
        SubjectName {
            place: self.place_id,
            kind: self.kind.clone(),
            id: self.id.clone(),
        }
        .validate()
    }
}

impl From<WorkSubject> for SubjectName {
    fn from(subject: WorkSubject) -> Self {
        Self {
            place: subject.place_id,
            kind: subject.kind,
            id: subject.id,
        }
    }
}

/// An accepted state of the subject: its place in the chain and its key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct WorkState {
    #[ts(type = "number")]
    pub number: i64,
    /// 64 lowercase hexadecimal digits, such as the SHA-256 of the manifest of the result.
    pub state: String,
}

impl From<AcceptedState> for WorkState {
    fn from(state: AcceptedState) -> Self {
        Self {
            number: state.number,
            state: state.state.to_string(),
        }
    }
}

impl TryFrom<WorkState> for AcceptedState {
    type Error = KeyError;

    fn try_from(state: WorkState) -> Result<Self, KeyError> {
        Ok(Self {
            number: state.number,
            state: StateKey::try_from(state.state.as_str())?,
        })
    }
}

/// Hand a subject to an agent. Send a retry exactly as it was, the term included.
#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
pub struct DelegateRequest {
    /// Chosen by the caller: a retry is recognized by it.
    pub id: Uuid,
    pub subject: WorkSubject,
    pub agent_id: Uuid,
    pub permissions: BTreeSet<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct DelegationView {
    pub id: Uuid,
    pub subject: WorkSubject,
    /// Each new delegation of a subject has the next one. The agent names it with every request.
    #[ts(type = "number")]
    pub generation: i64,
    /// The person the agent acts for.
    pub delegator_person_id: Uuid,
    pub agent_id: Uuid,
    pub permissions: BTreeSet<String>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// What the agent must have applied before it starts.
    pub starts_from: Option<WorkState>,
    pub ended: Option<DelegationEnd>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct DelegationEnd {
    pub at: DateTime<Utc>,
    /// `replaced`, `revoked`, `agent_disabled`, `place_suspended`, `membership_suspended`,
    /// `membership_ended`, `person_blocked`, or a word of a later release.
    pub reason: String,
    pub replaced_by: Option<Uuid>,
}

impl From<Delegation> for DelegationView {
    fn from(delegation: Delegation) -> Self {
        Self {
            id: delegation.id,
            subject: WorkSubject {
                place_id: delegation.subject.place(),
                kind: delegation.subject.kind().to_owned(),
                id: delegation.subject.id().to_owned(),
            },
            generation: delegation.generation,
            delegator_person_id: delegation.delegator,
            agent_id: delegation.agent,
            permissions: delegation.permissions,
            issued_at: delegation.issued_at,
            expires_at: delegation.expires_at,
            starts_from: delegation.starts_from.map(WorkState::from),
            ended: delegation.ended.map(|ended| DelegationEnd {
                at: ended.at,
                reason: ended.reason.code().to_owned(),
                replaced_by: match ended.reason {
                    EndReason::Replaced { by } => Some(by),
                    _ => None,
                },
            }),
        }
    }
}

/// Which delegation an agent acts under. Required on work commands sent with an agent key, and
/// forbidden for other callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct AsAgent {
    pub delegation_id: Uuid,
    #[ts(type = "number")]
    pub generation: i64,
}

#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
pub struct RevokeDelegationRequest {
    pub subject: WorkSubject,
    #[ts(type = "number")]
    pub generation: i64,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub as_agent: Option<AsAgent>,
}

/// "From this state I came to that one." Store the result before asking for the receipt: others
/// find it by its key. Send a retry exactly as it was.
#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
pub struct AcceptResultRequest {
    pub subject: WorkSubject,
    /// What the project calls bringing such a result.
    pub permission: String,
    /// 64 lowercase hexadecimal digits, a new key for a new intention.
    pub command: String,
    /// Left out only for the first result of the subject.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub parent: Option<WorkState>,
    /// 64 lowercase hexadecimal digits.
    pub result: String,
    /// Required when calling with an agent key; forbidden for other callers.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub as_agent: Option<AsAgent>,
}

impl AcceptResultRequest {
    /// The command, or what is wrong with its keys.
    pub fn command(&self) -> Result<crate::delegation::ResultCommand, KeyError> {
        Ok(crate::delegation::ResultCommand {
            key: CommandKey::try_from(self.command.as_str())?,
            parent: self
                .parent
                .clone()
                .map(AcceptedState::try_from)
                .transpose()?,
            result: StateKey::try_from(self.result.as_str())?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ReceiptView {
    #[ts(type = "number")]
    pub number: i64,
    pub command: String,
    pub parent: Option<WorkState>,
    pub result: String,
    /// `person`, `service`, `agent`, `oxi`, or `system`.
    pub actor_kind: String,
    pub actor_id: Option<Uuid>,
    /// For an agent, the person it acted for and the delegation.
    pub on_behalf_of: Option<Uuid>,
    pub delegation_id: Option<Uuid>,
    pub accepted_at: DateTime<Utc>,
}

impl From<Receipt> for ReceiptView {
    fn from(receipt: Receipt) -> Self {
        let (kind, actor_id, on_behalf_of, delegation_id) = match receipt.actor {
            Actor::Person { person } => ("person", Some(person), None, None),
            Actor::Service { service } => ("service", Some(service), None, None),
            Actor::Agent {
                agent,
                delegator,
                delegation,
                ..
            } => ("agent", Some(agent), Some(delegator), Some(delegation)),
            Actor::Operator { key } => ("operator", Some(key), None, None),
            Actor::System => ("system", None, None, None),
        };
        Self {
            number: receipt.number,
            command: receipt.command.to_string(),
            parent: receipt.parent.map(WorkState::from),
            result: receipt.result.to_string(),
            actor_kind: kind.to_owned(),
            actor_id,
            on_behalf_of,
            delegation_id,
            accepted_at: receipt.accepted_at,
        }
    }
}

/// Whether the caller may do this with the subject right now.
#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
pub struct CheckWorkRequest {
    pub subject: WorkSubject,
    pub permission: String,
    /// Required when calling with an agent key; forbidden for other callers.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub as_agent: Option<AsAgent>,
}

/// Receipts after the state the reader has applied.
#[derive(Debug, Clone, Deserialize, IntoParams, ToSchema, TS)]
#[into_params(parameter_in = Query)]
pub struct ReceiptsQuery {
    pub place_id: Uuid,
    pub kind: String,
    pub id: String,
    /// Both or neither: the last applied state.
    #[ts(type = "number", optional)]
    pub after_number: Option<i64>,
    #[ts(optional)]
    pub after_state: Option<String>,
    /// 1 to 500, usually 100.
    #[ts(optional)]
    pub limit: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ReceiptsResponse {
    pub receipts: Vec<ReceiptView>,
    /// Where the reader comes to with them.
    pub reached: Option<WorkState>,
    /// The last accepted state. The reader has everything when it is the same as `reached`.
    pub last: Option<WorkState>,
}

/// Why a command about work was refused. `error` is the code, as in every other answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct WorkRefusedResponse {
    pub error: String,
    pub message: String,
    /// With `stale_parent` and `chain_differs`: where to start again. Left out when the subject has
    /// no accepted state.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last: Option<WorkState>,
    /// With `unknown_permissions` and `step_up_required`: which ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
}
