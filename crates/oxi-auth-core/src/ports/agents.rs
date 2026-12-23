//! Port for the agents of an organization.

use std::future::Future;

use uuid::Uuid;

use crate::access_key::KeyRow;
use crate::delegation::{AgentRow, Asker};
use crate::error::{AuthError, AuthResult};
use crate::text::{MAX_AGENT_NAME_CHARS, check_single_line};

/// The project chooses the id, so a repeated request does not make a second agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAgent {
    pub id: Uuid,
    /// For the people who choose an agent, up to 100 characters.
    pub name: String,
}

impl NewAgent {
    /// Validate id and single-line name, returning the trimmed name.
    pub fn validate(&self) -> AuthResult<&str> {
        if self.id.is_nil() {
            return Err(AuthError::InvalidConfig(
                "agent id must not be nil".to_owned(),
            ));
        }
        check_single_line(&self.name, "agent name", MAX_AGENT_NAME_CHARS)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAgent {
    pub row: AgentRow,
    pub name: String,
}

/// Rust 2024 RPITIT port for agents. A change needs `auth.agents.manage` with a fresh confirmation
/// and goes to the audit log. Both are done here, in the transaction of the change.
#[dynosaur::dynosaur(pub DynAgentStore = dyn(box) AgentStore)]
pub trait AgentStore: Send + Sync {
    fn add_agent(
        &self,
        tenant_id: Uuid,
        agent: NewAgent,
        by: Asker,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Stop the agent and end everything it was doing, for good. `false` when it was disabled
    /// before.
    fn disable_agent(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        by: Asker,
    ) -> impl Future<Output = AuthResult<bool>> + Send;

    /// The agent may be given work again. What it did before does not come back. `false` when it
    /// was not disabled.
    fn enable_agent(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        by: Asker,
    ) -> impl Future<Output = AuthResult<bool>> + Send;

    /// All agents of the organization, disabled ones included, in the order of their ids.
    fn agents_of(
        &self,
        tenant_id: Uuid,
    ) -> impl Future<Output = AuthResult<Vec<StoredAgent>>> + Send;

    /// Read an agent and one of its access keys in a single tenant transaction under the
    /// organization queue lock, so a handler can re-check liveness after reading a request body.
    fn agent_with_key(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        key_id: Uuid,
    ) -> impl Future<Output = AuthResult<Option<(AgentRow, KeyRow)>>> + Send;
}
