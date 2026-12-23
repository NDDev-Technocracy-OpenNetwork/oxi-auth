//! What the journal of a client says about keys. An event carries no part of a secret.

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use super::holder::{Holder, KeyRow};
use super::text::KeyCode;
use crate::audit::AuthAuditAction;
use crate::delegation::Actor;

/// A change of a key. Written in the same transaction as the change itself.
///
/// For a key of an agent or a service it goes to the journal of their organization, for a key of
/// Operator to the journal of every organization: each of them sees that such a key exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyEvent {
    pub at: DateTime<Utc>,
    #[serde(flatten)]
    pub by: Actor,
    #[serde(flatten)]
    pub holder: Holder,
    pub key: Uuid,
    pub code: KeyCode,
    #[serde(flatten)]
    pub change: KeyChange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "change", rename_all = "snake_case")]
pub enum KeyChange {
    Issued {
        expires_at: Option<DateTime<Utc>>,
    },
    Replaced {
        expires_at: Option<DateTime<Utc>>,
        old: Uuid,
        old_works_until: Option<DateTime<Utc>>,
    },
    Revoked,
}

impl KeyEvent {
    pub(super) fn new(row: &KeyRow, change: KeyChange, by: Actor, at: DateTime<Utc>) -> Self {
        Self {
            at,
            by,
            holder: row.holder,
            key: row.id,
            code: row.code.clone(),
            change,
        }
    }

    /// The action in the audit log.
    pub fn action(&self) -> AuthAuditAction {
        use AuthAuditAction as Action;
        match (self.holder, self.change) {
            (Holder::Agent { .. }, KeyChange::Issued { .. }) => Action::AgentKeyIssued,
            (Holder::Agent { .. }, KeyChange::Replaced { .. }) => Action::AgentKeyReplaced,
            (Holder::Agent { .. }, KeyChange::Revoked) => Action::AgentKeyRevoked,
            (Holder::Service { .. }, KeyChange::Issued { .. }) => Action::ServiceKeyIssued,
            (Holder::Service { .. }, KeyChange::Replaced { .. }) => Action::ServiceKeyReplaced,
            (Holder::Service { .. }, KeyChange::Revoked) => Action::ServiceKeyRevoked,
            (Holder::Operator, KeyChange::Issued { .. }) => Action::OperatorKeyIssued,
            (Holder::Operator, KeyChange::Replaced { .. }) => Action::OperatorKeyReplaced,
            (Holder::Operator, KeyChange::Revoked) => Action::OperatorKeyRevoked,
        }
    }
}
