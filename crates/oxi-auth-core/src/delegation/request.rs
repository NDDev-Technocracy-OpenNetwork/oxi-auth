//! What a caller of the storage asks for. Rights are not a part of it: the storage finds them out
//! itself, after the locks are taken.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::keys::{KeyError, check_subject_names};
use super::rows::{AcceptedState, Receipt};
use crate::rights::Confirmation;

/// A subject as the project names it. The organization is the one the command belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectName {
    pub place: Uuid,
    pub kind: String,
    /// Never made from personal data: a digest of a phone is still a phone.
    pub id: String,
}

impl SubjectName {
    /// Validate `kind` and `id` before hitting storage or locking a subject row.
    pub fn validate(&self) -> Result<(), KeyError> {
        check_subject_names(&self.kind, &self.id)
    }
}

/// Who asks, as their key or session says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asker {
    Person {
        person: Uuid,
        /// How fresh the sign-in of the person is.
        confirmation: Confirmation,
        /// For the audit log.
        session: Option<Uuid>,
    },
    Service {
        /// As its token names it.
        client_id: String,
    },
    /// `agent` comes from the key of the agent, the rest from its request.
    Agent {
        agent: Uuid,
        delegation: Uuid,
        generation: i64,
    },
    /// Us, by a key of the operator.
    Operator { key: Uuid },
    /// The module itself or a server command.
    System,
}

impl Asker {
    pub const fn session(&self) -> Option<Uuid> {
        match self {
            Self::Person { session, .. } => *session,
            _ => None,
        }
    }
}

/// A person hands a subject to an agent. A retry sends the same order, the term included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationOrder {
    /// Chosen by the caller, so that a retry is recognized.
    pub id: Uuid,
    pub subject: SubjectName,
    /// The signed-in person. Nobody else delegates, an agent least of all.
    pub delegator: Uuid,
    pub confirmation: Confirmation,
    /// For the audit log.
    pub session: Option<Uuid>,
    pub agent: Uuid,
    pub permissions: BTreeSet<String>,
    pub expires_at: DateTime<Utc>,
}

/// What a command came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answered<T> {
    pub value: T,
    /// The very same command was carried out before, and nothing was changed now.
    pub repeated: bool,
}

/// A piece of the chain of accepted states, for a reader that lost an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptPage {
    pub receipts: Vec<Receipt>,
    /// Where the reader comes to with them.
    pub reached: Option<AcceptedState>,
    /// The last accepted state. The reader has everything when it is the same as `reached`.
    pub last: Option<AcceptedState>,
}
