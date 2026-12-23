//! Port for keys of agents, services and Operator.

use std::future::Future;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use super::roles;
use crate::access_key::{Holder, IssuedKey, KeyRow, PresentedKey, Purpose, StoredKey};
use crate::clock::Clock;
use crate::delegation;
use crate::error::AuthResult;

/// Who changes keys and services.
#[derive(Debug, Clone, Copy)]
pub enum KeyActor {
    /// Asked about their rights in the transaction of the change: `auth.agents.manage` or
    /// `auth.services.manage`, and for the key of a service everything the service may do.
    Person(roles::Actor),
    /// By a key of the operator. No rule of rights stops it.
    Operator { key: Uuid },
    /// A command on the server, or the project in its own transaction.
    System,
}

impl From<KeyActor> for delegation::Actor {
    fn from(actor: KeyActor) -> Self {
        match actor {
            KeyActor::Person(person) => Self::Person {
                person: person.person_id,
            },
            KeyActor::Operator { key } => Self::Operator { key },
            KeyActor::System => Self::System,
        }
    }
}

/// One more key for a holder.
#[derive(Debug, Clone, Copy)]
pub struct NewKeyRequest {
    pub holder: Holder,
    /// `None` means without an end.
    pub expires_at: Option<DateTime<Utc>>,
    pub by: KeyActor,
}

/// Rust 2024 RPITIT port for keys. [`crate::access_key`] decides, this reads and writes. Every
/// change goes to the audit log in the same transaction, unless Operator made it.
#[dynosaur::dynosaur(pub DynAccessKeyStore = dyn(box) AccessKeyStore)]
pub trait AccessKeyStore: Send + Sync {
    /// The row this key names, before the organization is known. Never answered from a cache.
    fn find_key(
        &self,
        presented: &PresentedKey,
    ) -> impl Future<Output = AuthResult<Option<StoredKey>>> + Send;

    /// Whether this key of Operator is still live at `now`. Never answered from a cache.
    fn operator_key_is_live(
        &self,
        key: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<bool>> + Send;

    /// Write the time of the last use, unless a later one is there already.
    fn note_key_use(
        &self,
        purpose: Purpose,
        key: Uuid,
        used_at: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// All keys of the holder, those that are over included, the newest first.
    fn keys_of(&self, holder: Holder) -> impl Future<Output = AuthResult<Vec<KeyRow>>> + Send;

    /// Issue one more key. Its text is in the answer and nowhere else. Reads the clock after
    /// entering the queue.
    fn issue_access_key(
        &self,
        request: NewKeyRequest,
        clock: &dyn Clock,
    ) -> impl Future<Output = AuthResult<IssuedKey>> + Send;

    /// Issue a key instead of `old`, which works for `overlap` longer, or not at all when it is
    /// zero. Reads the clock after entering the queue.
    fn replace_access_key(
        &self,
        old: Uuid,
        overlap: Duration,
        request: NewKeyRequest,
        clock: &dyn Clock,
    ) -> impl Future<Output = AuthResult<IssuedKey>> + Send;

    /// The key stops working on the next call. `false` when it was revoked before. Reads the clock
    /// after entering the queue.
    fn revoke_access_key(
        &self,
        holder: Holder,
        key: Uuid,
        by: KeyActor,
        clock: &dyn Clock,
    ) -> impl Future<Output = AuthResult<bool>> + Send;
}
