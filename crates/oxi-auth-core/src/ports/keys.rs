//! Ports for signing key metadata.

use std::future::Future;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::AuthResult;
use crate::keys::{KeyDomain, KeyState};

/// Persisted signing key metadata record (public material + lifecycle state, never private key!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKeyMetadata {
    pub kid: String,
    pub domain: KeyDomain,
    pub public_x_b64: String,
    pub state: KeyState,
    pub set_generation: u64,
    pub created_at: DateTime<Utc>,
    pub promoted_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Answer of [`KeyMetadataStore::promote_key`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPromotion {
    /// The key is the active one, now or already before the call.
    Active,
    /// The key was published too recently, and another key is still active.
    TooEarly,
}

/// Result of [`KeyMetadataStore::revoke_key`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRevocation {
    pub kid: String,
    pub domain: KeyDomain,
    /// State before this call, `Revoked` when the call was repeated.
    pub previous_state: KeyState,
    pub revoked_at: DateTime<Utc>,
}

/// Pure-Rust RPITIT hexagonal port for persisted signing key metadata.
///
/// The store owns the state of a key, and the state only moves forward: staged, active, retired,
/// revoked. Several server copies write here, some with outdated memory.
#[dynosaur::dynosaur(pub DynKeyMetadataStore = dyn(box) KeyMetadataStore)]
pub trait KeyMetadataStore: Send + Sync {
    /// Record a key this store does not know yet. An `Active` one is recorded as `Staged`, because
    /// only [`Self::promote_key`] activates. Of a known key only a revocation is taken over.
    fn upsert_key_metadata(
        &self,
        meta: SigningKeyMetadata,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    fn list_key_metadata(
        &self,
        domain: KeyDomain,
    ) -> impl Future<Output = AuthResult<Vec<SigningKeyMetadata>>> + Send;

    /// Make a staged key the active one and retire its predecessor, in one step. Allowed when the
    /// key was published at or before `published_before`, or when the domain has no active key.
    /// Of several concurrent calls for one domain exactly one key ends up active.
    fn promote_key(
        &self,
        domain: KeyDomain,
        kid: &str,
        published_before: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<KeyPromotion>> + Send;

    /// Revoke a key for every copy, for good. Repeating the call keeps the first date, and an
    /// unknown `kid` is `NotFound`. Without `force` revoking the active key while no staged key
    /// could replace it is a `Conflict`, because nobody could sign in afterwards.
    fn revoke_key(
        &self,
        kid: &str,
        force: bool,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<KeyRevocation>> + Send;
}
