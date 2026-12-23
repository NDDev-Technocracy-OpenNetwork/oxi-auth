//! Ports for verifying tokens of an older system and managing exchanged / bridge sessions.

use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::AuthResult;
use crate::older_session::{
    BridgeOpenOutcome, BridgeRenewOutcome, ExchangeOlderSession, ExchangeOutcome, OlderSession,
    OpenBridgeSession, RenewBridgeSession,
};
use crate::secret::SecretString;
use crate::session::LiveSession;

/// Project-supplied verifier for tokens issued by an older system during migration.
///
/// The project inspects the older token and returns the person's id, a stable hash/fingerprint of
/// the older token (never the raw token itself), the original authentication time, and the token's
/// expiration time.
#[dynosaur::dynosaur(pub DynOlderSessionVerifier = dyn(box) OlderSessionVerifier)]
pub trait OlderSessionVerifier: Send + Sync {
    /// Returns `Ok(Some(OlderSession))` when the token is authentic and valid in the older system,
    /// `Ok(None)` when it is unknown, expired, or revoked, and `Err(...)` only on backend failure.
    fn verify_older_token(
        &self,
        tenant_id: Uuid,
        token: &SecretString,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<OlderSession>>> + Send;
}

/// Rust 2024 RPITIT store port for exchanging older-system sessions and serving legacy bridge
/// sessions on the same `session` table.
#[dynosaur::dynosaur(pub DynOlderSessionStore = dyn(box) OlderSessionStore)]
pub trait OlderSessionStore: Send + Sync {
    /// Exchange a verified older token for a native session (with a 5-minute idempotent repeat
    /// window while `refresh_counter == 1`).
    fn exchange_older_session(
        &self,
        request: ExchangeOlderSession,
    ) -> impl Future<Output = AuthResult<ExchangeOutcome>> + Send;

    /// Legacy bridge (call 1 of 4): open at most one session for a verified older token.
    fn open_bridge_session(
        &self,
        request: OpenBridgeSession,
    ) -> impl Future<Output = AuthResult<BridgeOpenOutcome>> + Send;

    /// Legacy bridge (call 2 of 4): check whether a bridge session is live.
    fn check_bridge_session(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<LiveSession>>> + Send;

    /// Legacy bridge (call 3 of 4): prolong a live session without issuing a native refresh token.
    fn renew_bridge_session(
        &self,
        request: RenewBridgeSession,
    ) -> impl Future<Output = AuthResult<BridgeRenewOutcome>> + Send;

    /// Legacy bridge (call 4 of 4): close a bridge session.
    fn close_bridge_session(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<bool>> + Send;

    /// Remove expired `exchanged_session` rows whose older tokens have passed `old_expires_at`.
    fn clean_exchanged_sessions(
        &self,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<u64>> + Send;
}
