//! Exchanging authenticated sessions of an older system during a move, and the bridge for an
//! older mobile application that still talks to the project's server.
//!
//! Each verified older-token fingerprint opens at most one session. An idempotent repeat within
//! five minutes returns the same session while its refresh counter is still `1`; a late repeat or
//! one after the session has already rotated is refused without closing the live session.

use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::client::ClientKind;
use crate::clock::Clock;
use crate::people::Member;
use crate::refresh::RefreshRefusal;
use crate::secret::{SealingKeyRing, SecretString};
use crate::session::LiveSession;

/// How long an exchange may be repeated idempotently while the session has not rotated yet.
pub const EXCHANGE_REPEAT_WINDOW_SECS: i64 = 5 * 60;

/// Honest authentication method recorded on sessions opened from an older system's token.
pub const EXCHANGED_METHOD: &str = "exchanged";

/// Verified session of an older system, returned by
/// [`OlderSessionVerifier`](crate::ports::OlderSessionVerifier).
#[derive(Clone, PartialEq, Eq)]
pub struct OlderSession {
    /// Number of the person (kept unchanged by import).
    pub person_id: Uuid,
    /// Stable hash / fingerprint of the older token (never the raw token itself).
    /// Stored until `expires_at` so one older token opens at most one session.
    pub fingerprint: String,
    /// When the person originally authenticated in the older system.
    pub authenticated_at: DateTime<Utc>,
    /// When the older token itself expires.
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for OlderSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OlderSession")
            .field("person_id", &self.person_id)
            .field("fingerprint", &"[REDACTED]")
            .field("authenticated_at", &self.authenticated_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Request to exchange a verified older-system token for a native session.
#[derive(Clone)]
pub struct ExchangeOlderSession {
    pub tenant_id: Uuid,
    pub place_id: Uuid,
    pub origin: String,
    pub client_id: String,
    pub client: ClientKind,
    pub sender_binding_hash: Option<String>,
    /// A retry must prove possession of the same client key as the first exchange.
    pub dpop_jkt: Option<String>,
    pub older: OlderSession,
    pub keys: SealingKeyRing,
    pub idle_ttl: Duration,
    pub lifetime: Duration,
    /// Read after locking the fingerprint so concurrent repeats see the committed row.
    pub clock: Arc<dyn Clock>,
}

impl fmt::Debug for ExchangeOlderSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExchangeOlderSession")
            .field("tenant_id", &self.tenant_id)
            .field("place_id", &self.place_id)
            .field("origin", &self.origin)
            .field("client_id", &self.client_id)
            .field("client", &self.client)
            .field("older", &self.older)
            .finish_non_exhaustive()
    }
}

/// Native session returned by an exchange (or by an idempotent repeat within 5 minutes).
#[derive(Clone)]
pub struct ExchangedSession {
    pub session_id: Uuid,
    pub place_id: Uuid,
    pub client_id: String,
    pub methods: Vec<String>,
    pub authenticated_at: DateTime<Utc>,
    pub member: Member,
    pub refresh_token: SecretString,
    /// `true` when the client lost the previous answer and received the same session again.
    pub repeated: bool,
}

impl fmt::Debug for ExchangedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExchangedSession")
            .field("session_id", &self.session_id)
            .field("place_id", &self.place_id)
            .field("client_id", &self.client_id)
            .field("methods", &self.methods)
            .field("authenticated_at", &self.authenticated_at)
            .field("member", &self.member)
            .field("refresh_token", &"[REDACTED]")
            .field("repeated", &self.repeated)
            .finish()
    }
}

/// Why an older token was not exchanged. Outside the server every refusal answers the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeRefusal {
    /// The older token is malformed (empty fingerprint) or already past its expiry.
    Expired,
    /// No `imported_person` record exists (`finish-import` already ran, or person was not imported).
    ImportFinished,
    /// The person signed out everywhere, changed password, or was blocked after the import.
    SignedOutSince,
    /// The membership requires a second factor, or the person has active TOTP / passkey enrolled.
    SecondFactorRequired,
    /// Person, membership, or place is no longer active.
    NotLive,
    /// This fingerprint already opened a session, and either the 5-minute repeat window passed,
    /// the session already rotated (`refresh_counter > 1`), or it was closed/mismatched.
    AlreadyExchanged,
}

/// Result of exchanging a verified older-system token.
#[derive(Debug, Clone)]
pub enum ExchangeOutcome {
    Exchanged(Box<ExchangedSession>),
    Refused(ExchangeRefusal),
}

/// Request from a project's bridge server (e.g. legacy mobile app 1.9.2) to open one session
/// per verified older token without issuing a native refresh token.
#[derive(Debug, Clone)]
pub struct OpenBridgeSession {
    pub tenant_id: Uuid,
    pub place_id: Uuid,
    pub origin: String,
    pub client_id: String,
    pub older: OlderSession,
    pub idle_ttl: Duration,
    pub lifetime: Duration,
    pub now: DateTime<Utc>,
}

/// Result of opening a bridge session for a legacy client.
#[derive(Debug, Clone)]
pub enum BridgeOpenOutcome {
    /// A brand-new session was created for this fingerprint.
    Opened(Box<LiveSession>),
    /// This fingerprint already owns a live session on the same site; returned unchanged.
    Existing(Box<LiveSession>),
    Refused(ExchangeRefusal),
}

/// Request from a project's bridge server to prolong a live session without a native refresh token.
#[derive(Debug, Clone)]
pub struct RenewBridgeSession {
    pub tenant_id: Uuid,
    pub session_id: Uuid,
    pub origin: String,
    pub idle_ttl: Duration,
    pub now: DateTime<Utc>,
}

/// Result of prolonging a bridge session.
#[derive(Debug, Clone)]
pub enum BridgeRenewOutcome {
    Renewed(Box<LiveSession>),
    Refused(RefreshRefusal),
}
