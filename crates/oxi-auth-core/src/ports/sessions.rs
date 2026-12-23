//! Port for sessions.

use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::AuthResult;
use crate::screen_pin::PinProof;
use crate::session::{
    ActiveSessionSummary, LiveSession, NewSession, OwnSession, Presented, RefreshAttempt,
    RefreshOutcome, UnlockOutcome,
};

/// Rust 2024 RPITIT port for sessions.
#[dynosaur::dynosaur(pub DynSessionStore = dyn(box) SessionStore)]
pub trait SessionStore: Send + Sync {
    fn open_session(&self, session: NewSession) -> impl Future<Output = AuthResult<()>> + Send;

    /// The session, when the person, the membership, and every place above are active and nobody
    /// was signed out since. `None` does not say what is missing.
    fn check_session(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<LiveSession>>> + Send;

    /// As for [`Self::check_session`], also requiring a browser session opened at
    /// this exact origin. Only stores which can check both may enable site switching.
    fn check_browser_session_at(
        &self,
        _tenant_id: Uuid,
        _session_id: Uuid,
        _origin: &str,
        _now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<LiveSession>>> + Send {
        async { Ok(None) }
    }

    /// Prolong the session in the order described in [`crate::refresh`]. A theft closes it and
    /// goes to the audit log in the same transaction.
    ///
    /// While the screen is locked it takes [`RefreshAttempt::unlock`]. Without it the answer is
    /// [`SessionLocked`], and for a PIN that was changed meanwhile [`WrongScreenPin`]; the token is
    /// not spent then. A theft closes a locked session as well.
    ///
    /// [`SessionLocked`]: crate::AuthError::SessionLocked
    /// [`WrongScreenPin`]: crate::AuthError::WrongScreenPin
    fn refresh_session(
        &self,
        attempt: RefreshAttempt,
    ) -> impl Future<Output = AuthResult<RefreshOutcome>> + Send;

    /// Whose session the token of this attempt belongs to, without changing anything. `None` when
    /// [`Self::refresh_session`] would refuse it or see a theft.
    fn identify(
        &self,
        attempt: &RefreshAttempt,
    ) -> impl Future<Output = AuthResult<Option<Presented>>> + Send;

    /// Lock the screen of an open session of `person_id`, requiring an active screen PIN in the
    /// same transaction ([`ScreenPinNotSet`]). `false` when there is no such open session.
    ///
    /// [`ScreenPinNotSet`]: crate::AuthError::ScreenPinNotSet
    fn lock_screen(
        &self,
        tenant_id: Uuid,
        person_id: Uuid,
        session_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<bool>> + Send;

    /// Atomically unlock a locked session after [`crate::screen_pin::ScreenPins::check`] issued
    /// `proof`: locks `person` and `screen_pin` `FOR SHARE` and the session row `FOR UPDATE`,
    /// verifies `proof` matches `(session_id, person_id)` and the current live `screen_pin.version`,
    /// and clears `locked_at`.
    fn unlock_screen_with_proof(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        person_id: Uuid,
        proof: PinProof,
    ) -> impl Future<Output = AuthResult<UnlockOutcome>> + Send;

    /// Sessions of the person that work now, at every organization, the last used first.
    fn sessions_of(
        &self,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Vec<OwnSession>>> + Send;

    /// The person closes one of their own sessions, at whatever organization. Returns that
    /// organization, `None` when they have no such open session.
    fn revoke_own_session(
        &self,
        person_id: Uuid,
        session_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<Uuid>>> + Send;

    /// Close one session in this organization. With `owner` it has to be a session of this person.
    /// `false` when there is no such open session.
    fn revoke_session(
        &self,
        tenant_id: Uuid,
        owner: Option<Uuid>,
        session_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<bool>> + Send;

    /// Close every session of the person at every organization. Returns how many were open.
    fn revoke_sessions_of(
        &self,
        person_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<u64>> + Send;

    /// Active sessions of the person across their organizations, newest first, bounded to
    /// [`MAX_EXPORT_ITEMS`](crate::dto::MAX_EXPORT_ITEMS) (500) rows, without refresh secrets or
    /// hashes.
    fn list_active_sessions_of(
        &self,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Vec<ActiveSessionSummary>>> + Send;

    fn health_check(&self) -> impl Future<Output = AuthResult<()>> + Send;
}
