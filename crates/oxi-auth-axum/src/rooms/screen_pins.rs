//! The PIN that unlocks the screen of its owner: set, replace, remove, lock, and unlock.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::dto::{
    ErrorResponse, ScreenPinResponse, SetScreenPinRequest, UnlockScreenRequest,
};
use oxi_auth_core::ports::SessionStore;
use oxi_auth_core::principal::InteractiveUser;
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::session::UnlockOutcome;
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{
    AuthPrincipal, EvenLockedPrincipal, InteractiveUserExtractor, RequireFreshAuth,
};
use crate::rooms::sessions::refresh::{
    PinUnlockOutcome, close_locked_session, lock_caller_session, verify_screen_pin_for_unlock,
};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::state::AuthRouterState;

const PATH: &str = "/v1/auth/screen-pin";
const SET_PATH: &str = "/v1/auth/screen-pin/set";
const REMOVE_PATH: &str = "/v1/auth/screen-pin/remove";
const LOCK_PATH: &str = "/v1/auth/screen-pin/lock";
const UNLOCK_PATH: &str = "/v1/auth/screen-pin/unlock";

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(PATH, get(show))
        .route(SET_PATH, post(set))
        .route(REMOVE_PATH, post(remove))
        .route(LOCK_PATH, post(lock))
        .route(UNLOCK_PATH, post(unlock))
}

#[utoipa::path(
    get,
    path = "/v1/auth/screen-pin",
    tag = "screen_pins",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Whether the signed-in person has a screen PIN", body = ScreenPinResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn show(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
) -> Result<Json<ScreenPinResponse>, HttpAuthError> {
    Ok(Json(ScreenPinResponse {
        is_set: state.screen_pins.has_pin(user.person_id).await?,
        digits: state.screen_pins.length().digits(),
    }))
}

/// `POST /v1/auth/screen-pin/set`. Whoever finds an open screen must not be able to put their own PIN on
/// it, so this needs a fresh confirmation.
#[utoipa::path(
    post,
    path = "/v1/auth/screen-pin/set",
    tag = "screen_pins",
    security(("bearer_auth" = [])),
    request_body = SetScreenPinRequest,
    responses(
        (status = 204, description = "Screen PIN set or replaced"),
        (status = 400, description = "PIN rejected (wrong length or weak pattern)", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Fresh step-up required", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn set(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(user): RequireFreshAuth,
    Json(req): Json<SetScreenPinRequest>,
) -> Result<StatusCode, HttpAuthError> {
    let now = state.clock.now();
    let pin = SecretString::new(req.pin);
    state.screen_pins.set(user.person_id, &pin, now).await?;
    record(&state, user, AuthAuditAction::ScreenPinSet, SET_PATH).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/screen-pin/remove`. Screens that are locked right now ask for a new sign-in.
#[utoipa::path(
    post,
    path = "/v1/auth/screen-pin/remove",
    tag = "screen_pins",
    security(("bearer_auth" = [])),
    responses(
        (status = 204, description = "Screen PIN removed"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Fresh step-up required", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn remove(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(user): RequireFreshAuth,
) -> Result<StatusCode, HttpAuthError> {
    let now = state.clock.now();
    if state.screen_pins.remove(user.person_id, now).await? {
        record(&state, user, AuthAuditAction::ScreenPinRemoved, REMOVE_PATH).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/screen-pin/lock`: v0.2 compatibility alias for `POST /v1/auth/lock`, locking
/// strictly the caller's own live session.
#[utoipa::path(
    post,
    path = "/v1/auth/screen-pin/lock",
    tag = "screen_pins",
    security(("bearer_auth" = [])),
    responses(
        (status = 204, description = "Caller's live session screen locked (v0.2 compatibility alias for POST /v1/auth/lock)"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Interactive session required", body = ErrorResponse),
        (status = 409, description = "Screen PIN not set", body = ErrorResponse),
        (status = 423, description = "Session screen is already locked", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn lock(
    State(state): State<Arc<AuthRouterState>>,
    caller: AuthPrincipal,
) -> Result<StatusCode, HttpAuthError> {
    let user = caller.interactive()?;
    lock_caller_session(&state, user).await
}

/// `POST /v1/auth/screen-pin/unlock`: v0.2 compatibility access-token unlock (without rotating the
/// refresh token; for refresh-token unlock + rotation use `POST /v1/auth/unlock`). Shares the
/// exact same PIN check, lockout, session revocation, and `ScreenPinFailed` audit logging as
/// `POST /v1/auth/unlock`.
#[utoipa::path(
    post,
    path = "/v1/auth/screen-pin/unlock",
    tag = "screen_pins",
    security(("bearer_auth" = [])),
    request_body = UnlockScreenRequest,
    responses(
        (status = 204, description = "Caller's locked session screen unlocked by access token (v0.2 compatibility route; does not rotate refresh token)"),
        (status = 401, description = "Wrong screen PIN, warning, exhausted attempts, or session revoked", body = ErrorResponse),
        (status = 403, description = "Interactive session required", body = ErrorResponse),
        (status = 409, description = "Session screen is not locked", body = ErrorResponse),
        (status = 429, description = "Screen PIN attempts paused after repeated failures", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn unlock(
    State(state): State<Arc<AuthRouterState>>,
    EvenLockedPrincipal(caller): EvenLockedPrincipal,
    Json(req): Json<UnlockScreenRequest>,
) -> Result<StatusCode, HttpAuthError> {
    let user = caller.interactive()?;
    if !user.locked {
        return Err(HttpAuthError::conflict(
            "session_not_locked",
            "the screen is not locked",
        ));
    }
    let sid: Uuid = user.sid.parse().map_err(|_| AuthError::InvalidSession)?;
    let now = state.clock.now();
    let pin = SecretString::new(req.pin);
    match verify_screen_pin_for_unlock(
        &state,
        user.tenant_id,
        user.person_id,
        sid,
        &pin,
        UNLOCK_PATH,
    )
    .await?
    {
        PinUnlockOutcome::Proof(proof) => match state
            .sessions
            .unlock_screen_with_proof(user.tenant_id, sid, user.person_id, proof)
            .await?
        {
            UnlockOutcome::Unlocked => Ok(StatusCode::NO_CONTENT),
            UnlockOutcome::AlreadyUnlocked => Err(HttpAuthError::conflict(
                "session_not_locked",
                "the screen is not locked",
            )),
            UnlockOutcome::PinChanged => {
                let _ = close_locked_session(
                    &state,
                    user.person_id,
                    sid,
                    "screen_pin_changed",
                    UNLOCK_PATH,
                    now,
                )
                .await;
                Err(AuthError::SessionRevoked.into())
            }
            UnlockOutcome::NotFound => Err(AuthError::InvalidSession.into()),
        },
        PinUnlockOutcome::SessionClosed => Err(AuthError::SessionRevoked.into()),
    }
}

async fn record(
    state: &AuthRouterState,
    user: InteractiveUser,
    action: AuthAuditAction,
    route_template: &'static str,
) {
    let now = state.clock.now();
    let event = AuthAuditEvent::new(user.tenant_id, action, AuditOutcome::Success, now)
        .with_actor(user.person_id)
        .with_session(user.sid);
    record_audit_and_telemetry(state, event, route_template, "2xx").await;
}
