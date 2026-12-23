//! A new pair of tokens, and the screen: it is locked by the person and unlocked by a refresh
//! together with their PIN.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditCode, AuditEntry, AuditOutcome, AuditResult, AuthAuditAction,
    AuthAuditEvent,
};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::dpop::ConfirmationClaim;
use oxi_auth_core::dto::{ErrorResponse, RefreshRequest, RefreshResponse, UnlockRequest};
use oxi_auth_core::ports::{AttemptStore, SessionStore};
use oxi_auth_core::principal::InteractiveUser;
use oxi_auth_core::rate_limit::{CountKey, Limit, Taken};
use oxi_auth_core::refresh::{RefreshRefusal, RefreshToken};
use oxi_auth_core::screen_pin::{PinCheck, PinProof};
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::session::{Presented, RefreshAttempt, RefreshOutcome, RenewedSession};
use oxi_auth_core::sign_in::TrustedPlaces;
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{
    ClientDevice, InteractiveUserExtractor, OptionalPeerAddr, resolve_client_ip,
};
use crate::rooms::shared::audit::{record_audit_and_telemetry, record_audit_entry};
use crate::rooms::shared::dpop::{request_htu, verify_dpop_for_issuance};
use crate::rooms::shared::issue::{
    SignTokenInput, refresh_keys, session_transport, sign_interactive_tokens,
};
use crate::rooms::shared::limits::{NetworkCheck, judged_by_failures};
use crate::rooms::shared::sender::verify_request_sender_proof;
use crate::sites::CurrentSite;
use crate::state::AuthRouterState;

pub(super) const REFRESH_PATH: &str = "/v1/auth/refresh";
pub(super) const UNLOCK_PATH: &str = "/v1/auth/unlock";
const PIN_ATTEMPTS: &str = "screen_pin_attempts";
const PIN_REMOVED: &str = "screen_pin_removed";

/// `POST /v1/auth/refresh`: a new pair of tokens. The rules are in `oxi_auth_core::refresh`.
///
/// Supply exactly one refresh credential. Use the browser's refresh cookie or a non-empty
/// `refresh_token` field in the JSON body. The token identifies the session and its organization.
#[utoipa::path(
    post,
    path = "/v1/auth/refresh",
    tag = "sessions",
    security((), ("refresh_cookie" = [])),
    params(("DPoP" = Option<String>, Header, description = "RFC 9449 proof for the bound session")),
    request_body = RefreshRequest,
    responses(
        (status = 200, description = "Rotated access and refresh tokens", body = RefreshResponse),
        (status = 400, description = "Mixed cookie and body refresh credentials rejected", body = ErrorResponse),
        (status = 401, description = "Missing or invalid refresh token, expired or revoked session (invalid_session), missing or invalid DPoP proof (invalid_dpop_proof), or invalid BFF sender proof (invalid_token)", body = ErrorResponse),
        (status = 403, description = "Sign-in is allowed only from a trusted place", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 423, description = "Session screen is locked (session_locked)", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn refresh(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    uri: Uri,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<RefreshRequest>,
) -> Result<Response, HttpAuthError> {
    let ask = Ask {
        path: REFRESH_PATH,
        htu: request_htu(site.known()?, Some(&uri), REFRESH_PATH),
        origin: site.known()?.origin().to_owned(),
        client_ip: resolve_client_ip(peer, &headers, &state.trusted_proxies),
        pin: None,
        issue_id_token: req.issue_id_token,
    };
    renew(&state, &headers, &device, req.refresh_token, ask).await
}

/// `POST /v1/auth/unlock`: unlock a locked screen with the caller's PIN and rotate refresh and
/// access tokens together. By now the access token of a locked screen has usually run out, so the
/// refresh token identifies the session (unlike the v0.2 compatibility route
/// `POST /v1/auth/screen-pin/unlock`, which unlocks by live access token without rotating the
/// refresh token).
///
/// Along with the PIN, supply exactly one refresh credential. Use the browser's refresh cookie
/// or a non-empty `refresh_token` field in the JSON body. The server checks the token before the PIN.
/// A wrong PIN does not spend the token and records `ScreenPinFailed` in the audit log.
#[utoipa::path(
    post,
    path = "/v1/auth/unlock",
    tag = "sessions",
    security((), ("refresh_cookie" = [])),
    params(("DPoP" = Option<String>, Header, description = "RFC 9449 proof for the bound session")),
    request_body = UnlockRequest,
    responses(
        (status = 200, description = "Screen unlocked and access/refresh tokens rotated", body = RefreshResponse),
        (status = 400, description = "Mixed cookie and body refresh credentials rejected", body = ErrorResponse),
        (status = 401, description = "Wrong PIN, warning, exhausted attempts, missing or invalid refresh token or session (invalid_session), missing or invalid DPoP proof (invalid_dpop_proof), or invalid BFF sender proof (invalid_token)", body = ErrorResponse),
        (status = 403, description = "Sign-in is allowed only from a trusted place", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 423, description = "Session screen locked during renewal (session_locked)", body = ErrorResponse),
        (status = 429, description = "Screen PIN attempts paused or rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn unlock(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    uri: Uri,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<UnlockRequest>,
) -> Result<Response, HttpAuthError> {
    let ask = Ask {
        path: UNLOCK_PATH,
        htu: request_htu(site.known()?, Some(&uri), UNLOCK_PATH),
        origin: site.known()?.origin().to_owned(),
        client_ip: resolve_client_ip(peer, &headers, &state.trusted_proxies),
        pin: Some(SecretString::new(req.pin)),
        issue_id_token: req.issue_id_token,
    };
    renew(&state, &headers, &device, req.refresh_token, ask).await
}

/// `POST /v1/auth/lock`: lock the caller's own live session screen. Without a PIN nothing could
/// unlock it again. Shared implementation with the v0.2 compatibility alias
/// `POST /v1/auth/screen-pin/lock`.
#[utoipa::path(
    post,
    path = "/v1/auth/lock",
    tag = "sessions",
    security(("bearer_auth" = [])),
    responses(
        (status = 204, description = "Caller's live session screen locked"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Interactive user session required", body = ErrorResponse),
        (status = 409, description = "Screen PIN not set", body = ErrorResponse),
        (status = 423, description = "Session screen is already locked", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn lock(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
) -> Result<StatusCode, HttpAuthError> {
    lock_caller_session(&state, &user).await
}

/// Shared implementation for `POST /v1/auth/lock` and the v0.2 compatibility route
/// `POST /v1/auth/screen-pin/lock`.
pub(crate) async fn lock_caller_session(
    state: &AuthRouterState,
    user: &InteractiveUser,
) -> Result<StatusCode, HttpAuthError> {
    let session: Uuid = user.sid.parse().map_err(|_| AuthError::InvalidSession)?;
    let now = state.clock.now();
    if !state
        .sessions
        .lock_screen(user.tenant_id, user.person_id, session, now)
        .await?
    {
        return Err(AuthError::InvalidSession.into());
    }
    Ok(StatusCode::NO_CONTENT)
}

struct Ask {
    path: &'static str,
    origin: String,
    htu: String,
    client_ip: String,
    pin: Option<SecretString>,
    issue_id_token: bool,
}

async fn renew(
    state: &AuthRouterState,
    headers: &HeaderMap,
    device: &ClientDevice,
    in_body: Option<String>,
    ask: Ask,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let in_cookie = state.refresh_cookie.read_unique(headers)?;
    let in_body = in_body
        .filter(|token| !token.trim().is_empty())
        .map(SecretString::new);
    let (presented, client) = match (in_cookie, in_body) {
        (Some(_), Some(_)) => return Err(AuthError::MixedCredentialsRejected.into()),
        (Some(token), None) => (token, ClientKind::Browser),
        (None, Some(token)) => (token, ClientKind::App),
        (None, None) => return Err(AuthError::InvalidSession.into()),
    };

    let path = ask.path;
    let client_ip = ask.client_ip;
    let work = async {
        let token = RefreshToken::parse(&presented).map_err(|_| AuthError::InvalidSession)?;
        let keys = refresh_keys(state)?;
        // Reject tokens referencing an unknown signing key in memory before touching the session
        // rate-limit bucket or PostgreSQL.
        if !keys.knows(token.key_id()) {
            report(RefreshRefusal::UnknownKey, path);
            return Err(AuthError::InvalidSession.into());
        }
        // Peek the per-session bucket without consuming it yet: forged tokens with a stolen
        // session_id must fail HMAC verification with 401 without exhausting the victim's quota.
        let refresh_bucket = format!("refresh:{}", token.session_id());
        let refresh_key = CountKey::recent(&refresh_bucket);
        let refresh_limit = Limit::from(state.refresh_rate_limit);
        if let Taken::Refused { retry_after_secs } =
            state.attempts.peek(refresh_key, refresh_limit).await?
        {
            return Err(AuthError::RateLimited {
                retry_after_secs: retry_after_secs.unwrap_or(state.refresh_rate_limit.window_secs),
            }
            .into());
        }
        let dpop_cnf = verify_dpop_for_issuance(state, headers, "POST", &ask.htu, now).await?;
        let mut attempt = RefreshAttempt {
            dpop_jkt: dpop_cnf.map(|cnf| cnf.jkt),
            token,
            origin: ask.origin,
            sender_binding_hash: verify_request_sender_proof(state, headers, "POST", path, now)
                .await?,
            unlock: None,
            keys,
            limits: state.refresh_limits,
            idle_ttl: state.refresh_idle_ttl,
            clock: Arc::clone(&state.clock),
            client_address: device.client_address(),
            trusted_computer_hash: device.trusted_computer_hash().map(ToOwned::to_owned),
            trusted_places: TrustedPlaces {
                networks: state.trusted_networks.clone(),
                rule: state.sign_in_rules.trusted_place,
            },
        };
        // A token that would not be renewed goes on without the PIN and gets the usual refusal,
        // and a stolen one closes the session. An open session does not spend PIN attempts.
        if let Some(pin) = &ask.pin
            && let Some(whose) = state.sessions.identify(&attempt).await?
            && whose.locked
        {
            check_pin(state, &mut attempt, whose, pin).await?;
        }
        let outcome = match state.sessions.refresh_session(attempt).await {
            Ok(outcome) => outcome,
            Err(AuthError::SessionLocked) => {
                // HMAC was verified before `SessionLocked` is returned; count against the session.
                take_refresh_attempt(state, refresh_key, refresh_limit).await?;
                return Err(AuthError::SessionLocked.into());
            }
            Err(err) => return Err(err.into()),
        };
        match outcome {
            RefreshOutcome::Renewed(renewed) => {
                take_refresh_attempt(state, refresh_key, refresh_limit).await?;
                answer(state, &renewed, ask.issue_id_token, client)
            }
            RefreshOutcome::Refused(refusal) => {
                report(refusal, path);
                Err(AuthError::InvalidSession.into())
            }
            RefreshOutcome::Theft(_) => {
                // Once per session: afterwards it is simply closed. The audit log has the reason.
                tracing::warn!(
                    name: "session_theft_detected",
                    target: "oxi_auth.security",
                    route_template = path,
                    status_class = "4xx",
                    error_category = "auth",
                    "a session was closed because somebody else used its refresh token"
                );
                take_refresh_attempt(state, refresh_key, refresh_limit).await?;
                Err(AuthError::InvalidSession.into())
            }
        }
    };
    let result = judged_by_failures(
        state,
        NetworkCheck {
            area: "refresh",
            client_ip: &client_ip,
            tenant_id: None,
            route_template: path,
            now,
        },
        work,
    )
    .await;
    match result {
        // The browser would send a dead token with every request. After a wrong PIN it is alive.
        Err(refused)
            if client == ClientKind::Browser
                && refused.code == AuthError::InvalidSession.code() =>
        {
            let mut response = refused.into_response();
            let removal = state.refresh_cookie.removal();
            response.headers_mut().append(SET_COOKIE, removal);
            if let Some(access_cookie) = &state.access_token_cookie {
                response
                    .headers_mut()
                    .append(SET_COOKIE, access_cookie.removal());
            }
            Ok(response)
        }
        other => other,
    }
}

/// Consume one refresh attempt from the per-session bucket and refuse concurrent bursts once the
/// ceiling is reached (closing the `peek`-then-`take` TOCTOU window).
async fn take_refresh_attempt(
    state: &AuthRouterState,
    key: CountKey<'_>,
    limit: Limit,
) -> Result<(), HttpAuthError> {
    if let Taken::Refused { retry_after_secs } = state.attempts.take(key, limit).await? {
        return Err(AuthError::RateLimited {
            retry_after_secs: retry_after_secs.unwrap_or(state.refresh_rate_limit.window_secs),
        }
        .into());
    }
    Ok(())
}

/// Outcome of [`verify_screen_pin_for_unlock`] shared by `POST /v1/auth/unlock` and the v0.2
/// compatibility route `POST /v1/auth/screen-pin/unlock`.
pub(crate) enum PinUnlockOutcome {
    Proof(PinProof),
    /// The session was closed because attempts were exhausted or the screen PIN was removed.
    SessionClosed,
}

/// Verify `pin` for a locked session, recording `ScreenPinFailed` on every failed attempt and
/// closing + auditing the session when attempts are exhausted or the PIN was removed.
pub(crate) async fn verify_screen_pin_for_unlock(
    state: &AuthRouterState,
    tenant_id: Uuid,
    person_id: Uuid,
    session_id: Uuid,
    pin: &SecretString,
    route_template: &'static str,
) -> AuthResult<PinUnlockOutcome> {
    let now = state.clock.now();
    let record_failure = |error_code: &str| {
        let event = AuthAuditEvent::new(
            tenant_id,
            AuthAuditAction::ScreenPinFailed,
            AuditOutcome::Failure,
            now,
        )
        .with_actor(person_id)
        .with_session(session_id.to_string())
        .with_error_code(error_code);
        record_audit_and_telemetry(state, event, route_template, "4xx")
    };
    match state.screen_pins.check(session_id, person_id, pin).await? {
        PinCheck::Right(proof) => Ok(PinUnlockOutcome::Proof(proof)),
        PinCheck::Wrong { attempts_left } => {
            let err = AuthError::WrongScreenPin { attempts_left };
            record_failure(err.code()).await;
            Err(err)
        }
        PinCheck::Warned { attempts_left } => {
            let err = AuthError::ScreenPinWarning { attempts_left };
            record_failure(err.code()).await;
            Err(err)
        }
        PinCheck::Paused {
            attempts_left,
            retry_after_secs,
        } => {
            let err = AuthError::ScreenPinPaused {
                attempts_left,
                retry_after_secs,
            };
            record_failure(err.code()).await;
            Err(err)
        }
        PinCheck::UsedUp => {
            record_failure(PIN_ATTEMPTS).await;
            close_locked_session(
                state,
                person_id,
                session_id,
                PIN_ATTEMPTS,
                route_template,
                now,
            )
            .await?;
            Ok(PinUnlockOutcome::SessionClosed)
        }
        PinCheck::NotSet => {
            close_locked_session(
                state,
                person_id,
                session_id,
                PIN_REMOVED,
                route_template,
                now,
            )
            .await?;
            Ok(PinUnlockOutcome::SessionClosed)
        }
    }
}

/// Put the proof into the attempt, or close the session when the PIN cannot open it any more.
async fn check_pin(
    state: &AuthRouterState,
    attempt: &mut RefreshAttempt,
    whose: Presented,
    pin: &SecretString,
) -> AuthResult<()> {
    match verify_screen_pin_for_unlock(
        state,
        whose.tenant_id,
        whose.person_id,
        whose.session_id,
        pin,
        UNLOCK_PATH,
    )
    .await?
    {
        PinUnlockOutcome::Proof(proof) => {
            attempt.unlock = Some(proof);
            Ok(())
        }
        PinUnlockOutcome::SessionClosed => Err(AuthError::InvalidSession),
    }
}

pub(crate) async fn close_locked_session(
    state: &AuthRouterState,
    person_id: Uuid,
    session_id: Uuid,
    reason: &'static str,
    route_template: &'static str,
    now: chrono::DateTime<chrono::Utc>,
) -> AuthResult<()> {
    let closed = state
        .sessions
        .revoke_own_session(person_id, session_id, reason, now)
        .await?;
    if let Some(revoked_tenant) = closed {
        let code = AuditCode::try_from(reason).unwrap_or_else(|_| AuditCode::unreadable());
        let entry = AuditEntry::new(
            revoked_tenant,
            ActionCode::from(AuthAuditAction::SessionRevoked),
            AuditResult::Refused,
            AuditActor::System,
            now,
        )
        .in_session(Some(session_id))
        .because(code)
        .done_to(person_id);
        record_audit_entry(state, entry, route_template, "4xx").await;
    }
    Ok(())
}

/// Two refusals are not about the person: something is wrong with the installation.
fn report(refusal: RefreshRefusal, path: &'static str) {
    match refusal {
        RefreshRefusal::UnknownKey => tracing::warn!(
            name: "refresh_key_unknown",
            target: "oxi_auth.request",
            route_template = path,
            error_category = "config",
            "a refresh token is signed with a key that is not in the key file"
        ),
        RefreshRefusal::AheadOfSession => tracing::warn!(
            name: "refresh_counter_behind",
            target: "oxi_auth.request",
            route_template = path,
            error_category = "database",
            "a refresh token is newer than the database"
        ),
        _ => {}
    }
}

/// An ordinary refresh is not an action of the person, so the audit log does not hear of it; the
/// session keeps the moment. Signing comes after the commit. If it fails, the client asks again and
/// gets the same refresh token once more.
fn answer(
    state: &AuthRouterState,
    renewed: &RenewedSession,
    issue_id_token: bool,
    client: ClientKind,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let sid = renewed.session_id.to_string();
    let dpop_cnf = renewed
        .dpop_jkt
        .as_ref()
        .map(|jkt| ConfirmationClaim { jkt: jkt.clone() });
    let is_dpop = dpop_cnf.is_some();
    let (access_token, id_token_jwt, expires_in_secs) = sign_interactive_tokens(
        state,
        SignTokenInput {
            member: &renewed.member,
            client_id: &renewed.client_id,
            place_id: renewed.place_id,
            sid: &sid,
            auth_time: renewed.authenticated_at,
            amr: renewed.methods.clone(),
            dpop_cnf,
            issue_id_token,
            nonce: None,
            now,
        },
    )?;
    let (headers, refresh_token) = session_transport(
        state,
        client,
        &renewed.refresh_token,
        &access_token,
        is_dpop,
    )?;
    let body = RefreshResponse {
        access_token,
        token_type: if is_dpop { "DPoP" } else { "Bearer" }.to_owned(),
        expires_in_secs,
        id_token_jwt,
        refresh_token,
        session_id: renewed.session_id,
    };
    Ok((StatusCode::OK, headers, Json(body)).into_response())
}
