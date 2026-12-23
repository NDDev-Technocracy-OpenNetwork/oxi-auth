//! Sessions of the caller: refresh, the lock of the screen, the list, logout, and the profile.

pub(crate) mod refresh;

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::SET_COOKIE;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::dto::{
    ErrorResponse, LogoutRequest, LogoutResponse, MePerson, MeResponse, SessionLine,
    SessionsResponse,
};
use oxi_auth_core::ports::{MembershipStore, SessionStore};
use oxi_auth_core::principal::{InteractiveUser, Principal, PrincipalKind};
use oxi_auth_core::rights::auth;
use oxi_auth_core::session::OwnSession;
use uuid::Uuid;

use self::refresh::{REFRESH_PATH, UNLOCK_PATH};
use crate::access::may;
use crate::error::HttpAuthError;
use crate::extractors::{
    EvenLockedPrincipal, InteractiveUserExtractor, ensure_operator_key_live, require_fresh_step_up,
};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::state::AuthRouterState;

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(REFRESH_PATH, post(refresh::refresh))
        .route(UNLOCK_PATH, post(refresh::unlock))
        .route("/v1/auth/lock", post(refresh::lock))
        .route("/v1/auth/sessions", get(list))
        .route("/v1/auth/logout", post(logout))
        .route("/v1/auth/me", get(me))
}

/// `GET /v1/auth/sessions`: where the caller is signed in, at every organization of theirs.
#[utoipa::path(
    get,
    path = "/v1/auth/sessions",
    tag = "sessions",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Active interactive sessions of the caller across all organizations", body = SessionsResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Interactive user session required", body = ErrorResponse),
        (status = 423, description = "Session screen is locked", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn list(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
) -> Result<Json<SessionsResponse>, HttpAuthError> {
    let now = state.clock.now();
    let own: Uuid = user.sid.parse().map_err(|_| AuthError::InvalidSession)?;
    let sessions = state.sessions.sessions_of(user.person_id, now).await?;
    let line = |session: OwnSession| SessionLine {
        session_id: session.id,
        is_current: session.id == own,
        tenant_id: session.tenant_id,
        place_id: session.place_id,
        place_name: session.place_name,
        site: session.origin,
        client: session.platform,
        device_name: session.device_name,
        signed_in_at: session.authenticated_at,
        last_seen_at: session.last_seen_at,
        expires_at: session.expires_at,
        is_locked: session.locked,
    };
    Ok(Json(SessionsResponse {
        sessions: sessions.into_iter().map(line).collect(),
    }))
}

/// `POST /v1/auth/logout`: close one session, or sign out everywhere.
///
/// Closing any session other than the caller's own (including signing out everywhere across
/// organizations) needs a fresh confirmation. One session has to be the caller's own, unless they
/// may close those of others. A locked screen signs out only itself.
#[utoipa::path(
    post,
    path = "/v1/auth/logout",
    tag = "sessions",
    security(("bearer_auth" = [])),
    request_body = LogoutRequest,
    responses(
        (status = 200, description = "Session revocation result", body = LogoutResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Interactive user or fresh step-up required", body = ErrorResponse),
        (status = 423, description = "Locked screen can only sign out itself", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn logout(
    State(state): State<Arc<AuthRouterState>>,
    EvenLockedPrincipal(caller): EvenLockedPrincipal,
    Json(req): Json<LogoutRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    if let Principal::Operator(oxi) = caller.principal {
        ensure_operator_key_live(&state, oxi.key_id).await?;
        if req.revoke_all_sessions {
            return Err(AuthError::InteractivePrincipalRequired.into());
        }
        let target = req
            .session_id
            .ok_or(AuthError::InteractivePrincipalRequired)?;
        let ok = state
            .sessions
            .revoke_session(oxi.tenant_id, None, target, "operator_logout", now)
            .await
            .map_err(HttpAuthError::from)?;
        let revoked_sessions = u64::from(ok);
        return Ok((
            StatusCode::OK,
            Json(LogoutResponse {
                revoked: revoked_sessions > 0,
                revoked_sessions,
            }),
        )
            .into_response());
    }
    let user = caller.interactive()?;

    let mut clear_own_cookie = false;
    let revoked_sessions = if req.revoke_all_sessions {
        if user.locked {
            return Err(AuthError::SessionLocked.into());
        }
        require_fresh_step_up(&state, user, now).await?;

        let count = state
            .sessions
            .revoke_sessions_of(user.person_id, "user_logout_all", now)
            .await
            .map_err(HttpAuthError::from)?;
        record_audit_and_telemetry(
            &state,
            AuthAuditEvent::new(
                user.tenant_id,
                AuthAuditAction::AllSessionsRevoked,
                AuditOutcome::Success,
                now,
            )
            .with_actor(user.person_id)
            .with_session(user.sid.clone()),
            "/v1/auth/logout",
            "2xx",
        )
        .await;
        clear_own_cookie = true;
        count
    } else {
        let own: Uuid = user.sid.parse().map_err(|_| AuthError::InvalidSession)?;
        let target = req.session_id.unwrap_or(own);
        if target != own {
            if user.locked {
                return Err(AuthError::SessionLocked.into());
            }
            require_fresh_step_up(&state, user, now).await?;
        }
        let closed_at = close_one(&state, user, own, target, now).await?;
        if let Some(tenant_id) = closed_at {
            record_audit_and_telemetry(
                &state,
                AuthAuditEvent::new(
                    tenant_id,
                    AuthAuditAction::SessionRevoked,
                    AuditOutcome::Success,
                    now,
                )
                .with_actor(user.person_id)
                .with_session(target.to_string()),
                "/v1/auth/logout",
                "2xx",
            )
            .await;
        }
        if target == own {
            clear_own_cookie = true;
        }
        u64::from(closed_at.is_some())
    };

    let mut resp = (
        StatusCode::OK,
        Json(LogoutResponse {
            revoked: revoked_sessions > 0,
            revoked_sessions,
        }),
    )
        .into_response();
    if clear_own_cookie {
        resp.headers_mut()
            .append(SET_COOKIE, state.refresh_cookie.removal());
        if let Some(access_cookie) = &state.access_token_cookie {
            resp.headers_mut()
                .append(SET_COOKIE, access_cookie.removal());
        }
    }
    Ok(resp)
}

/// The caller's own session at any organization, or one of somebody else here for whoever manages
/// members (`auth.members.manage`). Returns the organization of the session so the audit entry
/// lands in that organization's log.
async fn close_one(
    state: &AuthRouterState,
    user: &InteractiveUser,
    own: Uuid,
    session_id: Uuid,
    now: DateTime<Utc>,
) -> Result<Option<Uuid>, HttpAuthError> {
    let (sessions, reason) = (&state.sessions, "user_logout");
    let closed_own = sessions
        .revoke_own_session(user.person_id, session_id, reason, now)
        .await?;
    if closed_own.is_some() || session_id == own {
        return Ok(closed_own);
    }
    let manages = may(state, user, auth::MEMBERS_MANAGE, user.tenant_id).await?;
    if !manages {
        return Ok(None);
    }
    let closed = sessions
        .revoke_session(user.tenant_id, None, session_id, reason, now)
        .await?;
    Ok(closed.then_some(user.tenant_id))
}

/// `GET /v1/auth/me`: who the caller is.
#[utoipa::path(
    get,
    path = "/v1/auth/me",
    tag = "sessions",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Authenticated interactive or service principal profile", body = MeResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn me(
    State(state): State<Arc<AuthRouterState>>,
    EvenLockedPrincipal(auth): EvenLockedPrincipal,
) -> Result<Json<MeResponse>, HttpAuthError> {
    auth.ensure_live(&state).await?;
    let answer = match auth.principal {
        Principal::Interactive(user) => {
            let member = state
                .memberships
                .find_member(user.tenant_id, user.person_id)
                .await?
                .ok_or(AuthError::InvalidSession)?;
            MeResponse {
                principal_kind: PrincipalKind::Interactive,
                subject: user.person_id.to_string(),
                tenant_id: user.tenant_id,
                scopes: Vec::new(),
                amr: user.amr,
                session_id: Some(user.sid),
                auth_method: auth.auth_method,
                person: Some(MePerson {
                    person_id: user.person_id,
                    membership_id: user.membership_id,
                    place_id: user.place_id,
                    display_name: member.display_name,
                    locale: member.locale,
                    screen_locked: user.locked,
                }),
            }
        }
        Principal::Service(service) => MeResponse {
            principal_kind: PrincipalKind::Service,
            subject: service.sub,
            tenant_id: service.tenant_id,
            scopes: Vec::new(),
            amr: vec!["service_key".to_owned()],
            session_id: None,
            auth_method: auth.auth_method,
            person: None,
        },
        Principal::Operator(oxi) => MeResponse {
            principal_kind: PrincipalKind::Operator,
            subject: format!("operator:{}", oxi.key_id),
            tenant_id: oxi.tenant_id,
            scopes: Vec::new(),
            amr: vec!["operator_key".to_owned()],
            session_id: None,
            auth_method: auth.auth_method,
            person: None,
        },
    };
    Ok(Json(answer))
}
