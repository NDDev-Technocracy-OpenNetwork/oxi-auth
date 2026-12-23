//! Keys of agents and services.
//!
//! Keys of Operator are not here: only a command on the server issues them.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::access_key::{Caller, Holder, HolderStatus, IssuedKey, KeyRow, KeyState};
use oxi_auth_core::delegation::AgentStatus;
use oxi_auth_core::dto::{
    ErrorResponse, IssueKeyRequest, IssuedKeyResponse, KeyView, ReplaceKeyRequest,
};
use oxi_auth_core::ports::{AccessKeyStore, AgentStore, NewKeyRequest, ServiceStore};
use oxi_auth_core::rights::auth;
use uuid::Uuid;

use super::services::actor;
use crate::access::require_access;
use crate::error::HttpAuthError;
use crate::extractors::{KeyCaller, RequireTenant, ensure_operator_key_live};
use crate::state::AuthRouterState;

/// Routes of this room. `kind` in a path is `agents` or `services`.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route("/v1/auth/keys/current", get(current_key))
        .route(
            "/v1/auth/agents/{id}/keys",
            get(agent_keys).post(issue_agent_key),
        )
        .route("/v1/auth/agents/{id}/keys/{key}", delete(revoke_agent_key))
        .route(
            "/v1/auth/agents/{id}/keys/{key}/replace",
            post(replace_agent_key),
        )
        .route(
            "/v1/auth/services/{id}/keys",
            get(service_keys).post(issue_service_key),
        )
        .route(
            "/v1/auth/services/{id}/keys/{key}",
            delete(revoke_service_key),
        )
        .route(
            "/v1/auth/services/{id}/keys/{key}/replace",
            post(replace_service_key),
        )
}

/// Whose keys a route is about.
trait Kind: Send + 'static {
    const PERMISSION: &'static str;
    fn holder(organization: Uuid, id: Uuid) -> Holder;
}

struct OfAgent;

impl Kind for OfAgent {
    const PERMISSION: &'static str = auth::AGENTS_MANAGE;

    fn holder(organization: Uuid, agent: Uuid) -> Holder {
        Holder::Agent {
            organization,
            agent,
        }
    }
}

struct OfService;

impl Kind for OfService {
    const PERMISSION: &'static str = auth::SERVICES_MANAGE;

    fn holder(organization: Uuid, service: Uuid) -> Holder {
        Holder::Service {
            organization,
            service,
        }
    }
}

/// Who the key belongs to: `GET /v1/auth/keys/current`. Shows whoever has just set up a key that it
/// works, re-checking live key and holder status in PostgreSQL before answering.
#[utoipa::path(
    get,
    path = "/v1/auth/keys/current",
    tag = "keys",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Identity of the presented access key", body = Caller),
        (status = 401, description = "Invalid, revoked, expired, or missing key", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn current_key(
    State(state): State<Arc<AuthRouterState>>,
    KeyCaller(caller): KeyCaller,
) -> Result<Json<Caller>, HttpAuthError> {
    match caller {
        Caller::Operator { key } => {
            ensure_operator_key_live(&state, key).await?;
        }
        Caller::Service {
            organization,
            service,
            key,
        } => {
            let found = state
                .services
                .service_with_key(organization, service, key, state.clock.as_ref())
                .await?;
            let live = found.is_some_and(|(row, key_row, now)| {
                row.status == HolderStatus::Active && key_row.is_live(now)
            });
            if !live {
                return Err(HttpAuthError::from(AuthError::KeyRefused));
            }
        }
        Caller::Agent {
            organization,
            agent,
            key,
        } => {
            let found = state
                .agents
                .agent_with_key(organization, agent, key)
                .await?;
            let now = state.clock.now();
            let live = found.is_some_and(|(row, key_row)| {
                row.status == AgentStatus::Active && key_row.is_live(now)
            });
            if !live {
                return Err(HttpAuthError::from(AuthError::KeyRefused));
            }
        }
    }
    Ok(Json(caller))
}

#[utoipa::path(
    get,
    path = "/v1/auth/agents/{id}/keys",
    tag = "keys",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Agent identifier")),
    responses(
        (status = 200, description = "Access keys of the agent", body = Vec<KeyView>),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.agents.manage permission", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn agent_keys(
    state: State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    id: Path<Uuid>,
) -> Result<Json<Vec<KeyView>>, HttpAuthError> {
    keys::<OfAgent>(state, tenant, id).await
}

#[utoipa::path(
    post,
    path = "/v1/auth/agents/{id}/keys",
    tag = "keys",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Agent identifier")),
    request_body = IssueKeyRequest,
    responses(
        (status = 201, description = "Access key issued", body = IssuedKeyResponse),
        (status = 400, description = "Invalid expiration", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.agents.manage permission", body = ErrorResponse),
        (status = 404, description = "Agent not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn issue_agent_key(
    state: State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    id: Path<Uuid>,
    req: Json<IssueKeyRequest>,
) -> Result<(StatusCode, Json<IssuedKeyResponse>), HttpAuthError> {
    issue::<OfAgent>(state, tenant, id, req).await
}

#[utoipa::path(
    delete,
    path = "/v1/auth/agents/{id}/keys/{key}",
    tag = "keys",
    security(("bearer_auth" = [])),
    params(
        ("id" = Uuid, Path, description = "Agent identifier"),
        ("key" = Uuid, Path, description = "Access key identifier"),
    ),
    responses(
        (status = 204, description = "Access key revoked"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.agents.manage permission", body = ErrorResponse),
        (status = 404, description = "Agent or key not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn revoke_agent_key(
    state: State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    path: Path<(Uuid, Uuid)>,
) -> Result<StatusCode, HttpAuthError> {
    revoke::<OfAgent>(state, tenant, path).await
}

#[utoipa::path(
    post,
    path = "/v1/auth/agents/{id}/keys/{key}/replace",
    tag = "keys",
    security(("bearer_auth" = [])),
    params(
        ("id" = Uuid, Path, description = "Agent identifier"),
        ("key" = Uuid, Path, description = "Access key identifier to replace"),
    ),
    request_body = ReplaceKeyRequest,
    responses(
        (status = 201, description = "Replacement access key issued", body = IssuedKeyResponse),
        (status = 400, description = "Invalid overlap or expiration", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.agents.manage permission", body = ErrorResponse),
        (status = 404, description = "Agent or key not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn replace_agent_key(
    state: State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    path: Path<(Uuid, Uuid)>,
    req: Json<ReplaceKeyRequest>,
) -> Result<(StatusCode, Json<IssuedKeyResponse>), HttpAuthError> {
    replace::<OfAgent>(state, tenant, path, req).await
}

#[utoipa::path(
    get,
    path = "/v1/auth/services/{id}/keys",
    tag = "keys",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service identifier")),
    responses(
        (status = 200, description = "Access keys of the service", body = Vec<KeyView>),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.services.manage permission", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn service_keys(
    state: State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    id: Path<Uuid>,
) -> Result<Json<Vec<KeyView>>, HttpAuthError> {
    keys::<OfService>(state, tenant, id).await
}

#[utoipa::path(
    post,
    path = "/v1/auth/services/{id}/keys",
    tag = "keys",
    security(("bearer_auth" = [])),
    params(("id" = Uuid, Path, description = "Service identifier")),
    request_body = IssueKeyRequest,
    responses(
        (status = 201, description = "Access key issued", body = IssuedKeyResponse),
        (status = 400, description = "Invalid expiration", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.services.manage permission", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn issue_service_key(
    state: State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    id: Path<Uuid>,
    req: Json<IssueKeyRequest>,
) -> Result<(StatusCode, Json<IssuedKeyResponse>), HttpAuthError> {
    issue::<OfService>(state, tenant, id, req).await
}

#[utoipa::path(
    delete,
    path = "/v1/auth/services/{id}/keys/{key}",
    tag = "keys",
    security(("bearer_auth" = [])),
    params(
        ("id" = Uuid, Path, description = "Service identifier"),
        ("key" = Uuid, Path, description = "Access key identifier"),
    ),
    responses(
        (status = 204, description = "Access key revoked"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.services.manage permission", body = ErrorResponse),
        (status = 404, description = "Service or key not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn revoke_service_key(
    state: State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    path: Path<(Uuid, Uuid)>,
) -> Result<StatusCode, HttpAuthError> {
    revoke::<OfService>(state, tenant, path).await
}

#[utoipa::path(
    post,
    path = "/v1/auth/services/{id}/keys/{key}/replace",
    tag = "keys",
    security(("bearer_auth" = [])),
    params(
        ("id" = Uuid, Path, description = "Service identifier"),
        ("key" = Uuid, Path, description = "Access key identifier to replace"),
    ),
    request_body = ReplaceKeyRequest,
    responses(
        (status = 201, description = "Replacement access key issued", body = IssuedKeyResponse),
        (status = 400, description = "Invalid overlap or expiration", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.services.manage permission", body = ErrorResponse),
        (status = 404, description = "Service or key not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn replace_service_key(
    state: State<Arc<AuthRouterState>>,
    tenant: RequireTenant,
    path: Path<(Uuid, Uuid)>,
    req: Json<ReplaceKeyRequest>,
) -> Result<(StatusCode, Json<IssuedKeyResponse>), HttpAuthError> {
    replace::<OfService>(state, tenant, path, req).await
}

/// Keys of one agent or service, the newest first.
async fn keys<K: Kind>(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id: organization,
        principal: caller,
    }: RequireTenant,
    Path(id): Path<Uuid>,
) -> Result<Json<Vec<KeyView>>, HttpAuthError> {
    require_access(&state, &caller, K::PERMISSION, organization).await?;
    let now = state.clock.now();
    let keys = state
        .access_keys
        .keys_of(K::holder(organization, id))
        .await?;
    Ok(Json(keys.iter().map(|key| view(key, now)).collect()))
}

/// Issue a key. The answer is the only place that ever has its text.
async fn issue<K: Kind>(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id,
        principal: caller,
    }: RequireTenant,
    Path(id): Path<Uuid>,
    Json(req): Json<IssueKeyRequest>,
) -> Result<(StatusCode, Json<IssuedKeyResponse>), HttpAuthError> {
    let request = NewKeyRequest {
        holder: K::holder(tenant_id, id),
        expires_at: req.expires_at,
        by: actor(&state, &caller.principal).await?,
    };
    let issued = state
        .access_keys
        .issue_access_key(request, state.clock.as_ref())
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(whole(&issued, issued.row.created_at)),
    ))
}

/// Issue a key instead of another one, which works for a while longer.
async fn replace<K: Kind>(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id,
        principal: caller,
    }: RequireTenant,
    Path((id, key)): Path<(Uuid, Uuid)>,
    Json(req): Json<ReplaceKeyRequest>,
) -> Result<(StatusCode, Json<IssuedKeyResponse>), HttpAuthError> {
    let request = NewKeyRequest {
        holder: K::holder(tenant_id, id),
        expires_at: req.expires_at,
        by: actor(&state, &caller.principal).await?,
    };
    let overlap = Duration::seconds(req.overlap_secs.into());
    let issued = state
        .access_keys
        .replace_access_key(key, overlap, request, state.clock.as_ref())
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(whole(&issued, issued.row.created_at)),
    ))
}

/// Revoke a key. It is refused from the next call on, for good.
async fn revoke<K: Kind>(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id,
        principal: caller,
    }: RequireTenant,
    Path((id, key)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode, HttpAuthError> {
    let holder = K::holder(tenant_id, id);
    let by = actor(&state, &caller.principal).await?;
    state
        .access_keys
        .revoke_access_key(holder, key, by, state.clock.as_ref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn whole(issued: &IssuedKey, now: DateTime<Utc>) -> IssuedKeyResponse {
    IssuedKeyResponse {
        key: issued.key.text.expose_secret().to_owned(),
        view: view(&issued.row, now),
    }
}

fn view(key: &KeyRow, now: DateTime<Utc>) -> KeyView {
    let state = match key.state(now) {
        KeyState::Live => "live",
        KeyState::Expired => "expired",
        KeyState::Revoked => "revoked",
    };
    KeyView {
        id: key.id,
        begins_with: key.code.shown(key.holder.purpose()),
        state: state.to_owned(),
        created_at: key.created_at,
        expires_at: key.expires_at,
        revoked_at: key.revoked_at,
        last_used_at: key.last_used_at,
    }
}
