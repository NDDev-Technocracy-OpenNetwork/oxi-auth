//! Services of an organization and their tokens.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use oxi_auth_core::AuthError;
use oxi_auth_core::access_key::{Caller, HolderStatus, ServiceTokenError};
use oxi_auth_core::audit::{ActionCode, AuditActor, AuditEntry, AuditResult, AuthAuditAction};
use oxi_auth_core::dto::{
    AddServiceRequest, ErrorResponse, ServiceTokenRequest, ServiceTokenResponse, ServiceView,
};
use oxi_auth_core::ports::{Actor, AuditStore, KeyActor, NewService, ServiceStore};
use oxi_auth_core::principal::Principal;
use oxi_auth_core::rights::auth;
use uuid::Uuid;

use crate::access::require_access;
use crate::error::HttpAuthError;
use crate::extractors::{KeyCaller, RequireTenant, confirmation_of, ensure_operator_key_live};
use crate::rooms::shared::dpop::{request_htu, verify_dpop_for_issuance};
use crate::sites::CurrentSite;
use crate::state::AuthRouterState;

const MAX_AUDIENCE_BYTES: usize = 256;
/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route("/v1/auth/oauth/token", post(service_token))
        .route("/v1/auth/services", get(services))
        .route("/v1/auth/services/{service_id}", put(add_service))
        .route("/v1/auth/services/{service_id}/on", post(switch_on))
        .route("/v1/auth/services/{service_id}/off", post(switch_off))
}

/// Who changes keys and services: a signed-in person, or Operator through the local operator door.
/// The store asks about a person's rights in the transaction of the change, and lets Operator through
/// without writing to the client's audit log. Services cannot manage services or keys.
pub(super) async fn actor(
    state: &AuthRouterState,
    caller: &Principal,
) -> Result<KeyActor, HttpAuthError> {
    match caller {
        Principal::Interactive(user) => Ok(KeyActor::Person(Actor {
            person_id: user.person_id,
            confirmation: confirmation_of(state, user).await?,
            session: Uuid::parse_str(&user.sid).ok(),
        })),
        Principal::Operator(oxi) => {
            ensure_operator_key_live(state, oxi.key_id).await?;
            Ok(KeyActor::Operator { key: oxi.key_id })
        }
        Principal::Service(_) => Err(HttpAuthError::from(AuthError::InteractivePrincipalRequired)),
    }
}

/// A short token for a service: `POST /v1/auth/oauth/token` with its key in `Authorization`.
///
/// It says who the service is to an API that has no database at hand. It carries no roles, lives
/// for minutes and never longer than the key.
#[utoipa::path(
    post,
    path = "/v1/auth/oauth/token",
    tag = "services",
    security(("bearer_auth" = [])),
    params(
        ("DPoP" = Option<String>, Header, description = "Optional or required RFC 9449 DPoP proof JWT when DpopMode is enabled"),
    ),
    request_body = ServiceTokenRequest,
    responses(
        (status = 200, description = "Short-lived service access token issued", body = ServiceTokenResponse),
        (status = 401, description = "Invalid service key or invalid DPoP proof", body = ErrorResponse),
        (status = 403, description = "Audience not allowed or service disabled", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn service_token(
    State(state): State<Arc<AuthRouterState>>,
    KeyCaller(caller): KeyCaller,
    uri: Uri,
    headers: HeaderMap,
    site: CurrentSite,
    Json(req): Json<ServiceTokenRequest>,
) -> Result<Json<ServiceTokenResponse>, HttpAuthError> {
    if req
        .audience
        .as_deref()
        .is_some_and(|aud| aud.len() > MAX_AUDIENCE_BYTES || aud.chars().any(char::is_control))
    {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            format!("audience exceeds {MAX_AUDIENCE_BYTES} bytes or contains control characters"),
        ));
    }
    let Caller::Service {
        organization,
        service,
        key,
    } = caller
    else {
        return Err(HttpAuthError::forbidden(
            "service_required",
            "only a service gets a token for its key",
        ));
    };
    let Some((row, key_row, now)) = state
        .services
        .service_with_key(organization, service, key, state.clock.as_ref())
        .await?
    else {
        return Err(AuthError::KeyRefused.into());
    };
    if row.status != HolderStatus::Active || !key_row.is_live(now) {
        return Err(AuthError::KeyRefused.into());
    }
    let mut token =
        row.token(caller, &key_row, req.audience, now)
            .map_err(|error| match error {
                ServiceTokenError::ServiceDisabled => HttpAuthError::from(AuthError::KeyRefused),
                other => HttpAuthError::forbidden("token_refused", other.to_string()),
            })?;
    let htu = request_htu(site.known()?, Some(&uri), "/v1/auth/oauth/token");
    let dpop_cnf = verify_dpop_for_issuance(&state, &headers, "POST", &htu, now).await?;
    let is_dpop = dpop_cnf.is_some();
    token.spec.cnf = dpop_cnf;
    let access_token = state
        .jwt
        .issue_access_token(&token.spec, now, token.lifetime)?;
    let entry = AuditEntry::new(
        organization,
        ActionCode::from(AuthAuditAction::M2mTokenIssued),
        AuditResult::Done,
        AuditActor::Service { service },
        now,
    );
    state.audit.record(entry).await?;
    Ok(Json(ServiceTokenResponse {
        access_token,
        token_type: if is_dpop { "DPoP" } else { "Bearer" }.to_owned(),
        expires_in_secs: token.lifetime.num_seconds().unsigned_abs(),
    }))
}

/// Services of the organization: `GET /v1/auth/services`.
#[utoipa::path(
    get,
    path = "/v1/auth/services",
    tag = "services",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Services of the organization", body = Vec<ServiceView>),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.services.manage permission", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn services(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id: organization,
        principal: caller,
    }: RequireTenant,
) -> Result<Json<Vec<ServiceView>>, HttpAuthError> {
    let permission = auth::SERVICES_MANAGE;
    require_access(&state, &caller, permission, organization).await?;
    let services = state
        .services
        .services_of(organization, state.clock.now())
        .await?;
    Ok(Json(
        services
            .into_iter()
            .map(|service| ServiceView {
                id: service.row.id,
                client_id: service.row.client_id,
                name: service.name,
                active: service.row.status == HolderStatus::Active,
                audiences: service.row.audiences,
            })
            .collect(),
    ))
}

/// Add a service: `PUT /v1/auth/services/{service_id}`. The caller chooses the number, so a repeated
/// request does not make a second one. It can do nothing until it gets a role and a key.
#[utoipa::path(
    put,
    path = "/v1/auth/services/{service_id}",
    tag = "services",
    security(("bearer_auth" = [])),
    params(("service_id" = Uuid, Path, description = "Client-chosen UUID of the service")),
    request_body = AddServiceRequest,
    responses(
        (status = 201, description = "Service created"),
        (status = 400, description = "Invalid client_id, name, or audiences", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.services.manage permission", body = ErrorResponse),
        (status = 409, description = "Service already exists with different attributes", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn add_service(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id,
        principal: caller,
    }: RequireTenant,
    Path(id): Path<Uuid>,
    Json(req): Json<AddServiceRequest>,
) -> Result<StatusCode, HttpAuthError> {
    let service = NewService {
        id,
        client_id: req.client_id,
        name: req.name,
        audiences: req.audiences,
    };
    let by = actor(&state, &caller.principal).await?;
    state
        .services
        .add_service(tenant_id, by, service, state.clock.as_ref())
        .await?;
    Ok(StatusCode::CREATED)
}

/// `POST /v1/auth/services/{service_id}/on`. Its keys and roles work as before.
#[utoipa::path(
    post,
    path = "/v1/auth/services/{service_id}/on",
    tag = "services",
    security(("bearer_auth" = [])),
    params(("service_id" = Uuid, Path, description = "Service identifier")),
    responses(
        (status = 204, description = "Service enabled"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.services.manage permission", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn switch_on(
    state: State<Arc<AuthRouterState>>,
    caller: RequireTenant,
    service_id: Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    switch(state, caller, service_id, true).await
}

/// `POST /v1/auth/services/{service_id}/off`. Its keys and tokens stop working at once.
#[utoipa::path(
    post,
    path = "/v1/auth/services/{service_id}/off",
    tag = "services",
    security(("bearer_auth" = [])),
    params(("service_id" = Uuid, Path, description = "Service identifier")),
    responses(
        (status = 204, description = "Service disabled"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.services.manage permission", body = ErrorResponse),
        (status = 404, description = "Service not found", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn switch_off(
    state: State<Arc<AuthRouterState>>,
    caller: RequireTenant,
    service_id: Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    switch(state, caller, service_id, false).await
}

async fn switch(
    State(state): State<Arc<AuthRouterState>>,
    RequireTenant {
        tenant_id: organization,
        principal: caller,
    }: RequireTenant,
    Path(service_id): Path<Uuid>,
    on: bool,
) -> Result<StatusCode, HttpAuthError> {
    let by = actor(&state, &caller.principal).await?;
    state
        .services
        .switch_service(organization, by, service_id, on, state.clock.as_ref())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
