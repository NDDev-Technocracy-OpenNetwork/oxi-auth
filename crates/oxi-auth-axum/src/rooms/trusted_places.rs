//! Organization trusted networks, revocable trusted computers, and member trusted-place settings.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::header::SET_COOKIE;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::dto::{
    AddTrustedNetworkRequest, ErrorResponse, RegisterTrustedComputerRequest,
    SetOnlyFromTrustedRequest, TrustedComputerIssuedResponse, TrustedComputerResponse,
    TrustedNetworkResponse, TrustedPlacesResponse,
};
use oxi_auth_core::ports::{FactorStore, TrustedPlaceStore};
use oxi_auth_core::rights::auth;
use oxi_auth_core::sign_in::{
    Network, TrustedPlaces, generate_trusted_computer_token, hash_trusted_computer_token,
};
use uuid::Uuid;

use crate::access::require_access;
use crate::cookies::trusted_computer_cookie;
use crate::error::HttpAuthError;
use crate::extractors::{AuthPrincipal, ClientDevice};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::state::AuthRouterState;

const LIST_PATH: &str = "/v1/auth/trusted-places";
const NETWORKS_PATH: &str = "/v1/auth/trusted-places/networks";
const NETWORK_PATH: &str = "/v1/auth/trusted-places/networks/{network_id}";
const COMPUTERS_PATH: &str = "/v1/auth/trusted-places/computers";
const COMPUTER_PATH: &str = "/v1/auth/trusted-places/computers/{computer_id}";
const MEMBER_PATH: &str = "/v1/auth/trusted-places/members/{person_id}";

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(LIST_PATH, get(list_trusted_places))
        .route(NETWORKS_PATH, post(add_network))
        .route(NETWORK_PATH, delete(revoke_network))
        .route(COMPUTERS_PATH, post(register_computer))
        .route(COMPUTER_PATH, delete(revoke_computer))
        .route(MEMBER_PATH, post(set_member_restriction))
}

/// `GET /v1/auth/trusted-places`: active trusted networks, active computers, and project rule.
#[utoipa::path(
    get,
    path = "/v1/auth/trusted-places",
    tag = "trusted_places",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Active trusted networks, computers, and project rule", body = TrustedPlacesResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.trusted_places.manage permission", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn list_trusted_places(
    State(state): State<Arc<AuthRouterState>>,
    caller: AuthPrincipal,
) -> Result<Json<TrustedPlacesResponse>, HttpAuthError> {
    let user = caller.interactive()?;
    require_access(&state, &caller, auth::TRUSTED_PLACES_MANAGE, user.tenant_id).await?;

    let networks = state
        .trusted_places
        .list_active_networks(user.tenant_id)
        .await?
        .into_iter()
        .map(|row| TrustedNetworkResponse {
            id: row.id,
            cidr: row.network.to_string(),
            label: row.label,
            created_at: row.created_at,
        })
        .collect();
    let computers = state
        .trusted_places
        .list_active_computers(user.tenant_id)
        .await?
        .into_iter()
        .map(|row| TrustedComputerResponse {
            id: row.id,
            label: row.label,
            created_at: row.created_at,
            last_used_at: row.last_used_at,
        })
        .collect();

    Ok(Json(TrustedPlacesResponse {
        rule: state.sign_in_rules.trusted_place,
        project_networks: state
            .trusted_networks
            .iter()
            .map(ToString::to_string)
            .collect(),
        networks,
        computers,
    }))
}

/// `POST /v1/auth/trusted-places/networks`: add a trusted CIDR network to the organization.
#[utoipa::path(
    post,
    path = "/v1/auth/trusted-places/networks",
    tag = "trusted_places",
    security(("bearer_auth" = [])),
    request_body = AddTrustedNetworkRequest,
    responses(
        (status = 200, description = "Trusted network added", body = TrustedNetworkResponse),
        (status = 400, description = "Invalid CIDR network", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.trusted_places.manage permission", body = ErrorResponse),
        (status = 409, description = "Network already active", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn add_network(
    State(state): State<Arc<AuthRouterState>>,
    caller: AuthPrincipal,
    Json(req): Json<AddTrustedNetworkRequest>,
) -> Result<Json<TrustedNetworkResponse>, HttpAuthError> {
    let now = state.clock.now();
    let user = caller.interactive()?;
    require_access(&state, &caller, auth::TRUSTED_PLACES_MANAGE, user.tenant_id).await?;

    let network: Network = req.cidr.trim().parse().map_err(AuthError::from)?;
    let record = state
        .trusted_places
        .add_network(
            user.tenant_id,
            network,
            req.label.trim().to_owned(),
            Some(user.person_id),
            now,
        )
        .await?;

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            user.tenant_id,
            AuthAuditAction::TrustedNetworkAdded,
            AuditOutcome::Success,
            now,
        )
        .with_actor(user.person_id)
        .with_session(user.sid.clone()),
        NETWORKS_PATH,
        "2xx",
    )
    .await;

    Ok(Json(TrustedNetworkResponse {
        id: record.id,
        cidr: record.network.to_string(),
        label: record.label,
        created_at: record.created_at,
    }))
}

/// `DELETE /v1/auth/trusted-places/networks/{network_id}`: revoke a trusted CIDR network.
///
/// Refuses with `409 locks_out_author` if the caller is restricted to trusted places and revoking
/// this network would leave them outside.
#[utoipa::path(
    delete,
    path = "/v1/auth/trusted-places/networks/{network_id}",
    tag = "trusted_places",
    security(("bearer_auth" = [])),
    params(("network_id" = Uuid, Path, description = "Trusted network identifier")),
    responses(
        (status = 204, description = "Trusted network revoked"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.trusted_places.manage permission", body = ErrorResponse),
        (status = 404, description = "Trusted network not found", body = ErrorResponse),
        (status = 409, description = "Would lock out the caller", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn revoke_network(
    State(state): State<Arc<AuthRouterState>>,
    caller: AuthPrincipal,
    device: ClientDevice,
    Path(network_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    let now = state.clock.now();
    let user = caller.interactive()?;
    require_access(&state, &caller, auth::TRUSTED_PLACES_MANAGE, user.tenant_id).await?;

    let ways = state
        .factors
        .ways_of(user.tenant_id, user.person_id)
        .await?
        .ok_or(AuthError::SessionRevoked)?;
    if ways.only_from_trusted {
        let mut remaining = state.trusted_networks.clone();
        let active = state
            .trusted_places
            .list_active_networks(user.tenant_id)
            .await?;
        remaining.extend(
            active
                .into_iter()
                .filter(|row| row.id != network_id)
                .map(|row| row.network),
        );
        let known_computer = match device.trusted_computer_hash() {
            Some(hash) => state
                .trusted_places
                .find_trusted_computer_id(user.tenant_id, hash)
                .await?
                .is_some(),
            None => false,
        };
        let places = TrustedPlaces {
            networks: remaining,
            rule: state.sign_in_rules.trusted_place,
        };
        places
            .check_saving(device.client_address(), known_computer)
            .map_err(AuthError::from)?;
    }

    let revoked = state
        .trusted_places
        .revoke_network(user.tenant_id, network_id, now)
        .await?;
    if !revoked {
        return Err(AuthError::NotFound("trusted network not found".to_owned()).into());
    }

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            user.tenant_id,
            AuthAuditAction::TrustedNetworkRevoked,
            AuditOutcome::Success,
            now,
        )
        .with_actor(user.person_id)
        .with_session(user.sid.clone()),
        NETWORK_PATH,
        "2xx",
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/trusted-places/computers`: register a revocable trusted computer.
///
/// Sets the `__Host-oxi_computer` cookie on the response and returns the raw token once for
/// non-browser clients. Only the token hash is stored in PostgreSQL.
#[utoipa::path(
    post,
    path = "/v1/auth/trusted-places/computers",
    tag = "trusted_places",
    security(("bearer_auth" = [])),
    request_body = RegisterTrustedComputerRequest,
    responses(
        (status = 200, description = "Trusted computer registered", body = TrustedComputerIssuedResponse),
        (status = 400, description = "Empty computer label", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.trusted_places.manage permission", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn register_computer(
    State(state): State<Arc<AuthRouterState>>,
    caller: AuthPrincipal,
    Json(req): Json<RegisterTrustedComputerRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let user = caller.interactive()?;
    require_access(&state, &caller, auth::TRUSTED_PLACES_MANAGE, user.tenant_id).await?;

    let label = req.label.trim();
    if label.is_empty() {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "trusted computer label must not be empty",
        ));
    }

    let token = generate_trusted_computer_token();
    let token_hash = hash_trusted_computer_token(token.expose_secret());
    let record = state
        .trusted_places
        .register_computer(
            user.tenant_id,
            label.to_owned(),
            token_hash,
            Some(user.person_id),
            now,
        )
        .await?;

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            user.tenant_id,
            AuthAuditAction::TrustedComputerAdded,
            AuditOutcome::Success,
            now,
        )
        .with_actor(user.person_id)
        .with_session(user.sid.clone()),
        COMPUTERS_PATH,
        "2xx",
    )
    .await;

    let cookie = trusted_computer_cookie(&token)?;
    let body = TrustedComputerIssuedResponse {
        id: record.id,
        label: record.label,
        created_at: record.created_at,
        token: token.expose_secret().to_owned(),
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    resp.headers_mut().append(SET_COOKIE, cookie);
    Ok(resp)
}

/// `DELETE /v1/auth/trusted-places/computers/{computer_id}`: revoke a trusted computer.
///
/// Refuses with `409 locks_out_author` if the caller is restricted to trusted places and revoking
/// this computer would leave them outside.
#[utoipa::path(
    delete,
    path = "/v1/auth/trusted-places/computers/{computer_id}",
    tag = "trusted_places",
    security(("bearer_auth" = [])),
    params(("computer_id" = Uuid, Path, description = "Trusted computer identifier")),
    responses(
        (status = 204, description = "Trusted computer revoked"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.trusted_places.manage permission", body = ErrorResponse),
        (status = 404, description = "Trusted computer not found", body = ErrorResponse),
        (status = 409, description = "Would lock out the caller", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn revoke_computer(
    State(state): State<Arc<AuthRouterState>>,
    caller: AuthPrincipal,
    device: ClientDevice,
    Path(computer_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    let now = state.clock.now();
    let user = caller.interactive()?;
    require_access(&state, &caller, auth::TRUSTED_PLACES_MANAGE, user.tenant_id).await?;

    let ways = state
        .factors
        .ways_of(user.tenant_id, user.person_id)
        .await?
        .ok_or(AuthError::SessionRevoked)?;
    if ways.only_from_trusted {
        let mut networks = state.trusted_networks.clone();
        networks.extend(
            state
                .trusted_places
                .list_active_networks(user.tenant_id)
                .await?
                .into_iter()
                .map(|row| row.network),
        );
        let current_computer_id = match device.trusted_computer_hash() {
            Some(hash) => {
                state
                    .trusted_places
                    .find_trusted_computer_id(user.tenant_id, hash)
                    .await?
            }
            None => None,
        };
        let still_known = current_computer_id.is_some_and(|id| id != computer_id);
        let places = TrustedPlaces {
            networks,
            rule: state.sign_in_rules.trusted_place,
        };
        places
            .check_saving(device.client_address(), still_known)
            .map_err(AuthError::from)?;
    }

    let revoked = state
        .trusted_places
        .revoke_computer(user.tenant_id, computer_id, now)
        .await?;
    if !revoked {
        return Err(AuthError::NotFound("trusted computer not found".to_owned()).into());
    }

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            user.tenant_id,
            AuthAuditAction::TrustedComputerRevoked,
            AuditOutcome::Success,
            now,
        )
        .with_actor(user.person_id)
        .with_session(user.sid.clone()),
        COMPUTER_PATH,
        "2xx",
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/trusted-places/members/{person_id}`: set `only_from_trusted` on a member.
///
/// Refuses with `409 locks_out_author` if enabling it on oneself while outside a trusted place.
#[utoipa::path(
    post,
    path = "/v1/auth/trusted-places/members/{person_id}",
    tag = "trusted_places",
    security(("bearer_auth" = [])),
    params(("person_id" = Uuid, Path, description = "Member person identifier")),
    request_body = SetOnlyFromTrustedRequest,
    responses(
        (status = 204, description = "Member trusted-place restriction updated"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing auth.trusted_places.manage permission", body = ErrorResponse),
        (status = 404, description = "Member not found", body = ErrorResponse),
        (status = 409, description = "Would lock out the caller", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn set_member_restriction(
    State(state): State<Arc<AuthRouterState>>,
    caller: AuthPrincipal,
    device: ClientDevice,
    Path(person_id): Path<Uuid>,
    Json(req): Json<SetOnlyFromTrustedRequest>,
) -> Result<StatusCode, HttpAuthError> {
    let now = state.clock.now();
    let user = caller.interactive()?;
    require_access(&state, &caller, auth::TRUSTED_PLACES_MANAGE, user.tenant_id).await?;

    if req.only_from_trusted && person_id == user.person_id {
        let mut networks = state.trusted_networks.clone();
        networks.extend(
            state
                .trusted_places
                .list_active_networks(user.tenant_id)
                .await?
                .into_iter()
                .map(|row| row.network),
        );
        let known_computer = match device.trusted_computer_hash() {
            Some(hash) => state
                .trusted_places
                .find_trusted_computer_id(user.tenant_id, hash)
                .await?
                .is_some(),
            None => false,
        };
        let places = TrustedPlaces {
            networks,
            rule: state.sign_in_rules.trusted_place,
        };
        places
            .check_saving(device.client_address(), known_computer)
            .map_err(AuthError::from)?;
    }

    state
        .trusted_places
        .set_member_only_from_trusted(user.tenant_id, person_id, req.only_from_trusted, now)
        .await?;

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            user.tenant_id,
            AuthAuditAction::MemberTrustedPlaceUpdated,
            AuditOutcome::Success,
            now,
        )
        .with_actor(user.person_id)
        .with_session(user.sid.clone()),
        MEMBER_PATH,
        "2xx",
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}
