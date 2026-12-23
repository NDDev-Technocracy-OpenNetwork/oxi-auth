//! Sign-in methods of the signed-in person: external accounts, passkeys, and TOTP.
//!
//! Showing the list needs an open interactive session; removing any method requires a fresh
//! confirmation (`RequireFreshAuth`), keeps the last way to sign in, records an audit event, and
//! writes a security letter in the same transaction.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use oxi_auth_core::dto::{
    AccountSignInMethodsResponse, ErrorResponse, ExternalAccountMethod, PasskeyMethod,
    RemovalScheduledResponse, TotpMethod,
};
use oxi_auth_core::external::PersonHere;
use oxi_auth_core::ports::{CredentialStore, FactorStore};
use oxi_auth_core::recovery::{RemovalOutcome, RemovalProof};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{ClientDevice, InteractiveUserExtractor, RequireFreshAuth};
use crate::rooms::shared::limits::enforce_rate_limit;
use crate::rooms::shared::occasion::occasion_of;
use crate::sites::CurrentSite;
use crate::state::AuthRouterState;

const METHODS_PATH: &str = "/v1/auth/sign-in-methods";
const EXTERNAL_PATH: &str = "/v1/auth/sign-in-methods/external/{account_id}";
const EXTERNAL_CANCEL_REMOVAL_PATH: &str =
    "/v1/auth/sign-in-methods/external/{account_id}/cancel-removal";
const PASSKEY_PATH: &str = "/v1/auth/sign-in-methods/passkeys/{passkey_id}";
const TOTP_PATH: &str = "/v1/auth/sign-in-methods/totp";

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(METHODS_PATH, get(list))
        .route(EXTERNAL_PATH, delete(remove_external))
        .route(EXTERNAL_CANCEL_REMOVAL_PATH, post(cancel_external_removal))
        .route(PASSKEY_PATH, delete(remove_passkey))
        .route(TOTP_PATH, delete(remove_totp))
}

/// `GET /v1/auth/sign-in-methods`: external accounts, active passkeys, and active TOTP of the
/// signed-in person, each with when it was added.
#[utoipa::path(
    get,
    path = "/v1/auth/sign-in-methods",
    tag = "sign_in_methods",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Linked external accounts, active passkeys, and active TOTP of the caller", body = AccountSignInMethodsResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Interactive user session required", body = ErrorResponse),
        (status = 423, description = "Session screen is locked", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn list(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
) -> Result<Json<AccountSignInMethodsResponse>, HttpAuthError> {
    let external = state.credentials.list_external(user.person_id).await?;
    let passkeys = state.factors.list_passkeys(user.person_id).await?;
    let totp = state.factors.get_active_totp(user.person_id).await?;

    let external_accounts = external
        .into_iter()
        .map(|account| ExternalAccountMethod {
            id: account.id,
            provider: account.provider_kind,
            issuer: account.issuer,
            linked_at: account.linked_at,
            leaves_at: account.leaves_at,
        })
        .collect();
    let passkeys = passkeys
        .into_iter()
        .map(|key| PasskeyMethod {
            id: key.id,
            label: key.label,
            backup_eligible: key.backup_eligible,
            backup_state: key.backup_state,
            created_at: key.created_at,
            last_used_at: key.last_used_at,
        })
        .collect();
    let totp = totp.map(|active| TotpMethod {
        activated_at: active.activated_at,
        recovery_codes_remaining: active.recovery_code_hashes.len(),
    });

    Ok(Json(AccountSignInMethodsResponse {
        external_accounts,
        passkeys,
        totp,
    }))
}

/// `DELETE /v1/auth/sign-in-methods/external/{account_id}`: unlink an external account under the
/// 7-day "older wins over newer" rule. The last way to sign in stays
/// (`409 last_auth_method_guard`). Returns `204 No Content` on immediate unlink and
/// `202 Accepted` with `{ leaves_at }` when deferred.
#[utoipa::path(
    delete,
    path = "/v1/auth/sign-in-methods/external/{account_id}",
    tag = "sign_in_methods",
    security(("bearer_auth" = [])),
    params(("account_id" = Uuid, Path, description = "Linked external account identifier")),
    responses(
        (status = 204, description = "External account unlinked immediately"),
        (status = 202, description = "External account scheduled to leave after the 7-day grace window", body = RemovalScheduledResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Fresh step-up authentication required", body = ErrorResponse),
        (status = 404, description = "External account not found", body = ErrorResponse),
        (status = 409, description = "Cannot remove the last way to sign in", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 423, description = "Session screen is locked", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn remove_external(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(user): RequireFreshAuth,
    device: ClientDevice,
    site: CurrentSite,
    Path(account_id): Path<Uuid>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    enforce_rate_limit(
        &state,
        &format!("sign_in_methods:{}", user.person_id),
        state.mfa_rate_limit,
        Some(user.tenant_id),
        EXTERNAL_PATH,
        now,
    )
    .await?;
    let occasion = occasion_of(user.tenant_id, site.known()?, &device, now)?;
    let proof = RemovalProof::from_amr(&user.amr);
    let who = PersonHere {
        person_id: user.person_id,
        tenant_id: user.tenant_id,
        session: user.sid.parse().ok(),
    };
    let outcome = state
        .credentials
        .unlink_external_by_id(who, account_id, proof, &occasion)
        .await?;
    match outcome {
        RemovalOutcome::Removed => Ok(StatusCode::NO_CONTENT.into_response()),
        RemovalOutcome::Scheduled { leaves_at } => Ok((
            StatusCode::ACCEPTED,
            Json(RemovalScheduledResponse { leaves_at }),
        )
            .into_response()),
    }
}

/// `POST /v1/auth/sign-in-methods/external/{account_id}/cancel-removal`: keep an external account
/// that was scheduled to leave during the 7-day grace period.
#[utoipa::path(
    post,
    path = "/v1/auth/sign-in-methods/external/{account_id}/cancel-removal",
    tag = "sign_in_methods",
    security(("bearer_auth" = [])),
    params(("account_id" = Uuid, Path, description = "Linked external account identifier")),
    responses(
        (status = 204, description = "Scheduled external account unlink cancelled"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Fresh step-up authentication required", body = ErrorResponse),
        (status = 404, description = "No scheduled unlink for this external account", body = ErrorResponse),
        (status = 423, description = "Session screen is locked", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn cancel_external_removal(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(user): RequireFreshAuth,
    Path(account_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    let now = state.clock.now();
    enforce_rate_limit(
        &state,
        &format!("sign_in_methods:{}", user.person_id),
        state.mfa_rate_limit,
        Some(user.tenant_id),
        EXTERNAL_CANCEL_REMOVAL_PATH,
        now,
    )
    .await?;
    let who = PersonHere {
        person_id: user.person_id,
        tenant_id: user.tenant_id,
        session: user.sid.parse().ok(),
    };
    state
        .credentials
        .cancel_external_unlink_by_id(who, account_id, now)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/auth/sign-in-methods/passkeys/{passkey_id}`: revoke one active passkey.
#[utoipa::path(
    delete,
    path = "/v1/auth/sign-in-methods/passkeys/{passkey_id}",
    tag = "sign_in_methods",
    security(("bearer_auth" = [])),
    params(("passkey_id" = Uuid, Path, description = "Active passkey identifier")),
    responses(
        (status = 204, description = "Passkey revoked"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Fresh step-up authentication required", body = ErrorResponse),
        (status = 404, description = "Active passkey not found", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 423, description = "Session screen is locked", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn remove_passkey(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(user): RequireFreshAuth,
    device: ClientDevice,
    site: CurrentSite,
    Path(passkey_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    let now = state.clock.now();
    enforce_rate_limit(
        &state,
        &format!("sign_in_methods:{}", user.person_id),
        state.mfa_rate_limit,
        Some(user.tenant_id),
        PASSKEY_PATH,
        now,
    )
    .await?;
    let occasion = occasion_of(user.tenant_id, site.known()?, &device, now)?;
    let who = PersonHere {
        person_id: user.person_id,
        tenant_id: user.tenant_id,
        session: user.sid.parse().ok(),
    };
    state
        .factors
        .remove_passkey(who, passkey_id, &occasion)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/auth/sign-in-methods/totp`: remove the active TOTP credential (and any staged
/// replacement).
#[utoipa::path(
    delete,
    path = "/v1/auth/sign-in-methods/totp",
    tag = "sign_in_methods",
    security(("bearer_auth" = [])),
    responses(
        (status = 204, description = "Active TOTP credential removed"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Fresh step-up authentication required", body = ErrorResponse),
        (status = 404, description = "No active TOTP credential is set", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 423, description = "Session screen is locked", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn remove_totp(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(user): RequireFreshAuth,
    device: ClientDevice,
    site: CurrentSite,
) -> Result<StatusCode, HttpAuthError> {
    let now = state.clock.now();
    enforce_rate_limit(
        &state,
        &format!("sign_in_methods:{}", user.person_id),
        state.mfa_rate_limit,
        Some(user.tenant_id),
        TOTP_PATH,
        now,
    )
    .await?;
    let occasion = occasion_of(user.tenant_id, site.known()?, &device, now)?;
    let who = PersonHere {
        person_id: user.person_id,
        tenant_id: user.tenant_id,
        session: user.sid.parse().ok(),
    };
    state.factors.remove_totp(who, &occasion).await?;
    Ok(StatusCode::NO_CONTENT)
}
