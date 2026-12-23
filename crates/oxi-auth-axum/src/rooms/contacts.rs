//! Addresses of the signed-in person. A new one is proved by a code, see the room of codes.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::contact::Email;
use oxi_auth_core::dto::{
    AddContactRequest, ContactResponse, ErrorResponse, RemovalScheduledResponse,
};
use oxi_auth_core::people::{EntranceUse, StoredContact};
use oxi_auth_core::ports::ContactStore;
use oxi_auth_core::recovery::{RemovalOutcome, RemovalProof};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{
    ClientDevice, InteractiveUserExtractor, RequireFreshAuth, require_fresh_step_up,
};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::rooms::shared::limits::enforce_rate_limit;
use crate::rooms::shared::occasion::occasion_of;
use crate::sites::CurrentSite;
use crate::state::AuthRouterState;

const CONTACTS_PATH: &str = "/v1/auth/contacts";
const EMAIL_PATH: &str = "/v1/auth/contacts/email";
const CONTACT_PATH: &str = "/v1/auth/contacts/{contact_id}";
const PRIMARY_PATH: &str = "/v1/auth/contacts/{contact_id}/primary";
const CANCEL_REMOVAL_PATH: &str = "/v1/auth/contacts/{contact_id}/cancel-removal";

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(CONTACTS_PATH, get(list))
        .route(EMAIL_PATH, post(add))
        .route(CONTACT_PATH, delete(remove))
        .route(PRIMARY_PATH, post(make_primary))
        .route(CANCEL_REMOVAL_PATH, post(cancel_removal))
}

fn may_change_own(state: &AuthRouterState) -> AuthResult<()> {
    if state.people_rules.addresses_by_employee_only {
        return Err(AuthError::AddressesByEmployeeOnly);
    }
    Ok(())
}

/// `GET /v1/auth/contacts`. Without a recent sign-in the middle of every address is hidden: a
/// stranger at an open screen must not learn where to attack next.
#[utoipa::path(
    get,
    path = "/v1/auth/contacts",
    tag = "contacts",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Contacts of the signed-in person", body = Vec<ContactResponse>),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn list(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
) -> Result<Json<Vec<ContactResponse>>, HttpAuthError> {
    let in_full = match require_fresh_step_up(&state, &user, state.clock.now()).await {
        Ok(()) => true,
        Err(err) if err.code == AuthError::StepUpRequired.code() => false,
        Err(err) => return Err(err),
    };
    let contacts = state.contacts.contacts_of(user.person_id).await?;
    let shown = contacts
        .into_iter()
        // The address of a merged record is taken but opens nothing.
        .filter(|stored| stored.used_for == EntranceUse::SignIn)
        .map(|stored| shown(&stored, in_full))
        .collect();
    Ok(Json(shown))
}

/// `POST /v1/auth/contacts/email`. Nothing works with the address until it is proved, and the answer does
/// not tell whether it has an owner.
#[utoipa::path(
    post,
    path = "/v1/auth/contacts/email",
    tag = "contacts",
    security(("bearer_auth" = [])),
    request_body = AddContactRequest,
    responses(
        (status = 200, description = "Unverified email contact added", body = ContactResponse),
        (status = 400, description = "Invalid email address", body = ErrorResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Fresh step-up required or addresses managed by employees only", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn add(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(user): RequireFreshAuth,
    Json(req): Json<AddContactRequest>,
) -> Result<Json<ContactResponse>, HttpAuthError> {
    may_change_own(&state)?;
    let now = state.clock.now();
    enforce_rate_limit(
        &state,
        &format!("contacts:{}", user.person_id),
        state.mfa_rate_limit,
        Some(user.tenant_id),
        EMAIL_PATH,
        now,
    )
    .await?;
    let email = Email::parse(&req.email).map_err(AuthError::from)?;
    let added = state
        .contacts
        .add_contact(user.person_id, &email.into(), now)
        .await?;
    Ok(Json(shown(&added, true)))
}

/// `POST /v1/auth/contacts/{contact_id}/primary`: letters go there from now on.
#[utoipa::path(
    post,
    path = "/v1/auth/contacts/{contact_id}/primary",
    tag = "contacts",
    security(("bearer_auth" = [])),
    params(
        ("contact_id" = Uuid, Path, description = "Identifier of the verified contact to make primary")
    ),
    responses(
        (status = 204, description = "Contact marked as primary"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Fresh step-up required or addresses managed by employees only", body = ErrorResponse),
        (status = 404, description = "Contact not found", body = ErrorResponse),
        (status = 409, description = "Contact is not verified or cannot be made primary", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn make_primary(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(user): RequireFreshAuth,
    Path(contact_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    may_change_own(&state)?;
    enforce_rate_limit(
        &state,
        &format!("contacts:{}", user.person_id),
        state.mfa_rate_limit,
        Some(user.tenant_id),
        PRIMARY_PATH,
        state.clock.now(),
    )
    .await?;
    state
        .contacts
        .make_primary(user.person_id, contact_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/auth/contacts/{contact_id}`. The last way to sign in stays. Removing a proved
/// address happens immediately when it is fresh (within 7 days) or confirmed by a second factor
/// older than 7 days (`204 No Content`); otherwise removal is scheduled for 7 days ahead
/// (`202 Accepted` with `leaves_at`) and all proved addresses receive a warning letter.
#[utoipa::path(
    delete,
    path = "/v1/auth/contacts/{contact_id}",
    tag = "contacts",
    security(("bearer_auth" = [])),
    params(
        ("contact_id" = Uuid, Path, description = "Identifier of the contact to remove")
    ),
    responses(
        (status = 202, description = "Removal of an older contact scheduled for 7 days ahead", body = RemovalScheduledResponse),
        (status = 204, description = "Contact removed immediately"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Fresh step-up required or addresses managed by employees only", body = ErrorResponse),
        (status = 404, description = "Contact not found", body = ErrorResponse),
        (status = 409, description = "Cannot remove the last sign-in method", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn remove(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(user): RequireFreshAuth,
    device: ClientDevice,
    site: CurrentSite,
    Path(contact_id): Path<Uuid>,
) -> Result<Response, HttpAuthError> {
    may_change_own(&state)?;
    let now = state.clock.now();
    enforce_rate_limit(
        &state,
        &format!("contacts:{}", user.person_id),
        state.mfa_rate_limit,
        Some(user.tenant_id),
        CONTACT_PATH,
        now,
    )
    .await?;
    let occasion = occasion_of(user.tenant_id, site.known()?, &device, now)?;
    let proof = RemovalProof::from_amr(&user.amr);
    let outcome = state
        .contacts
        .remove_contact(user.person_id, contact_id, proof, &occasion)
        .await?;
    match outcome {
        RemovalOutcome::Removed => {
            let removed = AuthAuditEvent::new(
                user.tenant_id,
                AuthAuditAction::ContactRemoved,
                AuditOutcome::Success,
                now,
            )
            .with_actor(user.person_id)
            .with_session(user.sid);
            record_audit_and_telemetry(&state, removed, CONTACT_PATH, "2xx").await;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        RemovalOutcome::Scheduled { leaves_at } => {
            let scheduled = AuthAuditEvent::new(
                user.tenant_id,
                AuthAuditAction::ContactRemovalScheduled,
                AuditOutcome::Success,
                now,
            )
            .with_actor(user.person_id)
            .with_session(user.sid);
            record_audit_and_telemetry(&state, scheduled, CONTACT_PATH, "2xx").await;
            Ok((
                StatusCode::ACCEPTED,
                Json(RemovalScheduledResponse { leaves_at }),
            )
                .into_response())
        }
    }
}

/// `POST /v1/auth/contacts/{contact_id}/cancel-removal`: keep an address that was scheduled to
/// leave during the 7-day grace period.
#[utoipa::path(
    post,
    path = "/v1/auth/contacts/{contact_id}/cancel-removal",
    tag = "contacts",
    security(("bearer_auth" = [])),
    params(
        ("contact_id" = Uuid, Path, description = "Identifier of the contact whose scheduled removal to cancel")
    ),
    responses(
        (status = 204, description = "Scheduled removal cancelled"),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Fresh step-up required or addresses managed by employees only", body = ErrorResponse),
        (status = 404, description = "Contact removal not scheduled", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn cancel_removal(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshAuth(user): RequireFreshAuth,
    Path(contact_id): Path<Uuid>,
) -> Result<StatusCode, HttpAuthError> {
    may_change_own(&state)?;
    let now = state.clock.now();
    enforce_rate_limit(
        &state,
        &format!("contacts:{}", user.person_id),
        state.mfa_rate_limit,
        Some(user.tenant_id),
        CANCEL_REMOVAL_PATH,
        now,
    )
    .await?;
    state
        .contacts
        .cancel_contact_removal(user.person_id, contact_id)
        .await?;
    let cancelled = AuthAuditEvent::new(
        user.tenant_id,
        AuthAuditAction::ContactRemovalCancelled,
        AuditOutcome::Success,
        now,
    )
    .with_actor(user.person_id)
    .with_session(user.sid);
    record_audit_and_telemetry(&state, cancelled, CANCEL_REMOVAL_PATH, "2xx").await;
    Ok(StatusCode::NO_CONTENT)
}

fn shown(stored: &StoredContact, in_full: bool) -> ContactResponse {
    ContactResponse {
        id: stored.id,
        kind: stored.contact.kind(),
        value: if in_full {
            stored.contact.entered().to_owned()
        } else {
            stored.contact.masked()
        },
        in_full,
        proved: stored.verified_at.is_some(),
        primary: stored.is_primary,
        leaves_at: stored.leaves_at,
    }
}
