//! A new password for somebody who has forgotten the old one.
//!
//! The person asks for a code with the purpose `account_recovery`, exchanges it for a token, and
//! the token for a new password. After that they sign in as usual, with their second factor.
//!
//! Somebody who has lost the mail as well needs help, see [`start_replacement`]. They prove the new
//! address with a code of the same purpose and go on from there.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::AuditEntry;
use oxi_auth_core::contact::Contact;
use oxi_auth_core::device::DeviceLevel;
use oxi_auth_core::dto::{ErrorResponse, RecoveryPasswordRequest};
use oxi_auth_core::factors::EmailOtpPurpose;
use oxi_auth_core::guessing::{GuessMethod, reopen_unknown_devices};
use oxi_auth_core::mail::MailKind;
use oxi_auth_core::one_time::{self, CodeClaim};
use oxi_auth_core::password::MAX_PASSWORD_BYTES;
use oxi_auth_core::people::EntranceUse;
use oxi_auth_core::ports::{
    AsyncPasswordHasher, ChallengeAction, ContactStore, MembershipStore, RecoveryStore,
};
use oxi_auth_core::recovery::{ContactReplacement, Helper, RecoveryPass};
use oxi_auth_core::rights::MembershipStatus;
use oxi_auth_core::secret::SecretString;
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{ClientDevice, OptionalPeerAddr, resolve_client_ip};
use crate::rooms::shared::challenge::verify_challenge;
use crate::rooms::shared::codes::{CodeOrder, Letter};
use crate::rooms::shared::limits::{NetworkCheck, judged_by_failures};
use crate::rooms::shared::occasion::occasion_of;
use crate::rooms::shared::password::admit_new_password;
use crate::sites::{CurrentSite, Site};
use crate::state::AuthRouterState;

const PASSWORD_PATH: &str = "/v1/auth/recovery/password";

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new().route(PASSWORD_PATH, post(recovery_password))
}

/// Set the new password: `POST /v1/auth/recovery/password`. Ends every session and opens none.
///
/// A password that is refused does not use up the token, so the person can choose another one.
#[utoipa::path(
    post,
    path = "/v1/auth/recovery/password",
    tag = "recovery",
    params(
        ("X-Auth-Challenge" = Option<String>, Header, description = "Optional vendor-agnostic anti-bot challenge assertion evaluated by ChallengeGate"),
    ),
    request_body = RecoveryPasswordRequest,
    responses(
        (status = 204, description = "Password reset, all sessions revoked, and device remembered"),
        (status = 400, description = "Password rejected by policy or malformed request", body = ErrorResponse),
        (status = 401, description = "Invalid or expired recovery token", body = ErrorResponse),
        (status = 403, description = "Challenge verification required or employee confirmation pending", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn recovery_password(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<RecoveryPasswordRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    verify_challenge(
        &state,
        &headers,
        ChallengeAction::RecoveryStart,
        &client_ip,
        site.host(),
    )
    .await?;
    let check = NetworkCheck {
        area: "recovery",
        client_ip: &client_ip,
        tenant_id: None,
        route_template: PASSWORD_PATH,
        now,
    };
    let work = async {
        // Reject oversized passwords before reading one-time tokens or loading person context.
        if req.new_password.len() > MAX_PASSWORD_BYTES {
            return Err(AuthError::InvalidPasswordInput(format!(
                "password length exceeds {MAX_PASSWORD_BYTES} bytes"
            ))
            .into());
        }
        let pass = one_time::read::<_, RecoveryPass>(&*state.one_time, &req.recovery_token, now)
            .await?
            .ok_or(AuthError::InvalidRecoveryToken)?;
        let occasion = occasion_of(pass.tenant_id, site, &device, now)
            .map_err(|_| AuthError::InvalidRecoveryToken)?;
        // Fail fast before Argon2id if the contact that proved recovery is gone; `reset_password`
        // enforces the same check atomically under the person lock.
        let still_proved = state
            .contacts
            .contacts_of(pass.person_id)
            .await?
            .into_iter()
            .any(|stored| {
                stored.id == pass.contact_id()
                    && stored.verified_at.is_some()
                    && stored.used_for == EntranceUse::SignIn
            });
        if !still_proved {
            return Err(AuthError::InvalidRecoveryToken.into());
        }
        let password = SecretString::new(req.new_password);
        let admitted = admit_new_password(&state, pass.person_id, &password).await?;
        let hash = state.password_hasher.hash_new_password(admitted).await?;
        let person = state
            .recovery
            .reset_password(
                &req.recovery_token,
                SecretString::new(hash),
                req.remove_recent,
                &occasion,
            )
            .await?;
        // Reading the person's mail opens only the password path, never the second factor.
        reopen_unknown_devices(&*state.attempts, person, GuessMethod::Password).await?;
        let (name, value) = device.remember(&state, person, DeviceLevel::FirstStep, now)?;
        Ok((StatusCode::NO_CONTENT, [(name, value)]).into_response())
    };
    judged_by_failures(&state, check, work).await
}

/// Begin to put a new address in place of a lost one: a code goes to the new address. Nothing
/// changes until the person proves it at `POST /v1/auth/email-otp/verify` with the purpose
/// `account_recovery` and the returned `challenge_id`. Only the person sees the code.
///
/// `tenant_id` is the organization that helps, and `site` the one the person goes on at.
///
/// It checks no right: whoever calls it has done that, for an employee with
/// [`Rights::may_recover`](oxi_auth_core::rights::Rights::may_recover) and the permission
/// `auth.members.recover`. An employee is refused here, before a letter goes out, when the person
/// takes part in another organization, and once more when the address is replaced.
pub async fn start_replacement(
    state: &AuthRouterState,
    tenant_id: Uuid,
    site: &Site,
    replacement: ContactReplacement,
) -> Result<String, HttpAuthError> {
    start_replacement_with_audit(state, tenant_id, site, replacement, None).await
}

pub(super) async fn start_replacement_with_audit(
    state: &AuthRouterState,
    tenant_id: Uuid,
    site: &Site,
    replacement: ContactReplacement,
    audit: Option<AuditEntry>,
) -> Result<String, HttpAuthError> {
    let place_id = site.place_for(tenant_id)?;
    let Contact::Email(email) = replacement.contact()? else {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "an email address is required",
        ));
    };
    let person_id = replacement.person_id;
    if let Helper::Employee {
        tenant_id: home, ..
    } = replacement.helper
    {
        let memberships = state.memberships.memberships_of(person_id).await?;
        let mut elsewhere = memberships.iter().filter(|membership| {
            membership.tenant_id != home && membership.status != MembershipStatus::Ended
        });
        if elsewhere.next().is_some() {
            return Err(AuthError::TakesPartElsewhere.into());
        }
    }
    let member = state.memberships.find_member(tenant_id, person_id).await?;
    let member = member.ok_or_else(|| AuthError::NotFound("membership not found".to_owned()))?;
    CodeOrder {
        tenant_id,
        place_id,
        person_id: Some(person_id),
        email: &email,
        purpose: EmailOtpPurpose::AccountRecovery,
        claim: Some(CodeClaim::Replacement(replacement)),
        kind: MailKind::ADDRESS_CODE,
        language: member.locale.and_then(|locale| locale.parse().ok()),
        letter: Letter::BeforeTheAnswer,
        device: None,
        // All employees together: the call comes from the server of the project.
        client_ip: "employees",
        route_template: "/<library>",
        now: state.clock.now(),
    }
    .send_with_audit(state, audit)
    .await
}
