//! Sending plan-bound confirmation codes when the project's merge policy requires holder consent.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use chrono::Duration;
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::dto::{ErrorResponse, MergeConfirmationRequest, MergeConfirmationResponse};
use oxi_auth_core::factors::generate_email_otp;
use oxi_auth_core::mail::{Language, Mail, MailData, MailKind, MailPlace, MailRecipient};
use oxi_auth_core::merge::{ConfirmFrom, MergeError, Unsettled};
use oxi_auth_core::one_time::{
    CODE_ATTEMPTS, CodeChannel, CodeClaim, CodePurpose, OneTimeCode, hash_code_id,
};
use oxi_auth_core::people::EntranceUse;
use oxi_auth_core::ports::{
    ContactStore, MailSender, MembershipStore, MergeOrder, MergeStore, OneTimeStore, PlaceStore,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::secret::{domain_hash_hex, random_base64url};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use super::CONFIRMATION_PATH;
use super::access::{handle_merge_error, resolve_merge_asker};
use crate::error::HttpAuthError;
use crate::extractors::{InteractiveUserExtractor, OptionalPeerAddr, resolve_client_ip};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::rooms::shared::limits::enforce_rate_limit;
use crate::sites::CurrentSite;
use crate::state::AuthRouterState;

const CODE_TTL: Duration = Duration::minutes(10);

/// Send a confirmation code bound to the shown plan fingerprint: `POST /v1/auth/merges/confirmation`.
#[utoipa::path(
    post,
    path = "/v1/auth/merges/confirmation",
    tag = "merges",
    security(("bearer_auth" = [])),
    request_body = MergeConfirmationRequest,
    responses(
        (status = 200, description = "Merge confirmation code issued", body = MergeConfirmationResponse),
        (status = 401, description = "Invalid token or session", body = ErrorResponse),
        (status = 403, description = "Missing rights or confirmation not needed", body = ErrorResponse),
        (status = 409, description = "Plan outdated or merge refused", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Mail sender or backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn request_confirmation(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(caller): InteractiveUserExtractor,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    site: CurrentSite,
    Json(req): Json<MergeConfirmationRequest>,
) -> Result<Json<MergeConfirmationResponse>, HttpAuthError> {
    let Some(sender) = state.mail_sender.clone() else {
        return Err(HttpAuthError::from(AuthError::StoreUnavailable(
            "mail sender is not configured".to_owned(),
        )));
    };
    let now = state.clock.now();
    let site = site.known()?;
    let place = mail_place(&state, caller.tenant_id, site.place_for(caller.tenant_id)?).await?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    let ip_hash = domain_hash_hex("oxi-auth.rl-bucket.v1", client_ip.as_bytes());
    enforce_rate_limit(
        &state,
        &format!("merge_confirm_ip:{ip_hash}"),
        state.network_requests,
        Some(caller.tenant_id),
        CONFIRMATION_PATH,
        now,
    )
    .await?;

    let (by, role) = resolve_merge_asker(
        &state,
        &caller,
        req.kept,
        req.gone,
        req.second_access_token.as_ref(),
        now,
    )
    .await?;
    let order = MergeOrder {
        kept: req.kept,
        gone: req.gone,
        by,
    };
    let judged = match state.merges.plan_merge(order, &state.merge_policy).await {
        Ok(judged) => judged,
        Err(err) => {
            return Err(handle_merge_error(
                &state,
                &caller,
                role,
                AuthAuditAction::MemberRecordsJoined,
                err,
                now,
            )
            .await);
        }
    };
    if judged.draft().fingerprint() != &req.fingerprint {
        return Err(handle_merge_error(
            &state,
            &caller,
            role,
            AuthAuditAction::MemberRecordsJoined,
            MergeError::Outdated.into(),
            now,
        )
        .await);
    }
    let from = match judged.verdict() {
        Err(Unsettled::NeedsConfirmation(from)) => from,
        Ok(()) => {
            return Err(HttpAuthError::bad_request(
                "invalid_request",
                "confirmation is not required for this merge",
            ));
        }
        Err(other) => {
            return Err(handle_merge_error(
                &state,
                &caller,
                role,
                AuthAuditAction::MemberRecordsJoined,
                MergeError::from(other).into(),
                now,
            )
            .await);
        }
    };
    let record_needed = match from {
        ConfirmFrom::Kept => req.record == req.kept,
        ConfirmFrom::Gone => req.record == req.gone,
        ConfirmFrom::Both => req.record == req.kept || req.record == req.gone,
    };
    if !record_needed {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            "confirmation is not requested from this record",
        ));
    }

    let email = primary_verified_email(&state, req.record).await?;
    let email_hash = domain_hash_hex("oxi-auth.email-hash.v1", email.key().as_bytes());
    for (bucket, policy) in [
        (
            format!("merge_code_network:{email_hash}:{ip_hash}"),
            RateLimitPolicy::email_code_network(),
        ),
        (
            format!("merge_code_day:{email_hash}"),
            RateLimitPolicy::email_code_day(),
        ),
    ] {
        enforce_rate_limit(
            &state,
            &bucket,
            policy,
            Some(caller.tenant_id),
            CONFIRMATION_PATH,
            now,
        )
        .await?;
    }

    let (code, code_hash) = generate_email_otp(
        caller.tenant_id,
        &email_hash,
        CodePurpose::MergeConfirmation,
        state.pseudonym_salt.expose_secret().as_bytes(),
    );
    let challenge_id = format!("mconf_{}", random_base64url(24));
    state
        .one_time
        .put_code(
            OneTimeCode {
                id_hash: hash_code_id(&challenge_id),
                tenant_id: caller.tenant_id,
                person_id: Some(req.record),
                channel: CodeChannel::Email,
                purpose: CodePurpose::MergeConfirmation,
                claim: Some(CodeClaim::MergeConfirmation {
                    record: req.record,
                    plan: req.fingerprint,
                }),
                target_hash: email_hash,
                code_hash,
                attempts_left: CODE_ATTEMPTS,
                expires_at: now + CODE_TTL,
            },
            now,
        )
        .await?;

    let member = state
        .memberships
        .find_member(caller.tenant_id, req.record)
        .await?;
    let language = req.language.or_else(|| {
        member
            .and_then(|member| member.locale)
            .and_then(|locale| locale.parse::<Language>().ok())
    });
    let mail = Mail {
        id: Uuid::now_v7(),
        place,
        language,
        kind: MailKind::MERGE_CODE,
        recipient: MailRecipient::from_verified(email.key()),
        data: MailData::new()
            .text("code", code)
            .number("minutes", CODE_TTL.num_minutes()),
    };
    sender.send(&mail).await.map_err(AuthError::from)?;
    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            caller.tenant_id,
            AuthAuditAction::EmailOtpIssued,
            AuditOutcome::Success,
            now,
        )
        .with_actor(caller.person_id)
        .with_session(caller.sid.clone())
        .with_metadata("purpose", "merge_confirmation"),
        CONFIRMATION_PATH,
        "2xx",
    )
    .await;

    Ok(Json(MergeConfirmationResponse {
        challenge_id,
        expires_in_secs: CODE_TTL.num_seconds(),
    }))
}

async fn primary_verified_email(
    state: &AuthRouterState,
    person_id: Uuid,
) -> Result<Email, HttpAuthError> {
    let contacts = state.contacts.contacts_of(person_id).await?;
    contacts
        .into_iter()
        .find_map(|stored| {
            if stored.is_primary
                && stored.verified_at.is_some()
                && stored.used_for == EntranceUse::SignIn
            {
                match stored.contact {
                    Contact::Email(email) => Some(email),
                    _ => None,
                }
            } else {
                None
            }
        })
        .ok_or_else(|| {
            HttpAuthError::conflict(
                "no_confirmation_address",
                "the named record has no primary verified email address",
            )
        })
}

async fn mail_place(
    state: &AuthRouterState,
    tenant_id: Uuid,
    place_id: Uuid,
) -> AuthResult<MailPlace> {
    let root = MailPlace::root(tenant_id);
    if place_id == tenant_id {
        return Ok(root);
    }
    let path = state.places.path_of(tenant_id, place_id).await?;
    let below = path.unwrap_or_default().into_iter().skip(1);
    Ok(below.fold(root, MailPlace::child))
}
