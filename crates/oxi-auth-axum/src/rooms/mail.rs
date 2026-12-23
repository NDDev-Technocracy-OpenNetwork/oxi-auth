//! One-time codes by email.
//!
//! A code to sign in, to recover an account or to confirm a device goes only to an address a member
//! has proved. An unknown address gets the same answer and no letter, and the letter to a known one
//! is sent after the answer: neither the text nor the time tells who exists.
//!
//! A code that proves an address goes wherever it was asked for, because nothing else can prove it.
//! Whoever reads the letter either confirms a contact of their own or gets a proof their new account
//! is created with.

use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use oxi_auth_core::address_code::{
    EMAIL_CODE_FAILURE_AREA, UNKNOWN_ADDRESS_FAILURE_AREA, email_target_hash,
    network_request_bucket,
};
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::contact::{Contact, ContactKind, Email};
use oxi_auth_core::device::DeviceLevel;
use oxi_auth_core::dto::{
    EmailOtpStartRequest, EmailOtpStartResponse, EmailOtpVerifyRequest, EmailOtpVerifyResponse,
    ErrorResponse,
};
use oxi_auth_core::factors::EmailOtpPurpose;
use oxi_auth_core::guessing::{GuessMethod, reopen_unknown_devices};
use oxi_auth_core::mail::Language;
use oxi_auth_core::one_time::{
    self, AddressProof, ClaimedAddress, CodeCandidate, CodeChannel, CodeClaim, CodePurpose,
    OneTimeCode, check_code_with,
};
use oxi_auth_core::people::{EntranceUse, Member};
use oxi_auth_core::ports::{
    ChallengeAction, ContactStore, CredentialStore, MembershipStore, RecoveryStore,
};
use oxi_auth_core::principal::InteractiveUser;
use oxi_auth_core::recovery::{RecoveryOrigin, RecoveryPass};
use oxi_auth_core::sign_in::Proof;
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{ClientDevice, OptionalFreshAuth, OptionalPeerAddr, resolve_client_ip};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::rooms::shared::challenge::verify_challenge;
use crate::rooms::shared::codes::{CODE_TTL, CodeOrder, Letter};
use crate::rooms::shared::issue::whereabouts_of;
use crate::rooms::shared::limits::{
    NetworkCheck, enforce_rate_limit, judged_by_failures, require_known_tenant,
};
use crate::rooms::shared::occasion::occasion_of;
use crate::sites::{CurrentSite, Site};
use crate::state::AuthRouterState;

const START_PATH: &str = "/v1/auth/email-otp/start";
const VERIFY_PATH: &str = "/v1/auth/email-otp/verify";

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(START_PATH, post(email_otp_start))
        .route(VERIFY_PATH, post(email_otp_verify))
}

/// Who a code is for.
struct Target {
    email: Email,
    person: Option<Uuid>,
    claim: Option<CodeClaim>,
    /// Of the person, for a letter nobody has chosen a language for.
    locale: Option<String>,
    letter: Letter,
}

/// Send a code: `POST /v1/auth/email-otp/start`. A code by email is never a second factor.
#[utoipa::path(
    post,
    path = "/v1/auth/email-otp/start",
    tag = "mail",
    security((), ("bearer_auth" = [])),
    params(
        ("X-Auth-Challenge" = Option<String>, Header, description = "Optional vendor-agnostic anti-bot challenge assertion evaluated by ChallengeGate on anonymous requests"),
    ),
    request_body = EmailOtpStartRequest,
    responses(
        (status = 200, description = "One-time email code challenge created", body = EmailOtpStartResponse),
        (status = 400, description = "Invalid address or request parameters", body = ErrorResponse),
        (status = 401, description = "Unknown organization or missing credentials for contact_id", body = ErrorResponse),
        (status = 403, description = "Challenge required, tenant mismatch, or cross-site check refused", body = ErrorResponse),
        (status = 404, description = "Contact not found, or address unknown when open address lookup is enabled", body = ErrorResponse),
        (status = 409, description = "Address already belongs to an active member (address_validation when open address lookup is enabled)", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Mail sender not configured or backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn email_otp_start(
    State(state): State<Arc<AuthRouterState>>,
    OptionalFreshAuth(fresh_auth): OptionalFreshAuth,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<EmailOtpStartRequest>,
) -> Result<Json<EmailOtpStartResponse>, HttpAuthError> {
    state.sign_in_rules.require_address(ContactKind::Email)?;
    if req.purpose == EmailOtpPurpose::SecondStep {
        return Err(checked_elsewhere());
    }
    if req.purpose == EmailOtpPurpose::SignIn {
        state.sign_in_rules.require_start(&Proof::EmailCode)?;
    }
    let now = state.clock.now();
    let site = site.known()?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    let authenticated_contact_proof = req.contact_id.is_some()
        && req.purpose == EmailOtpPurpose::AddressValidation
        && matches!(&fresh_auth, Some(Ok(user)) if user.tenant_id == req.tenant_id);
    if !authenticated_contact_proof {
        let action = match req.purpose {
            EmailOtpPurpose::AccountRecovery => ChallengeAction::RecoveryStart,
            EmailOtpPurpose::AddressValidation => ChallengeAction::Register,
            _ => ChallengeAction::EmailOtpStart,
        };
        verify_challenge(&state, &headers, action, &client_ip, site.host()).await?;
    }
    require_known_tenant(&state, req.tenant_id, &client_ip).await?;
    let place_id = site.place_for(req.tenant_id)?;
    let req_bucket = network_request_bucket(&client_ip);
    enforce_rate_limit(
        &state,
        &req_bucket,
        state.network_requests,
        Some(req.tenant_id),
        START_PATH,
        now,
    )
    .await?;

    let target = if state.people_rules.tells_unknown_address {
        let check = NetworkCheck {
            area: UNKNOWN_ADDRESS_FAILURE_AREA,
            client_ip: &client_ip,
            tenant_id: Some(req.tenant_id),
            route_template: START_PATH,
            now,
        };
        let known = async {
            let target = find_target(&state, &req, fresh_auth, &device, now).await?;
            match target.letter {
                Letter::None => Err(AuthError::AddressUnknown.into()),
                _ => Ok(target),
            }
        };
        judged_by_failures(&state, check, known).await?
    } else {
        find_target(&state, &req, fresh_auth, &device, now).await?
    };
    let challenge_id = CodeOrder {
        tenant_id: req.tenant_id,
        place_id,
        person_id: target.person,
        email: &target.email,
        purpose: req.purpose,
        device: matches!(
            target.claim,
            None | Some(CodeClaim::Contact(_) | CodeClaim::RecoveryContact(_))
        )
        .then_some(&device),
        claim: target.claim,
        kind: req.purpose.into(),
        language: req.language.or_else(|| {
            target
                .locale
                .and_then(|locale| locale.parse::<Language>().ok())
        }),
        letter: target.letter,
        client_ip: &client_ip,
        route_template: START_PATH,
        now,
    }
    .send(&state)
    .await?;

    let expires_in_secs = u64::try_from(CODE_TTL.num_seconds()).unwrap_or(0);
    Ok(Json(EmailOtpStartResponse {
        challenge_id,
        mfa_credit: false,
        expires_in_secs,
    }))
}

/// The room that begins a sign-in or a second step checks its codes itself.
fn checked_elsewhere() -> HttpAuthError {
    HttpAuthError::bad_request(
        "purpose_not_allowed",
        "a code with this purpose belongs to a sign-in that has begun",
    )
}

/// Parameters for sending a one-time address-validation code bound to an existing contact row
/// (`CodeClaim::Contact`), used when signing in with an unproved imported address (`awaits_proof`).
pub(super) struct ContactProofRequest<'a> {
    pub tenant_id: Uuid,
    pub site: &'a Site,
    pub person_id: Uuid,
    pub contact_id: Uuid,
    pub email: Email,
    pub locale: Option<String>,
    pub client_ip: &'a str,
    pub device: &'a ClientDevice,
    pub route_template: &'static str,
    pub now: DateTime<Utc>,
}

/// Issue and deliver an `address_validation` code for `req.contact_id` before answering, returning
/// `(challenge_id, expires_in_secs)`.
pub(super) async fn send_contact_proof_code(
    state: &AuthRouterState,
    req: ContactProofRequest<'_>,
) -> Result<(String, u64), HttpAuthError> {
    let place_id = req.site.place_for(req.tenant_id)?;
    let purpose = EmailOtpPurpose::AddressValidation;
    let challenge_id = CodeOrder {
        tenant_id: req.tenant_id,
        place_id,
        person_id: Some(req.person_id),
        email: &req.email,
        purpose,
        claim: Some(CodeClaim::Contact(req.contact_id)),
        kind: purpose.into(),
        language: req
            .locale
            .and_then(|locale| locale.parse::<Language>().ok()),
        letter: Letter::BeforeTheAnswer,
        device: Some(req.device),
        client_ip: req.client_ip,
        route_template: req.route_template,
        now: req.now,
    }
    .send(state)
    .await?;
    let expires_in_secs = u64::try_from(CODE_TTL.num_seconds()).unwrap_or(600);
    Ok((challenge_id, expires_in_secs))
}

async fn find_target(
    state: &AuthRouterState,
    req: &EmailOtpStartRequest,
    fresh_auth: Option<Result<InteractiveUser, HttpAuthError>>,
    device: &ClientDevice,
    now: DateTime<Utc>,
) -> Result<Target, HttpAuthError> {
    match (&req.email, req.contact_id) {
        (Some(email), None) => {
            let email = Email::parse(email).map_err(AuthError::from)?;
            if req.purpose == EmailOtpPurpose::AddressValidation {
                let contact = Contact::from(email.clone());
                if state.people_rules.tells_unknown_address {
                    let existing_active = state
                        .memberships
                        .find_member_by_contact(req.tenant_id, &contact)
                        .await?
                        .is_some_and(|member| member.is_active());
                    if existing_active {
                        return Err(HttpAuthError::conflict(
                            "existing_account",
                            "this address already belongs to an existing account; sign in instead",
                        ));
                    }
                }
                let claim = ClaimedAddress::from(&contact);
                return Ok(Target {
                    email,
                    person: None,
                    claim: Some(CodeClaim::Address(claim)),
                    locale: None,
                    letter: Letter::BeforeTheAnswer,
                });
            }
            let member = state
                .memberships
                .find_member_by_contact(req.tenant_id, &email.clone().into())
                .await?
                .filter(Member::is_active);
            if req.purpose == EmailOtpPurpose::SignIn
                && let Some(member) = &member
                && member.only_from_trusted
            {
                let from = whereabouts_of(state, req.tenant_id, device, now).await?;
                if !from.lets_in(member.only_from_trusted) {
                    if state.people_rules.tells_unknown_address {
                        return Err(AuthError::NotFromTrustedPlace.into());
                    }
                    return Ok(Target {
                        email,
                        person: None,
                        claim: None,
                        letter: Letter::None,
                        locale: None,
                    });
                }
            }
            let claim = if req.purpose == EmailOtpPurpose::AccountRecovery {
                if let Some(member) = &member {
                    state
                        .contacts
                        .find_by_contact(&email.clone().into())
                        .await?
                        .filter(|stored| {
                            stored.person_id == member.person_id
                                && stored.verified_at.is_some()
                                && stored.used_for == EntranceUse::SignIn
                        })
                        .map(|stored| CodeClaim::RecoveryContact(stored.id))
                } else {
                    None
                }
            } else {
                None
            };
            Ok(Target {
                email,
                person: member.as_ref().map(|member| member.person_id),
                claim,
                letter: if member.is_some() {
                    Letter::AfterTheAnswer
                } else {
                    Letter::None
                },
                locale: member.and_then(|member| member.locale),
            })
        }
        (None, Some(contact_id)) if req.purpose == EmailOtpPurpose::AddressValidation => {
            let user = fresh_auth.unwrap_or_else(|| {
                Err(HttpAuthError::unauthorized(
                    "missing_credentials",
                    "a person proves a contact of their own after signing in",
                ))
            })?;
            if user.tenant_id != req.tenant_id {
                return Err(AuthError::TenantIsolationViolation.into());
            }
            if state.people_rules.addresses_by_employee_only {
                return Err(AuthError::AddressesByEmployeeOnly.into());
            }
            let contacts = state.contacts.contacts_of(user.person_id).await?;
            let stored = contacts.into_iter().find(|stored| stored.id == contact_id);
            let Some(Contact::Email(email)) = stored.map(|stored| stored.contact) else {
                return Err(AuthError::NotFound("there is no such email".to_owned()).into());
            };
            let member = state
                .memberships
                .find_member(user.tenant_id, user.person_id)
                .await?;
            Ok(Target {
                email,
                person: Some(user.person_id),
                claim: Some(CodeClaim::Contact(contact_id)),
                locale: member.and_then(|member| member.locale),
                letter: Letter::BeforeTheAnswer,
            })
        }
        _ => Err(HttpAuthError::bad_request(
            "invalid_request",
            "give either `email`, or `contact_id` with the purpose `address_validation`",
        )),
    }
}

/// Check a code: `POST /v1/auth/email-otp/verify`.
#[utoipa::path(
    post,
    path = "/v1/auth/email-otp/verify",
    tag = "mail",
    request_body = EmailOtpVerifyRequest,
    responses(
        (status = 200, description = "Code verified", body = EmailOtpVerifyResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Invalid or expired code", body = ErrorResponse),
        (status = 409, description = "Contact already confirmed by another account", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn email_otp_verify(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<EmailOtpVerifyRequest>,
) -> Result<Response, HttpAuthError> {
    state.sign_in_rules.require_address(ContactKind::Email)?;
    // Before the code is looked at: it would be used up here for nothing.
    if matches!(
        req.purpose,
        EmailOtpPurpose::SignIn | EmailOtpPurpose::SecondStep
    ) {
        return Err(checked_elsewhere());
    }
    let now = state.clock.now();
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    let check = NetworkCheck {
        area: EMAIL_CODE_FAILURE_AREA,
        client_ip: &client_ip,
        tenant_id: None,
        route_template: VERIFY_PATH,
        now,
    };
    judged_by_failures(
        &state,
        check,
        use_code(&state, &device, site.known()?, req, now),
    )
    .await
}

async fn use_code(
    state: &AuthRouterState,
    device: &ClientDevice,
    site: &Site,
    req: EmailOtpVerifyRequest,
    now: DateTime<Utc>,
) -> Result<Response, HttpAuthError> {
    let code = check_code_with(
        &*state.one_time,
        CodeCandidate {
            id: &req.challenge_id,
            channel: CodeChannel::Email,
            purpose: req.purpose.into(),
            code: &req.code,
            mac_secret: state.pseudonym_salt.expose_secret().as_bytes(),
            now,
        },
        |stored| site.place_for(stored.tenant_id).map(|_| ()),
    )
    .await?;

    let mut headers = HeaderMap::new();
    let mut answer = EmailOtpVerifyResponse {
        verified: true,
        purpose: req.purpose,
        satisfies_mfa: req.purpose.satisfies_mfa(),
        contact_id: None,
        address_proof: None,
        existing_account: None,
        recovery_token: None,
        recent_additions: Vec::new(),
        older_account: false,
    };
    let mut extra_action = None;
    match (&code.claim, code.person_id) {
        (Some(CodeClaim::Contact(contact_id)), Some(person)) => {
            let contact = state
                .contacts
                .confirm_contact(
                    person,
                    *contact_id,
                    &occasion_of(code.tenant_id, site, device, now)?,
                )
                .await?;
            answer.contact_id = Some(contact.id);
            extra_action = Some(AuthAuditAction::ContactProved);
        }
        (Some(CodeClaim::Address(address)), _) => {
            let proved = prove_address(state, code.tenant_id, address.clone(), now).await?;
            answer.existing_account = Some(proved.token.is_none());
            answer.address_proof = proved.token;
            answer.older_account = proved.older_account;
        }
        (Some(CodeClaim::RecoveryContact(contact_id)), Some(person))
            if code.purpose == CodePurpose::AccountRecovery =>
        {
            let still_theirs =
                state
                    .contacts
                    .contacts_of(person)
                    .await?
                    .into_iter()
                    .any(|stored| {
                        stored.id == *contact_id
                            && stored.verified_at.is_some()
                            && stored.used_for == EntranceUse::SignIn
                    });
            if !still_theirs {
                return Err(AuthError::InvalidEmailOtp.into());
            }
            let origin = RecoveryOrigin::OwnContact {
                contact_id: *contact_id,
            };
            answer.recent_additions = state.recovery.recent_additions(person, origin, now).await?;
            answer.recovery_token =
                Some(allow_recovery(state, &code, person, origin, None, now).await?);
        }
        (None, Some(person)) if code.purpose == CodePurpose::AccountRecovery => {
            let contact_id = proved_email_for_code(state, person, &code.target_hash).await?;
            let origin = RecoveryOrigin::OwnContact { contact_id };
            answer.recent_additions = state.recovery.recent_additions(person, origin, now).await?;
            answer.recovery_token =
                Some(allow_recovery(state, &code, person, origin, None, now).await?);
        }
        (Some(CodeClaim::Replacement(replacement)), Some(person)) => {
            let occasion = occasion_of(code.tenant_id, site, device, now)?;
            let mut replacement = replacement.clone();
            replacement.proved_by_code = true;
            let new_contact_id = state
                .recovery
                .replace_contact(&replacement, &occasion)
                .await?;
            let origin = RecoveryOrigin::ReplacedContact {
                contact_id: new_contact_id,
            };
            answer.recent_additions = state.recovery.recent_additions(person, origin, now).await?;
            let confirmed_by = Some(code.tenant_id);
            let token = allow_recovery(state, &code, person, origin, confirmed_by, now).await?;
            answer.recovery_token = Some(token);
        }
        (None, Some(person)) if code.purpose == CodePurpose::DeviceConfirmation => {
            let _ = proved_email_for_code(state, person, &code.target_hash).await?;
            reopen_unknown_devices(&*state.attempts, person, GuessMethod::Password).await?;
            let (name, value) = device.remember(state, person, DeviceLevel::FirstStep, now)?;
            headers.append(name, value);
            extra_action = Some(AuthAuditAction::DeviceConfirmed);
        }
        _ => {}
    }
    record(state, &code, AuthAuditAction::EmailOtpVerified, now).await;
    if let Some(action) = extra_action {
        record(state, &code, action, now).await;
    }
    Ok((headers, Json(answer)).into_response())
}

/// Ensure the address a code was sent to is still a confirmed sign-in email of `person`.
async fn proved_email_for_code(
    state: &AuthRouterState,
    person: Uuid,
    target_hash: &str,
) -> AuthResult<Uuid> {
    state
        .contacts
        .contacts_of(person)
        .await?
        .into_iter()
        .find_map(|stored| {
            if stored.verified_at.is_none() || stored.used_for != EntranceUse::SignIn {
                return None;
            }
            match &stored.contact {
                Contact::Email(email) if email_target_hash(email) == target_hash => Some(stored.id),
                _ => None,
            }
        })
        .ok_or(AuthError::InvalidEmailOtp)
}

/// The token the person sets a new password with.
async fn allow_recovery(
    state: &AuthRouterState,
    code: &OneTimeCode,
    person_id: Uuid,
    origin: RecoveryOrigin,
    confirmed_by: Option<Uuid>,
    now: DateTime<Utc>,
) -> AuthResult<String> {
    let pass = RecoveryPass::new(code.tenant_id, person_id, origin, confirmed_by, now);
    let token = pass.token().to_owned();
    one_time::put(&*state.one_time, pass, now).await?;
    Ok(token)
}

struct ProvedAddress {
    token: Option<String>,
    older_account: bool,
}

/// The token a new account is created with, or `None` when the address has a verified owner. Only
/// the reader of the letter learns that (and whether an unproved older record waits under it).
async fn prove_address(
    state: &AuthRouterState,
    tenant_id: Uuid,
    address: ClaimedAddress,
    now: DateTime<Utc>,
) -> AuthResult<ProvedAddress> {
    let contact = Contact::try_from(address)?;
    if state.contacts.find_by_contact(&contact).await?.is_some() {
        return Ok(ProvedAddress {
            token: None,
            older_account: false,
        });
    }
    let older_account = state
        .credentials
        .find_for_password(tenant_id, &contact)
        .await?
        .is_some_and(|subject| {
            subject.awaiting_contact.is_some()
                && subject.member.is_active()
                && subject.password.is_some()
        });
    let proof = AddressProof::new(tenant_id, &contact, now);
    let token = proof.token().to_owned();
    one_time::put(&*state.one_time, proof, now).await?;
    Ok(ProvedAddress {
        token: Some(token),
        older_account,
    })
}

async fn record(
    state: &AuthRouterState,
    code: &OneTimeCode,
    action: AuthAuditAction,
    now: DateTime<Utc>,
) {
    let mut event = AuthAuditEvent::new(code.tenant_id, action, AuditOutcome::Success, now);
    if let Some(person) = code.person_id {
        event = event.with_actor(person);
    }
    record_audit_and_telemetry(state, event, VERIFY_PATH, "2xx").await;
}
