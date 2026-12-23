//! One-time codes delivered by voice call with automatic fallback SMS.
//!
//! Sign-in by phone code is disabled by default (`WayTurnedOff`) so projects that do not want
//! telephony sign-in refuse it cleanly. When enabled, a code for sign-in,
//! recovery, or device confirmation goes only to a proved phone number of an active member, and
//! delivery runs after the HTTP answer so neither status nor timing leaks which numbers exist.
//!
//! Multi-layer anti-pumping rate limits (per-IP burst and daily, per-E.164-prefix+IP, per-phone+IP,
//! and lasting per-phone daily) bound telephony spend across networks and tenants.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::contact::{Contact, ContactKind, Phone};
use oxi_auth_core::device::DeviceLevel;
use oxi_auth_core::dpop::ConfirmationClaim;
use oxi_auth_core::dto::{
    ErrorResponse, MfaRequiredResponse, PhoneCodeStartRequest, PhoneCodeStartResponse,
    PhoneCodeVerifyRequest, PhoneCodeVerifyResponse, PhoneCodeVerifySuccess,
};
use oxi_auth_core::factors::{EmailOtpPurpose, generate_email_otp};
use oxi_auth_core::guessing::{GuessMethod, reopen_unknown_devices};
use oxi_auth_core::mail::{Language, MailPlace};
use oxi_auth_core::one_time::{
    self, AddressProof, CODE_ATTEMPTS, ClaimedAddress, CodeCandidate, CodeChannel, CodeClaim,
    CodePurpose, OneTimeCode, check_code_with, hash_code_id,
};
use oxi_auth_core::people::{EntranceUse, Member};
use oxi_auth_core::phone::{PhoneMessage, PhoneRecipient, phone_routing_prefix};
use oxi_auth_core::ports::{
    ChallengeAction, ContactStore, MembershipStore, OneTimeStore, PhoneSender, PlaceStore,
    RecoveryStore,
};
use oxi_auth_core::principal::InteractiveUser;
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::recovery::{RecoveryOrigin, RecoveryPass};
use oxi_auth_core::secret::{ct_eq_str, domain_hash_hex, random_base64url};
use oxi_auth_core::sign_in::Proof;
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{ClientDevice, OptionalFreshAuth, OptionalPeerAddr, resolve_client_ip};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::rooms::shared::challenge::verify_challenge;
use crate::rooms::shared::client::admit_client;
use crate::rooms::shared::dpop::{request_htu, verify_dpop_for_issuance};
use crate::rooms::shared::issue::{SignIn, complete_primary_auth_or_mfa, whereabouts_of};
use crate::rooms::shared::limits::{
    NetworkCheck, enforce_lasting_rate_limit, enforce_rate_limit, judged_by_failures,
    require_known_tenant,
};
use crate::rooms::shared::occasion::occasion_of;
use crate::rooms::shared::sender::verify_request_sender_proof;
use crate::sites::{CurrentSite, Site};
use crate::state::AuthRouterState;

const START_PATH: &str = "/v1/auth/phone-code/start";
const VERIFY_PATH: &str = "/v1/auth/phone-code/verify";
const CODE_TTL: Duration = Duration::minutes(10);

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(START_PATH, post(phone_code_start))
        .route(VERIFY_PATH, post(phone_code_verify))
}

struct Target {
    phone: Phone,
    person: Option<Uuid>,
    claim: Option<CodeClaim>,
    locale: Option<String>,
    delivery: Delivery,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Delivery {
    /// Delivered before answering so the caller learns if telephony failed (address validation).
    BeforeTheAnswer,
    /// Delivered asynchronously after answering so timing does not reveal account existence.
    AfterTheAnswer,
    None,
}

struct DeliveryLimitInput<'a> {
    tenant_id: Uuid,
    target: &'a Target,
    phone_hash: &'a str,
    prefix_hash: &'a str,
    ip_hash: &'a str,
    device: &'a ClientDevice,
    now: DateTime<Utc>,
}

/// Request a phone code: `POST /v1/auth/phone-code/start`. A phone code is never a second factor.
#[utoipa::path(
    post,
    path = "/v1/auth/phone-code/start",
    tag = "phone",
    security((), ("bearer_auth" = [])),
    params(
        ("X-Auth-Challenge" = Option<String>, Header, description = "Optional vendor-agnostic anti-bot challenge assertion evaluated by ChallengeGate on anonymous requests"),
    ),
    request_body = PhoneCodeStartRequest,
    responses(
        (status = 200, description = "One-time phone code challenge created", body = PhoneCodeStartResponse),
        (status = 400, description = "Invalid phone number, disallowed purpose, or request parameters", body = ErrorResponse),
        (status = 401, description = "Unknown organization or missing credentials for contact_id", body = ErrorResponse),
        (status = 403, description = "Phone sign-in turned off, challenge required, not from trusted place, tenant mismatch, or cross-site check refused", body = ErrorResponse),
        (status = 404, description = "Phone contact or unknown address not found", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Anti-pumping rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Phone sender not configured or backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn phone_code_start(
    State(state): State<Arc<AuthRouterState>>,
    OptionalFreshAuth(fresh_auth): OptionalFreshAuth,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<PhoneCodeStartRequest>,
) -> Result<Json<PhoneCodeStartResponse>, HttpAuthError> {
    state.sign_in_rules.require_address(ContactKind::Phone)?;
    if req.purpose == EmailOtpPurpose::SecondStep {
        return Err(second_step_not_allowed());
    }
    if req.purpose == EmailOtpPurpose::SignIn {
        state.sign_in_rules.require_start(&Proof::PhoneCode)?;
    }
    let Some(sender) = state.phone_sender.clone() else {
        return Err(HttpAuthError::from(AuthError::StoreUnavailable(
            "phone sender is not configured".to_owned(),
        )));
    };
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
            _ => ChallengeAction::PhoneCodeStart,
        };
        verify_challenge(&state, &headers, action, &client_ip, site.host()).await?;
    }
    require_known_tenant(&state, req.tenant_id, &client_ip).await?;
    let place = phone_place(&state, req.tenant_id, site.place_for(req.tenant_id)?).await?;

    let ip_hash = domain_hash_hex("oxi-auth.rl-bucket.v1", client_ip.as_bytes());
    enforce_rate_limit(
        &state,
        &format!("phone_code_ip:{ip_hash}"),
        RateLimitPolicy::phone_code_ip(),
        Some(req.tenant_id),
        START_PATH,
        now,
    )
    .await?;
    enforce_lasting_rate_limit(
        &state,
        &format!("phone_code_ip_day:{ip_hash}"),
        RateLimitPolicy::phone_code_ip_day(),
        Some(req.tenant_id),
        START_PATH,
        now,
    )
    .await?;

    let target = if state.people_rules.tells_unknown_address {
        let check = NetworkCheck {
            area: "unknown_address",
            client_ip: &client_ip,
            tenant_id: Some(req.tenant_id),
            route_template: START_PATH,
            now,
        };
        let known = async {
            let target = find_target(&state, &req, fresh_auth, &device, now).await?;
            match target.delivery {
                Delivery::None => Err(AuthError::AddressUnknown.into()),
                Delivery::BeforeTheAnswer | Delivery::AfterTheAnswer => Ok(target),
            }
        };
        judged_by_failures(&state, check, known).await?
    } else {
        find_target(&state, &req, fresh_auth, &device, now).await?
    };

    let phone_hash = hash_of(&target.phone);
    let prefix_hash = prefix_hash_of(&target.phone);
    limit_deliveries(
        &state,
        DeliveryLimitInput {
            tenant_id: req.tenant_id,
            target: &target,
            phone_hash: &phone_hash,
            prefix_hash: &prefix_hash,
            ip_hash: &ip_hash,
            device: &device,
            now,
        },
    )
    .await?;

    let code_purpose: CodePurpose = req.purpose.into();
    let (code, code_hash) = generate_email_otp(
        req.tenant_id,
        &phone_hash,
        code_purpose,
        state.pseudonym_salt.expose_secret().as_bytes(),
    );
    let challenge_id = format!("potp_{}", random_base64url(24));
    // Stored for unknown numbers too so DB work matches and nobody learns the code.
    state
        .one_time
        .put_code(
            OneTimeCode {
                id_hash: hash_code_id(&challenge_id),
                tenant_id: req.tenant_id,
                person_id: target.person,
                channel: CodeChannel::Phone,
                purpose: code_purpose,
                claim: target.claim,
                target_hash: phone_hash,
                code_hash,
                attempts_left: CODE_ATTEMPTS,
                expires_at: now + CODE_TTL,
            },
            now,
        )
        .await?;

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            req.tenant_id,
            AuthAuditAction::PhoneCodeIssued,
            AuditOutcome::Success,
            now,
        ),
        START_PATH,
        "2xx",
    )
    .await;

    let message = PhoneMessage {
        id: Uuid::now_v7(),
        place,
        language: req.language.or_else(|| {
            target
                .locale
                .and_then(|locale| locale.parse::<Language>().ok())
        }),
        purpose: code_purpose,
        recipient: PhoneRecipient::from_verified(&target.phone),
        code,
        expires_in_minutes: CODE_TTL.num_minutes(),
    };
    match target.delivery {
        Delivery::BeforeTheAnswer => {
            sender.send(&message).await.map_err(AuthError::from)?;
        }
        Delivery::AfterTheAnswer => {
            state.background.start(async move {
                // FallbackPhoneSender writes structured PII-free events on fallback or failure.
                let _ = sender.send(&message).await;
            });
        }
        Delivery::None => {}
    }

    Ok(Json(PhoneCodeStartResponse {
        challenge_id,
        mfa_credit: false,
        expires_in_secs: CODE_TTL.num_seconds(),
    }))
}

fn second_step_not_allowed() -> HttpAuthError {
    HttpAuthError::bad_request(
        "purpose_not_allowed",
        "a phone code cannot be used as a second step",
    )
}

async fn phone_place(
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

async fn find_target(
    state: &AuthRouterState,
    req: &PhoneCodeStartRequest,
    fresh_auth: Option<Result<InteractiveUser, HttpAuthError>>,
    device: &ClientDevice,
    now: DateTime<Utc>,
) -> Result<Target, HttpAuthError> {
    match (&req.phone, req.contact_id) {
        (Some(raw_phone), None) => {
            let phone = Phone::parse(raw_phone, state.phone_country).map_err(AuthError::from)?;
            if req.purpose == EmailOtpPurpose::AddressValidation {
                let claim = ClaimedAddress::from(&Contact::from(phone.clone()));
                return Ok(Target {
                    phone,
                    person: None,
                    claim: Some(CodeClaim::Address(claim)),
                    locale: None,
                    delivery: Delivery::BeforeTheAnswer,
                });
            }
            let member = state
                .memberships
                .find_member_by_contact(req.tenant_id, &phone.clone().into())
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
                        phone,
                        person: None,
                        claim: None,
                        locale: None,
                        delivery: Delivery::None,
                    });
                }
            }
            let claim = if req.purpose == EmailOtpPurpose::AccountRecovery {
                if let Some(member) = &member {
                    state
                        .contacts
                        .find_by_contact(&phone.clone().into())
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
                phone,
                person: member.as_ref().map(|member| member.person_id),
                claim,
                delivery: if member.is_some() {
                    Delivery::AfterTheAnswer
                } else {
                    Delivery::None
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
            let Some(Contact::Phone(phone)) = stored.map(|stored| stored.contact) else {
                return Err(AuthError::NotFound("there is no such phone number".to_owned()).into());
            };
            let member = state
                .memberships
                .find_member(user.tenant_id, user.person_id)
                .await?;
            Ok(Target {
                phone,
                person: Some(user.person_id),
                claim: Some(CodeClaim::Contact(contact_id)),
                locale: member.and_then(|member| member.locale),
                delivery: Delivery::BeforeTheAnswer,
            })
        }
        _ => Err(HttpAuthError::bad_request(
            "invalid_request",
            "give either `phone`, or `contact_id` with the purpose `address_validation`",
        )),
    }
}

/// Multi-layer anti-pumping rate limits:
/// - Per E.164 country+operator prefix + IP (stops sequential pumping across an operator block).
/// - Authenticated owners proving their own `contact_id` get an isolated burst + lasting daily
///   quota keyed on `(person, phone_hash)` so anonymous floods cannot lock them out.
/// - Known devices get per-device burst buckets plus a shared lasting daily cap per phone number
///   (`phone_code_known_day:{phone_hash}`) so strangers cannot starve them and rotating device
///   cookies cannot bypass the daily cap.
/// - Unknown devices share per-phone+IP burst and lasting per-phone daily caps.
async fn limit_deliveries(
    state: &AuthRouterState,
    input: DeliveryLimitInput<'_>,
) -> Result<(), HttpAuthError> {
    enforce_rate_limit(
        state,
        &format!("phone_code_prefix:{}:{}", input.prefix_hash, input.ip_hash),
        RateLimitPolicy::phone_code_prefix_network(),
        Some(input.tenant_id),
        START_PATH,
        input.now,
    )
    .await?;

    if let (Some(person), Some(CodeClaim::Contact(_))) = (input.target.person, &input.target.claim)
    {
        enforce_rate_limit(
            state,
            &format!("phone_code_owner:{person}:{}", input.phone_hash),
            RateLimitPolicy::phone_code_known_device(),
            Some(input.tenant_id),
            START_PATH,
            input.now,
        )
        .await?;
        enforce_lasting_rate_limit(
            state,
            &format!("phone_code_owner_day:{person}:{}", input.phone_hash),
            RateLimitPolicy::phone_code_day(),
            Some(input.tenant_id),
            START_PATH,
            input.now,
        )
        .await?;
        return Ok(());
    }

    let known_device = match (input.target.person, &input.target.claim) {
        (Some(person), None | Some(CodeClaim::RecoveryContact(_))) => {
            input
                .device
                .recognise(state, person, DeviceLevel::FirstStep, input.now)?
        }
        _ => None,
    };
    match known_device {
        Some(device_id) => {
            enforce_rate_limit(
                state,
                &format!("phone_code_device:{}:{device_id}", input.phone_hash),
                RateLimitPolicy::phone_code_known_device(),
                Some(input.tenant_id),
                START_PATH,
                input.now,
            )
            .await?;
            enforce_lasting_rate_limit(
                state,
                &format!("phone_code_known_day:{}", input.phone_hash),
                RateLimitPolicy::phone_code_known_device_day(),
                Some(input.tenant_id),
                START_PATH,
                input.now,
            )
            .await?;
        }
        None => {
            enforce_rate_limit(
                state,
                &format!("phone_code_network:{}:{}", input.phone_hash, input.ip_hash),
                RateLimitPolicy::phone_code_network(),
                Some(input.tenant_id),
                START_PATH,
                input.now,
            )
            .await?;
            enforce_lasting_rate_limit(
                state,
                &format!("phone_code_day:{}", input.phone_hash),
                RateLimitPolicy::phone_code_day(),
                Some(input.tenant_id),
                START_PATH,
                input.now,
            )
            .await?;
        }
    }
    Ok(())
}

fn hash_of(phone: &Phone) -> String {
    domain_hash_hex("oxi-auth.phone-hash.v1", phone.key().as_bytes())
}

fn prefix_hash_of(phone: &Phone) -> String {
    domain_hash_hex(
        "oxi-auth.phone-prefix.v1",
        phone_routing_prefix(phone).as_bytes(),
    )
}

/// Verify a phone code: `POST /v1/auth/phone-code/verify`.
///
/// For `sign_in`, completes primary sign-in through `decide()` (enforcing second steps, trusted
/// places, and mandatory MFA enrollment). For other purposes, confirms the contact, issues an
/// address proof, issues a recovery pass, or confirms the device.
#[utoipa::path(
    post,
    path = "/v1/auth/phone-code/verify",
    tag = "phone",
    security((), ("bearer_auth" = [])),
    params(
        ("X-Auth-Challenge" = Option<String>, Header, description = "Optional vendor-agnostic anti-bot challenge assertion evaluated by ChallengeGate on anonymous requests"),
        ("DPoP" = Option<String>, Header, description = "Optional or required RFC 9449 DPoP proof JWT when DpopMode is enabled and purpose is sign_in"),
    ),
    request_body = PhoneCodeVerifyRequest,
    responses(
        (status = 200, description = "Phone code verified (returns LoginResponse for purpose=sign_in or PhoneCodeVerifyResponse otherwise)", body = PhoneCodeVerifySuccess),
        (status = 202, description = "Second factor verification or enrollment required for purpose=sign_in", body = MfaRequiredResponse),
        (status = 400, description = "Invalid request or disallowed purpose", body = ErrorResponse),
        (status = 401, description = "Invalid or expired code, invalid sender proof, or invalid DPoP proof", body = ErrorResponse),
        (status = 403, description = "Challenge required, phone sign-in turned off, or not from trusted place", body = ErrorResponse),
        (status = 409, description = "Phone contact already confirmed by another account", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn phone_code_verify(
    State(state): State<Arc<AuthRouterState>>,
    OptionalFreshAuth(fresh_auth): OptionalFreshAuth,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    (uri, headers): (Uri, HeaderMap),
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<PhoneCodeVerifyRequest>,
) -> Result<Response, HttpAuthError> {
    state.sign_in_rules.require_address(ContactKind::Phone)?;
    if req.purpose == EmailOtpPurpose::SecondStep {
        return Err(second_step_not_allowed());
    }
    if req.purpose == EmailOtpPurpose::SignIn {
        state.sign_in_rules.require_start(&Proof::PhoneCode)?;
    }
    let now = state.clock.now();
    let site = site.known()?;
    let htu = request_htu(site, Some(&uri), VERIFY_PATH);
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    let authenticated_contact_proof = if req.purpose == EmailOtpPurpose::AddressValidation
        && let Some(Ok(user)) = &fresh_auth
    {
        state
            .one_time
            .peek_code_owner(
                &hash_code_id(&req.challenge_id),
                CodeChannel::Phone,
                CodePurpose::AddressValidation,
                now,
            )
            .await?
            .is_some_and(|owner| {
                owner.tenant_id == user.tenant_id
                    && owner.person_id == Some(user.person_id)
                    && matches!(owner.claim, Some(CodeClaim::Contact(_)))
            })
    } else {
        false
    };
    if !authenticated_contact_proof {
        let action = match req.purpose {
            EmailOtpPurpose::SignIn => ChallengeAction::Login,
            EmailOtpPurpose::AccountRecovery => ChallengeAction::RecoveryStart,
            EmailOtpPurpose::AddressValidation => ChallengeAction::Register,
            _ => ChallengeAction::PhoneCodeStart,
        };
        verify_challenge(&state, &headers, action, &client_ip, site.host()).await?;
    }
    let check = NetworkCheck {
        area: "phone_code",
        client_ip: &client_ip,
        tenant_id: None,
        route_template: VERIFY_PATH,
        now,
    };
    judged_by_failures(
        &state,
        check,
        use_code(&state, &headers, &device, site, &htu, req, now),
    )
    .await
}

async fn use_code(
    state: &AuthRouterState,
    headers: &HeaderMap,
    device: &ClientDevice,
    site: &Site,
    htu: &str,
    mut req: PhoneCodeVerifyRequest,
    now: DateTime<Utc>,
) -> Result<Response, HttpAuthError> {
    let login = if req.purpose == EmailOtpPurpose::SignIn {
        let client = admit_client(req.client, headers)?;
        let client_id = crate::rooms::sign_in::checked_client_id(
            req.client_id.take(),
            state.effective_max_client_id_bytes(),
        )?;
        // Before the code is spent: a request that fails here may be repeated with it.
        let sender_binding_hash =
            verify_request_sender_proof(state, headers, "POST", VERIFY_PATH, now).await?;
        let dpop_cnf = verify_dpop_for_issuance(state, headers, "POST", htu, now).await?;
        Some((client, client_id, sender_binding_hash, dpop_cnf))
    } else {
        None
    };

    let code = check_code_with(
        &*state.one_time,
        CodeCandidate {
            id: &req.challenge_id,
            channel: CodeChannel::Phone,
            purpose: req.purpose.into(),
            code: &req.code,
            mac_secret: state.pseudonym_salt.expose_secret().as_bytes(),
            now,
        },
        |stored| site.place_for(stored.tenant_id).map(|_| ()),
    )
    .await?;
    if code.claim.is_none()
        && matches!(
            code.purpose,
            CodePurpose::SignIn | CodePurpose::AccountRecovery | CodePurpose::DeviceConfirmation
        )
        && let Some(person) = code.person_id
    {
        let _ = proved_phone_for_code(state, person, &code.target_hash).await?;
    }

    if let Some((client, client_id, sender_binding_hash, dpop_cnf)) = login {
        return complete_phone_sign_in(
            state,
            LoginVerifyContext {
                device,
                site,
                client,
                client_id,
                sender_binding_hash,
                dpop_cnf,
                now,
            },
            &code,
            req,
        )
        .await;
    }

    let mut response_headers = HeaderMap::new();
    let mut answer = PhoneCodeVerifyResponse {
        verified: true,
        purpose: req.purpose,
        satisfies_mfa: req.purpose.satisfies_mfa(),
        contact_id: None,
        address_proof: None,
        existing_account: None,
        recovery_token: None,
        recent_additions: Vec::new(),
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
            let proof = prove_address(state, code.tenant_id, address.clone(), now).await?;
            answer.existing_account = Some(proof.is_none());
            answer.address_proof = proof;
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
            let pass = RecoveryPass::new(code.tenant_id, person, origin, None, now);
            let token = pass.token().to_owned();
            one_time::put(&*state.one_time, pass, now).await?;
            answer.recovery_token = Some(token);
        }
        (None, Some(person)) if code.purpose == CodePurpose::AccountRecovery => {
            let contact_id = proved_phone_for_code(state, person, &code.target_hash).await?;
            let origin = RecoveryOrigin::OwnContact { contact_id };
            answer.recent_additions = state.recovery.recent_additions(person, origin, now).await?;
            let pass = RecoveryPass::new(code.tenant_id, person, origin, None, now);
            let token = pass.token().to_owned();
            one_time::put(&*state.one_time, pass, now).await?;
            answer.recovery_token = Some(token);
        }
        (None, Some(person)) if code.purpose == CodePurpose::DeviceConfirmation => {
            reopen_unknown_devices(&*state.attempts, person, GuessMethod::Password).await?;
            let (name, value) = device.remember(state, person, DeviceLevel::FirstStep, now)?;
            response_headers.append(name, value);
            extra_action = Some(AuthAuditAction::DeviceConfirmed);
        }
        _ => {}
    }
    record(state, &code, AuthAuditAction::PhoneCodeVerified, now).await;
    if let Some(action) = extra_action {
        record(state, &code, action, now).await;
    }
    Ok((response_headers, Json(answer)).into_response())
}

async fn proved_phone_for_code(
    state: &AuthRouterState,
    person_id: Uuid,
    target_hash: &str,
) -> AuthResult<Uuid> {
    state
        .contacts
        .contacts_of(person_id)
        .await?
        .into_iter()
        .find_map(|stored| {
            if stored.verified_at.is_none() || stored.used_for != EntranceUse::SignIn {
                return None;
            }
            match &stored.contact {
                Contact::Phone(phone) if ct_eq_str(&hash_of(phone), target_hash) => Some(stored.id),
                _ => None,
            }
        })
        .ok_or(AuthError::InvalidEmailOtp)
}

struct LoginVerifyContext<'a> {
    device: &'a ClientDevice,
    site: &'a Site,
    client: ClientKind,
    client_id: String,
    sender_binding_hash: Option<String>,
    dpop_cnf: Option<ConfirmationClaim>,
    now: DateTime<Utc>,
}

async fn complete_phone_sign_in(
    state: &AuthRouterState,
    ctx: LoginVerifyContext<'_>,
    code: &OneTimeCode,
    req: PhoneCodeVerifyRequest,
) -> Result<Response, HttpAuthError> {
    let person_id = code.person_id.ok_or(AuthError::InvalidEmailOtp)?;
    let member = state
        .memberships
        .find_member(code.tenant_id, person_id)
        .await?
        .filter(Member::is_active)
        .ok_or(AuthError::InvalidCredentials)?;

    let response = complete_primary_auth_or_mfa(
        state,
        SignIn {
            member: &member,
            site: ctx.site,
            device: ctx.device,
            client: ctx.client,
            client_id: &ctx.client_id,
            methods: vec![Proof::PhoneCode.to_string()],
            sender_binding_hash: ctx.sender_binding_hash,
            dpop_cnf: ctx.dpop_cnf,
            issue_id_token: req.issue_id_token,
            nonce: req.nonce,
            now: ctx.now,
            route_template: VERIFY_PATH,
            password_change_advised: false,
        },
    )
    .await?;
    record(state, code, AuthAuditAction::PhoneCodeVerified, ctx.now).await;
    Ok(response)
}

async fn prove_address(
    state: &AuthRouterState,
    tenant_id: Uuid,
    address: ClaimedAddress,
    now: DateTime<Utc>,
) -> AuthResult<Option<String>> {
    let contact = Contact::try_from(address)?;
    if state.contacts.find_by_contact(&contact).await?.is_some() {
        return Ok(None);
    }
    let proof = AddressProof::new(tenant_id, &contact, now);
    let token = proof.token().to_owned();
    one_time::put(&*state.one_time, proof, now).await?;
    Ok(Some(token))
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
