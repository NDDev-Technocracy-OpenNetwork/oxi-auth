//! WebAuthn passkey registration and authentication.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::contact::Contact;
use oxi_auth_core::device::DeviceLevel;
use oxi_auth_core::dto::{
    ErrorResponse, LoginResponse, PasskeyAuthFinishRequest, PasskeyAuthStartRequest,
    PasskeyAuthStartResponse, PasskeyRegisterFinishRequest, PasskeyRegisterFinishResponse,
    PasskeyRegisterStartRequest, PasskeyRegisterStartResponse,
};
use oxi_auth_core::factors::{
    MAX_PASSKEYS_PER_PERSON, PasskeyCeremonyPurpose, PasskeyRecord, StoredPasskeyChallenge,
};
use oxi_auth_core::guessing::{GuessMethod, reopen_unknown_devices};
use oxi_auth_core::one_time;
use oxi_auth_core::people::Member;
use oxi_auth_core::ports::{
    ChallengeAction, FactorStore, MembershipStore, PasskeyCeremonyProvider, PeopleStore,
    UpdatePasskeyAuthSpec,
};
use oxi_auth_core::secret::{ct_eq_str, domain_hash_hex, random_base64url};
use oxi_auth_core::sign_in::Proof;
use oxi_auth_core::text::{
    MAX_DISPLAY_NAME_CHARS, MAX_TOTP_ACCOUNT_CHARS, check_optional_single_line, check_single_line,
};
use oxi_auth_core::totp::MfaEnrollmentSessionRecord;
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{
    ClientDevice, MfaEnrollmentCaller, OptionalPeerAddr, RequireFreshOrMfaEnrollment,
    resolve_client_ip,
};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::rooms::shared::challenge::verify_challenge;
use crate::rooms::shared::client::admit_client;
use crate::rooms::shared::dpop::{request_htu, verify_dpop_for_issuance};
use crate::rooms::shared::issue::{
    EnrollmentUpgrade, SignIn, complete_primary_auth_or_mfa, create_interactive_session_artifacts,
    verify_enrollment_upgrade,
};
use crate::rooms::shared::limits::{
    NetworkCheck, enforce_rate_limit, judged_by_failures, require_known_tenant,
};
use crate::rooms::shared::occasion::occasion_of;
use crate::rooms::shared::sender::verify_request_sender_proof;
use crate::sites::CurrentSite;
use crate::state::AuthRouterState;

const MAX_PASSKEY_LABEL_CHARS: usize = 100;

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route(
            "/v1/auth/passkeys/register/start",
            post(passkey_register_start),
        )
        .route(
            "/v1/auth/passkeys/register/finish",
            post(passkey_register_finish),
        )
        .route("/v1/auth/passkeys/auth/start", post(passkey_auth_start))
        .route("/v1/auth/passkeys/auth/finish", post(passkey_auth_finish))
}

/// Start WebAuthn Level 3 Passkey registration: `POST /v1/auth/passkeys/register/start`.
/// Strictly requires [`RequireFreshOrMfaEnrollment`] (NEVER reachable by service principals!).
#[utoipa::path(
    post,
    path = "/v1/auth/passkeys/register/start",
    tag = "passkeys",
    security(("bearer_auth" = [])),
    request_body = PasskeyRegisterStartRequest,
    responses(
        (status = 200, description = "WebAuthn registration options issued", body = PasskeyRegisterStartResponse),
        (status = 400, description = "Invalid passkey registration request or display name", body = ErrorResponse),
        (status = 401, description = "Missing or invalid credentials", body = ErrorResponse),
        (status = 403, description = "Fresh interactive authentication required", body = ErrorResponse),
        (status = 409, description = "Maximum active passkeys per person reached", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn passkey_register_start(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshOrMfaEnrollment(caller): RequireFreshOrMfaEnrollment,
    site: CurrentSite,
    Json(req): Json<PasskeyRegisterStartRequest>,
) -> Result<Json<PasskeyRegisterStartResponse>, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    // A passkey nobody may use here would only look like protection.
    state.sign_in_rules.require_start(&Proof::Passkey)?;
    let tenant_id = caller.tenant_id();
    site.place_for(tenant_id)?;
    let person_id = caller.person_id();
    let session_id = caller.session_id().to_owned();

    enforce_rate_limit(
        &state,
        &format!("passkey_register_start:{tenant_id}:{person_id}"),
        state.mfa_rate_limit,
        Some(tenant_id),
        "/v1/auth/passkeys/register/start",
        now,
    )
    .await?;

    let existing = state
        .factors
        .list_passkeys(person_id)
        .await
        .map_err(HttpAuthError::from)?;
    if existing.len() >= MAX_PASSKEYS_PER_PERSON {
        return Err(HttpAuthError::conflict(
            "conflict",
            format!("maximum of {MAX_PASSKEYS_PER_PERSON} active passkeys per person reached"),
        ));
    }

    let (username, display_name) = names_on_the_device(&state, person_id, req).await?;
    let (options, state_json) = state
        .passkeys
        .start_registration(person_id, &username, &display_name, &existing)
        .map_err(HttpAuthError::from)?;

    let challenge_id = format!("pk_reg_{}", random_base64url(24));
    let stored = StoredPasskeyChallenge {
        challenge_id: challenge_id.clone(),
        tenant_id,
        person_id: Some(person_id),
        initiating_sid: Some(session_id),
        rp_id: state.passkeys.rp_id().to_owned(),
        purpose: PasskeyCeremonyPurpose::Registration,
        // A registration signs nobody in: the enrollment session remembers its client.
        client: ClientKind::default(),
        state_json,
        expires_at: now
            .checked_add_signed(Duration::seconds(300))
            .unwrap_or(DateTime::<Utc>::MAX_UTC),
    };
    one_time::put(&*state.one_time, stored, now)
        .await
        .map_err(HttpAuthError::from)?;

    Ok(Json(PasskeyRegisterStartResponse {
        challenge_id,
        options,
    }))
}

fn checked_optional_device_name(
    field: &str,
    raw: Option<String>,
    max_chars: usize,
) -> Result<Option<String>, HttpAuthError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let clean = check_optional_single_line(&raw, field, max_chars)
        .map_err(|_| HttpAuthError::bad_request("invalid_request", "invalid request"))?;
    Ok((!clean.is_empty()).then(|| clean.to_owned()))
}

fn checked_passkey_label(raw: &str) -> Result<String, HttpAuthError> {
    check_single_line(raw, "label", MAX_PASSKEY_LABEL_CHARS)
        .map(str::to_owned)
        .map_err(|_| HttpAuthError::bad_request("invalid_request", "invalid request"))
}

/// What the device shows next to the key: the main contact and the name of the person, unless the
/// client names something else.
async fn names_on_the_device(
    state: &AuthRouterState,
    person_id: Uuid,
    req: PasskeyRegisterStartRequest,
) -> Result<(String, String), HttpAuthError> {
    let username =
        match checked_optional_device_name("username", req.username, MAX_TOTP_ACCOUNT_CHARS)? {
            Some(username) => username,
            None => {
                let account = state.people.account_name(person_id).await?;
                account.unwrap_or_else(|| state.service_name.clone())
            }
        };
    let display_name = match checked_optional_device_name(
        "display_name",
        req.display_name,
        MAX_DISPLAY_NAME_CHARS,
    )? {
        Some(name) => name,
        None => {
            let person = state.people.find_person(person_id).await?;
            person
                .and_then(|person| person.display_name)
                .unwrap_or_else(|| username.clone())
        }
    };
    Ok((username, display_name))
}

/// Finish WebAuthn Level 3 Passkey registration: `POST /v1/auth/passkeys/register/finish`.
/// Strictly requires [`RequireFreshOrMfaEnrollment`] and matching initiating `sid`!
/// When called with a mandatory MFA enrollment session token, atomically upgrades to a full session.
#[utoipa::path(
    post,
    path = "/v1/auth/passkeys/register/finish",
    tag = "passkeys",
    security(("bearer_auth" = [])),
    params(
        ("DPoP" = Option<String>, Header, description = "Optional or required RFC 9449 DPoP proof JWT when DpopMode is enabled"),
    ),
    request_body = PasskeyRegisterFinishRequest,
    responses(
        (status = 200, description = "Passkey registered (and session opened if completing mandatory enrollment)", body = PasskeyRegisterFinishResponse),
        (status = 401, description = "Invalid passkey challenge, attestation, or DPoP proof", body = ErrorResponse),
        (status = 403, description = "Fresh interactive authentication required", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn passkey_register_finish(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshOrMfaEnrollment(caller): RequireFreshOrMfaEnrollment,
    uri: Uri,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<PasskeyRegisterFinishRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    state.sign_in_rules.require_start(&Proof::Passkey)?;
    let site = site.known()?;
    let tenant_id = caller.tenant_id();
    site.place_for(tenant_id)?;
    let person_id = caller.person_id();
    let session_id = caller.session_id().to_owned();

    enforce_rate_limit(
        &state,
        &format!("passkey_register_finish:{tenant_id}:{person_id}"),
        state.mfa_rate_limit,
        Some(tenant_id),
        "/v1/auth/passkeys/register/finish",
        now,
    )
    .await?;

    let label = checked_passkey_label(&req.label)?;

    // Check active member, epochs, current SignInRules, trusted places, and DPoP proof BEFORE
    // consuming the ceremony challenge or persisting the passkey.
    let dpop_cnf = if let MfaEnrollmentCaller::EnrollmentOnly(enr) = &caller {
        verify_enrollment_upgrade(
            &state,
            EnrollmentUpgrade {
                enrollment: enr,
                site,
                device: &device,
                added_proof: Proof::Passkey,
                already_added: false,
                now,
                route_template: "/v1/auth/passkeys/register/finish",
            },
        )
        .await?;
        let htu = request_htu(site, Some(&uri), "/v1/auth/passkeys/register/finish");
        verify_dpop_for_issuance(&state, &headers, "POST", &htu, now).await?
    } else {
        None
    };

    let stored =
        one_time::take::<_, StoredPasskeyChallenge>(&*state.one_time, &req.challenge_id, now)
            .await
            .map_err(HttpAuthError::from)?
            .ok_or_else(|| {
                HttpAuthError::from(AuthError::PasskeyError(
                    "passkey registration challenge invalid or expired".to_owned(),
                ))
            })?;

    if stored.purpose != PasskeyCeremonyPurpose::Registration
        || stored.tenant_id != tenant_id
        || stored.person_id != Some(person_id)
        || !stored
            .initiating_sid
            .as_deref()
            .is_some_and(|sid| ct_eq_str(sid, &session_id))
        || stored.rp_id != state.passkeys.rp_id()
    {
        return Err(HttpAuthError::from(AuthError::PasskeyError(
            "passkey registration challenge binding mismatch".to_owned(),
        )));
    }

    let completed = state
        .passkeys
        .finish_registration(req.credential, stored.state_json)
        .map_err(HttpAuthError::from)?;

    let record = PasskeyRecord {
        id: Uuid::now_v7(),
        person_id,
        rp_id: state.passkeys.rp_id().to_owned(),
        credential_id: completed.credential_id.clone(),
        credential_json: completed.credential_json,
        sign_count: completed.sign_count,
        backup_eligible: completed.backup_eligible,
        backup_state: completed.backup_state,
        label: label.clone(),
        created_at: now,
        last_used_at: None,
        revoked_at: None,
    };
    state
        .factors
        .add_passkey(record, &occasion_of(tenant_id, site, &device, now)?)
        .await
        .map_err(HttpAuthError::from)?;

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            tenant_id,
            AuthAuditAction::PasskeyRegistered,
            AuditOutcome::Success,
            now,
        )
        .with_actor(person_id)
        .with_session(session_id),
        "/v1/auth/passkeys/register/finish",
        "2xx",
    )
    .await;

    if let MfaEnrollmentCaller::EnrollmentOnly(enr) = caller {
        let consumed = one_time::take::<_, MfaEnrollmentSessionRecord>(
            &*state.one_time,
            &enr.enrollment_sid,
            now,
        )
        .await
        .map_err(HttpAuthError::from)?
        .ok_or_else(|| HttpAuthError::from(AuthError::SessionRevoked))?;
        let member = verify_enrollment_upgrade(
            &state,
            EnrollmentUpgrade {
                enrollment: &consumed,
                site,
                device: &device,
                added_proof: Proof::Passkey,
                already_added: true,
                now,
                route_template: "/v1/auth/passkeys/register/finish",
            },
        )
        .await?;
        let mut amr = consumed.primary_amr;
        if !amr.iter().any(|m| m == "passkey") {
            amr.push("passkey".to_owned());
        }
        let (login_resp, headers) = create_interactive_session_artifacts(
            &state,
            SignIn {
                member: &member,
                site,
                device: &device,
                client: consumed.client,
                client_id: &consumed.client_id,
                methods: amr,
                sender_binding_hash: consumed.sender_binding_hash,
                dpop_cnf,
                issue_id_token: consumed.issue_id_token,
                nonce: consumed.nonce,
                now,
                route_template: "/v1/auth/passkeys/register/finish",
                password_change_advised: false,
            },
        )
        .await?;
        return Ok((
            StatusCode::OK,
            headers,
            Json(PasskeyRegisterFinishResponse {
                registered: true,
                credential_id: completed.credential_id,
                label: label.clone(),
                backup_eligible: completed.backup_eligible,
                backup_state: completed.backup_state,
                created_at: now,
                session: Some(login_resp),
            }),
        )
            .into_response());
    }

    let (name, value) = device.remember(&state, person_id, DeviceLevel::SecondFactor, now)?;
    Ok((
        StatusCode::OK,
        [(name, value)],
        Json(PasskeyRegisterFinishResponse {
            registered: true,
            credential_id: completed.credential_id,
            label,
            backup_eligible: completed.backup_eligible,
            backup_state: completed.backup_state,
            created_at: now,
            session: None,
        }),
    )
        .into_response())
}

/// Start WebAuthn Passkey authentication: `POST /v1/auth/passkeys/auth/start`.
///
/// Enforces tenant validation, per-tenant+IP rate limiting, and uniform anti-enumeration
/// responses (NEVER discloses whether an account exists, whether it has passkeys, or raw
/// `allowCredentials` credential IDs over an unauthenticated endpoint).
#[utoipa::path(
    post,
    path = "/v1/auth/passkeys/auth/start",
    tag = "passkeys",
    params(
        ("X-Auth-Challenge" = Option<String>, Header, description = "Optional vendor-agnostic anti-bot challenge assertion evaluated by ChallengeGate"),
    ),
    request_body = PasskeyAuthStartRequest,
    responses(
        (status = 200, description = "WebAuthn authentication options issued (or anti-enumeration decoy)", body = PasskeyAuthStartResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Invalid tenant", body = ErrorResponse),
        (status = 403, description = "Way turned off or challenge verification required", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn passkey_auth_start(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    site: CurrentSite,
    Json(req): Json<PasskeyAuthStartRequest>,
) -> Result<Json<PasskeyAuthStartResponse>, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let client = admit_client(req.client, &headers)?;
    state.sign_in_rules.require_start(&Proof::Passkey)?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    verify_challenge(
        &state,
        &headers,
        ChallengeAction::PasskeyAuthStart,
        &client_ip,
        site.host(),
    )
    .await?;
    require_known_tenant(&state, req.tenant_id, &client_ip).await?;
    site.place_for(req.tenant_id)?;

    let ip_hash = domain_hash_hex("oxi-auth.rl-bucket.v1", client_ip.as_bytes());
    enforce_rate_limit(
        &state,
        &format!("passkey_auth_start:{}:{ip_hash}", req.tenant_id),
        state.network_requests,
        Some(req.tenant_id),
        "/v1/auth/passkeys/auth/start",
        now,
    )
    .await?;

    let challenge_id = format!("pk_auth_{}", random_base64url(24));

    if req.identifier.trim().is_empty() {
        let decoy_options = state
            .passkeys
            .start_decoy_authentication()
            .map_err(HttpAuthError::from)?;
        return Ok(Json(PasskeyAuthStartResponse {
            challenge_id,
            options: decoy_options,
        }));
    }

    // Text that is no address belongs to nobody.
    let user_opt = match Contact::parse(&req.identifier, state.phone_country) {
        Ok(contact) => {
            state.sign_in_rules.require_address(contact.kind())?;
            state
                .memberships
                .find_member_by_contact(req.tenant_id, &contact)
                .await?
        }
        Err(_) => None,
    };

    let Some(user) = user_opt.filter(Member::is_active) else {
        let decoy_options = state
            .passkeys
            .start_decoy_authentication()
            .map_err(HttpAuthError::from)?;
        return Ok(Json(PasskeyAuthStartResponse {
            challenge_id,
            options: decoy_options,
        }));
    };

    let existing = state
        .factors
        .list_passkeys(user.person_id)
        .await
        .map_err(HttpAuthError::from)?;
    if existing.is_empty() {
        let decoy_options = state
            .passkeys
            .start_decoy_authentication()
            .map_err(HttpAuthError::from)?;
        return Ok(Json(PasskeyAuthStartResponse {
            challenge_id,
            options: decoy_options,
        }));
    }

    let (options, state_json) = state
        .passkeys
        .start_authentication(&existing)
        .map_err(HttpAuthError::from)?;

    let stored = StoredPasskeyChallenge {
        challenge_id: challenge_id.clone(),
        tenant_id: req.tenant_id,
        person_id: Some(user.person_id),
        initiating_sid: None,
        rp_id: state.passkeys.rp_id().to_owned(),
        purpose: PasskeyCeremonyPurpose::Authentication,
        client,
        state_json,
        expires_at: now
            .checked_add_signed(Duration::seconds(300))
            .unwrap_or(DateTime::<Utc>::MAX_UTC),
    };
    one_time::put(&*state.one_time, stored, now)
        .await
        .map_err(HttpAuthError::from)?;

    Ok(Json(PasskeyAuthStartResponse {
        challenge_id,
        options,
    }))
}

/// Finish WebAuthn Passkey authentication: `POST /v1/auth/passkeys/auth/finish`.
///
/// Atomically verifies and conditionally updates the exact matched active passkey row in PG
/// (preventing credential mismatch fall-through).
#[utoipa::path(
    post,
    path = "/v1/auth/passkeys/auth/finish",
    tag = "passkeys",
    params(
        ("DPoP" = Option<String>, Header, description = "Optional or required RFC 9449 DPoP proof JWT when DpopMode is enabled"),
    ),
    request_body = PasskeyAuthFinishRequest,
    responses(
        (status = 200, description = "Passkey verified and interactive session opened", body = LoginResponse),
        (status = 401, description = "Invalid challenge, passkey assertion, or DPoP proof", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn passkey_auth_finish(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    uri: Uri,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<PasskeyAuthFinishRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let htu = request_htu(site, Some(&uri), "/v1/auth/passkeys/auth/finish");
    state.sign_in_rules.require_start(&Proof::Passkey)?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    let work = async {
        // Check BFF sender proof and DPoP proof before consuming the challenge or mutating `sign_count`.
        let sender_binding_hash = verify_request_sender_proof(
            &state,
            &headers,
            "POST",
            "/v1/auth/passkeys/auth/finish",
            now,
        )
        .await?;
        let dpop_cnf = verify_dpop_for_issuance(&state, &headers, "POST", &htu, now).await?;
        let stored =
            one_time::take::<_, StoredPasskeyChallenge>(&*state.one_time, &req.challenge_id, now)
                .await
                .map_err(HttpAuthError::from)?
                .ok_or_else(|| HttpAuthError::from(AuthError::InvalidCredentials))?;
        if stored.purpose != PasskeyCeremonyPurpose::Authentication
            || stored.rp_id != state.passkeys.rp_id()
        {
            return Err(HttpAuthError::from(AuthError::InvalidCredentials));
        }
        let person_id = stored
            .person_id
            .ok_or_else(|| HttpAuthError::from(AuthError::InvalidCredentials))?;
        // Verify site binding before finishing WebAuthn or advancing `sign_count` in PostgreSQL.
        site.place_for(stored.tenant_id)?;

        let user = state
            .memberships
            .find_member(stored.tenant_id, person_id)
            .await
            .map_err(HttpAuthError::from)?
            .ok_or_else(|| HttpAuthError::from(AuthError::InvalidCredentials))?;
        if !user.is_active() {
            return Err(HttpAuthError::from(AuthError::InvalidCredentials));
        }

        let existing = state
            .factors
            .list_passkeys(person_id)
            .await
            .map_err(HttpAuthError::from)?;
        let completed = state
            .passkeys
            .finish_authentication(req.credential, stored.state_json, &existing)
            .map_err(|err| match err {
                AuthError::PasskeyError(_) => HttpAuthError::from(AuthError::InvalidCredentials),
                other => HttpAuthError::from(other),
            })?;

        // Atomic conditional update of exact credential in PG (fails if removed during ceremony!).
        let _ = state
            .factors
            .update_passkey_after_auth(UpdatePasskeyAuthSpec {
                person_id,
                rp_id: stored.rp_id,
                credential_id: completed.credential_id,
                expected_prev_sign_count: completed.prev_sign_count,
                new_sign_count: completed.new_sign_count,
                new_backup_state: completed.new_backup_state,
                updated_credential_json: completed.updated_credential_json,
                now,
            })
            .await
            .map_err(|err| match err {
                AuthError::PasskeyError(_) => HttpAuthError::from(AuthError::InvalidCredentials),
                other => HttpAuthError::from(other),
            })?;

        reopen_unknown_devices(&*state.attempts, person_id, GuessMethod::SecondFactor).await?;
        complete_primary_auth_or_mfa(
            &state,
            SignIn {
                member: &user,
                site,
                device: &device,
                client: stored.client,
                client_id: "oxi-web",
                methods: vec!["passkey".to_owned()],
                sender_binding_hash,
                dpop_cnf,
                issue_id_token: false,
                nonce: None,
                now,
                route_template: "/v1/auth/passkeys/auth/finish",
                password_change_advised: false,
            },
        )
        .await
    };
    judged_by_failures(
        &state,
        NetworkCheck {
            area: "passkey_auth",
            client_ip: &client_ip,
            tenant_id: None,
            route_template: "/v1/auth/passkeys/auth/finish",
            now,
        },
        work,
    )
    .await
}
