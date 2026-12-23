//! TOTP enrollment, confirmation, step-up, and recovery codes.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::device::DeviceLevel;
use oxi_auth_core::dto::{
    ErrorResponse, RecoveryCodeVerifyRequest, RecoveryCodeVerifyResponse, TotpConfirmRequest,
    TotpEnrollResponse, TotpVerifyRequest, TotpVerifyResponse,
};
use oxi_auth_core::guessing::{GuessMethod, GuessSubject, reopen_unknown_devices};
use oxi_auth_core::one_time;
use oxi_auth_core::ports::{FactorStore, PeopleStore};
use oxi_auth_core::sign_in::Proof;
use oxi_auth_core::totp::{
    DEFAULT_PENDING_TOTP_TTL_SECS, MfaEnrollmentSessionRecord, PendingTotpEnrollment,
    RecoveryCodeSet, TotpSecret,
};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{
    ClientDevice, InteractiveUserExtractor, MfaEnrollmentCaller, OptionalPeerAddr,
    RequireFreshOrMfaEnrollment, resolve_client_ip,
};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::rooms::shared::dpop::{request_htu, verify_dpop_for_issuance};
use crate::rooms::shared::issue::{
    EnrollmentUpgrade, SignIn, create_interactive_session_artifacts, verify_enrollment_upgrade,
};
use crate::rooms::shared::limits::{GuessRequest, enforce_rate_limit};
use crate::rooms::shared::occasion::occasion_of;
use crate::sites::CurrentSite;
use crate::state::AuthRouterState;

/// Stage a pending TOTP enrollment / replacement: `POST /v1/auth/totp/enroll`.
///
/// Strictly requires [`RequireFreshOrMfaEnrollment`] (NEVER reachable by M2M services!).
/// NEVER overwrites existing active TOTP or recovery codes until confirmed via `/v1/auth/totp/confirm`!
#[utoipa::path(
    post,
    path = "/v1/auth/totp/enroll",
    tag = "second_factor",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Pending TOTP enrollment staged", body = TotpEnrollResponse),
        (status = 401, description = "Missing or invalid credentials", body = ErrorResponse),
        (status = 403, description = "Fresh interactive authentication required", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn totp_enroll(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshOrMfaEnrollment(caller): RequireFreshOrMfaEnrollment,
) -> Result<Json<TotpEnrollResponse>, HttpAuthError> {
    let now = state.clock.now();
    let tenant_id = caller.tenant_id();
    let person_id = caller.person_id();
    let session_id = caller.session_id().to_owned();

    enforce_rate_limit(
        &state,
        &format!("totp_enroll:{tenant_id}:{person_id}"),
        state.mfa_rate_limit,
        Some(tenant_id),
        "/v1/auth/totp/enroll",
        now,
    )
    .await?;

    let existing_ver = state
        .factors
        .get_active_totp(person_id)
        .await
        .map_err(HttpAuthError::from)?
        .map_or(0, |a| a.credential_version);
    let next_ver = existing_ver.saturating_add(1);

    // The application shows it next to the code, so that a person tells their accounts apart.
    let account = state.people.account_name(person_id).await?;
    let (secret, uri) = state
        .totp
        .generate_enrollment(account.as_deref().unwrap_or(&state.service_name))
        .map_err(HttpAuthError::from)?;
    let (recovery_plain, recovery_set) =
        RecoveryCodeSet::generate(10).map_err(HttpAuthError::from)?;
    let encrypted_seed = {
        let sealing = state.sealing_keys.read().map_err(|_| {
            HttpAuthError::from(AuthError::SealingError("sealing lock poisoned".to_owned()))
        })?;
        secret
            .seal_at_rest(&sealing, &state.deployment_realm, person_id, next_ver)
            .map_err(HttpAuthError::from)?
    };

    let enrollment_id = Uuid::now_v7();
    let expires_at = now
        .checked_add_signed(Duration::seconds(DEFAULT_PENDING_TOTP_TTL_SECS))
        .unwrap_or(DateTime::<Utc>::MAX_UTC);
    let pending = PendingTotpEnrollment {
        enrollment_id,
        person_id,
        next_credential_version: next_ver,
        algorithm: state.totp.config().algorithm,
        encrypted_seed,
        recovery_code_hashes: recovery_set.into_hashes(),
        created_at: now,
        expires_at,
    };

    state
        .factors
        .stage_pending_totp(pending)
        .await
        .map_err(HttpAuthError::from)?;

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            tenant_id,
            AuthAuditAction::TotpPendingStaged,
            AuditOutcome::Success,
            now,
        )
        .with_actor(person_id)
        .with_session(session_id),
        "/v1/auth/totp/enroll",
        "2xx",
    )
    .await;

    Ok(Json(TotpEnrollResponse {
        enrollment_id,
        otpauth_uri: uri.expose_secret().to_owned(),
        secret_base32: secret.to_base32().expose_secret().to_owned(),
        recovery_codes: recovery_plain
            .into_iter()
            .map(|s| s.expose_secret().to_owned())
            .collect(),
        expires_at,
    }))
}

/// Atomically confirm a staged pending TOTP enrollment: `POST /v1/auth/totp/confirm`.
///
/// Requires [`RequireFreshOrMfaEnrollment`]. Verifies live code against pending seed, then atomically
/// promotes the pending enrollment to active TOTP (exactly one concurrent confirmation wins!).
/// When called with a mandatory MFA enrollment session token, atomically consumes the enrollment
/// session and upgrades the caller to a full authenticated interactive session (`amr` includes `"totp"`).
#[utoipa::path(
    post,
    path = "/v1/auth/totp/confirm",
    tag = "second_factor",
    security(("bearer_auth" = [])),
    params(
        ("DPoP" = Option<String>, Header, description = "Optional or required RFC 9449 DPoP proof JWT when DpopMode is enabled"),
    ),
    request_body = TotpConfirmRequest,
    responses(
        (status = 200, description = "TOTP activated (and session opened if completing mandatory enrollment)", body = TotpVerifyResponse),
        (status = 401, description = "Invalid TOTP code, token, or DPoP proof", body = ErrorResponse),
        (status = 403, description = "Fresh interactive authentication or device confirmation required", body = ErrorResponse),
        (status = 404, description = "Pending enrollment not found or expired", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn totp_confirm(
    State(state): State<Arc<AuthRouterState>>,
    RequireFreshOrMfaEnrollment(caller): RequireFreshOrMfaEnrollment,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    (uri, headers): (Uri, HeaderMap),
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<TotpConfirmRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let tenant_id = caller.tenant_id();
    let person_id = caller.person_id();
    let session_id = caller.session_id().to_owned();

    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    enforce_rate_limit(
        &state,
        &format!("totp_confirm:{tenant_id}:{person_id}"),
        state.mfa_rate_limit,
        Some(tenant_id),
        "/v1/auth/totp/confirm",
        now,
    )
    .await?;

    // Check active member, epochs, current SignInRules, trusted places, and DPoP proof BEFORE mutating TOTP.
    let dpop_cnf = if let MfaEnrollmentCaller::EnrollmentOnly(enr) = &caller {
        verify_enrollment_upgrade(
            &state,
            EnrollmentUpgrade {
                enrollment: enr,
                site,
                device: &device,
                added_proof: Proof::Totp,
                already_added: false,
                now,
                route_template: "/v1/auth/totp/confirm",
            },
        )
        .await?;
        let htu = request_htu(site, Some(&uri), "/v1/auth/totp/confirm");
        verify_dpop_for_issuance(&state, &headers, "POST", &htu, now).await?
    } else {
        None
    };

    let pending = state
        .factors
        .get_pending_totp(person_id, req.enrollment_id, now)
        .await
        .map_err(HttpAuthError::from)?
        .ok_or_else(|| HttpAuthError::from(AuthError::PendingFactorExpired))?;

    let secret = {
        let sealing = state.sealing_keys.read().map_err(|_| {
            HttpAuthError::from(AuthError::SealingError("sealing lock poisoned".to_owned()))
        })?;
        TotpSecret::open_from_rest(
            &sealing,
            &pending.encrypted_seed,
            &state.deployment_realm,
            person_id,
            pending.next_credential_version,
            now,
        )
        .map_err(HttpAuthError::from)?
    };

    let guess = GuessRequest {
        method: GuessMethod::SecondFactor,
        tenant_id,
        subject: GuessSubject::Person(person_id),
        member: Some(person_id),
        device: &device,
        site,
        client_ip: &client_ip,
        route_template: "/v1/auth/totp/confirm",
        now,
    };
    let occasion = occasion_of(tenant_id, site, &device, now)?;
    let permit = guess.begin(&state).await?;

    let step = match state.totp.verify_code_pure(&secret, &req.code, now, None) {
        Ok(step) => step,
        Err(err) => {
            return Err(guess.fail(&state, permit, err).await);
        }
    };

    let activated = match state
        .factors
        .confirm_pending_totp(person_id, req.enrollment_id, step, &occasion)
        .await
    {
        Ok(activated) => activated,
        // The code was right. Another request has confirmed the enrollment first, for example.
        Err(err) => return Err(guess.fail(&state, permit, err).await),
    };

    permit.succeeded().await?;
    reopen_unknown_devices(&*state.attempts, person_id, GuessMethod::SecondFactor).await?;

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            tenant_id,
            AuthAuditAction::TotpConfirmed,
            AuditOutcome::Success,
            now,
        )
        .with_actor(person_id)
        .with_session(session_id),
        "/v1/auth/totp/confirm",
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
                added_proof: Proof::Totp,
                already_added: true,
                now,
                route_template: "/v1/auth/totp/confirm",
            },
        )
        .await?;
        let mut amr = consumed.primary_amr;
        if !amr.iter().any(|m| m == "totp") {
            amr.push("totp".to_owned());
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
                route_template: "/v1/auth/totp/confirm",
                password_change_advised: false,
            },
        )
        .await?;
        return Ok((
            StatusCode::OK,
            headers,
            Json(TotpVerifyResponse {
                verified: true,
                accepted_step: step,
                credential_version: activated.credential_version,
                session: Some(login_resp),
            }),
        )
            .into_response());
    }

    let (name, value) = device.remember(&state, person_id, DeviceLevel::SecondFactor, now)?;
    Ok((
        StatusCode::OK,
        [(name, value)],
        Json(TotpVerifyResponse {
            verified: true,
            accepted_step: step,
            credential_version: activated.credential_version,
            session: None,
        }),
    )
        .into_response())
}

/// Verify an active TOTP code for an interactive user: `POST /v1/auth/totp/verify`.
#[utoipa::path(
    post,
    path = "/v1/auth/totp/verify",
    tag = "second_factor",
    security(("bearer_auth" = [])),
    request_body = TotpVerifyRequest,
    responses(
        (status = 200, description = "TOTP code verified", body = TotpVerifyResponse),
        (status = 401, description = "Invalid or replayed TOTP code", body = ErrorResponse),
        (status = 403, description = "Device confirmation required or interactive user required", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn totp_verify(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<TotpVerifyRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;

    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);

    let active = match state
        .factors
        .get_active_totp(user.person_id)
        .await
        .map_err(HttpAuthError::from)?
    {
        Some(active) => active,
        None => {
            record_audit_and_telemetry(
                &state,
                AuthAuditEvent::new(
                    user.tenant_id,
                    AuthAuditAction::TotpFailed,
                    AuditOutcome::Failure,
                    now,
                )
                .with_actor(user.person_id)
                .with_error_code(AuthError::InvalidTotpCode.code()),
                "/v1/auth/totp/verify",
                "4xx",
            )
            .await;
            return Err(HttpAuthError::from(AuthError::InvalidTotpCode));
        }
    };

    let secret = {
        let sealing = state.sealing_keys.read().map_err(|_| {
            HttpAuthError::from(AuthError::SealingError("sealing lock poisoned".to_owned()))
        })?;
        TotpSecret::open_from_rest(
            &sealing,
            &active.encrypted_seed,
            &state.deployment_realm,
            user.person_id,
            active.credential_version,
            now,
        )
        .map_err(HttpAuthError::from)?
    };

    let guess = GuessRequest {
        method: GuessMethod::SecondFactor,
        tenant_id: user.tenant_id,
        subject: GuessSubject::Person(user.person_id),
        member: Some(user.person_id),
        device: &device,
        site,
        client_ip: &client_ip,
        route_template: "/v1/auth/totp/verify",
        now,
    };
    let permit = guess.begin(&state).await?;

    let step = match state
        .totp
        .verify_code_pure(&secret, &req.code, now, active.last_accepted_step)
    {
        Ok(step) => step,
        Err(err) => {
            return Err(guess.fail(&state, permit, err).await);
        }
    };

    if let Err(err) = state
        .factors
        .record_totp_step_durable(user.person_id, active.credential_version, step)
        .await
    {
        return Err(guess.fail(&state, permit, err).await);
    }

    permit.succeeded().await?;
    reopen_unknown_devices(&*state.attempts, user.person_id, GuessMethod::SecondFactor).await?;
    let (name, value) = device.remember(&state, user.person_id, DeviceLevel::SecondFactor, now)?;

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            user.tenant_id,
            AuthAuditAction::TotpVerified,
            AuditOutcome::Success,
            now,
        )
        .with_actor(user.person_id)
        .with_session(user.sid),
        "/v1/auth/totp/verify",
        "2xx",
    )
    .await;

    Ok((
        StatusCode::OK,
        [(name, value)],
        Json(TotpVerifyResponse {
            verified: true,
            accepted_step: step,
            credential_version: active.credential_version,
            session: None,
        }),
    )
        .into_response())
}

/// Consume a single-use 128-bit recovery code: `POST /v1/auth/totp/recovery`.
#[utoipa::path(
    post,
    path = "/v1/auth/totp/recovery",
    tag = "second_factor",
    security(("bearer_auth" = [])),
    request_body = RecoveryCodeVerifyRequest,
    responses(
        (status = 200, description = "Recovery code consumed", body = RecoveryCodeVerifyResponse),
        (status = 401, description = "Invalid recovery code", body = ErrorResponse),
        (status = 403, description = "Device confirmation required or interactive user required", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn totp_recovery(
    State(state): State<Arc<AuthRouterState>>,
    InteractiveUserExtractor(user): InteractiveUserExtractor,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<RecoveryCodeVerifyRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;

    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);

    let active = match state
        .factors
        .get_active_totp(user.person_id)
        .await
        .map_err(HttpAuthError::from)?
    {
        Some(active) => active,
        None => {
            record_audit_and_telemetry(
                &state,
                AuthAuditEvent::new(
                    user.tenant_id,
                    AuthAuditAction::TotpFailed,
                    AuditOutcome::Failure,
                    now,
                )
                .with_actor(user.person_id)
                .with_error_code(AuthError::InvalidRecoveryCode.code()),
                "/v1/auth/totp/recovery",
                "4xx",
            )
            .await;
            return Err(HttpAuthError::from(AuthError::InvalidRecoveryCode));
        }
    };

    let guess = GuessRequest {
        method: GuessMethod::SecondFactor,
        tenant_id: user.tenant_id,
        subject: GuessSubject::Person(user.person_id),
        member: Some(user.person_id),
        device: &device,
        site,
        client_ip: &client_ip,
        route_template: "/v1/auth/totp/recovery",
        now,
    };
    let permit = guess.begin_recovery_code(&state, user.person_id).await?;

    let mut set = RecoveryCodeSet::from_hashes(active.recovery_code_hashes);
    let burned = match set.consume(&req.recovery_code) {
        Ok(b) => b,
        Err(err) => {
            return Err(guess.fail(&state, permit, err).await);
        }
    };
    let remaining = match state
        .factors
        .burn_recovery_code(user.person_id, &burned)
        .await
    {
        Ok(rem) => rem,
        Err(err) => {
            return Err(guess.fail(&state, permit, err).await);
        }
    };

    permit.succeeded().await?;
    reopen_unknown_devices(&*state.attempts, user.person_id, GuessMethod::SecondFactor).await?;
    let (name, value) = device.remember(&state, user.person_id, DeviceLevel::SecondFactor, now)?;

    record_audit_and_telemetry(
        &state,
        AuthAuditEvent::new(
            user.tenant_id,
            AuthAuditAction::RecoveryCodeConsumed,
            AuditOutcome::Success,
            now,
        )
        .with_actor(user.person_id)
        .with_session(user.sid),
        "/v1/auth/totp/recovery",
        "2xx",
    )
    .await;

    Ok((
        StatusCode::OK,
        [(name, value)],
        Json(RecoveryCodeVerifyResponse {
            verified: true,
            remaining_recovery_codes: remaining,
        }),
    )
        .into_response())
}
