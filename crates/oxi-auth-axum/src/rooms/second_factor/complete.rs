//! Completion of a pending second-step challenge: TOTP, recovery code, password, or email code.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, Uri};
use axum::response::Response;
use chrono::{DateTime, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::contact::ContactKind;
use oxi_auth_core::dto::{
    ErrorResponse, LoginResponse, MfaCompleteRequest, MfaEmailStartRequest, MfaEmailStartResponse,
};
use oxi_auth_core::factors::EmailOtpPurpose;
use oxi_auth_core::guessing::{GuessMethod, GuessSubject, reopen_unknown_devices};
use oxi_auth_core::one_time::{
    self, CodeCandidate, CodeChannel, CodeClaim, check_code_with, hash_code_id,
};
use oxi_auth_core::password::PasswordCheck;
use oxi_auth_core::people::Member;
use oxi_auth_core::ports::{
    AsyncPasswordHasher, ChallengeAction, CredentialStore, FactorStore, MembershipStore,
};
use oxi_auth_core::secret::{SecretString, domain_hash_hex};
use oxi_auth_core::sign_in::{
    Decision, FirstStep, Proof, Proofs, SignInAttempt, Whereabouts, decide,
};
use oxi_auth_core::totp::{MfaChallengeRecord, RecoveryCodeSet, TotpSecret};
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::{ClientDevice, OptionalPeerAddr, resolve_client_ip};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::rooms::shared::challenge::verify_challenge;
use crate::rooms::shared::codes::{CODE_TTL, Letter, confirm_delivery, second_step_claim};
use crate::rooms::shared::dpop::{request_htu, verify_dpop_for_issuance};
use crate::rooms::shared::issue::{
    PendingSignIn, SignIn, issue_interactive_session_response, whereabouts_of,
};
use crate::rooms::shared::limits::{
    GuessRequest, NetworkCheck, enforce_rate_limit, judged_by_failures,
};
use crate::rooms::shared::member_code::{MemberCode, has_sign_in_email, main_email};
use crate::rooms::shared::password::has_leaked;
use crate::sites::{CurrentSite, Site};
use crate::state::AuthRouterState;

pub(super) const MFA_EMAIL_START_PATH: &str = "/v1/auth/mfa/email/start";
const COMPLETE_PATH: &str = "/v1/auth/mfa/complete";

async fn pending_at(
    state: &AuthRouterState,
    id: &str,
    site: &Site,
    now: DateTime<Utc>,
) -> Result<(MfaChallengeRecord, Uuid), HttpAuthError> {
    let pending = one_time::read::<_, PendingSignIn>(&*state.one_time, id, now)
        .await?
        .ok_or(AuthError::InvalidMfaChallenge)?;
    let place = site.place_for(pending.challenge.tenant_id)?;
    if pending.place_id.unwrap_or(pending.challenge.tenant_id) != place {
        return Err(AuthError::InvalidMfaChallenge.into());
    }
    Ok((pending.challenge, place))
}

/// Send a second-step email code for an active challenge: `POST /v1/auth/mfa/email/start`.
///
/// Uses [`MemberCode`] with purpose `second_step` and [`Letter::BeforeTheAnswer`]: the person has
/// already proved the first step, so mail delivery errors are reported directly.
#[utoipa::path(
    post,
    path = "/v1/auth/mfa/email/start",
    tag = "second_factor",
    params(
        ("X-Auth-Challenge" = Option<String>, Header, description = "Optional vendor-agnostic anti-bot challenge assertion evaluated by ChallengeGate"),
    ),
    request_body = MfaEmailStartRequest,
    responses(
        (status = 200, description = "Second-step email code sent", body = MfaEmailStartResponse),
        (status = 401, description = "Invalid MFA challenge", body = ErrorResponse),
        (status = 403, description = "Challenge required, way turned off, or not from trusted place", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Mail sender or backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn mfa_email_start(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<MfaEmailStartRequest>,
) -> Result<Json<MfaEmailStartResponse>, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    verify_challenge(
        &state,
        &headers,
        ChallengeAction::EmailOtpStart,
        &client_ip,
        site.host(),
    )
    .await?;
    let ip_hash = domain_hash_hex("oxi-auth.rl-bucket.v1", client_ip.as_bytes());
    enforce_rate_limit(
        &state,
        &format!("mfa_email_start_ip:{ip_hash}"),
        state.network_requests,
        None,
        MFA_EMAIL_START_PATH,
        now,
    )
    .await?;

    let check = NetworkCheck {
        area: "mfa_email_start",
        client_ip: &client_ip,
        tenant_id: None,
        route_template: MFA_EMAIL_START_PATH,
        now,
    };
    judged_by_failures(&state, check, async {
        let (challenge, place_id) = pending_at(&state, &req.mfa_challenge_id, site, now).await?;
        let member = state
            .memberships
            .find_member(challenge.tenant_id, challenge.person_id)
            .await?
            .filter(Member::is_active)
            .ok_or(AuthError::SessionRevoked)?;
        check_challenge_epochs(&challenge, &member)?;
        let ways = state
            .factors
            .ways_of(challenge.tenant_id, challenge.person_id)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;

        let from = if ways.only_from_trusted {
            whereabouts_of(&state, challenge.tenant_id, &device, now).await?
        } else {
            Whereabouts::Elsewhere
        };
        let proofs = Proofs::parse(challenge.primary_amr.iter().map(String::as_str));
        if proofs.iter().any(|proof| matches!(proof, Proof::Own(_)))
            && !state.sign_in_rules.is_open(FirstStep::Own)
        {
            return Err(AuthError::WayTurnedOff.into());
        }
        let attempt = SignInAttempt {
            ways,
            proofs: &proofs,
            from,
            device: None,
            now,
        };
        match decide(&attempt, &state.sign_in_rules) {
            Decision::Prove(steps) if steps.contains(&Proof::EmailCode) => {}
            Decision::NotFromHere => return Err(AuthError::NotFromTrustedPlace.into()),
            Decision::NothingProved => return Err(AuthError::WayTurnedOff.into()),
            _ if !state.sign_in_rules.admits_address(ContactKind::Email)
                || !state.sign_in_rules.email_code_counts =>
            {
                return Err(AuthError::WayTurnedOff.into());
            }
            _ => return Err(AuthError::EmailOtpNotMfa.into()),
        }

        let email = main_email(&state, member.person_id)
            .await?
            .ok_or(AuthError::InvalidMfaChallenge)?;
        let email_challenge_id = MemberCode {
            member: &member,
            place_id,
            purpose: EmailOtpPurpose::SecondStep,
            claim: Some(second_step_claim(
                &state, &challenge, place_id, &email, &device, &client_ip, now,
            )?),
            language: req.language,
            letter: Letter::BeforeTheAnswer,
            device: &device,
            client_ip: &client_ip,
            route_template: MFA_EMAIL_START_PATH,
            now,
        }
        .send(&state, &email)
        .await?;

        let expires_in_secs = u64::try_from(CODE_TTL.num_seconds().max(1)).unwrap_or(600);
        Ok(Json(MfaEmailStartResponse {
            email_challenge_id,
            expires_in_secs,
        }))
    })
    .await
}

enum SubmittedFactor {
    Totp(String),
    RecoveryCode(String),
    Password(String),
    EmailCode { challenge_id: String, code: String },
}

impl SubmittedFactor {
    fn parse(req: MfaCompleteRequest) -> Result<Self, HttpAuthError> {
        let missing = || {
            HttpAuthError::bad_request(
                "missing_mfa_factor",
                "provide exactly one of: code, recovery_code, password, or email_challenge_id with email_code",
            )
        };
        let email = match (req.email_challenge_id, req.email_code) {
            (Some(challenge_id), Some(code)) => Some((challenge_id, code)),
            (None, None) => None,
            _ => return Err(missing()),
        };
        let count = usize::from(req.code.is_some())
            + usize::from(req.recovery_code.is_some())
            + usize::from(req.password.is_some())
            + usize::from(email.is_some());
        if count != 1 {
            return Err(missing());
        }
        if let Some(code) = req.code {
            Ok(Self::Totp(code))
        } else if let Some(code) = req.recovery_code {
            Ok(Self::RecoveryCode(code))
        } else if let Some(password) = req.password {
            Ok(Self::Password(password))
        } else if let Some((challenge_id, code)) = email {
            Ok(Self::EmailCode { challenge_id, code })
        } else {
            Err(missing())
        }
    }

    const fn proof(&self) -> Proof {
        match self {
            Self::Totp(_) => Proof::Totp,
            Self::RecoveryCode(_) => Proof::RecoveryCode,
            Self::Password(_) => Proof::Password,
            Self::EmailCode { .. } => Proof::EmailCode,
        }
    }
}

/// Second-step completion endpoint: `POST /v1/auth/mfa/complete`.
///
/// Accepts TOTP, recovery code, password, or second-step email code, then re-asks [`decide`] with
/// all proved methods before consuming the challenge and issuing a session. When the challenge asks
/// for a passkey (`methods: ["passkey"]`), the client completes authentication via
/// `POST /v1/auth/passkeys/auth/start` and `/v1/auth/passkeys/auth/finish` instead.
#[utoipa::path(
    post,
    path = "/v1/auth/mfa/complete",
    tag = "second_factor",
    params(
        ("DPoP" = Option<String>, Header, description = "Optional or required RFC 9449 DPoP proof JWT when DpopMode is enabled"),
    ),
    request_body = MfaCompleteRequest,
    responses(
        (status = 200, description = "Second factor verified and interactive session opened", body = LoginResponse),
        (status = 400, description = "Missing MFA factor", body = ErrorResponse),
        (status = 401, description = "Invalid challenge, code, or DPoP proof", body = ErrorResponse),
        (status = 403, description = "Device confirmation required or cross-site check refused", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn mfa_complete(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    uri: Uri,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<MfaCompleteRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let htu = request_htu(site, Some(&uri), COMPLETE_PATH);
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    let challenge_id = req.mfa_challenge_id.clone();
    let submitted = SubmittedFactor::parse(req)?;

    let check = NetworkCheck {
        area: "mfa_complete",
        client_ip: &client_ip,
        tenant_id: None,
        route_template: COMPLETE_PATH,
        now,
    };
    judged_by_failures(&state, check, async {
        let (challenge, _) = pending_at(&state, &challenge_id, site, now).await?;
        let user = state
            .memberships
            .find_member(challenge.tenant_id, challenge.person_id)
            .await
            .map_err(HttpAuthError::from)?
            .filter(Member::is_active)
            .ok_or_else(|| HttpAuthError::from(AuthError::SessionRevoked))?;
        check_challenge_epochs(&challenge, &user)?;
        let dpop_cnf = verify_dpop_for_issuance(&state, &headers, "POST", &htu, now).await?;

        let ways = state
            .factors
            .ways_of(challenge.tenant_id, challenge.person_id)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;
        let primary_proofs = Proofs::parse(challenge.primary_amr.iter().map(String::as_str));
        if primary_proofs
            .iter()
            .any(|proof| matches!(proof, Proof::Own(_)))
            && !state.sign_in_rules.is_open(FirstStep::Own)
        {
            return Err(AuthError::WayTurnedOff.into());
        }
        let submitted_proof = submitted.proof();

        let from = if ways.only_from_trusted {
            whereabouts_of(&state, challenge.tenant_id, &device, now).await?
        } else {
            Whereabouts::Elsewhere
        };

        // Refuse disallowed second steps before verifying secrets or spending email codes.
        let pre = SignInAttempt {
            ways,
            proofs: &primary_proofs,
            from,
            device: None,
            now,
        };
        match decide(&pre, &state.sign_in_rules) {
            Decision::Enter(_) => {}
            Decision::Prove(steps) if steps.contains(&submitted_proof) => {}
            Decision::NotFromHere => return Err(AuthError::NotFromTrustedPlace.into()),
            Decision::NothingProved => return Err(AuthError::WayTurnedOff.into()),
            Decision::Prove(_) | Decision::SetUp(_) => {
                return Err(refuse_step(&state, &submitted_proof));
            }
        }

        let password_change_advised = verify_submitted_factor(
            &state, &challenge, site, &device, &client_ip, submitted, now,
        )
        .await?;

        let mut amr = challenge.primary_amr;
        let proof_name = submitted_proof.to_string();
        if !amr.iter().any(|existing| existing == &proof_name) {
            amr.push(proof_name);
        }

        // Re-read ways and re-ask `decide()` with all verified proofs together.
        let fresh_ways = state
            .factors
            .ways_of(challenge.tenant_id, challenge.person_id)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;
        let final_from = if fresh_ways.only_from_trusted {
            whereabouts_of(&state, challenge.tenant_id, &device, now).await?
        } else {
            Whereabouts::Elsewhere
        };
        let all_proofs = Proofs::parse(amr.iter().map(String::as_str));
        let final_attempt = SignInAttempt {
            ways: fresh_ways,
            proofs: &all_proofs,
            from: final_from,
            device: None,
            now,
        };
        match decide(&final_attempt, &state.sign_in_rules) {
            Decision::Enter(_) => {}
            Decision::NotFromHere => return Err(AuthError::NotFromTrustedPlace.into()),
            Decision::NothingProved => return Err(AuthError::WayTurnedOff.into()),
            Decision::Prove(_) | Decision::SetUp(_) => return Err(AuthError::StepUpRequired.into()),
        }

        // Atomically consume the challenge so concurrent completions cannot double-issue a session.
        let consumed =
            one_time::take::<_, MfaChallengeRecord>(&*state.one_time, &challenge_id, now)
                .await
                .map_err(HttpAuthError::from)?
                .ok_or_else(|| HttpAuthError::from(AuthError::InvalidMfaChallenge))?;

        let member = state
            .memberships
            .find_member(consumed.tenant_id, consumed.person_id)
            .await
            .map_err(HttpAuthError::from)?
            .filter(Member::is_active)
            .ok_or_else(|| HttpAuthError::from(AuthError::SessionRevoked))?;
        check_challenge_epochs(&consumed, &member)?;

        issue_interactive_session_response(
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
                route_template: COMPLETE_PATH,
                password_change_advised,
            },
        )
        .await
    })
    .await
}

fn check_challenge_epochs(
    challenge: &MfaChallengeRecord,
    member: &Member,
) -> Result<(), HttpAuthError> {
    if challenge
        .person_epoch
        .is_some_and(|epoch| epoch != member.person_epoch)
        || challenge
            .membership_epoch
            .is_some_and(|epoch| epoch != member.session_epoch)
    {
        return Err(AuthError::SessionRevoked.into());
    }
    Ok(())
}

fn refuse_step(state: &AuthRouterState, proof: &Proof) -> HttpAuthError {
    match proof {
        Proof::EmailCode
            if !state.sign_in_rules.admits_address(ContactKind::Email)
                || !state.sign_in_rules.email_code_counts =>
        {
            AuthError::WayTurnedOff.into()
        }
        Proof::EmailCode => AuthError::EmailOtpNotMfa.into(),
        Proof::Password if !state.sign_in_rules.starts_with(&Proof::Password) => {
            AuthError::WayTurnedOff.into()
        }
        _ => AuthError::StepUpRequired.into(),
    }
}

/// Verify the submitted factor and return whether a password change is advised.
async fn verify_submitted_factor(
    state: &AuthRouterState,
    challenge: &MfaChallengeRecord,
    site: &Site,
    device: &ClientDevice,
    client_ip: &str,
    submitted: SubmittedFactor,
    now: DateTime<Utc>,
) -> Result<bool, HttpAuthError> {
    match submitted {
        SubmittedFactor::Totp(code) => {
            let active_totp = state
                .factors
                .get_active_totp(challenge.person_id)
                .await
                .map_err(HttpAuthError::from)?
                .ok_or_else(|| HttpAuthError::from(AuthError::InvalidMfaChallenge))?;
            // Everything that can fail for our own reasons comes before the attempt is counted.
            let secret = {
                let sealing = state.sealing_keys.read().map_err(|_| {
                    HttpAuthError::from(AuthError::SealingError("sealing lock poisoned".to_owned()))
                })?;
                TotpSecret::open_from_rest(
                    &sealing,
                    &active_totp.encrypted_seed,
                    &state.deployment_realm,
                    challenge.person_id,
                    active_totp.credential_version,
                    now,
                )
                .map_err(HttpAuthError::from)?
            };
            let guess = guess_request(
                GuessMethod::SecondFactor,
                challenge,
                site,
                device,
                client_ip,
                now,
            );
            let permit = guess.begin(state).await?;
            let step = match state.totp.verify_code_pure(
                &secret,
                &code,
                now,
                active_totp.last_accepted_step,
            ) {
                Ok(step) => step,
                Err(err) => return Err(guess.fail(state, permit, err).await),
            };
            if let Err(err) = state
                .factors
                .record_totp_step_durable(challenge.person_id, active_totp.credential_version, step)
                .await
            {
                return Err(guess.fail(state, permit, err).await);
            }
            permit.succeeded().await?;
            reopen_unknown_devices(
                &*state.attempts,
                challenge.person_id,
                GuessMethod::SecondFactor,
            )
            .await?;
            Ok(false)
        }
        SubmittedFactor::RecoveryCode(recovery_code) => {
            let active_totp = state
                .factors
                .get_active_totp(challenge.person_id)
                .await
                .map_err(HttpAuthError::from)?
                .ok_or_else(|| HttpAuthError::from(AuthError::InvalidMfaChallenge))?;
            // A 128-bit recovery code shares the recent window but is never blocked by TOTP's
            // 100-failures-in-a-row lock.
            let guess = guess_request(
                GuessMethod::SecondFactor,
                challenge,
                site,
                device,
                client_ip,
                now,
            );
            let permit = guess
                .begin_recovery_code(state, challenge.person_id)
                .await?;
            let mut set = RecoveryCodeSet::from_hashes(active_totp.recovery_code_hashes);
            let burned = match set.consume(&recovery_code) {
                Ok(b) => b,
                Err(err) => return Err(guess.fail(state, permit, err).await),
            };
            if let Err(err) = state
                .factors
                .burn_recovery_code(challenge.person_id, &burned)
                .await
            {
                return Err(guess.fail(state, permit, err).await);
            }
            permit.succeeded().await?;
            reopen_unknown_devices(
                &*state.attempts,
                challenge.person_id,
                GuessMethod::SecondFactor,
            )
            .await?;
            Ok(false)
        }
        SubmittedFactor::Password(raw_password) => {
            let stored = state.credentials.password_of(challenge.person_id).await?;
            let guess = guess_request(
                GuessMethod::Password,
                challenge,
                site,
                device,
                client_ip,
                now,
            );
            let permit = guess.begin(state).await?;
            let password = SecretString::new(raw_password);
            let check = match state
                .password_hasher
                .check_sign_in(
                    password.clone(),
                    stored.as_ref().map(|s| s.hash.expose_secret().to_owned()),
                )
                .await
            {
                Ok(check) => check,
                Err(err) => return Err(guess.fail(state, permit, err).await),
            };
            let (PasswordCheck::Accepted { replacement }, Some(stored)) = (check, stored) else {
                return Err(guess
                    .fail(state, permit, AuthError::InvalidCredentials)
                    .await);
            };
            permit.succeeded().await?;
            if let Some(new) = replacement
                && state
                    .credentials
                    .upgrade_password_hash(
                        challenge.person_id,
                        stored.version,
                        SecretString::new(new),
                    )
                    .await
                    .is_err()
            {
                tracing::warn!(
                    name: "password_hash_not_replaced",
                    target: "oxi_auth.passwords",
                    error_category = "database",
                    "a password hash could not be replaced after a second step; the next one tries again"
                );
            }
            Ok(has_leaked(state, &password).await)
        }
        SubmittedFactor::EmailCode {
            challenge_id: email_challenge_id,
            code,
        } => {
            let check = NetworkCheck {
                area: "email_code",
                client_ip,
                tenant_id: Some(challenge.tenant_id),
                route_template: COMPLETE_PATH,
                now,
            };
            let verified = judged_by_failures(state, check, async {
                let checked = check_code_with(
                    &*state.one_time,
                    CodeCandidate {
                        id: &email_challenge_id,
                        channel: CodeChannel::Email,
                        purpose: EmailOtpPurpose::SecondStep.into(),
                        code: &code,
                        mac_secret: state.pseudonym_salt.expose_secret().as_bytes(),
                        now,
                    },
                    |stored| {
                        if stored.tenant_id != challenge.tenant_id
                            || stored.person_id != Some(challenge.person_id)
                        {
                            return Err(AuthError::InvalidEmailOtp);
                        }
                        let Some(CodeClaim::EmailSecondStep {
                            sign_in_hash,
                            place,
                            ..
                        }) = &stored.claim
                        else {
                            return Err(AuthError::InvalidEmailOtp);
                        };
                        if *place != site.place_for(challenge.tenant_id)?
                            || *sign_in_hash != hash_code_id(&challenge.challenge_id)
                        {
                            return Err(AuthError::InvalidEmailOtp);
                        }
                        Ok(())
                    },
                )
                .await?;
                if !has_sign_in_email(state, challenge.person_id, &checked.target_hash).await? {
                    return Err(AuthError::InvalidEmailOtp.into());
                }
                Ok(checked)
            })
            .await?;
            if let Some(claim) = &verified.claim {
                confirm_delivery(state, claim).await?;
            }
            record_audit_and_telemetry(
                state,
                AuthAuditEvent::new(
                    verified.tenant_id,
                    AuthAuditAction::EmailOtpVerified,
                    AuditOutcome::Success,
                    now,
                )
                .with_actor(challenge.person_id),
                COMPLETE_PATH,
                "2xx",
            )
            .await;
            Ok(false)
        }
    }
}

fn guess_request<'a>(
    method: GuessMethod,
    challenge: &MfaChallengeRecord,
    site: &'a Site,
    device: &'a ClientDevice,
    client_ip: &'a str,
    now: DateTime<Utc>,
) -> GuessRequest<'a> {
    GuessRequest {
        method,
        tenant_id: challenge.tenant_id,
        subject: GuessSubject::Person(challenge.person_id),
        member: Some(challenge.person_id),
        device,
        site,
        client_ip,
        route_template: COMPLETE_PATH,
        now,
    }
}
