//! Session issuance and token signing.

use axum::Json;
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::claims::{AccessTokenSpec, IdTokenSpec, MfaEnrollmentSpec};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::device::DeviceLevel;
use oxi_auth_core::dpop::ConfirmationClaim;
use oxi_auth_core::dto::{LoginResponse, MfaChallengeResponse, MfaEnrollmentRequiredResponse};
use oxi_auth_core::one_time;
use oxi_auth_core::people::Member;
use oxi_auth_core::ports::{FactorStore, MembershipStore, SessionStore, TrustedPlaceStore};
use oxi_auth_core::refresh::RefreshRow;
use oxi_auth_core::secret::{SealingKeyRing, SecretString};
use oxi_auth_core::session::{NewSession, has_second_factor};
use oxi_auth_core::sign_in::{
    Decision, FirstStep, Proof, Proofs, SignInAttempt, TrustedPlaces, Whereabouts, decide,
};
use oxi_auth_core::totp::{
    DEFAULT_MFA_ENROLLMENT_SESSION_TTL_SECS, MfaChallengeRecord, MfaEnrollmentSessionRecord,
};
use oxi_auth_core::{AuthError, AuthResult, OsEntropy};
use oxi_auth_verify_core::PrincipalKind;
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::extractors::ClientDevice;
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::sites::Site;
use crate::state::AuthRouterState;

/// Store the resolved place alongside the original record without changing the public DTO.
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct PendingSignIn {
    #[serde(flatten)]
    pub(crate) challenge: MfaChallengeRecord,
    #[serde(default)]
    pub(crate) place_id: Option<Uuid>,
}

impl one_time::OneTimeRecord for PendingSignIn {
    const KIND: &'static str = MfaChallengeRecord::KIND;

    fn id_mut(&mut self) -> &mut String {
        self.challenge.id_mut()
    }
    fn tenant_id(&self) -> Uuid {
        self.challenge.tenant_id
    }
    fn person_id(&self) -> Option<Uuid> {
        Some(self.challenge.person_id)
    }
    fn expires_at(&self) -> DateTime<Utc> {
        self.challenge.expires_at
    }
}

/// Everything a session is made from. Every way to sign in ends here.
pub(crate) struct SignIn<'a> {
    pub(crate) member: &'a Member,
    /// Where the person signs in.
    pub(crate) site: &'a Site,
    pub(crate) device: &'a ClientDevice,
    /// Accepted by [`admit_client`] in the first step and kept in its single-use record since.
    ///
    /// [`admit_client`]: super::client::admit_client
    pub(crate) client: ClientKind,
    pub(crate) client_id: &'a str,
    /// What exactly the person has proved, for example `pwd`, `totp`, `oauth:apple`.
    pub(crate) methods: Vec<String>,
    pub(crate) sender_binding_hash: Option<String>,
    /// Optional RFC 9449 DPoP key confirmation claim bound into the issued access token.
    pub(crate) dpop_cnf: Option<ConfirmationClaim>,
    pub(crate) issue_id_token: bool,
    pub(crate) nonce: Option<String>,
    pub(crate) now: DateTime<Utc>,
    pub(crate) route_template: &'static str,
    /// See `LoginResponse::password_change_advised`.
    pub(crate) password_change_advised: bool,
}

pub(crate) struct SignTokenInput<'a> {
    pub(crate) member: &'a Member,
    pub(crate) client_id: &'a str,
    /// Where the session was opened. A service that checks the token itself believes it.
    pub(crate) place_id: Uuid,
    pub(crate) sid: &'a str,
    pub(crate) auth_time: DateTime<Utc>,
    pub(crate) amr: Vec<String>,
    pub(crate) dpop_cnf: Option<ConfirmationClaim>,
    pub(crate) issue_id_token: bool,
    pub(crate) nonce: Option<String>,
    pub(crate) now: DateTime<Utc>,
}

/// Complete primary authentication (password, OAuth, or Telegram) while strictly enforcing
/// active TOTP challenges, active passkey MFA factors, AND the second factor a membership requires.
pub(crate) async fn complete_primary_auth_or_mfa(
    state: &AuthRouterState,
    input: SignIn<'_>,
) -> Result<Response, HttpAuthError> {
    match second_step_response(state, &input).await? {
        Some(resp) => Ok(resp),
        None => issue_interactive_session_response(state, input).await,
    }
}

/// Resolve whether `device` is inside a trusted place of `tenant_id`, combining project-wide
/// networks, active organization networks, and revocable trusted computers.
pub(crate) async fn whereabouts_of(
    state: &AuthRouterState,
    tenant_id: Uuid,
    device: &ClientDevice,
    now: DateTime<Utc>,
) -> Result<Whereabouts, HttpAuthError> {
    let mut networks = state.trusted_networks.clone();
    let org_networks = state.trusted_places.list_active_networks(tenant_id).await?;
    networks.extend(org_networks.into_iter().map(|record| record.network));
    let known_computer = match device.trusted_computer_hash() {
        Some(hash) => {
            state
                .trusted_places
                .is_trusted_computer(tenant_id, hash, now)
                .await?
        }
        None => false,
    };
    let places = TrustedPlaces {
        networks,
        rule: state.sign_in_rules.trusted_place,
    };
    Ok(places.locate(device.client_address(), known_computer))
}

/// Answer for a person who has to do one more step before getting a session: prove another
/// factor or enroll one. `None` means that the session may be issued.
///
/// When this returns `202 Accepted` with `methods: ["passkey"]`, the client finishes sign-in
/// through `POST /v1/auth/passkeys/auth/start` and `/v1/auth/passkeys/auth/finish`, because a
/// passkey satisfies both steps by itself.
pub(crate) async fn second_step_response(
    state: &AuthRouterState,
    input: &SignIn<'_>,
) -> Result<Option<Response>, HttpAuthError> {
    // The site of another organization refuses before it asks for a second factor.
    input.site.place_for(input.member.tenant_id)?;
    let ways = state
        .factors
        .ways_of(input.member.tenant_id, input.member.person_id)
        .await?
        .ok_or(AuthError::InvalidCredentials)?;

    let from = if ways.only_from_trusted {
        whereabouts_of(state, input.member.tenant_id, input.device, input.now).await?
    } else {
        Whereabouts::Elsewhere
    };

    let proofs = Proofs::parse(input.methods.iter().map(String::as_str));
    let attempt = SignInAttempt {
        ways,
        proofs: &proofs,
        from,
        device: None,
        now: input.now,
    };

    match decide(&attempt, &state.sign_in_rules) {
        Decision::Enter(_) => Ok(None),
        Decision::Prove(steps) => {
            let methods: Vec<String> = steps.iter().map(ToString::to_string).collect();
            let challenge_id = MfaChallengeRecord::generate_id();
            let expires_at = input
                .now
                .checked_add_signed(state.mfa_challenge_ttl)
                .unwrap_or(DateTime::<Utc>::MAX_UTC);
            let record = MfaChallengeRecord {
                challenge_id: challenge_id.clone(),
                tenant_id: input.member.tenant_id,
                person_id: input.member.person_id,
                client_id: input.client_id.to_owned(),
                client: input.client,
                issue_id_token: input.issue_id_token,
                nonce: input.nonce.clone(),
                person_epoch: Some(input.member.person_epoch),
                membership_epoch: Some(input.member.session_epoch),
                sender_binding_hash: input.sender_binding_hash.clone(),
                methods: methods.clone(),
                primary_amr: input.methods.clone(),
                expires_at,
            };
            let pending = PendingSignIn {
                place_id: Some(input.site.place_for(record.tenant_id)?),
                challenge: record,
            };
            one_time::put(&*state.one_time, pending, input.now)
                .await
                .map_err(HttpAuthError::from)?;

            record_audit_and_telemetry(
                state,
                AuthAuditEvent::new(
                    input.member.tenant_id,
                    AuthAuditAction::MfaChallengeIssued,
                    AuditOutcome::Success,
                    input.now,
                )
                .with_actor(input.member.person_id),
                input.route_template,
                "2xx",
            )
            .await;

            let expires_in_secs =
                u64::try_from(state.mfa_challenge_ttl.num_seconds().max(1)).unwrap_or(300);
            Ok(Some(
                (
                    StatusCode::ACCEPTED,
                    Json(MfaChallengeResponse {
                        mfa_required: true,
                        mfa_challenge_id: challenge_id,
                        methods,
                        expires_in_secs,
                        tenant_id: input.member.tenant_id,
                        person_id: input.member.person_id,
                        password_change_advised: input.password_change_advised,
                    }),
                )
                    .into_response(),
            ))
        }
        Decision::SetUp(additions) => {
            let allowed_methods: Vec<String> =
                additions.iter().map(|s| s.as_str().to_owned()).collect();
            let enrollment_sid = MfaEnrollmentSessionRecord::generate_sid();
            let ttl = Duration::seconds(DEFAULT_MFA_ENROLLMENT_SESSION_TTL_SECS);
            let expires_at = input
                .now
                .checked_add_signed(ttl)
                .unwrap_or(DateTime::<Utc>::MAX_UTC);
            let session_record = MfaEnrollmentSessionRecord {
                enrollment_sid: enrollment_sid.clone(),
                tenant_id: input.member.tenant_id,
                person_id: input.member.person_id,
                client_id: input.client_id.to_owned(),
                client: input.client,
                primary_amr: input.methods.clone(),
                sender_binding_hash: input.sender_binding_hash.clone(),
                issue_id_token: input.issue_id_token,
                nonce: input.nonce.clone(),
                user_security_epoch: input.member.person_epoch,
                membership_epoch: Some(input.member.session_epoch),
                auth_time: input.now,
                expires_at,
            };
            one_time::put(&*state.one_time, session_record, input.now)
                .await
                .map_err(HttpAuthError::from)?;

            let enrollment_token = state
                .jwt
                .issue_mfa_enrollment_token(
                    MfaEnrollmentSpec {
                        person_id: input.member.person_id,
                        tenant_id: input.member.tenant_id,
                        client_id: input.client_id.to_owned(),
                        enrollment_sid: enrollment_sid.clone(),
                        primary_amr: input.methods.clone(),
                        auth_time: input.now,
                    },
                    input.now,
                    ttl,
                )
                .map_err(HttpAuthError::from)?;

            record_audit_and_telemetry(
                state,
                AuthAuditEvent::new(
                    input.member.tenant_id,
                    AuthAuditAction::MfaEnrollmentRequired,
                    AuditOutcome::Success,
                    input.now,
                )
                .with_actor(input.member.person_id)
                .with_session(enrollment_sid.clone()),
                input.route_template,
                "2xx",
            )
            .await;

            let expires_in_secs = u64::try_from(ttl.num_seconds().max(1)).unwrap_or(600);
            Ok(Some(
                (
                    StatusCode::ACCEPTED,
                    Json(MfaEnrollmentRequiredResponse {
                        mfa_enrollment_required: true,
                        enrollment_token,
                        token_type: "Bearer".to_owned(),
                        expires_in_secs,
                        allowed_methods,
                        session_id: enrollment_sid,
                        tenant_id: input.member.tenant_id,
                        person_id: input.member.person_id,
                        password_change_advised: input.password_change_advised,
                    }),
                )
                    .into_response(),
            ))
        }
        Decision::NotFromHere => {
            record_audit_and_telemetry(
                state,
                AuthAuditEvent::new(
                    input.member.tenant_id,
                    AuthAuditAction::AccessDenied,
                    AuditOutcome::Denied,
                    input.now,
                )
                .with_actor(input.member.person_id)
                .with_error_code(AuthError::NotFromTrustedPlace.code()),
                input.route_template,
                "4xx",
            )
            .await;
            Err(AuthError::NotFromTrustedPlace.into())
        }
        Decision::NothingProved => Err(AuthError::WayTurnedOff.into()),
    }
}

/// Parameters for validating a mandatory MFA enrollment upgrade against current rules,
/// security epochs, and trusted places.
pub(crate) struct EnrollmentUpgrade<'a> {
    pub(crate) enrollment: &'a MfaEnrollmentSessionRecord,
    pub(crate) site: &'a Site,
    pub(crate) device: &'a ClientDevice,
    pub(crate) added_proof: Proof,
    /// `false` before mutating factors (simulates the added factor in `Ways` and refuses if a
    /// strong factor already exists); `true` after mutating factors.
    pub(crate) already_added: bool,
    pub(crate) now: DateTime<Utc>,
    pub(crate) route_template: &'static str,
}

/// Verify that a mandatory MFA enrollment session is still valid for the active member, both
/// epochs still match, the original first step is still allowed under current [`SignInRules`],
/// and [`decide`] admits the resulting proofs (including trusted places).
pub(crate) async fn verify_enrollment_upgrade(
    state: &AuthRouterState,
    check: EnrollmentUpgrade<'_>,
) -> Result<Member, HttpAuthError> {
    let enr = check.enrollment;
    check.site.place_for(enr.tenant_id)?;
    let member = state
        .memberships
        .find_member(enr.tenant_id, enr.person_id)
        .await?
        .filter(Member::is_active)
        .ok_or(AuthError::SessionRevoked)?;
    if enr.user_security_epoch != member.person_epoch
        || enr
            .membership_epoch
            .is_some_and(|epoch| epoch != member.session_epoch)
    {
        return Err(AuthError::SessionRevoked.into());
    }

    let primary_proofs = Proofs::parse(enr.primary_amr.iter().map(String::as_str));
    if !primary_proofs
        .iter()
        .any(|proof| state.sign_in_rules.starts_with(proof))
    {
        return Err(AuthError::WayTurnedOff.into());
    }
    if primary_proofs
        .iter()
        .any(|proof| matches!(proof, Proof::Own(_)))
        && !state.sign_in_rules.is_open(FirstStep::Own)
    {
        return Err(AuthError::WayTurnedOff.into());
    }

    let mut ways = state
        .factors
        .ways_of(enr.tenant_id, enr.person_id)
        .await?
        .ok_or(AuthError::SessionRevoked)?;
    if !check.already_added {
        if ways.has_strong() {
            return Err(AuthError::StepUpRequired.into());
        }
        match check.added_proof {
            Proof::Totp => ways.totp = true,
            Proof::Passkey => ways.passkey = true,
            _ => {}
        }
    }

    let from = if ways.only_from_trusted {
        whereabouts_of(state, enr.tenant_id, check.device, check.now).await?
    } else {
        Whereabouts::Elsewhere
    };

    let mut amr = enr.primary_amr.clone();
    let added = check.added_proof.to_string();
    if !amr.iter().any(|existing| existing == &added) {
        amr.push(added);
    }
    let proofs = Proofs::parse(amr.iter().map(String::as_str));
    let attempt = SignInAttempt {
        ways,
        proofs: &proofs,
        from,
        device: None,
        now: check.now,
    };
    match decide(&attempt, &state.sign_in_rules) {
        Decision::Enter(_) => Ok(member),
        Decision::NotFromHere => {
            record_audit_and_telemetry(
                state,
                AuthAuditEvent::new(
                    enr.tenant_id,
                    AuthAuditAction::AccessDenied,
                    AuditOutcome::Denied,
                    check.now,
                )
                .with_actor(enr.person_id)
                .with_error_code(AuthError::NotFromTrustedPlace.code()),
                check.route_template,
                "4xx",
            )
            .await;
            Err(AuthError::NotFromTrustedPlace.into())
        }
        Decision::NothingProved => Err(AuthError::WayTurnedOff.into()),
        Decision::Prove(_) | Decision::SetUp(_) => Err(AuthError::StepUpRequired.into()),
    }
}

/// The session with the headers that hand it to the client: the refresh cookie of a browser and the
/// mark that makes this device known from now on.
pub(crate) async fn create_interactive_session_artifacts(
    state: &AuthRouterState,
    input: SignIn<'_>,
) -> Result<(LoginResponse, HeaderMap), HttpAuthError> {
    let place_id = input.site.place_for(input.member.tenant_id)?;
    let origin = input.site.origin().to_owned();
    let refresh = RefreshRow::open(Uuid::now_v7(), origin, &OsEntropy, input.now)?;
    let session_id = refresh.stored().session_id;
    let refresh_token = refresh.issue(&refresh_keys(state)?)?;

    let known = input.device.recognise(
        state,
        input.member.person_id,
        DeviceLevel::FirstStep,
        input.now,
    )?;
    let is_news = known.is_none() && state.people_rules.new_device_letters;
    let new_device = is_news.then(|| input.device.name().clone());
    let dpop_jkt = input.dpop_cnf.as_ref().map(|cnf| cnf.jkt.clone());
    state
        .sessions
        .open_session(NewSession {
            tenant_id: input.member.tenant_id,
            place_id,
            membership_id: input.member.membership_id,
            person_id: input.member.person_id,
            refresh,
            client_id: input.client_id.to_owned(),
            client: input.client,
            person_epoch: input.member.person_epoch,
            membership_epoch: input.member.session_epoch,
            methods: input.methods.clone(),
            device_name: input.device.session_name(),
            sender_binding_hash: input.sender_binding_hash,
            dpop_jkt,
            new_device,
            now: input.now,
            idle_ttl: state.refresh_idle_ttl,
            lifetime: state.refresh_absolute_ttl,
        })
        .await
        .map_err(HttpAuthError::from)?;

    let sid = session_id.to_string();
    let is_dpop = input.dpop_cnf.is_some();
    let (access_token, id_token_jwt, expires_in_secs) = sign_interactive_tokens(
        state,
        SignTokenInput {
            member: input.member,
            client_id: input.client_id,
            place_id,
            sid: &sid,
            auth_time: input.now,
            amr: input.methods.clone(),
            dpop_cnf: input.dpop_cnf,
            issue_id_token: input.issue_id_token,
            nonce: input.nonce,
            now: input.now,
        },
    )?;

    record_audit_and_telemetry(
        state,
        AuthAuditEvent::new(
            input.member.tenant_id,
            AuthAuditAction::LoginSucceeded,
            AuditOutcome::Success,
            input.now,
        )
        .with_actor(input.member.person_id)
        .with_session(sid),
        input.route_template,
        "2xx",
    )
    .await;

    let (mut headers, refresh_token) =
        session_transport(state, input.client, &refresh_token, &access_token, is_dpop)?;
    let device_level = if has_second_factor(&input.methods) {
        DeviceLevel::SecondFactor
    } else {
        DeviceLevel::FirstStep
    };
    let (name, value) =
        input
            .device
            .remember(state, input.member.person_id, device_level, input.now)?;
    headers.append(name, value);

    let body = LoginResponse {
        access_token,
        token_type: if is_dpop { "DPoP" } else { "Bearer" }.to_owned(),
        expires_in_secs,
        id_token_jwt,
        refresh_token,
        session_id,
        tenant_id: input.member.tenant_id,
        place_id,
        membership_id: input.member.membership_id,
        person_id: input.member.person_id,
        password_change_advised: input.password_change_advised,
    };
    Ok((body, headers))
}

/// A browser keeps its refresh token in a cookie. Its optional access cookie is Bearer-only,
/// so a DPoP session must clear any Bearer token left by a previous sign-in or refresh.
pub(crate) fn session_transport(
    state: &AuthRouterState,
    client: ClientKind,
    refresh_token: &SecretString,
    access_token: &str,
    is_dpop: bool,
) -> AuthResult<(HeaderMap, Option<String>)> {
    let mut headers = HeaderMap::new();
    if client == ClientKind::App {
        return Ok((headers, Some(refresh_token.expose_secret().to_owned())));
    }
    headers.append(SET_COOKIE, state.refresh_cookie.issue(refresh_token)?);
    if let Some(cookie) = &state.access_token_cookie {
        let value = if is_dpop {
            cookie.removal()
        } else {
            cookie.issue(access_token)?
        };
        headers.append(SET_COOKIE, value);
    }
    Ok((headers, None))
}

/// The keys refresh tokens are signed with, as they are now: a reload may bring others.
pub(crate) fn refresh_keys(state: &AuthRouterState) -> AuthResult<SealingKeyRing> {
    let keys = state.refresh_keys.read();
    let keys =
        keys.map_err(|_| AuthError::SealingError("refresh keys lock poisoned".to_owned()))?;
    Ok(keys.clone())
}

pub(crate) async fn issue_interactive_session_response(
    state: &AuthRouterState,
    input: SignIn<'_>,
) -> Result<Response, HttpAuthError> {
    let (body, headers) = create_interactive_session_artifacts(state, input).await?;
    Ok((StatusCode::OK, headers, Json(body)).into_response())
}

/// The access token, the ID token if asked for, and how many seconds they live.
pub(crate) fn sign_interactive_tokens(
    state: &AuthRouterState,
    input: SignTokenInput<'_>,
) -> AuthResult<(String, Option<String>, u64)> {
    let access_token = state.jwt.issue_access_token(
        &AccessTokenSpec {
            sub: input.member.person_id.to_string(),
            client_id: input.client_id.to_owned(),
            audience: None,
            tenant_id: input.member.tenant_id,
            place_id: input.place_id,
            principal_kind: PrincipalKind::Interactive,
            sid: Some(input.sid.to_owned()),
            membership_ver: Some(input.member.version),
            auth_time: Some(input.auth_time),
            scopes: vec!["openid".to_owned(), "profile".to_owned()],
            amr: input.amr.clone(),
            cnf: input.dpop_cnf,
        },
        input.now,
        state.access_token_ttl,
    )?;

    let id_token_jwt = if input.issue_id_token {
        Some(state.jwt.issue_id_token(
            IdTokenSpec {
                person_id: input.member.person_id,
                tenant_id: input.member.tenant_id,
                client_id: input.client_id.to_owned(),
                nonce: input.nonce,
                auth_time: input.auth_time,
                amr: input.amr,
            },
            input.now,
            state.access_token_ttl,
        )?)
    } else {
        None
    };

    let expires_in_secs =
        u64::try_from(state.access_token_ttl.num_seconds().max(60)).unwrap_or(900);
    Ok((access_token, id_token_jwt, expires_in_secs))
}
