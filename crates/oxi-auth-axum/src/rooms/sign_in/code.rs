//! Sign-in with a code by email: `POST /v1/auth/login/code`.
//!
//! The letter is ordered at `/v1/auth/email-otp/start` with the purpose `sign_in`, or by a way of
//! the project that found the person by a name of its own. Here the code opens the session.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, Uri};
use axum::response::Response;
use chrono::{DateTime, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::dto::{ErrorResponse, LoginCodeRequest, LoginResponse, MfaRequiredResponse};
use oxi_auth_core::one_time::{
    CodeCandidate, CodeChannel, CodeClaim, CodePurpose, check_code_with,
};
use oxi_auth_core::people::Member;
use oxi_auth_core::ports::{ChallengeAction, MembershipStore};
use oxi_auth_core::sign_in::{FirstStep, Proof};

use crate::error::HttpAuthError;
use crate::extractors::{ClientDevice, OptionalPeerAddr, resolve_client_ip};
use crate::rooms::shared::audit::record_audit_and_telemetry;
use crate::rooms::shared::challenge::verify_challenge;
use crate::rooms::shared::client::admit_client;
use crate::rooms::shared::dpop::{request_htu, verify_dpop_for_issuance};
use crate::rooms::shared::issue::{SignIn, complete_primary_auth_or_mfa};
use crate::rooms::shared::limits::{NetworkCheck, judged_by_failures};
use crate::rooms::shared::member_code::has_sign_in_email;
use crate::rooms::shared::sender::verify_request_sender_proof;
use crate::sites::{CurrentSite, Site};
use crate::state::AuthRouterState;

pub(super) const PATH: &str = "/v1/auth/login/code";

#[utoipa::path(
    post,
    path = "/v1/auth/login/code",
    tag = "sign_in",
    params(
        ("X-Auth-Challenge" = Option<String>, Header, description = "Optional vendor-agnostic anti-bot challenge assertion evaluated by ChallengeGate"),
        ("DPoP" = Option<String>, Header, description = "Optional or required RFC 9449 DPoP proof JWT when DpopMode is enabled"),
    ),
    request_body = LoginCodeRequest,
    responses(
        (status = 200, description = "Interactive session opened via email code", body = LoginResponse),
        (status = 202, description = "Second factor verification or enrollment required", body = MfaRequiredResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Invalid or expired code, or invalid DPoP proof", body = ErrorResponse),
        (status = 403, description = "Challenge required, way turned off, or not from trusted place", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn login_with_code(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    uri: Uri,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<LoginCodeRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let client = admit_client(req.client, &headers)?;
    let client_id =
        super::checked_client_id(req.client_id.clone(), state.effective_max_client_id_bytes())?;
    state.sign_in_rules.require_start(&Proof::EmailCode)?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    verify_challenge(
        &state,
        &headers,
        ChallengeAction::Login,
        &client_ip,
        site.host(),
    )
    .await?;
    let check = NetworkCheck {
        area: "email_code",
        client_ip: &client_ip,
        tenant_id: None,
        route_template: PATH,
        now,
    };
    let htu = request_htu(site, Some(&uri), PATH);
    let work = open_with_code(
        &state,
        CodeSignIn {
            headers: &headers,
            site,
            htu: &htu,
            device: &device,
            client,
            client_id: &client_id,
            now,
        },
        req,
    );
    judged_by_failures(&state, check, work).await
}

struct CodeSignIn<'a> {
    headers: &'a HeaderMap,
    site: &'a Site,
    htu: &'a str,
    device: &'a ClientDevice,
    client: ClientKind,
    client_id: &'a str,
    now: DateTime<Utc>,
}

async fn open_with_code(
    state: &AuthRouterState,
    ctx: CodeSignIn<'_>,
    req: LoginCodeRequest,
) -> Result<Response, HttpAuthError> {
    // Before the code is spent: a request that fails here may be repeated with it.
    let sender_binding_hash =
        verify_request_sender_proof(state, ctx.headers, "POST", PATH, ctx.now).await?;
    let dpop_cnf = verify_dpop_for_issuance(state, ctx.headers, "POST", ctx.htu, ctx.now).await?;
    let code = check_code_with(
        &*state.one_time,
        CodeCandidate {
            id: &req.challenge_id,
            channel: CodeChannel::Email,
            purpose: CodePurpose::SignIn,
            code: &req.code,
            mac_secret: state.pseudonym_salt.expose_secret().as_bytes(),
            now: ctx.now,
        },
        |stored| {
            ctx.site.place_for(stored.tenant_id)?;
            if matches!(stored.claim, Some(CodeClaim::OwnWay(_)))
                && !state.sign_in_rules.is_open(FirstStep::Own)
            {
                return Err(AuthError::WayTurnedOff);
            }
            Ok(())
        },
    )
    .await?;
    // A code for an address nobody has is never sent, so whoever has it is somebody.
    let person_id = code.person_id.ok_or(AuthError::InvalidEmailOtp)?;
    // If the email was removed or replaced since the code was sent, the old code no longer signs in.
    if !has_sign_in_email(state, person_id, &code.target_hash).await? {
        return Err(AuthError::InvalidEmailOtp.into());
    }
    let member = state
        .memberships
        .find_member(code.tenant_id, person_id)
        .await?
        .filter(Member::is_active)
        .ok_or(AuthError::InvalidCredentials)?;
    record_audit_and_telemetry(
        state,
        AuthAuditEvent::new(
            code.tenant_id,
            AuthAuditAction::EmailOtpVerified,
            AuditOutcome::Success,
            ctx.now,
        )
        .with_actor(person_id),
        PATH,
        "2xx",
    )
    .await;
    let mut methods = vec![Proof::EmailCode.to_string()];
    // A name of the project is remembered in the session, and `decide()` never counts it as proof.
    if let Some(CodeClaim::OwnWay(way)) = code.claim
        && !way.trim().is_empty()
    {
        methods.push(Proof::Own(way).to_string());
    }
    complete_primary_auth_or_mfa(
        state,
        SignIn {
            member: &member,
            site: ctx.site,
            device: ctx.device,
            client: ctx.client,
            client_id: ctx.client_id,
            methods,
            sender_binding_hash,
            dpop_cnf,
            issue_id_token: false,
            nonce: None,
            now: ctx.now,
            route_template: PATH,
            password_change_advised: false,
        },
    )
    .await
}
