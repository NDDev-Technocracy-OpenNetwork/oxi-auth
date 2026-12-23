//! Password and email-code sign-in.

pub(crate) mod code;
pub(crate) mod methods;

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use oxi_auth_core::AuthError;
use oxi_auth_core::contact::Contact;
use oxi_auth_core::dto::{
    AddressProofRequiredResponse, ErrorResponse, LoginRequest, LoginResponse, MfaRequiredResponse,
};
use oxi_auth_core::guessing::{GuessMethod, GuessSubject};
use oxi_auth_core::password::{MAX_PASSWORD_BYTES, PasswordCheck};
use oxi_auth_core::people::EntranceUse;
use oxi_auth_core::ports::{AsyncPasswordHasher, ChallengeAction, ContactStore, CredentialStore};
use oxi_auth_core::secret::{SecretString, domain_hash_hex};
use oxi_auth_core::sign_in::Proof;

use crate::error::HttpAuthError;
use crate::events::ErrorCode;
use crate::extractors::{ClientDevice, OptionalPeerAddr, resolve_client_ip};
use crate::rooms::mail::{ContactProofRequest, send_contact_proof_code};
use crate::rooms::shared::challenge::verify_challenge;
use crate::rooms::shared::client::admit_client;
use crate::rooms::shared::dpop::{request_htu, verify_dpop_for_issuance};
use crate::rooms::shared::issue::{SignIn, complete_primary_auth_or_mfa};
use crate::rooms::shared::limits::{GuessRequest, require_known_tenant};
use crate::rooms::shared::password::has_leaked;
use crate::rooms::shared::sender::verify_request_sender_proof;
use crate::sites::CurrentSite;
use crate::state::AuthRouterState;

const MAX_NONCE_BYTES: usize = 256;

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route("/v1/auth/login", post(login))
        .route(code::PATH, post(code::login_with_code))
        .route(methods::PATH, get(methods::sign_in_methods))
}

pub(crate) fn checked_client_id(
    raw: Option<String>,
    max_bytes: usize,
) -> Result<String, HttpAuthError> {
    let Some(raw) = raw else {
        return Ok("oxi-web".to_owned());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("oxi-web".to_owned());
    }
    if trimmed.len() > max_bytes
        || trimmed
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '"' | '\\'))
    {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            format!(
                "client_id must be at most {max_bytes} printable bytes without quotes or backslashes"
            ),
        ));
    }
    Ok(trimmed.to_owned())
}

fn checked_nonce(raw: Option<String>) -> Result<Option<String>, HttpAuthError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_NONCE_BYTES
        || trimmed.chars().any(char::is_control)
    {
        return Err(HttpAuthError::bad_request(
            "invalid_request",
            format!("nonce must be 1 to {MAX_NONCE_BYTES} printable bytes"),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Password login endpoint: `POST /v1/auth/login`.
///
/// Prevents account enumeration (unknown user, inactive user, wrong password all execute uniform
/// verification flow and return identical `401 invalid_credentials`).
#[utoipa::path(
    post,
    path = "/v1/auth/login",
    tag = "sign_in",
    params(
        ("X-Auth-Challenge" = Option<String>, Header, description = "Optional vendor-agnostic anti-bot challenge assertion evaluated by ChallengeGate"),
        ("DPoP" = Option<String>, Header, description = "Optional or required RFC 9449 DPoP proof JWT when DpopMode is enabled"),
    ),
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Interactive session opened", body = LoginResponse),
        (status = 202, description = "Second factor verification or enrollment required", body = MfaRequiredResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Invalid credentials or invalid DPoP proof", body = ErrorResponse),
        (status = 403, description = "Challenge required, device confirmation, passkey step-up, or cross-site check refused", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Password queue full or backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn login(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    uri: Uri,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<LoginRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    site.place_for(req.tenant_id)?;
    let client = admit_client(req.client, &headers)?;
    let client_id = checked_client_id(req.client_id, state.effective_max_client_id_bytes())?;
    let nonce = checked_nonce(req.nonce)?;
    state.sign_in_rules.require_start(&Proof::Password)?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    // Reject oversized passwords and failed challenge gates BEFORE touching PG, attempt stores,
    // or the Argon2id pool.
    if req.password.len() > MAX_PASSWORD_BYTES {
        return Err(AuthError::InvalidPasswordInput(format!(
            "password length exceeds {MAX_PASSWORD_BYTES} bytes"
        ))
        .into());
    }
    verify_challenge(
        &state,
        &headers,
        ChallengeAction::Login,
        &client_ip,
        site.host(),
    )
    .await?;
    let htu = request_htu(site, Some(&uri), "/v1/auth/login");
    let dpop_cnf = verify_dpop_for_issuance(&state, &headers, "POST", &htu, now).await?;
    // Validate tenant existence BEFORE creating tenant-keyed buckets or running Argon2id!
    require_known_tenant(&state, req.tenant_id, &client_ip).await?;

    // Text that is no address belongs to nobody.
    let contact = Contact::parse(&req.identifier, state.phone_country);
    if let Ok(contact) = &contact {
        state.sign_in_rules.require_address(contact.kind())?;
    }
    let subject = match &contact {
        Ok(contact) => {
            state
                .credentials
                .find_for_password(req.tenant_id, contact)
                .await?
        }
        Err(_) => None,
    };
    // Everybody's address is looked up, not only of those who are no members here: the work is the same.
    // The password of a person is guessed at all their organizations together. If a person who does
    // not take part here were counted apart, trying one address at two organizations would tell
    // whether it has an owner.
    let owner = match &contact {
        Ok(contact) => match state.contacts.find_by_contact(contact).await? {
            Some(proved) => (proved.used_for == EntranceUse::SignIn).then_some(proved),
            None => state.contacts.find_waiting_contact(contact).await?,
        },
        Err(_) => None,
    };
    // Attempts at an address nobody has are counted like attempts at a person: every spelling of it
    // together. Otherwise the number of attempts would tell who exists.
    let login = contact
        .as_ref()
        .map_or_else(|_| req.identifier.trim(), Contact::key);
    let login_hash = domain_hash_hex(
        "oxi-auth.login-id.v1",
        login.to_ascii_lowercase().as_bytes(),
    );
    let guess = GuessRequest {
        method: GuessMethod::Password,
        tenant_id: req.tenant_id,
        subject: owner
            .as_ref()
            .map_or(GuessSubject::UnknownLogin(&login_hash), |owner| {
                GuessSubject::Person(owner.person_id)
            }),
        member: subject.as_ref().map(|subject| subject.member.person_id),
        device: &device,
        site,
        client_ip: &client_ip,
        route_template: "/v1/auth/login",
        now,
    };
    let permit = guess.begin(&state).await?;

    let password = SecretString::new(req.password);
    // An unknown login and an account without a password cost the same time.
    let stored = subject.as_ref().and_then(|s| s.password.as_ref());
    let check = match state
        .password_hasher
        .check_sign_in(
            password.clone(),
            stored.map(|stored| stored.hash.expose_secret().to_owned()),
        )
        .await
    {
        Ok(check) => check,
        // A check that could not run says nothing about the password: not a failed attempt.
        Err(err) => return Err(guess.fail(&state, permit, err).await),
    };
    let awaiting_contact = subject
        .as_ref()
        .and_then(|subject| subject.awaiting_contact);
    let awaiting_email = match (awaiting_contact, &contact) {
        (Some(contact_id), Ok(Contact::Email(email))) => Some((contact_id, email.clone())),
        _ => None,
    };
    let can_sign_in = awaiting_contact.is_none() || awaiting_email.is_some();
    let member = subject.as_ref().map(|subject| &subject.member);
    let (PasswordCheck::Accepted { replacement }, Some(member), Some(stored)) = (
        check,
        member.filter(|member| member.is_active() && can_sign_in),
        stored,
    ) else {
        return Err(guess
            .fail(&state, permit, AuthError::InvalidCredentials)
            .await);
    };
    permit.succeeded().await?;

    let sender_binding_hash =
        verify_request_sender_proof(&state, &headers, "POST", "/v1/auth/login", now).await?;

    // Unproved address from an older system: require proving the mailbox with a one-time code
    // before opening a session or upgrading the imported hash.
    if let Some((contact_id, email)) = awaiting_email {
        let (challenge_id, expires_in_secs) = send_contact_proof_code(
            &state,
            ContactProofRequest {
                tenant_id: req.tenant_id,
                site,
                person_id: member.person_id,
                contact_id,
                email,
                locale: member.locale.clone(),
                client_ip: &client_ip,
                device: &device,
                route_template: "/v1/auth/login",
                now,
            },
        )
        .await?;
        let body = AddressProofRequiredResponse {
            error: "address_proof_required".to_owned(),
            message: "prove this address with the code we have sent before signing in".to_owned(),
            challenge_id,
            expires_in_secs,
        };
        let mut resp = (StatusCode::FORBIDDEN, Json(body)).into_response();
        resp.extensions_mut()
            .insert(ErrorCode("address_proof_required"));
        return Ok(resp);
    }

    // The old hash still works, so a failure here must not cost the person this sign-in.
    if let Some(new) = replacement
        && state
            .credentials
            .upgrade_password_hash(member.person_id, stored.version, SecretString::new(new))
            .await
            .is_err()
    {
        tracing::warn!(
            name: "password_hash_not_replaced",
            target: "oxi_auth.passwords",
            error_category = "database",
            "a password hash could not be replaced after a sign-in; the next one tries again"
        );
    }
    let password_change_advised = has_leaked(&state, &password).await;

    complete_primary_auth_or_mfa(
        &state,
        SignIn {
            member,
            site,
            device: &device,
            client,
            client_id: &client_id,
            methods: vec!["pwd".to_owned()],
            sender_binding_hash,
            dpop_cnf,
            issue_id_token: req.issue_id_token,
            nonce,
            now,
            route_template: "/v1/auth/login",
            password_change_advised,
        },
    )
    .await
}
