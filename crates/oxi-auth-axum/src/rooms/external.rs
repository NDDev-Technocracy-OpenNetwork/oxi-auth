//! OAuth and Telegram sign-in, external account provisioning.

pub(crate) mod form_post;
pub(crate) mod telegram;

use std::sync::Arc;

use axum::extract::State;
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::contact::Email;
use oxi_auth_core::dto::{
    ErrorResponse, MfaRequiredResponse, OAuthCallbackRequest, OAuthCallbackResponse,
    OAuthLinkResponse, OAuthLoginResponse, OAuthStartRequest, OAuthStartResponse,
};
use oxi_auth_core::external::{ExternalAccount, ExternalProfile, ExternalVisit, PersonHere};
use oxi_auth_core::invitation::hash_invitation_token;
use oxi_auth_core::oauth::{
    OAuthCodeProtection, OAuthFlowIntent, OAuthStateRecord, PkcePair, SuggestedName,
};
use oxi_auth_core::one_time;
use oxi_auth_core::ports::{ChallengeAction, CredentialStore, OAuthIdpClient};
use oxi_auth_core::principal::InteractiveUser;
use oxi_auth_core::secret::{SecretString, ct_eq_str, domain_hash_hex, random_base64url};
use oxi_auth_core::sign_in::Proof;
use oxi_auth_core::{AuthError, AuthResult};

use crate::cookies::{oauth_binding_cookie, oauth_binding_removal, read_unique_cookie};
use crate::cross_site::APPLE_FORM_RETURN_PATH;
use crate::error::HttpAuthError;
use crate::extractors::{
    ClientDevice, OAUTH_BROWSER_BINDING_COOKIE, OptionalFreshAuth, OptionalPeerAddr,
    resolve_client_ip,
};
use crate::rooms::shared::audit::{record_audit_and_telemetry, session_number};
use crate::rooms::shared::challenge::verify_challenge;
use crate::rooms::shared::client::admit_client;
use crate::rooms::shared::dpop::{request_htu, verify_dpop_for_issuance};
use crate::rooms::shared::issue::{
    SignIn, create_interactive_session_artifacts, second_step_response,
};
use crate::rooms::shared::limits::{
    NetworkCheck, enforce_rate_limit, judged_by_failures, require_known_tenant,
};
use crate::rooms::shared::occasion::occasion_of;
use crate::rooms::shared::sender::verify_request_sender_proof;
use crate::sites::{CurrentSite, Site};
use crate::state::AuthRouterState;
use form_post::{oauth_form_post, provider_redirect_uri};
use telegram::{TELEGRAM_PATH, oauth_telegram};

const CALLBACK_PATH: &str = "/v1/auth/oauth/callback";

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new()
        .route("/v1/auth/oauth/start", post(oauth_start))
        .route(CALLBACK_PATH, post(oauth_callback))
        .route(APPLE_FORM_RETURN_PATH, post(oauth_form_post))
        .route(TELEGRAM_PATH, post(oauth_telegram))
}

/// Answer to a person when our own registration of the provider is wrong. What exactly is wrong is
/// for the operator, who learns it at startup.
fn provider_misconfigured() -> HttpAuthError {
    HttpAuthError {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        code: "invalid_config",
        message: "sign-in through this provider is not available".to_owned(),
        retry_after_secs: None,
    }
}

/// Write why an external sign-in failed. The reason goes only to the protected audit log of the
/// tenant: the person gets a general answer, and technical telemetry drops free fields.
async fn record_oauth_failure(
    state: &AuthRouterState,
    stored: &OAuthStateRecord,
    error_code: &'static str,
    reason: &'static str,
    route_template: &'static str,
    now: DateTime<Utc>,
) {
    record_audit_and_telemetry(
        state,
        AuthAuditEvent::new(
            stored.tenant_id,
            AuthAuditAction::OAuthCallbackFailed,
            AuditOutcome::Denied,
            now,
        )
        .with_error_code(error_code)
        .with_metadata("provider_id", stored.provider_id.as_str())
        .with_metadata("reason", reason),
        route_template,
        "4xx",
    )
    .await;
}

/// Start OAuth 2.1 authorization flow: `POST /v1/auth/oauth/start`.
///
/// - When `link_current_user` is true, enforces [`RequireFreshAuth`] and binds `LinkAccount { person_id, initiating_sid }`.
/// - Always binds state to a fresh 256-bit cryptographically random `HttpOnly; Secure; SameSite=Lax` cookie.
#[utoipa::path(
    post,
    path = "/v1/auth/oauth/start",
    tag = "external",
    security((), ("bearer_auth" = [])),
    params(
        ("X-Auth-Challenge" = Option<String>, Header, description = "Optional vendor-agnostic anti-bot challenge assertion evaluated by ChallengeGate on anonymous requests"),
    ),
    request_body = OAuthStartRequest,
    responses(
        (status = 200, description = "Authorization URL and browser-bound state issued", body = OAuthStartResponse),
        (status = 400, description = "Unknown provider, redirect_uri, or scope", body = ErrorResponse),
        (status = 401, description = "Invalid tenant or missing credentials for account linking", body = ErrorResponse),
        (status = 403, description = "Challenge required, fresh interactive auth, or tenant match required", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 500, description = "External provider misconfigured on server", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn oauth_start(
    State(state): State<Arc<AuthRouterState>>,
    OptionalFreshAuth(fresh_auth): OptionalFreshAuth,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    site: CurrentSite,
    Json(req): Json<OAuthStartRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let client = admit_client(req.client, &headers)?;
    require_external(&state)?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    site.place_for(req.tenant_id)?;
    let authenticated_link = req.link_current_user
        && matches!(&fresh_auth, Some(Ok(user)) if user.tenant_id == req.tenant_id);
    if !authenticated_link {
        verify_challenge(
            &state,
            &headers,
            ChallengeAction::OAuthStart,
            &client_ip,
            site.host(),
        )
        .await?;
    }
    require_known_tenant(&state, req.tenant_id, &client_ip).await?;

    let ip_hash = domain_hash_hex("oxi-auth.rl-bucket.v1", client_ip.as_bytes());
    enforce_rate_limit(
        &state,
        &format!("oauth_start:{}:{ip_hash}", req.tenant_id),
        state.network_requests,
        Some(req.tenant_id),
        "/v1/auth/oauth/start",
        now,
    )
    .await?;

    let provider = state.oauth_providers.get(&req.provider_id).ok_or_else(|| {
        HttpAuthError::from(AuthError::OAuthError("unknown OAuth provider".to_owned()))
    })?;
    provider.validate().map_err(|_| provider_misconfigured())?;
    provider
        .validate_authorization_request(&req.redirect_uri, &req.scopes)
        .map_err(HttpAuthError::from)?;

    let intent = if req.link_current_user {
        let user = match fresh_auth {
            Some(Ok(u)) => u,
            Some(Err(err)) => return Err(err),
            None => {
                return Err(HttpAuthError::unauthorized(
                    "missing_credentials",
                    "fresh interactive authentication is required to link an external identity",
                ));
            }
        };
        if user.tenant_id != req.tenant_id {
            return Err(HttpAuthError::from(AuthError::TenantIsolationViolation));
        }
        OAuthFlowIntent::LinkAccount {
            person_id: user.person_id,
            initiating_sid: user.sid,
        }
    } else {
        OAuthFlowIntent::Login
    };

    let pkce = match provider.code_protection {
        OAuthCodeProtection::S256 => Some(PkcePair::generate_s256()),
        OAuthCodeProtection::OidcNonce => None,
    };
    let state_token = format!("oauth_{}", random_base64url(24));
    let nonce = random_base64url(24);
    let browser_binding_token = SecretString::new(random_base64url(32));
    let browser_binding_hash = domain_hash_hex(
        "oxi-auth.oauth-browser.v1",
        browser_binding_token.expose_secret().as_bytes(),
    );

    let record = OAuthStateRecord {
        state: state_token.clone(),
        tenant_id: req.tenant_id,
        provider_id: req.provider_id,
        redirect_uri: req.redirect_uri.clone(),
        nonce: nonce.clone(),
        code_verifier: pkce
            .as_ref()
            .map(|pkce| pkce.code_verifier.expose_secret().to_owned()),
        browser_binding_hash,
        intent,
        client,
        is_new_person: req.new_person,
        form_received: false,
        suggested_name: None,
        created_at: now,
        expires_at: now
            .checked_add_signed(Duration::seconds(600))
            .unwrap_or(DateTime::<Utc>::MAX_UTC),
    };
    one_time::put(&*state.one_time, record, now)
        .await
        .map_err(HttpAuthError::from)?;

    let mut auth_url = provider.authorization_endpoint.clone();
    auth_url
        .query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &provider.client_id)
        .append_pair(
            "redirect_uri",
            &provider_redirect_uri(&state, provider, &req.redirect_uri),
        )
        .append_pair("scope", &req.scopes.join(" "))
        .append_pair("state", &state_token)
        .append_pair("nonce", &nonce);
    if let Some(pkce) = &pkce {
        auth_url
            .query_pairs_mut()
            .append_pair("code_challenge", &pkce.code_challenge)
            .append_pair("code_challenge_method", pkce.code_challenge_method);
    }
    if provider.kind.answers_with_form_post() {
        auth_url
            .query_pairs_mut()
            .append_pair("response_mode", "form_post");
    }

    let bind_cookie = oauth_binding_cookie(browser_binding_token.expose_secret())?;
    let mut resp = (
        StatusCode::OK,
        Json(OAuthStartResponse {
            authorization_url: auth_url.to_string(),
            state: state_token,
        }),
    )
        .into_response();
    resp.headers_mut().append(SET_COOKIE, bind_cookie);
    Ok(resp)
}

/// `POST /v1/auth/oauth/callback`: finish a sign-in through a provider, or link the account.
///
/// - The cookie of the browser that started has to match, or somebody could be signed in to the
///   account of an attacker.
/// - Linking needs a fresh session of the same person that started it.
/// - A sign-in lets in a member. Whoever is not one needs an invitation or open sign-up, see
///   [`CredentialStore::sign_in_externally`].
#[utoipa::path(
    post,
    path = "/v1/auth/oauth/callback",
    tag = "external",
    security((), ("bearer_auth" = [])),
    params(
        ("DPoP" = Option<String>, Header, description = "Optional or required RFC 9449 DPoP proof JWT when DpopMode is enabled"),
    ),
    request_body = OAuthCallbackRequest,
    responses(
        (status = 200, description = "Interactive session opened or external account linked", body = OAuthCallbackResponse),
        (status = 202, description = "Second factor verification or enrollment required", body = MfaRequiredResponse),
        (status = 400, description = "Invalid request or provider config", body = ErrorResponse),
        (status = 401, description = "Invalid OAuth state, verification failed, or invalid DPoP proof", body = ErrorResponse),
        (status = 403, description = "CSRF browser mismatch, membership required, or link initiator mismatch", body = ErrorResponse),
        (status = 409, description = "Identity already linked or address belongs to an existing account", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 500, description = "External provider misconfigured on server", body = ErrorResponse),
        (status = 502, description = "Upstream identity provider unavailable", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn oauth_callback(
    State(state): State<Arc<AuthRouterState>>,
    OptionalFreshAuth(fresh_auth): OptionalFreshAuth,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    (uri, headers): (Uri, HeaderMap),
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<OAuthCallbackRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let htu = request_htu(site, Some(&uri), CALLBACK_PATH);
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    let check = NetworkCheck {
        area: "oauth_callback",
        client_ip: &client_ip,
        tenant_id: None,
        route_template: CALLBACK_PATH,
        now,
    };
    let ctx = CallbackContext {
        headers: &headers,
        device: &device,
        site,
        htu: &htu,
        now,
    };
    let work = finish_oauth_callback(&state, fresh_auth, ctx, req);
    judged_by_failures(&state, check, work).await
}

struct CallbackContext<'a> {
    headers: &'a HeaderMap,
    device: &'a ClientDevice,
    site: &'a Site,
    htu: &'a str,
    now: DateTime<Utc>,
}

/// Both returns use the same state. A request to another organization's site
/// must leave it for the right site. Only the atomic take authorizes a return.
async fn take_oauth_state(
    state: &AuthRouterState,
    site: &Site,
    id: &str,
    now: DateTime<Utc>,
) -> AuthResult<OAuthStateRecord> {
    let pending = one_time::read::<_, OAuthStateRecord>(&*state.one_time, id, now)
        .await?
        .ok_or(AuthError::InvalidOAuthState)?;
    site.place_for(pending.tenant_id)?;
    let stored = one_time::take::<_, OAuthStateRecord>(&*state.one_time, id, now)
        .await?
        .ok_or(AuthError::InvalidOAuthState)?;
    site.place_for(stored.tenant_id)?;
    Ok(stored)
}

async fn finish_oauth_callback(
    state: &AuthRouterState,
    fresh_auth: Option<Result<InteractiveUser, HttpAuthError>>,
    ctx: CallbackContext<'_>,
    req: OAuthCallbackRequest,
) -> Result<Response, HttpAuthError> {
    let CallbackContext {
        headers,
        device,
        site,
        htu,
        now,
    } = ctx;
    require_external(state)?;
    let mut stored = take_oauth_state(state, site, &req.state, now).await?;

    // A missing cookie, a cookie of another browser and a wrong page all end the sign-in: the state
    // is already taken, and there is no way around the check.
    let from_same_browser = read_unique_cookie(headers, OAUTH_BROWSER_BINDING_COOKIE)
        .ok()
        .flatten()
        .is_some_and(|cookie| {
            let presented = domain_hash_hex("oxi-auth.oauth-browser.v1", cookie.as_bytes());
            ct_eq_str(&presented, &stored.browser_binding_hash)
        });
    let refusal = if !from_same_browser {
        Some((AuthError::CsrfValidationFailed, "browser_mismatch"))
    } else if stored.redirect_uri != req.redirect_uri {
        Some((AuthError::InvalidOAuthState, "redirect_uri_mismatch"))
    } else {
        None
    };
    if let Some((err, reason)) = refusal {
        record_oauth_failure(state, &stored, err.code(), reason, CALLBACK_PATH, now).await;
        return Err(HttpAuthError::from(err));
    }
    let provider = state
        .oauth_providers
        .get(&stored.provider_id)
        .ok_or_else(|| {
            HttpAuthError::from(AuthError::OAuthError("unknown OAuth provider".to_owned()))
        })?;

    // Everything that can refuse comes before the upstream token exchange: a misdirected site,
    // unverified link initiator, or invalid BFF sender proof must never spend the authorization
    // code or reach the external IdP.
    let (sender_binding_hash, dpop_cnf) = match &stored.intent {
        OAuthFlowIntent::LinkAccount {
            person_id,
            initiating_sid,
        } => {
            let caller = match fresh_auth {
                Some(Ok(u)) => u,
                Some(Err(err)) => return Err(err),
                None => {
                    return Err(HttpAuthError::unauthorized(
                        "missing_credentials",
                        "fresh interactive authentication is required to complete account linking",
                    ));
                }
            };
            if caller.tenant_id != stored.tenant_id
                || caller.person_id != *person_id
                || &caller.sid != initiating_sid
            {
                return Err(HttpAuthError::forbidden(
                    "oauth_link_mismatch",
                    "authenticated session does not match OAuth account link initiator",
                ));
            }
            (None, None)
        }
        OAuthFlowIntent::Login => {
            let sender =
                verify_request_sender_proof(state, headers, "POST", CALLBACK_PATH, now).await?;
            let cnf = verify_dpop_for_issuance(state, headers, "POST", htu, now).await?;
            (sender, cnf)
        }
    };

    let code_verifier = stored.code_verifier.take().map(SecretString::new);
    let exchanged = state
        .oauth_idp
        .exchange_and_verify(
            provider,
            &req.code,
            &provider_redirect_uri(state, provider, &stored.redirect_uri),
            code_verifier.as_ref(),
            &stored.nonce,
            now,
        )
        .await;
    let verified = match exchanged {
        Ok(verified) => verified,
        Err(err) => {
            let (reason, answer) = match &err {
                AuthError::OAuthVerificationFailed(reason)
                | AuthError::OAuthUpstreamError(reason) => (*reason, None),
                _ => ("provider_misconfigured", Some(provider_misconfigured())),
            };
            record_oauth_failure(state, &stored, err.code(), reason, CALLBACK_PATH, now).await;
            return Err(answer.unwrap_or_else(|| HttpAuthError::from(err)));
        }
    };

    let account = ExternalAccount {
        provider_kind: verified.provider_kind,
        issuer: verified.issuer,
        subject: verified.subject,
    };
    let clear_bind_cookie = oauth_binding_removal()?;

    if let OAuthFlowIntent::LinkAccount {
        person_id,
        initiating_sid,
    } = &stored.intent
    {
        let who = PersonHere {
            person_id: *person_id,
            tenant_id: stored.tenant_id,
            session: session_number(initiating_sid),
        };
        state
            .credentials
            .link_external(
                who,
                &account,
                &occasion_of(stored.tenant_id, site, device, now)?,
            )
            .await
            .map_err(HttpAuthError::from)?;

        let mut resp = (
            StatusCode::OK,
            Json(OAuthLinkResponse {
                linked: true,
                issuer: account.issuer,
                subject: account.subject,
                person_id: who.person_id,
            }),
        )
            .into_response();
        resp.headers_mut().append(SET_COOKIE, clear_bind_cookie);
        return Ok(resp);
    }

    let visit = ExternalVisit {
        tenant_id: stored.tenant_id,
        account,
        invitation: invitation_hash(req.invite_token.as_deref()),
        is_new_person: stored.is_new_person,
        profile: ExternalProfile {
            name: stored
                .suggested_name
                .as_ref()
                .map(SuggestedName::display_name),
            email: verified
                .email
                .as_deref()
                .and_then(|email| Email::parse(email).ok()),
            email_verified: verified.email_verified,
        },
    };
    let entered = state
        .credentials
        .sign_in_externally(&visit, now)
        .await
        .map_err(HttpAuthError::from)?;
    let suggested_name = stored.suggested_name.filter(|_| entered.is_new);

    let sign_in = SignIn {
        member: &entered.member,
        site,
        device,
        client: stored.client,
        client_id: "oxi-web",
        methods: vec![format!("oauth:{}", verified.provider_kind.as_str())],
        sender_binding_hash,
        dpop_cnf,
        issue_id_token: false,
        nonce: None,
        now,
        route_template: CALLBACK_PATH,
        password_change_advised: false,
    };
    let mut resp = match second_step_response(state, &sign_in).await? {
        Some(resp) => resp,
        None => {
            let (session, session_headers) =
                create_interactive_session_artifacts(state, sign_in).await?;
            let body = OAuthLoginResponse {
                session,
                suggested_name,
            };
            (StatusCode::OK, session_headers, Json(body)).into_response()
        }
    };
    resp.headers_mut().append(SET_COOKIE, clear_bind_cookie);
    Ok(resp)
}

/// Accounts at external providers are turned on. One question for all of them.
fn require_external(state: &AuthRouterState) -> AuthResult<()> {
    let any = Proof::External(String::new());
    state.sign_in_rules.require_start(&any)
}

/// The invitation a request came with, the way the store knows it.
fn invitation_hash(raw_token: Option<&str>) -> Option<String> {
    raw_token
        .filter(|token| !token.trim().is_empty())
        .map(hash_invitation_token)
}
