//! Sign-in from a Telegram Mini App.
//!
//! The person is the same as after Telegram's website sign-in: the identity is stored under
//! Telegram's issuer and the number of the person, whichever bot opened the Mini App.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, Uri};
use axum::response::Response;
use chrono::{DateTime, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::dto::{ErrorResponse, LoginResponse, MfaRequiredResponse, TelegramAuthRequest};
use oxi_auth_core::external::{ExternalAccount, ExternalProfile, ExternalVisit};
use oxi_auth_core::oauth::{
    OAuthProviderKind, verify_telegram_miniapp_ed25519, verify_telegram_miniapp_hmac,
};
use oxi_auth_core::one_time::ReplayGuard;
use oxi_auth_core::ports::{CredentialStore, OneTimeStore};

use super::{invitation_hash, require_external};
use crate::error::HttpAuthError;
use crate::extractors::{ClientDevice, OptionalPeerAddr, resolve_client_ip};
use crate::rooms::shared::dpop::{request_htu, verify_dpop_for_issuance};
use crate::rooms::shared::issue::{SignIn, complete_primary_auth_or_mfa};
use crate::rooms::shared::limits::{NetworkCheck, judged_by_failures, require_known_tenant};
use crate::rooms::shared::sender::verify_request_sender_proof;
use crate::sites::{CurrentSite, Site};
use crate::state::AuthRouterState;

pub(super) const TELEGRAM_PATH: &str = "/v1/auth/oauth/telegram";

/// `POST /v1/auth/oauth/telegram`: check launch data once, find or create the person, sign in.
/// NEVER emits Telegram user IDs into technical logs.
#[utoipa::path(
    post,
    path = "/v1/auth/oauth/telegram",
    tag = "external",
    params(
        ("DPoP" = Option<String>, Header, description = "Optional or required RFC 9449 DPoP proof JWT when DpopMode is enabled"),
    ),
    request_body = TelegramAuthRequest,
    responses(
        (status = 200, description = "Interactive session opened", body = LoginResponse),
        (status = 202, description = "Second factor verification or enrollment required", body = MfaRequiredResponse),
        (status = 401, description = "Invalid or replayed Telegram launch data, or invalid DPoP proof", body = ErrorResponse),
        (status = 403, description = "Membership or invitation required", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn oauth_telegram(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    uri: Uri,
    headers: HeaderMap,
    device: ClientDevice,
    site: CurrentSite,
    Json(req): Json<TelegramAuthRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let htu = request_htu(site, Some(&uri), TELEGRAM_PATH);
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    require_known_tenant(&state, req.tenant_id, &client_ip).await?;

    let check = NetworkCheck {
        area: "oauth_telegram",
        client_ip: &client_ip,
        tenant_id: Some(req.tenant_id),
        route_template: TELEGRAM_PATH,
        now,
    };
    let work = sign_in_from_mini_app(&state, &headers, &device, site, &htu, req, now);
    judged_by_failures(&state, check, work).await
}

async fn sign_in_from_mini_app(
    state: &AuthRouterState,
    headers: &HeaderMap,
    device: &ClientDevice,
    site: &Site,
    htu: &str,
    req: TelegramAuthRequest,
    now: DateTime<Utc>,
) -> Result<Response, HttpAuthError> {
    require_external(state)?;
    let bot = state.telegram_bots.get(&req.bot_id).ok_or_else(|| {
        HttpAuthError::from(AuthError::TelegramAuthFailed(
            "unknown telegram bot_id".to_owned(),
        ))
    })?;
    let verified = if req.use_ed25519_third_party {
        verify_telegram_miniapp_ed25519(
            &req.mini_app_init_data,
            &bot.bot_id,
            &bot.third_party_ed25519_pubkey,
            bot.max_age_secs,
            now,
        )
    } else {
        verify_telegram_miniapp_hmac(
            &req.mini_app_init_data,
            &bot.bot_token,
            &bot.bot_id,
            bot.max_age_secs,
            now,
        )
    }
    .map_err(HttpAuthError::from)?;

    // Everything that can refuse comes first: the last step may create a person.
    site.place_for(req.tenant_id)?;
    let sender_binding_hash =
        verify_request_sender_proof(state, headers, "POST", TELEGRAM_PATH, now).await?;
    let dpop_cnf = verify_dpop_for_issuance(state, headers, "POST", htu, now).await?;
    // Atomic single-use marker for the whole schema: the same person comes to every organization.
    // It lives as long as the same data would pass the check above.
    let is_new = state
        .one_time
        .use_once(
            ReplayGuard::TelegramAssertion,
            &verified.assertion_digest,
            u32::try_from(verified.replay_window_secs).unwrap_or(u32::MAX),
        )
        .await?;
    if !is_new {
        return Err(AuthError::TelegramReplayDetected.into());
    }

    let visit = ExternalVisit {
        tenant_id: req.tenant_id,
        account: ExternalAccount {
            provider_kind: OAuthProviderKind::Telegram,
            issuer: bot.environment.issuer().to_owned(),
            subject: verified.user_id.to_string(),
        },
        invitation: invitation_hash(req.invite_token.as_deref()),
        is_new_person: false,
        // Telegram names no email.
        profile: ExternalProfile::default(),
    };
    let entered = state
        .credentials
        .sign_in_externally(&visit, now)
        .await
        .map_err(HttpAuthError::from)?;
    complete_primary_auth_or_mfa(
        state,
        SignIn {
            member: &entered.member,
            site,
            device,
            // A Mini App is a page.
            client: ClientKind::Browser,
            client_id: "oxi-telegram",
            methods: vec!["oauth:telegram".to_owned()],
            sender_binding_hash,
            dpop_cnf,
            issue_id_token: false,
            nonce: None,
            now,
            route_template: TELEGRAM_PATH,
            password_change_advised: false,
        },
    )
    .await
}
