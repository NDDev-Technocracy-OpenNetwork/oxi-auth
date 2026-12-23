//! Exchanging an authenticated token from an older system for a native `oxi-auth` session.
//!
//! Used during a move so mobile apps can migrate live sessions once without asking people to sign
//! in again. Outside the server every refusal answers `401 invalid_session`.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use oxi_auth_core::AuthError;
use oxi_auth_core::dto::{ErrorResponse, ExchangeSessionRequest, LoginResponse};
use oxi_auth_core::older_session::{ExchangeOlderSession, ExchangeOutcome};
use oxi_auth_core::ports::{OlderSessionStore, OlderSessionVerifier};
use oxi_auth_core::secret::{SecretString, domain_hash_hex};

use crate::error::HttpAuthError;
use crate::extractors::{OptionalPeerAddr, resolve_client_ip};
use crate::rooms::shared::client::admit_client;
use crate::rooms::shared::dpop::{request_htu, verify_dpop_for_issuance};
use crate::rooms::shared::issue::{
    SignTokenInput, refresh_keys, session_transport, sign_interactive_tokens,
};
use crate::rooms::shared::limits::{
    NetworkCheck, enforce_rate_limit, judged_by_failures, require_known_tenant,
};
use crate::rooms::shared::sender::verify_request_sender_proof;
use crate::sites::CurrentSite;
use crate::state::AuthRouterState;

const EXCHANGE_PATH: &str = "/v1/auth/sessions/exchange";

/// Routes of this room.
pub(super) fn routes() -> Router<Arc<AuthRouterState>> {
    Router::new().route(EXCHANGE_PATH, post(exchange))
}

/// `POST /v1/auth/sessions/exchange`: exchange a verified older-system token once for a native
/// session (with a 5-minute idempotent repeat window while `refresh_counter == 1`).
#[utoipa::path(
    post,
    path = "/v1/auth/sessions/exchange",
    tag = "sessions",
    params(("DPoP" = Option<String>, Header, description = "RFC 9449 proof for the new session")),
    request_body = ExchangeSessionRequest,
    responses(
        (status = 200, description = "Interactive session opened from verified older-system token", body = LoginResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 401, description = "Unknown organization, exchange disabled, or invalid older token", body = ErrorResponse),
        (status = 403, description = "Cross-site check refused", body = ErrorResponse),
        (status = 421, description = "Unknown site", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn exchange(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    uri: Uri,
    headers: HeaderMap,
    site: CurrentSite,
    Json(req): Json<ExchangeSessionRequest>,
) -> Result<Response, HttpAuthError> {
    let now = state.clock.now();
    let site = site.known()?;
    let place_id = site.place_for(req.tenant_id)?;
    let origin = site.origin().to_owned();
    let client = admit_client(req.client, &headers)?;
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    require_known_tenant(&state, req.tenant_id, &client_ip).await?;

    let work = async {
        let Some(verifier) = state.older_session_verifier.as_ref() else {
            return Err(HttpAuthError::from(AuthError::InvalidSession));
        };
        if req.older_token.trim().is_empty() {
            return Err(HttpAuthError::from(AuthError::InvalidSession));
        }
        let presented = SecretString::new(req.older_token);
        let Some(older) = verifier
            .verify_older_token(req.tenant_id, &presented, now)
            .await?
        else {
            return Err(HttpAuthError::from(AuthError::InvalidSession));
        };

        let fp_hash = domain_hash_hex("oxi-auth.exchange-rl.v1", older.fingerprint.as_bytes());
        enforce_rate_limit(
            &state,
            &format!("exchange:{fp_hash}"),
            state.refresh_rate_limit,
            Some(req.tenant_id),
            EXCHANGE_PATH,
            now,
        )
        .await?;

        let sender_binding_hash =
            verify_request_sender_proof(&state, &headers, "POST", EXCHANGE_PATH, now).await?;
        let client_id = super::sign_in::checked_client_id(
            Some(
                req.client_id
                    .filter(|c| !c.trim().is_empty())
                    .unwrap_or_else(|| "oxi-mobile".to_owned()),
            ),
            state.effective_max_client_id_bytes(),
        )?;
        let htu = request_htu(site, Some(&uri), EXCHANGE_PATH);
        let dpop_cnf = verify_dpop_for_issuance(&state, &headers, "POST", &htu, now).await?;
        let is_dpop = dpop_cnf.is_some();

        let outcome = state
            .older_sessions
            .exchange_older_session(ExchangeOlderSession {
                tenant_id: req.tenant_id,
                place_id,
                origin,
                client_id,
                client,
                sender_binding_hash,
                dpop_jkt: dpop_cnf.as_ref().map(|cnf| cnf.jkt.clone()),
                older,
                keys: refresh_keys(&state)?,
                idle_ttl: state.refresh_idle_ttl,
                lifetime: state.refresh_absolute_ttl,
                clock: Arc::clone(&state.clock),
            })
            .await?;

        let exchanged = match outcome {
            ExchangeOutcome::Exchanged(exchanged) => exchanged,
            ExchangeOutcome::Refused(_) => {
                return Err(HttpAuthError::from(AuthError::InvalidSession));
            }
        };

        let issue_now = state.clock.now();
        let sid = exchanged.session_id.to_string();
        let (access_token, id_token_jwt, expires_in_secs) = sign_interactive_tokens(
            &state,
            SignTokenInput {
                member: &exchanged.member,
                client_id: &exchanged.client_id,
                place_id: exchanged.place_id,
                sid: &sid,
                auth_time: exchanged.authenticated_at,
                amr: exchanged.methods,
                issue_id_token: req.issue_id_token,
                nonce: req.nonce,
                dpop_cnf,
                now: issue_now,
            },
        )?;

        let (resp_headers, refresh_token) = session_transport(
            &state,
            client,
            &exchanged.refresh_token,
            &access_token,
            is_dpop,
        )?;

        let body = LoginResponse {
            access_token,
            token_type: if is_dpop { "DPoP" } else { "Bearer" }.to_owned(),
            expires_in_secs,
            id_token_jwt,
            refresh_token,
            session_id: exchanged.session_id,
            tenant_id: exchanged.member.tenant_id,
            place_id: exchanged.place_id,
            membership_id: exchanged.member.membership_id,
            person_id: exchanged.member.person_id,
            password_change_advised: false,
        };
        Ok((StatusCode::OK, resp_headers, Json(body)).into_response())
    };

    judged_by_failures(
        &state,
        NetworkCheck {
            area: "exchange",
            client_ip: &client_ip,
            tenant_id: Some(req.tenant_id),
            route_template: EXCHANGE_PATH,
            now,
        },
        work,
    )
    .await
}
