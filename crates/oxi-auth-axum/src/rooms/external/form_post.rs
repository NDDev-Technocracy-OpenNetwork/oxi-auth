//! Return from a provider that answers with a form POST from its own site.
//!
//! The browser does not attach the `SameSite=Lax` binding cookie to such a request, so nobody is
//! signed in here. The form is only turned into the ordinary return: a redirect to the page of the
//! application, which then calls `/v1/auth/oauth/callback` from its own site, with the cookie and
//! with every check that Google's answer goes through.

use std::sync::Arc;

use axum::Form;
use axum::extract::State;
use axum::extract::rejection::FormRejection;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use chrono::{DateTime, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::dto::{ErrorResponse, OAuthFormPostRequest};
use oxi_auth_core::oauth::{OAuthProviderConfig, SuggestedName};
use oxi_auth_core::one_time;
use url::Url;

use super::{provider_misconfigured, record_oauth_failure, require_external, take_oauth_state};
use crate::cross_site::APPLE_FORM_RETURN_PATH;
use crate::error::HttpAuthError;
use crate::extractors::{OptionalPeerAddr, resolve_client_ip};
use crate::rooms::shared::limits::{NetworkCheck, judged_by_failures};
use crate::sites::{CurrentSite, Site};
use crate::state::AuthRouterState;

/// Authorization codes are short. The limit keeps the address of the redirect within what
/// browsers and proxies accept.
const MAX_CODE_BYTES: usize = 2048;

/// Address the provider answers to: this server for a form POST, otherwise the page itself.
pub(super) fn provider_redirect_uri(
    state: &AuthRouterState,
    provider: &OAuthProviderConfig,
    page: &str,
) -> String {
    if provider.kind.answers_with_form_post() {
        format!(
            "{}{APPLE_FORM_RETURN_PATH}",
            state.public_base_url.trim_end_matches('/')
        )
    } else {
        page.to_owned()
    }
}

/// `POST /v1/auth/oauth/callback/form`: accept the provider's form once and send the browser to the
/// page chosen when the sign-in started. The page never comes from the request.
#[utoipa::path(
    post,
    path = "/v1/auth/oauth/callback/form",
    tag = "external",
    request_body(content = OAuthFormPostRequest, content_type = "application/x-www-form-urlencoded"),
    responses(
        (status = 303, description = "Redirect to the registered application callback URL"),
        (status = 400, description = "Malformed form payload", body = ErrorResponse),
        (status = 401, description = "Invalid or expired OAuth state", body = ErrorResponse),
        (status = 413, description = "Form payload exceeds maximum allowed size", body = ErrorResponse),
        (status = 429, description = "Rate limit exceeded", body = ErrorResponse),
        (status = 500, description = "External provider misconfigured on server", body = ErrorResponse),
        (status = 503, description = "Backend unavailable", body = ErrorResponse),
    )
)]
pub(crate) async fn oauth_form_post(
    State(state): State<Arc<AuthRouterState>>,
    OptionalPeerAddr(peer): OptionalPeerAddr,
    headers: HeaderMap,
    site: CurrentSite,
    form: Result<Form<OAuthFormPostRequest>, FormRejection>,
) -> Result<Response, HttpAuthError> {
    require_external(&state)?;
    let now = state.clock.now();
    let client_ip = resolve_client_ip(peer, &headers, &state.trusted_proxies);
    let check = NetworkCheck {
        area: "oauth_form_post",
        client_ip: &client_ip,
        tenant_id: None,
        route_template: APPLE_FORM_RETURN_PATH,
        now,
    };
    judged_by_failures(&state, check, accept_form(&state, site.known()?, form, now)).await
}

async fn accept_form(
    state: &AuthRouterState,
    site: &Site,
    form: Result<Form<OAuthFormPostRequest>, FormRejection>,
    now: DateTime<Utc>,
) -> Result<Response, HttpAuthError> {
    let malformed =
        || HttpAuthError::bad_request("invalid_request", "malformed identity provider form");
    let Form(form) = match form {
        Ok(form) => form,
        Err(FormRejection::BytesRejection(err))
            if err.status() == StatusCode::PAYLOAD_TOO_LARGE =>
        {
            return Err(HttpAuthError {
                status: StatusCode::PAYLOAD_TOO_LARGE,
                code: "payload_too_large",
                message: "request payload exceeds maximum allowed size".to_owned(),
                retry_after_secs: None,
            });
        }
        Err(_) => return Err(malformed()),
    };

    let mut stored = take_oauth_state(state, site, &form.state, now).await?;
    let refusal = match state.oauth_providers.get(&stored.provider_id) {
        Some(provider) if !provider.kind.answers_with_form_post() => Some("form_post_unexpected"),
        Some(_) if stored.form_received => Some("form_post_repeated"),
        Some(_) => None,
        None => Some("provider_unknown"),
    };
    // The record is already taken, so a refused form also ends the sign-in it belongs to.
    if let Some(reason) = refusal {
        record_oauth_failure(
            state,
            &stored,
            AuthError::InvalidOAuthState.code(),
            reason,
            APPLE_FORM_RETURN_PATH,
            now,
        )
        .await;
        return Err(HttpAuthError::from(AuthError::InvalidOAuthState));
    }

    let mut page = Url::parse(&stored.redirect_uri).map_err(|_| provider_misconfigured())?;
    match (form.error, form.code) {
        (Some(error), _) => {
            let (reason, public) = if error == "user_cancelled_authorize" {
                ("provider_cancelled_by_user", "access_denied")
            } else {
                ("provider_returned_error", "server_error")
            };
            record_oauth_failure(
                state,
                &stored,
                "oauth_error",
                reason,
                APPLE_FORM_RETURN_PATH,
                now,
            )
            .await;
            page.query_pairs_mut()
                .append_pair("error", public)
                .append_pair("state", &stored.state);
        }
        (None, Some(code)) if !code.is_empty() && code.len() <= MAX_CODE_BYTES => {
            page.query_pairs_mut()
                .append_pair("code", &code)
                .append_pair("state", &stored.state);
            stored.form_received = true;
            stored.suggested_name = form
                .user
                .as_deref()
                .and_then(SuggestedName::from_apple_user_field);
            // `expires_at` stays, so the form does not prolong the sign-in.
            one_time::put(&*state.one_time, stored, now)
                .await
                .map_err(HttpAuthError::from)?;
        }
        _ => return Err(malformed()),
    }
    // 303: the browser follows with GET and does not repeat the form.
    Ok(Redirect::to(page.as_str()).into_response())
}
