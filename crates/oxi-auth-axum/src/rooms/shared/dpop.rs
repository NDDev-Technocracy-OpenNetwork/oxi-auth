//! RFC 9449 DPoP proof verification for token issuance and protected resource endpoints.

use axum::http::request::Parts;
use axum::http::{HeaderMap, Uri};
use chrono::{DateTime, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::dpop::{ConfirmationClaim, DpopCheck, DpopMode, verify_dpop_proof};
use url::Url;

use crate::error::HttpAuthError;
use crate::extractors::DPOP_HEADER;
use crate::sites::Site;
use crate::state::AuthRouterState;

/// Build the canonical `htu` (scheme + host + optional non-default port + path, without query or
/// fragment) for a route handler using its verified [`Site`] and request URI.
pub(crate) fn request_htu(site: &Site, uri: Option<&Uri>, fallback_path: &str) -> String {
    let path = uri.map_or(fallback_path, Uri::path);
    format!("{}{path}", site.origin())
}

/// Build the canonical `htu` for an extractor running on `parts`.
pub(crate) fn parts_htu(state: &AuthRouterState, parts: &Parts) -> Result<String, HttpAuthError> {
    let path = parts.uri.path();
    let origin = match state.sites.of_request(parts) {
        Some(site) => site.origin().to_owned(),
        None => Url::parse(&state.public_base_url)
            .map_err(|_| HttpAuthError::from(AuthError::InvalidDpopProof))?
            .origin()
            .ascii_serialization(),
    };
    Ok(format!("{origin}{path}"))
}

/// Verify an optional or required `DPoP` header on a token-issuance endpoint (`/login`, `/refresh`,
/// `/oauth/token`, etc.) and return the `cnf.jkt` claim to embed in the issued access token.
pub(crate) async fn verify_dpop_for_issuance(
    state: &AuthRouterState,
    headers: &HeaderMap,
    http_method: &str,
    expected_htu: &str,
    now: DateTime<Utc>,
) -> Result<Option<ConfirmationClaim>, HttpAuthError> {
    if state.dpop_mode == DpopMode::Disabled {
        return Ok(None);
    }
    let Some(raw) = extract_dpop_header(headers)? else {
        return match state.dpop_mode {
            DpopMode::Required => Err(AuthError::InvalidDpopProof.into()),
            DpopMode::Optional | DpopMode::Disabled => Ok(None),
        };
    };
    let verified = verify_dpop_proof(
        &*state.attempts,
        &DpopCheck {
            proof: raw,
            expected_method: http_method,
            expected_htu,
            expected_access_token: None,
            expected_jkt: None,
            now,
        },
    )
    .await?;
    Ok(Some(ConfirmationClaim { jkt: verified.jkt }))
}

/// Enforce RFC 9449 §7.1 DPoP binding on a protected resource request authenticated with an access token.
pub(crate) async fn verify_dpop_for_resource(
    state: &AuthRouterState,
    parts: &Parts,
    access_token: &str,
    scheme_is_dpop: bool,
    cnf: Option<&ConfirmationClaim>,
    now: DateTime<Utc>,
) -> Result<(), HttpAuthError> {
    match (state.dpop_mode, scheme_is_dpop, cnf) {
        // Legacy Bearer-only mode: unbound tokens work normally; any bound token or DPoP scheme is refused.
        (DpopMode::Disabled, false, None) => Ok(()),
        (DpopMode::Disabled, _, _) => Err(AuthError::InvalidDpopProof.into()),
        // Optional mode: unbound tokens keep using Bearer; bound tokens require Authorization: DPoP + proof.
        (DpopMode::Optional, false, None) => Ok(()),
        // Required mode: every access token must be DPoP-bound and presented with Authorization: DPoP.
        (DpopMode::Required, false, _) | (DpopMode::Required | DpopMode::Optional, true, None) => {
            Err(AuthError::InvalidDpopProof.into())
        }
        // RFC 9449 §7.1: a DPoP-bound token must never be accepted under the Bearer scheme.
        (DpopMode::Optional, false, Some(_)) => Err(AuthError::InvalidDpopProof.into()),
        (DpopMode::Optional | DpopMode::Required, true, Some(cnf)) => {
            let raw = extract_dpop_header(&parts.headers)?.ok_or(AuthError::InvalidDpopProof)?;
            let expected_htu = parts_htu(state, parts)?;
            verify_dpop_proof(
                &*state.attempts,
                &DpopCheck {
                    proof: raw,
                    expected_method: parts.method.as_str(),
                    expected_htu: &expected_htu,
                    expected_access_token: Some(access_token),
                    expected_jkt: Some(&cnf.jkt),
                    now,
                },
            )
            .await?;
            Ok(())
        }
    }
}

fn extract_dpop_header(headers: &HeaderMap) -> Result<Option<&str>, HttpAuthError> {
    let mut values = headers.get_all(DPOP_HEADER).iter();
    let Some(raw) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(AuthError::InvalidDpopProof.into());
    }
    let text = raw.to_str().map_err(|_| AuthError::InvalidDpopProof)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(AuthError::InvalidDpopProof.into());
    }
    Ok(Some(trimmed))
}
