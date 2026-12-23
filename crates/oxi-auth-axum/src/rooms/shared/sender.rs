//! Proof of a project's own web server.

use axum::http::HeaderMap;
use chrono::{DateTime, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::one_time::ReplayGuard;
use oxi_auth_core::ports::OneTimeStore;
use oxi_auth_core::session::verify_bff_sender_proof;

use crate::error::HttpAuthError;
use crate::extractors::{BFF_PROOF_HEADER, LEGACY_UNSAFE_SENDER_HEADER};
use crate::state::AuthRouterState;

/// Cryptographically verify sender binding proof (`X-Oxi-Bff-Proof` HMAC-SHA256)
/// with single-use replay protection.
///
/// Unconditionally rejects the legacy self-asserted `X-Oxi-Sender-Proof` header!
pub(crate) async fn verify_request_sender_proof(
    state: &AuthRouterState,
    headers: &HeaderMap,
    http_method: &str,
    route_path: &str,
    now: DateTime<Utc>,
) -> Result<Option<String>, HttpAuthError> {
    if headers.contains_key(LEGACY_UNSAFE_SENDER_HEADER) {
        return Err(HttpAuthError::from(AuthError::InvalidToken(
            "self-asserted X-Oxi-Sender-Proof is forbidden; use X-Oxi-Bff-Proof".to_owned(),
        )));
    }
    let expected_htu = format!(
        "{}{}",
        state.public_base_url.trim_end_matches('/'),
        route_path
    );

    let mut proofs = headers.get_all(BFF_PROOF_HEADER).iter();
    if let Some(raw_hdr) = proofs.next() {
        if proofs.next().is_some() {
            return Err(HttpAuthError::from(AuthError::InvalidToken(
                "duplicate X-Oxi-Bff-Proof header rejected".to_owned(),
            )));
        }
        let raw = raw_hdr.to_str().map_err(|_| {
            HttpAuthError::from(AuthError::InvalidToken(
                "invalid X-Oxi-Bff-Proof header".to_owned(),
            ))
        })?;
        let verified = verify_bff_sender_proof(
            raw,
            &state.bff_signing_keys,
            http_method,
            &expected_htu,
            now,
        )
        .map_err(HttpAuthError::from)?;
        let is_new = state
            .one_time
            .use_once(ReplayGuard::SenderProof, &verified.replay_digest, 120)
            .await?;
        if !is_new {
            return Err(HttpAuthError::from(AuthError::InvalidToken(
                "replayed sender binding proof".to_owned(),
            )));
        }
        return Ok(Some(verified.sender_binding_hash));
    }

    Ok(None)
}
