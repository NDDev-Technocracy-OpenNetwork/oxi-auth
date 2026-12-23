//! Opt-in anti-bot / human challenge gate evaluation on anonymous sensitive entry points.

use axum::http::HeaderMap;
use oxi_auth_core::ports::{ChallengeAction, ChallengeContext, ChallengeGate};

use crate::error::HttpAuthError;
use crate::extractors::CHALLENGE_HEADER;
use crate::state::AuthRouterState;

/// Evaluate the configured [`ChallengeGate`] before expensive operations (Argon2id, mail, DB lookups).
pub(crate) async fn verify_challenge(
    state: &AuthRouterState,
    headers: &HeaderMap,
    action: ChallengeAction,
    client_ip: &str,
    host: &str,
) -> Result<(), HttpAuthError> {
    let token = headers
        .get(CHALLENGE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    state
        .challenge_gate
        .verify(ChallengeContext {
            action,
            client_ip,
            host,
            token,
        })
        .await
        .map_err(HttpAuthError::from)
}
