//! The auth server checks access tokens with its own key ring.

use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts};
use axum::http::request::Parts;
use oxi_auth_core::AuthError;
use oxi_auth_verify::{AccessToken, KeysUnavailable, TokenRejection, TokenVerifier, VerifyError};

use crate::error::HttpAuthError;
use crate::state::AuthRouterState;

/// A locally verified Bearer identity. This does not check the live session or permissions.
/// Delegate extraction to the verifier and keep the auth module's DPoP challenge on rejection.
#[derive(Debug, Clone)]
pub struct LocalJwksPrincipal {
    pub claims: AccessToken,
}

impl<S> FromRequestParts<S> for LocalJwksPrincipal
where
    TokenVerifier: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = HttpAuthError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let caller = oxi_auth_verify::LocalJwksPrincipal::from_request_parts(parts, state).await?;
        Ok(Self {
            claims: caller.claims,
        })
    }
}

/// So `LocalJwksPrincipal` works in the routes of an application that embeds the module.
impl FromRef<AuthRouterState> for TokenVerifier {
    fn from_ref(state: &AuthRouterState) -> Self {
        let ring = Arc::clone(state.jwt.access_key_ring());
        let clock = Arc::clone(&state.clock);
        Self::with_key_finder(Arc::clone(state.jwt.access_policy()), move |kid| {
            let ring = ring.read().map_err(|_| KeysUnavailable)?;
            Ok(ring.public_key(kid))
        })
        .with_clock(move || clock.now().timestamp())
    }
}

impl From<TokenRejection> for HttpAuthError {
    fn from(rejection: TokenRejection) -> Self {
        if matches!(rejection, TokenRejection::Token(VerifyError::DpopBound)) {
            return AuthError::InvalidDpopProof.into();
        }
        Self {
            status: rejection.status(),
            code: rejection.code(),
            message: rejection.to_string(),
            retry_after_secs: None,
        }
    }
}

/// Writes the reason to the journal, only at the debug level: anyone can send bad tokens. The
/// sender only learns that the token is not valid.
pub(crate) fn refused(error: AuthError) -> HttpAuthError {
    if let AuthError::TokenRefused { reason } = &error {
        tracing::debug!(
            name: "token_refused",
            target: "oxi_auth.request",
            status_class = "4xx",
            error_category = "auth",
            "token refused: {reason}"
        );
    }
    HttpAuthError::from(error)
}
