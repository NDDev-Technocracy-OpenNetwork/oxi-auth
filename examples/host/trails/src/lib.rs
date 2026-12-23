//! Trail notes for riders. The service only asks who is calling.

use axum::Router;
use axum::extract::FromRef;
use axum::routing::get;
use oxi_auth_verify::{
    AccessPolicy, InvalidPolicy, LocalJwksPrincipal, PrincipalKind, TokenVerifier,
};

/// State of a service that keeps the verifier next to its own settings.
#[derive(Clone)]
pub struct ServiceState {
    pub tokens: TokenVerifier,
}

impl FromRef<ServiceState> for TokenVerifier {
    fn from_ref(state: &ServiceState) -> Self {
        state.tokens.clone()
    }
}

/// Accept interactive tokens for this issuer, audience and tenant.
pub fn policy(issuer: &str, audience: &str, tenant: &str) -> Result<AccessPolicy, InvalidPolicy> {
    AccessPolicy::new(issuer, audience, &[PrincipalKind::Interactive])?.require_tenant(tenant)
}

pub fn routes(verifier: TokenVerifier) -> Router {
    Router::new()
        .route("/trails/greeting", get(greeting))
        .with_state(ServiceState { tokens: verifier })
}

/// A token stays good until it expires, also after a sign-out. Where that matters ask the rental.
async fn greeting(caller: LocalJwksPrincipal) -> String {
    format!("rider {}", caller.claims.sub)
}
