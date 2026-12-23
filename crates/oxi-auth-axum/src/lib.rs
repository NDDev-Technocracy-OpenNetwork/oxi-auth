//! Embeddable Axum 0.8 authentication router, typed principal extractors, and panic-free handlers.

#[cfg(test)]
#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

mod access;
mod background;
mod builder;
mod cookies;
mod cross_site;
pub mod error;
mod events;
pub mod extractors;
mod http_hardening;
mod openapi;
#[cfg(unix)]
mod operator_door;
mod preflight;
mod rooms;
mod site_switch;
mod sites;
pub mod state;
pub mod telemetry;
mod verifier;

use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, header};
use axum::middleware::{self, Next};
use axum::response::Response;
pub use oxi_auth_core::preflight::{
    CookieAttributes, CookieBudgetEvaluation, CookieBudgetPolicy, MAX_BROWSER_COOKIE_BYTES,
    PreflightCheck, PreflightReport, PreflightStatus,
};
pub use oxi_auth_verify::TokenVerifier;
pub use telemetry::{
    REQUEST_ID_HEADER, TRACEPARENT_HEADER, TelemetryHttpLayer, TraceContextHeaders,
};
use tower_http::limit::RequestBodyLimitLayer;

pub use access::require_access;
pub use background::Background;
pub use builder::{AuthBuilder, AuthProviders, AuthSetup, AuthStore, MAX_SESSION_TTL};
pub use cookies::{AccessTokenCookie, SessionCookie};
pub use cross_site::{APPLE_FORM_RETURN_PATH, CrossSiteProtection};
pub use error::HttpAuthError;
pub use extractors::{
    AuthPrincipal, BFF_PROOF_HEADER, CHALLENGE_HEADER, ClientDevice, DEVICE_COOKIE, DEVICE_HEADER,
    DPOP_HEADER, EvenLockedPrincipal, InteractiveUserExtractor, KeyCaller,
    OAUTH_BROWSER_BINDING_COOKIE, OptionalPeerAddr, RequireFreshAuth, RequireTenant, TENANT_HEADER,
    TRUSTED_COMPUTER_COOKIE, TRUSTED_COMPUTER_HEADER, confirmation_of, resolve_client_ip,
};
pub use openapi::openapi;
#[cfg(unix)]
pub use operator_door::OperatorDoor;
pub use rooms::{check_can, start_replacement};
pub use site_switch::{SitePass, SiteSwitch};
pub use sites::{CurrentSite, Site, Sites};
pub use state::{AuthRouterState, TelegramBotConfig, TrustedProxyNet};
pub use verifier::LocalJwksPrincipal;

/// Maximum allowed auth request payload size (64 KiB) to guard against oversized JSON DoS.
pub const MAX_AUTH_BODY_BYTES: usize = 64 * 1024;

/// Build the collision-free embeddable Axum 0.8 router mounting only JWKS and all `/v1/auth/*`
/// endpoints (without `/healthz` or `/readyz`) so host services can merge it alongside their own
/// health probes and fallback handlers.
///
/// When multiple [`Sites`] are configured, every `/v1/auth/*` route rejects an unknown or missing
/// `Host` with `421 unknown_site` before CSRF checks, extractors, or handlers run. The public key
/// sets (`/.well-known/jwks.json` and `/.well-known/id-token-jwks.json`) and local
/// `OperatorDoor` Unix-socket requests remain reachable on internal or loopback addresses.
pub fn build_auth_routes(state: Arc<AuthRouterState>) -> Router {
    let telemetry_layer = TelemetryHttpLayer::new(&state.service_name);

    rooms::v1_auth_routes()
        .route_layer(state.cross_site.clone())
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            sites::require_known_site,
        ))
        .merge(rooms::key_set_routes())
        .route_layer(middleware::from_fn(events::journal_failures))
        .route_layer(RequestBodyLimitLayer::new(MAX_AUTH_BODY_BYTES))
        .route_layer(telemetry_layer)
        .route_layer(middleware::from_fn(
            http_hardening::header_hygiene_middleware,
        ))
        .route_layer(middleware::from_fn(
            http_hardening::sanitize_framework_rejections,
        ))
        .route_layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

/// Build the standalone Axum 0.8 router mounting health probes, JWKS, and all `/v1/auth/*` endpoints.
///
/// When multiple [`Sites`] are configured, every `/v1/auth/*` route rejects an unknown or missing
/// `Host` with `421 unknown_site`, while `/healthz`, `/readyz`, `/.well-known/jwks.json`,
/// `/.well-known/id-token-jwks.json`, and local `OperatorDoor` Unix-socket requests stay
/// reachable on loopback and internal probe addresses.
pub fn build_router(state: Arc<AuthRouterState>) -> Router {
    let telemetry_layer = TelemetryHttpLayer::new(&state.service_name);
    let routes = rooms::v1_auth_routes()
        .route_layer(state.cross_site.clone())
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            sites::require_known_site,
        ))
        .merge(rooms::key_set_routes())
        .merge(rooms::health_routes())
        .route_layer(middleware::from_fn(events::journal_failures))
        .route_layer(RequestBodyLimitLayer::new(MAX_AUTH_BODY_BYTES))
        .route_layer(telemetry_layer)
        .with_state(state);

    routes
        .layer(middleware::from_fn(
            http_hardening::header_hygiene_middleware,
        ))
        .layer(middleware::from_fn(
            http_hardening::sanitize_framework_rejections,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
}

/// Apply strict security and anti-caching headers across all auth endpoints and all error responses.
async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let is_jwks = rooms::is_key_set(req.uri().path());
    let mut resp = next.run(req).await;
    let no_store = !is_jwks || !resp.status().is_success();
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if no_store {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    }
    resp
}
