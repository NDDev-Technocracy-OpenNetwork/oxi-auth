//! Protection from other sites: a page of another site cannot change anything here.
//!
//! The check is `tower-http` `csrf`, the scheme of Go 1.25: a browser says itself where a request
//! came from (`Sec-Fetch-Site`), an old browser is checked by `Origin` against `Host`. There is no
//! token to issue, store or send.
//!
//! | Request | Result |
//! |---|---|
//! | `GET`, `HEAD`, `OPTIONS` | passes, so such a route must not change anything |
//! | own page | passes |
//! | another site, another subdomain, `Origin: null` | `403 cross_site_request` |
//! | phone, service, own web server: neither header | passes |
//! | page on a trusted origin | passes |
//!
//! **Behind a proxy.** The proxy must pass `Host` unchanged. If it does not, people with a current
//! browser notice nothing, and an old browser gets `403` on its own page. The log then has a warning
//! with `error_category = "config"`, while a plain foreign request is logged as `"forbidden"`.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::http::header::{HOST, ORIGIN};
use axum::http::{Method, Request, Uri};
use axum::response::{IntoResponse, Response};
use oxi_auth_core::{AuthError, AuthResult};
use tower::{Layer, Service};
use tower_http::csrf::{Csrf, CsrfLayer, ProtectionError, ProtectionErrorKind};
use url::Url;

use crate::error::HttpAuthError;
use crate::http_hardening::{
    MAX_HOST_BYTES, MAX_ORIGIN_BYTES, MAX_SEC_FETCH_SITE_BYTES, has_control_byte,
};

/// The only route another site may post to: Apple returns the person with a form from its own site.
/// The route signs nobody in by itself and is protected by the single-use `state`.
pub const APPLE_FORM_RETURN_PATH: &str = "/v1/auth/oauth/callback/form";

type Refuse = fn(ProtectionError) -> Response;

/// Layer that refuses changes requested by other sites.
///
/// The routes of the module already have it. A project puts the same layer on its own routes:
///
/// ```
/// use axum::{Router, routing::post};
/// use oxi_auth_axum::CrossSiteProtection;
///
/// # fn main() -> Result<(), oxi_auth_core::AuthError> {
/// let protection = CrossSiteProtection::new(["https://app.example.org"])?;
/// let routes: Router = Router::new()
///     .route("/orders", post(|| async { "created" }))
///     .layer(protection);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct CrossSiteProtection(CsrfLayer<Refuse>);

impl CrossSiteProtection {
    /// `trusted_origins` is needed only when pages live on another address than the server, for
    /// example `https://app.example.org` and `https://auth.example.org`. Usually it is empty.
    ///
    /// The session cookie is `SameSite=Strict`, so such an address must belong to the same site:
    /// a page on another domain is let through here, but its browser sends no session cookie.
    ///
    /// Each origin is written the way a browser sends it, `https://host[:port]`. Any other form
    /// would never match, so it is an error.
    pub fn new<I>(trusted_origins: I) -> AuthResult<Self>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let mut layer = CsrfLayer::new()
            .with_insecure_bypass(is_apple_form_return)
            .with_rejection_response(refuse as Refuse);
        for origin in trusted_origins {
            let origin = origin.as_ref();
            let invalid = |reason: String| {
                AuthError::InvalidConfig(format!("invalid trusted origin: {reason}"))
            };
            browser_origin(origin).map_err(invalid)?;
            layer = layer
                .add_trusted_origin(origin)
                .map_err(|_| AuthError::InvalidConfig("invalid trusted origin".to_owned()))?;
        }
        Ok(Self(layer))
    }
}

/// Service produced by [`CrossSiteProtection`]. Rejects duplicate or malformed `Origin`,
/// `Sec-Fetch-Site`, and `Host` headers on mutating requests before delegating to `tower-http`.
#[derive(Clone, Debug)]
pub struct CrossSiteService<S> {
    inner: Csrf<S, Refuse>,
}

impl<S> Layer<S> for CrossSiteProtection {
    type Service = CrossSiteService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        CrossSiteService {
            inner: self.0.layer(inner),
        }
    }
}

impl<S, ReqBody> Service<Request<ReqBody>> for CrossSiteService<S>
where
    S: Service<Request<ReqBody>, Response = Response> + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        if !matches!(
            req.method(),
            &Method::GET | &Method::HEAD | &Method::OPTIONS
        ) && has_ambiguous_csrf_headers(&req)
        {
            tracing::info!(
                name: "cross_site_request",
                target: "oxi_auth.telemetry",
                status_class = "4xx",
                error_category = "forbidden",
                "request refused: duplicate or malformed Origin, Sec-Fetch-Site, or Host header"
            );
            let resp = HttpAuthError::forbidden(
                "cross_site_request",
                "the request was sent by a page of another site",
            )
            .into_response();
            return Box::pin(std::future::ready(Ok(resp)));
        }
        Box::pin(self.inner.call(req))
    }
}

fn has_ambiguous_csrf_headers<B>(req: &Request<B>) -> bool {
    let headers = req.headers();
    let mut host_header: Option<&str> = None;
    for (name, max_len) in [
        (ORIGIN.as_str(), MAX_ORIGIN_BYTES),
        ("sec-fetch-site", MAX_SEC_FETCH_SITE_BYTES),
        (HOST.as_str(), MAX_HOST_BYTES),
    ] {
        let mut values = headers.get_all(name).iter();
        let Some(first) = values.next() else {
            continue;
        };
        if values.next().is_some() {
            return true;
        }
        let Ok(text) = first.to_str() else {
            return true;
        };
        if text.len() > max_len || text.trim().is_empty() || has_control_byte(text.as_bytes()) {
            return true;
        }
        if name == HOST.as_str() {
            if !text.bytes().all(|b| b.is_ascii_graphic()) {
                return true;
            }
            host_header = Some(text);
        }
    }
    if let (Some(host), Some(authority)) = (host_header, req.uri().authority())
        && !authority.as_str().eq_ignore_ascii_case(host)
    {
        return true;
    }
    false
}

/// Checks that `origin` is written the way a browser sends it. Any other form never matches.
pub(crate) fn browser_origin(origin: &str) -> Result<(), String> {
    if origin.contains('*') {
        return Err("patterns are not supported".to_owned());
    }
    let parsed = Url::parse(origin).map_err(|e| e.to_string())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("must not contain embedded credentials".to_owned());
    }
    let canonical = parsed.origin().ascii_serialization();
    if canonical != origin {
        return Err(format!("a browser sends '{canonical}'"));
    }
    Ok(())
}

fn is_apple_form_return(method: &Method, uri: &Uri) -> bool {
    method == Method::POST && uri.path() == APPLE_FORM_RETURN_PATH
}

/// The request span around this layer already carries the route and the trace id.
fn refuse(error: ProtectionError) -> Response {
    if error.kind() == ProtectionErrorKind::CrossOriginRequestFromOldBrowser {
        tracing::warn!(
            name: "origin_differs_from_host",
            target: "oxi_auth.telemetry",
            status_class = "4xx",
            error_category = "config",
            "request refused: Origin differs from Host, another site or a proxy that changed Host"
        );
    } else {
        tracing::info!(
            name: "cross_site_request",
            target: "oxi_auth.telemetry",
            status_class = "4xx",
            error_category = "forbidden",
            "request refused: sent by a page of another site"
        );
    }
    HttpAuthError::forbidden(
        "cross_site_request",
        "the request was sent by a page of another site",
    )
    .into_response()
}
