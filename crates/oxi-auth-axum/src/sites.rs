//! Sites the server answers for. A session belongs to the site it was opened on.

use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::{FromRef, FromRequestParts, Request, State};
use axum::http::header::HOST;
use axum::http::request::Parts;
use axum::http::{HeaderMap, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use oxi_auth_core::{AuthError, AuthResult};
use url::Url;
use uuid::Uuid;

use crate::cross_site::browser_origin;
use crate::error::HttpAuthError;
#[cfg(unix)]
use crate::extractors::CameThroughTheDoor;
use crate::state::AuthRouterState;

/// One address of the server, and what stands behind it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    origin: String,
    place: Option<SitePlace>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SitePlace {
    tenant_id: Uuid,
    place_id: Uuid,
}

impl Site {
    /// A site where people of any organization sign in. `origin` is written the way a browser
    /// sends it: `https://host[:port]`.
    pub fn new(origin: &str) -> AuthResult<Self> {
        browser_origin(origin).map_err(|reason| {
            AuthError::InvalidConfig(format!("address of a site '{origin}': {reason}"))
        })?;
        Ok(Self {
            origin: origin.to_owned(),
            place: None,
        })
    }

    /// The site belongs to one place, and only people of its organization sign in here.
    #[must_use]
    pub const fn of_place(mut self, tenant_id: Uuid, place_id: Uuid) -> Self {
        self.place = Some(SitePlace {
            tenant_id,
            place_id,
        });
        self
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The place where a member of `tenant_id` signs in here: the place of the site, or the whole
    /// organization. The site of another organization lets nobody in.
    pub fn place_for(&self, tenant_id: Uuid) -> AuthResult<Uuid> {
        match self.place {
            None => Ok(tenant_id),
            Some(place) if place.tenant_id == tenant_id => Ok(place.place_id),
            Some(_) => Err(AuthError::InvalidCredentials),
        }
    }

    fn scheme(&self) -> &str {
        self.origin
            .split_once("://")
            .map_or("", |(scheme, _)| scheme)
    }

    pub(crate) fn host(&self) -> &str {
        self.origin
            .split_once("://")
            .map_or("", |(_, authority)| authority)
    }

    /// Match a request `Host` or URI authority against this site, normalizing only an explicit
    /// default port for the site's scheme (`:443` for `https`, `:80` for `http`). A trailing FQDN
    /// dot is intentionally NOT stripped so cookie and WebAuthn RP ID boundaries stay exact.
    fn matches_host(&self, host: &str, request_scheme: Option<&str>) -> bool {
        let site_scheme = self.scheme();
        if let Some(scheme) = request_scheme
            && !scheme.eq_ignore_ascii_case(site_scheme)
        {
            return false;
        }
        let normalized = match site_scheme {
            "https" => host.strip_suffix(":443").unwrap_or(host),
            "http" => host.strip_suffix(":80").unwrap_or(host),
            _ => host,
        };
        self.host().eq_ignore_ascii_case(normalized)
    }
}

/// All sites of one server, at least one.
#[derive(Debug, Clone)]
pub struct Sites(Arc<[Site]>);

impl Sites {
    /// Site switches require an exact registered HTTPS origin with a fixed organization
    /// and place. Do not use the single-site proxy fallback for a destination.
    pub(crate) fn switch_place(&self, origin: &str) -> AuthResult<(Uuid, Uuid)> {
        self.0
            .iter()
            .find(|s| s.origin == origin && s.scheme() == "https")
            .and_then(|s| s.place)
            .map(|p| (p.tenant_id, p.place_id))
            .ok_or(AuthError::UnknownSite)
    }

    pub fn new(sites: Vec<Site>) -> AuthResult<Self> {
        if sites.is_empty() {
            return Err(AuthError::InvalidConfig(
                "the server needs the address of at least one site".to_owned(),
            ));
        }
        for (at, site) in sites.iter().enumerate() {
            if sites
                .iter()
                .skip(at + 1)
                .any(|other| other.host() == site.host())
            {
                return Err(AuthError::InvalidConfig(format!(
                    "the site '{}' is given twice",
                    site.origin
                )));
            }
        }
        Ok(Self(sites.into()))
    }

    /// The only site, taken from the public address of the server.
    pub fn single(public_base_url: &str) -> AuthResult<Self> {
        let origin = Url::parse(public_base_url)
            .map_err(|e| {
                AuthError::InvalidConfig(format!("public address '{public_base_url}': {e}"))
            })?
            .origin()
            .ascii_serialization();
        Self::new(vec![Site::new(&origin)?])
    }

    /// The site a request came to. With one site it is always that one: a proxy may have changed
    /// `Host`. With several, an unknown or ambiguous `Host` belongs to none of them.
    pub(crate) fn of_request(&self, parts: &Parts) -> Option<&Site> {
        self.of_headers_and_uri(&parts.headers, &parts.uri)
    }

    /// The public caller's organization must be admitted even on embedded routes
    /// which do not run the auth router's Host middleware.
    pub(crate) fn check_tenant(&self, parts: &Parts, tenant_id: Uuid) -> AuthResult<()> {
        let site = self.of_request(parts).ok_or(AuthError::UnknownSite)?;
        site.place_for(tenant_id)?;
        Ok(())
    }

    fn of_headers_and_uri(&self, headers: &HeaderMap, uri: &Uri) -> Option<&Site> {
        let mut hosts = headers.get_all(HOST).iter();
        let header_host = match (hosts.next(), hosts.next()) {
            (_, Some(_)) => return None,
            (Some(host), None) => Some(host.to_str().ok()?),
            (None, None) => None,
        };
        if let [only] = &*self.0 {
            return Some(only);
        }
        let uri_host = uri.authority().map(|authority| authority.as_str());
        let request_scheme = uri.scheme_str();
        match (uri_host, header_host) {
            (Some(uri_h), Some(hdr_h)) => self.0.iter().find(|site| {
                site.matches_host(uri_h, request_scheme) && site.matches_host(hdr_h, request_scheme)
            }),
            (Some(host), None) | (None, Some(host)) => self
                .0
                .iter()
                .find(|site| site.matches_host(host, request_scheme)),
            (None, None) => None,
        }
    }
}

/// Enforce that every `/v1/auth/*` request targets a configured [`Site`] before CSRF checks,
/// extractors, database reads, or external provider calls run.
///
/// With a single site, any valid `Host` resolves to that site. With multiple sites, an unknown or
/// missing `Host` is rejected uniformly with `421 unknown_site` and no `Set-Cookie` headers.
///
/// Exempt by router layout: `/healthz`, `/readyz`, `/.well-known/jwks.json`, and
/// `/.well-known/id-token-jwks.json` are mounted outside this middleware so loopback probes and
/// internal `TokenVerifier` JWKS fetches keep working. Local administrative calls arriving over
/// `OperatorDoor` (Unix socket) are also exempt because they use a local socket address.
pub(crate) async fn require_known_site(
    State(state): State<Arc<AuthRouterState>>,
    req: Request,
    next: Next,
) -> Response {
    #[cfg(unix)]
    if req.extensions().get::<CameThroughTheDoor>().is_some() {
        return next.run(req).await;
    }
    if state
        .sites
        .of_headers_and_uri(req.headers(), req.uri())
        .is_none()
    {
        return HttpAuthError::from(AuthError::UnknownSite).into_response();
    }
    next.run(req).await
}

/// Site of the current request.
#[derive(Debug, Clone)]
pub struct CurrentSite(Option<Site>);

impl CurrentSite {
    /// The site, or the answer for an address the server does not know.
    pub fn known(&self) -> AuthResult<&Site> {
        self.0.as_ref().ok_or(AuthError::UnknownSite)
    }
}

impl<S> FromRequestParts<S> for CurrentSite
where
    Arc<AuthRouterState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let state = Arc::<AuthRouterState>::from_ref(state);
        Ok(Self(state.sites.of_request(parts).cloned()))
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn resolve<'a>(sites: &'a Sites, host: Option<&str>, uri: &str) -> Option<&'a str> {
        let mut headers = HeaderMap::new();
        if let Some(host) = host {
            headers.insert(HOST, HeaderValue::from_str(host).unwrap());
        }
        let uri: Uri = uri.parse().unwrap();
        sites.of_headers_and_uri(&headers, &uri).map(Site::origin)
    }

    #[test]
    fn default_scheme_ports_normalize_while_wrong_ports_and_trailing_dots_are_rejected() {
        let sites = Sites::new(vec![
            Site::new("https://a.example").unwrap(),
            Site::new("http://localhost").unwrap(),
        ])
        .unwrap();

        // Explicit default port for the matching scheme resolves cleanly (case-insensitive).
        assert_eq!(
            resolve(&sites, Some("a.example"), "/v1/auth/me"),
            Some("https://a.example")
        );
        assert_eq!(
            resolve(&sites, Some("a.example:443"), "/v1/auth/me"),
            Some("https://a.example")
        );
        assert_eq!(
            resolve(&sites, Some("A.EXAMPLE:443"), "/v1/auth/me"),
            Some("https://a.example")
        );
        assert_eq!(
            resolve(&sites, Some("localhost:80"), "/v1/auth/me"),
            Some("http://localhost")
        );
        assert_eq!(
            resolve(
                &sites,
                Some("a.example"),
                "https://a.example:443/v1/auth/me"
            ),
            Some("https://a.example")
        );

        // Non-default port, wrong-scheme default port, trailing dot, and scheme mismatch fail.
        for (host, uri) in [
            ("a.example:8443", "/v1/auth/me"),
            ("a.example:80", "/v1/auth/me"),
            ("a.example.", "/v1/auth/me"),
            ("a.example.:443", "/v1/auth/me"),
            ("a.example:443:443", "/v1/auth/me"),
            ("localhost:443", "/v1/auth/me"),
            ("localhost.", "/v1/auth/me"),
            ("a.example:443", "http://a.example:443/v1/auth/me"),
            ("localhost", "https://a.example/v1/auth/me"),
        ] {
            assert_eq!(
                resolve(&sites, Some(host), uri),
                None,
                "expected rejection for Host={host} URI={uri}"
            );
        }
    }
}
