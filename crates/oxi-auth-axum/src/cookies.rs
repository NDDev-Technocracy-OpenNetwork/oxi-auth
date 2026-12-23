//! Cookies of the module. All of them are `__Host-`, `HttpOnly`, `Secure` and for the whole site.

use axum::http::header::COOKIE;
use axum::http::{HeaderMap, HeaderValue};
use cookie::time::Duration;
use cookie::{Cookie, SameSite};
use oxi_auth_core::device::DEVICE_MARK_DAYS;
use oxi_auth_core::jwt::MAX_BROWSER_COOKIE_BYTES;
use oxi_auth_core::{AuthError, AuthResult, SecretString};

use crate::extractors::{DEVICE_COOKIE, OAUTH_BROWSER_BINDING_COOKIE, TRUSTED_COMPUTER_COOKIE};

const HOST_PREFIX: &str = "__Host-";
const OAUTH_BINDING_LIFETIME: Duration = Duration::minutes(10);

/// Cookie with the refresh token of a session, `SameSite=Strict`.
///
/// A browser does not send it with the first request of a person who followed a link from a letter
/// or another site. The page must open without it and ask for the session itself: requests of the
/// opened page carry the cookie.
#[derive(Debug, Clone)]
pub struct SessionCookie {
    name: String,
    max_age: Duration,
    removal: HeaderValue,
}

impl SessionCookie {
    /// `name` starts with `__Host-`: the browser then accepts the cookie only from this host over
    /// HTTPS, and a neighbour subdomain cannot plant its own.
    pub fn new(name: impl Into<String>, max_age_secs: i64) -> AuthResult<Self> {
        let name = name.into();
        let own_part = name.strip_prefix(HOST_PREFIX).unwrap_or_default();
        if own_part.is_empty()
            || !own_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(AuthError::InvalidCookie(
                "session cookie name must be __Host- and ASCII [A-Za-z0-9_-]".to_owned(),
            ));
        }
        if max_age_secs <= 0 {
            return Err(AuthError::InvalidCookie(
                "session cookie lifetime must be positive".to_owned(),
            ));
        }
        let removal = host_cookie(&name, "", SameSite::Strict, Duration::ZERO)?;
        Ok(Self {
            name,
            max_age: Duration::seconds(max_age_secs),
            removal,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// `Set-Cookie` value that stores `refresh_token`.
    pub fn issue(&self, refresh_token: &SecretString) -> AuthResult<HeaderValue> {
        host_cookie(
            &self.name,
            refresh_token.expose_secret(),
            SameSite::Strict,
            self.max_age,
        )
    }

    /// `Set-Cookie` value that removes the cookie.
    pub fn removal(&self) -> HeaderValue {
        self.removal.clone()
    }

    /// The refresh token a request came with, failing closed if duplicated.
    pub fn read(&self, headers: &HeaderMap) -> Option<SecretString> {
        read_unique_cookie(headers, &self.name)
            .ok()
            .flatten()
            .map(SecretString::new)
    }

    /// The refresh token a request came with, explicitly rejecting duplicate same-name cookies.
    pub(crate) fn read_unique(&self, headers: &HeaderMap) -> AuthResult<Option<SecretString>> {
        read_unique_cookie(headers, &self.name)
            .map(|value| value.map(SecretString::new))
            .map_err(|_| AuthError::MixedCredentialsRejected)
    }
}

/// Optional browser cookie carrying an access token (`__Host-`, `HttpOnly`, `Secure`,
/// `SameSite=Lax`, `Path=/`).
///
/// Enforces the hard 4096-byte RFC 6265 browser cookie limit on every issued cookie. Incompatible
/// with `ML-DSA-65` access tokens (~4.7-5.3 KiB), which are rejected fail-closed at startup in
/// [`AuthBuilder::build`](crate::AuthBuilder::build).
#[derive(Debug, Clone)]
pub struct AccessTokenCookie {
    name: String,
    removal: HeaderValue,
}

impl AccessTokenCookie {
    /// `name` must start with `__Host-` and contain only ASCII `[A-Za-z0-9_-]`.
    pub fn new(name: impl Into<String>) -> AuthResult<Self> {
        let name = name.into();
        let own_part = name.strip_prefix(HOST_PREFIX).unwrap_or_default();
        if own_part.is_empty()
            || !own_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(AuthError::InvalidCookie(
                "access token cookie name must be __Host- and ASCII [A-Za-z0-9_-]".to_owned(),
            ));
        }
        let removal = host_cookie(&name, "", SameSite::Lax, Duration::ZERO)?;
        Ok(Self { name, removal })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// `Set-Cookie` header carrying `access_token` (`HttpOnly; SameSite=Lax; Secure; Path=/`),
    /// failing closed if the formatted cookie exceeds 4096 bytes.
    pub fn issue(&self, access_token: &str) -> AuthResult<HeaderValue> {
        host_session_cookie(&self.name, access_token, SameSite::Lax)
    }

    /// `Set-Cookie` header removing the access token cookie.
    #[must_use]
    pub fn removal(&self) -> HeaderValue {
        self.removal.clone()
    }

    /// Read the unique access token cookie value from `headers`, failing closed on duplicates.
    #[must_use]
    pub fn read(&self, headers: &HeaderMap) -> Option<String> {
        read_unique_cookie(headers, &self.name).ok().flatten()
    }

    /// Read the unique access token cookie value, rejecting duplicate same-name cookies with
    /// [`AuthError::InvalidToken`] so ambiguous requests fail closed with HTTP 401.
    pub(crate) fn read_unique(&self, headers: &HeaderMap) -> AuthResult<Option<String>> {
        read_unique_cookie(headers, &self.name).map_err(|_| {
            AuthError::InvalidToken("duplicate access token cookie rejected".to_owned())
        })
    }
}

/// Cookie that ties the return from an external provider to the browser that started the sign-in.
/// `Lax`, because the person comes back from the site of the provider.
pub(crate) fn oauth_binding_cookie(token: &str) -> AuthResult<HeaderValue> {
    host_cookie(
        OAUTH_BROWSER_BINDING_COOKIE,
        token,
        SameSite::Lax,
        OAUTH_BINDING_LIFETIME,
    )
}

pub(crate) fn oauth_binding_removal() -> AuthResult<HeaderValue> {
    host_cookie(
        OAUTH_BROWSER_BINDING_COOKIE,
        "",
        SameSite::Lax,
        Duration::ZERO,
    )
}

/// Cookie with the mark of a device the person has used.
pub(crate) fn device_cookie(mark: &SecretString) -> AuthResult<HeaderValue> {
    host_cookie(
        DEVICE_COOKIE,
        mark.expose_secret(),
        SameSite::Strict,
        Duration::days(DEVICE_MARK_DAYS.into()),
    )
}

/// Cookie carrying a revocable trusted computer token (`SameSite=Strict`, `HttpOnly`, `Secure`).
pub(crate) fn trusted_computer_cookie(token: &SecretString) -> AuthResult<HeaderValue> {
    host_cookie(
        TRUSTED_COMPUTER_COOKIE,
        token.expose_secret(),
        SameSite::Strict,
        Duration::days(365),
    )
}

/// Returned when a request sends more than one cookie with the exact same `__Host-` name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DuplicateCookie;

/// The unique value of a named cookie.
///
/// HTTP/2 may split distinct cookies into several `Cookie` headers, and cookies of the project
/// next to ours may contain arbitrary bytes. Any duplicate occurrence of `name` (even if one is
/// empty) returns `Err(DuplicateCookie)`, and non-UTF-8 or ASCII control bytes inside our own
/// cookie fail closed (`Ok(None)`).
pub(crate) fn read_unique_cookie(
    headers: &HeaderMap,
    name: &str,
) -> Result<Option<String>, DuplicateCookie> {
    let target = name.as_bytes();
    let mut found: Option<Option<String>> = None;

    for header in headers.get_all(COOKIE) {
        for pair in header.as_bytes().split(|&b| b == b';') {
            let trimmed = trim_ascii_whitespace(pair);
            let Some(eq) = trimmed.iter().position(|&b| b == b'=') else {
                continue;
            };
            let cookie_name = trim_ascii_whitespace(&trimmed[..eq]);
            if cookie_name != target {
                continue;
            }
            if found.is_some() {
                // Ambiguous duplicate auth cookie (e.g. cookie-tossing across subdomains or headers).
                return Err(DuplicateCookie);
            }
            let raw_val = strip_rfc6265_quotes(trim_ascii_whitespace(&trimmed[eq + 1..]));
            let parsed = if raw_val.is_empty() {
                None
            } else {
                std::str::from_utf8(raw_val)
                    .ok()
                    .filter(|s| !s.bytes().any(|b| b.is_ascii_control()))
                    .map(ToOwned::to_owned)
            };
            found = Some(parsed);
        }
    }

    Ok(found.flatten())
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn strip_rfc6265_quotes(bytes: &[u8]) -> &[u8] {
    if bytes.len() >= 2 && bytes.first() == Some(&b'"') && bytes.last() == Some(&b'"') {
        &bytes[1..bytes.len() - 1]
    } else {
        bytes
    }
}

fn host_cookie(
    name: &str,
    value: &str,
    same_site: SameSite,
    max_age: Duration,
) -> AuthResult<HeaderValue> {
    validate_cookie_value(value)?;
    let cookie = Cookie::build((name, value))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(same_site)
        .max_age(max_age)
        .build();
    finalize_cookie_header(&cookie.to_string())
}

fn host_session_cookie(name: &str, value: &str, same_site: SameSite) -> AuthResult<HeaderValue> {
    validate_cookie_value(value)?;
    let cookie = Cookie::build((name, value))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(same_site)
        .build();
    finalize_cookie_header(&cookie.to_string())
}

fn validate_cookie_value(value: &str) -> AuthResult<()> {
    // The crate prints the value as it is; RFC 6265 allows only these characters.
    if !value
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b',' | b';' | b'\\'))
    {
        return Err(AuthError::InvalidCookie(
            "cookie value contains forbidden characters".to_owned(),
        ));
    }
    Ok(())
}

fn finalize_cookie_header(rendered: &str) -> AuthResult<HeaderValue> {
    if rendered.len() > MAX_BROWSER_COOKIE_BYTES {
        return Err(AuthError::InvalidCookie(format!(
            "cookie size ({} bytes) exceeds the {MAX_BROWSER_COOKIE_BYTES}-byte browser limit",
            rendered.len()
        )));
    }
    let mut header = HeaderValue::from_str(rendered)
        .map_err(|_| AuthError::InvalidCookie("cookie is not a valid header".to_owned()))?;
    header.set_sensitive(true);
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_token_cookie_enforces_4096_byte_browser_limit() {
        use oxi_auth_core::preflight::{CookieAttributes, measure_cookie_header_bytes};

        let cookie = AccessTokenCookie::new("__Host-oxi_access").unwrap();
        let fits = "a".repeat(3950);
        let header = cookie.issue(&fits).unwrap();
        assert!(header.as_bytes().len() <= MAX_BROWSER_COOKIE_BYTES);
        assert_eq!(
            header.as_bytes().len(),
            measure_cookie_header_bytes(
                cookie.name(),
                fits.len(),
                CookieAttributes::AccessSessionLax
            ),
            "AccessTokenCookie::issue length must match unified preflight measurement byte-for-byte"
        );

        let too_large = "a".repeat(4097);
        assert!(matches!(
            cookie.issue(&too_large),
            Err(AuthError::InvalidCookie(_))
        ));
        assert!(matches!(
            AccessTokenCookie::new("plain_cookie"),
            Err(AuthError::InvalidCookie(_))
        ));
    }
}
