//! HTTP request header hygiene and framework-rejection sanitization middleware.
//!
//! Rejects smuggled duplicate, non-UTF8, control-character, empty, or oversized critical headers
//! before routing, body limits, CSRF checks, or handlers execute, and rewrites raw Axum/Tower
//! `text/plain` or empty client-error rejections into uniform JSON envelopes without leaking
//! framework or Serde internals.

use axum::Json;
use axum::extract::Request;
use axum::http::header::{ALLOW, AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, ORIGIN, RETRY_AFTER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use oxi_auth_core::AuthError;
use oxi_auth_core::dpop::MAX_DPOP_PROOF_BYTES;
use oxi_auth_core::dto::ErrorResponse;
use uuid::Uuid;

use crate::error::HttpAuthError;
use crate::events::ErrorCode;
use crate::extractors::{
    BFF_PROOF_HEADER, CHALLENGE_HEADER, DEVICE_HEADER, DPOP_HEADER, TENANT_HEADER,
};

const SEC_FETCH_SITE: &str = "sec-fetch-site";
const X_FORWARDED_HOST: &str = "x-forwarded-host";
const X_FORWARDED_PROTO: &str = "x-forwarded-proto";
const X_FORWARDED_FOR: &str = "x-forwarded-for";
const FORWARDED: &str = "forwarded";
const X_REAL_IP: &str = "x-real-ip";
const X_REQUEST_ID: &str = "x-request-id";
const IDEMPOTENCY_KEY: &str = "idempotency-key";

const MAX_AUTH_HEADER_BYTES: usize = 16_384;
const MAX_BFF_PROOF_BYTES: usize = 512;
const MAX_CHALLENGE_HEADER_BYTES: usize = 4096;
const MAX_TENANT_HEADER_BYTES: usize = 64;
const MAX_DEVICE_HEADER_BYTES: usize = 1024;
pub(crate) const MAX_ORIGIN_BYTES: usize = 2048;
pub(crate) const MAX_SEC_FETCH_SITE_BYTES: usize = 64;
pub(crate) const MAX_HOST_BYTES: usize = 256;
const MAX_CONTENT_TYPE_BYTES: usize = 512;
const MAX_PROTO_BYTES: usize = 32;
const MAX_IP_HEADER_BYTES: usize = 64;
const MAX_ID_HEADER_BYTES: usize = 128;
const MAX_MULTI_HOP_HEADER_BYTES: usize = 4096;
const MAX_MULTI_HOP_HEADERS: usize = 32;
const MAX_COOKIE_TOTAL_BYTES: usize = 16_384;

/// Reject duplicate, non-UTF8, control-byte, empty, or oversized security/routing headers.
pub(crate) async fn header_hygiene_middleware(req: Request, next: Next) -> Response {
    if let Err(rejection) = validate_request_headers(&req) {
        return rejection.into_response();
    }
    next.run(req).await
}

/// Rewrite non-JSON Axum/Tower 4xx framework rejections (malformed JSON, wrong `Content-Type`,
/// bad path/query params, 404, 405, 413, 422) into clean JSON [`ErrorResponse`] envelopes while
/// preserving exact status codes and `Allow` / `Retry-After` headers.
pub(crate) async fn sanitize_framework_rejections(req: Request, next: Next) -> Response {
    let resp = next.run(req).await;
    let status = resp.status();
    if !status.is_client_error()
        || resp.extensions().get::<ErrorCode>().is_some()
        || is_json_content_type(resp.headers())
    {
        return resp;
    }

    let allow = resp.headers().get(ALLOW).cloned();
    let retry_after = resp.headers().get(RETRY_AFTER).cloned();
    let (code, message) = framework_error(status);

    let body = ErrorResponse {
        error: code.to_owned(),
        message: message.to_owned(),
    };
    let mut sanitized = (status, Json(body)).into_response();
    sanitized.extensions_mut().insert(ErrorCode(code));
    if let Some(val) = allow {
        sanitized.headers_mut().insert(ALLOW, val);
    }
    if let Some(val) = retry_after {
        sanitized.headers_mut().insert(RETRY_AFTER, val);
    }
    sanitized
}

pub(crate) fn validate_request_headers(req: &Request) -> Result<(), HttpAuthError> {
    let headers = req.headers();
    let _ = check_single(
        headers,
        AUTHORIZATION.as_str(),
        MAX_AUTH_HEADER_BYTES,
        false,
        |msg| HttpAuthError::unauthorized("invalid_token", msg),
    )?;
    let _ = check_single(
        headers,
        BFF_PROOF_HEADER,
        MAX_BFF_PROOF_BYTES,
        false,
        |msg| HttpAuthError::unauthorized("invalid_token", msg),
    )?;
    let _ = check_single(headers, DPOP_HEADER, MAX_DPOP_PROOF_BYTES, false, |_| {
        HttpAuthError::from(AuthError::InvalidDpopProof)
    })?;
    let _ = check_single(
        headers,
        CHALLENGE_HEADER,
        MAX_CHALLENGE_HEADER_BYTES,
        false,
        invalid_header,
    )?;
    if let Some(tenant) = check_single(
        headers,
        TENANT_HEADER,
        MAX_TENANT_HEADER_BYTES,
        false,
        |msg| HttpAuthError::bad_request("invalid_tenant_header", msg),
    )? {
        Uuid::parse_str(tenant.trim()).map_err(|_| {
            HttpAuthError::bad_request("invalid_tenant_header", "X-Tenant-Id must be a UUID")
        })?;
    }
    // First-time apps legitimately send an empty `X-Oxi-Device: ""` to request a header mark.
    let _ = check_single(
        headers,
        DEVICE_HEADER,
        MAX_DEVICE_HEADER_BYTES,
        true,
        invalid_header,
    )?;
    let _ = check_single(
        headers,
        ORIGIN.as_str(),
        MAX_ORIGIN_BYTES,
        false,
        invalid_header,
    )?;
    let _ = check_single(
        headers,
        SEC_FETCH_SITE,
        MAX_SEC_FETCH_SITE_BYTES,
        false,
        invalid_header,
    )?;
    let _ = check_single(
        headers,
        CONTENT_TYPE.as_str(),
        MAX_CONTENT_TYPE_BYTES,
        false,
        invalid_header,
    )?;
    if let Some(host) = check_single(
        headers,
        HOST.as_str(),
        MAX_HOST_BYTES,
        false,
        invalid_header,
    )? {
        if !host.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(invalid_header("invalid Host header"));
        }
        if let Some(uri_authority) = req.uri().authority()
            && !uri_authority.as_str().eq_ignore_ascii_case(host)
        {
            return Err(invalid_header(
                "Host header does not match request authority",
            ));
        }
    }
    let _ = check_single(
        headers,
        X_FORWARDED_HOST,
        MAX_HOST_BYTES,
        false,
        invalid_header,
    )?;
    let _ = check_single(
        headers,
        X_FORWARDED_PROTO,
        MAX_PROTO_BYTES,
        false,
        invalid_header,
    )?;
    let _ = check_single(
        headers,
        X_REAL_IP,
        MAX_IP_HEADER_BYTES,
        false,
        invalid_header,
    )?;
    let _ = check_single(
        headers,
        X_REQUEST_ID,
        MAX_ID_HEADER_BYTES,
        false,
        invalid_header,
    )?;
    let _ = check_single(
        headers,
        IDEMPOTENCY_KEY,
        MAX_ID_HEADER_BYTES,
        false,
        invalid_header,
    )?;

    check_multi_hop(headers, X_FORWARDED_FOR)?;
    check_multi_hop(headers, FORWARDED)?;
    check_cookie_headers(headers)?;
    Ok(())
}

fn check_single<'a>(
    headers: &'a HeaderMap,
    name: &str,
    max_len: usize,
    allow_empty: bool,
    reject: impl Fn(&'static str) -> HttpAuthError,
) -> Result<Option<&'a str>, HttpAuthError> {
    let mut values = headers.get_all(name).iter();
    let Some(val) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(reject("duplicate security header rejected"));
    }
    validate_utf8_header(val, max_len, allow_empty, reject).map(Some)
}

fn check_multi_hop(headers: &HeaderMap, name: &str) -> Result<(), HttpAuthError> {
    let mut count = 0usize;
    for val in headers.get_all(name) {
        count += 1;
        if count > MAX_MULTI_HOP_HEADERS {
            return Err(invalid_header("too many proxy forwarding headers"));
        }
        let _ = validate_utf8_header(val, MAX_MULTI_HOP_HEADER_BYTES, false, invalid_header)?;
    }
    Ok(())
}

/// Neighbor cookies from a host project may contain UTF-8 (for example a city name) and HTTP/2 may
/// split `Cookie` across multiple header lines, so enforce a total byte cap and forbid ASCII
/// control bytes without rejecting non-ASCII sibling cookies.
fn check_cookie_headers(headers: &HeaderMap) -> Result<(), HttpAuthError> {
    let mut total = 0usize;
    for val in headers.get_all(COOKIE) {
        let bytes = val.as_bytes();
        total = total.saturating_add(bytes.len());
        if total > MAX_COOKIE_TOTAL_BYTES {
            return Err(invalid_header("cookie header exceeds maximum length"));
        }
        if has_control_byte(bytes) {
            return Err(invalid_header(
                "cookie header contains forbidden control characters",
            ));
        }
    }
    Ok(())
}

fn validate_utf8_header(
    val: &HeaderValue,
    max_len: usize,
    allow_empty: bool,
    reject: impl Fn(&'static str) -> HttpAuthError,
) -> Result<&str, HttpAuthError> {
    let Ok(text) = val.to_str() else {
        return Err(reject("header contains non-UTF8 bytes"));
    };
    if text.len() > max_len {
        return Err(reject("header exceeds maximum length"));
    }
    if has_control_byte(text.as_bytes()) {
        return Err(reject("header contains forbidden control characters"));
    }
    if !allow_empty && text.trim().is_empty() {
        return Err(reject("header must not be empty"));
    }
    Ok(text)
}

pub(crate) fn has_control_byte(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b < 0x20 || b == 0x7f)
}

fn invalid_header(message: &'static str) -> HttpAuthError {
    HttpAuthError::bad_request("invalid_header", message)
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let media = ct.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/json")
                || media.to_ascii_lowercase().ends_with("+json")
        })
}

const fn framework_error(status: StatusCode) -> (&'static str, &'static str) {
    match status {
        StatusCode::BAD_REQUEST => ("invalid_request", "malformed request"),
        StatusCode::UNAUTHORIZED => ("unauthorized", "authentication required"),
        StatusCode::FORBIDDEN => ("forbidden", "request forbidden"),
        StatusCode::NOT_FOUND => ("not_found", "route not found"),
        StatusCode::METHOD_NOT_ALLOWED => (
            "method_not_allowed",
            "HTTP method is not allowed for this route",
        ),
        StatusCode::PAYLOAD_TOO_LARGE => (
            "payload_too_large",
            "request body exceeds maximum allowed size",
        ),
        StatusCode::UNSUPPORTED_MEDIA_TYPE => (
            "unsupported_media_type",
            "expected Content-Type: application/json",
        ),
        StatusCode::UNPROCESSABLE_ENTITY => (
            "unprocessable_entity",
            "request body could not be processed",
        ),
        StatusCode::TOO_MANY_REQUESTS => ("rate_limited", "too many requests"),
        _ => ("invalid_request", "request rejected"),
    }
}
