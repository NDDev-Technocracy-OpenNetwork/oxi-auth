//! What kind of client asks for a session.

use axum::http::HeaderMap;
use axum::http::header::ORIGIN;
use oxi_auth_core::client::ClientKind;

use crate::error::HttpAuthError;

const SEC_FETCH_SITE: &str = "sec-fetch-site";

/// Accept the kind of client a sign-in begins with.
///
/// A page that calls itself an application would get its refresh token in the answer and keep it
/// where every script of the page can read it. A browser gives itself away by headers a page
/// cannot remove.
pub(crate) fn admit_client(
    kind: ClientKind,
    headers: &HeaderMap,
) -> Result<ClientKind, HttpAuthError> {
    let from_browser = headers.contains_key(ORIGIN) || headers.contains_key(SEC_FETCH_SITE);
    if kind == ClientKind::App && from_browser {
        return Err(HttpAuthError::bad_request(
            "browser_is_not_an_app",
            "a page in a browser signs in as `browser` and gets a cookie",
        ));
    }
    Ok(kind)
}
