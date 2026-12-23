//! The mark of a device a person has signed in from, plus exact client IP and trusted computer token.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRef, FromRequestParts};
use axum::http::header::{SET_COOKIE, USER_AGENT};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use chrono::{DateTime, Utc};
use oxi_auth_core::device::{DeviceLevel, DeviceMark, DeviceNumber};
use oxi_auth_core::letters::DeviceName;
use oxi_auth_core::sign_in::hash_trusted_computer_token;
use oxi_auth_core::{AuthError, AuthResult, OsEntropy};
use uuid::Uuid;

use super::client_ip::resolve_client_address;
use super::headers::{
    DEVICE_COOKIE, DEVICE_HEADER, TRUSTED_COMPUTER_COOKIE, TRUSTED_COMPUTER_HEADER,
};
use crate::cookies::{device_cookie, read_unique_cookie};
use crate::state::AuthRouterState;

/// Mark sent by a browser in a cookie, or by an application in the `x-oxi-device` header,
/// alongside the resolved client IP and any revocable trusted computer token.
///
/// An application sends the header from the first request on, empty while it has no mark yet, and
/// gets the new mark in the same header. A browser gets it only in an `HttpOnly` cookie.
#[derive(Debug, Clone)]
pub struct ClientDevice {
    mark: DeviceMark,
    by_header: bool,
    name: DeviceName,
    client_address: Option<IpAddr>,
    trusted_computer_hash: Option<String>,
}

impl ClientDevice {
    pub(crate) fn from_parts(headers: &HeaderMap, client_address: Option<IpAddr>) -> Self {
        let user_agent = headers.get(USER_AGENT).and_then(|text| text.to_str().ok());
        let name = DeviceName::from_user_agent(user_agent.unwrap_or_default());
        let trusted_computer_hash =
            read_trusted_computer_token(headers).map(|token| hash_trusted_computer_token(&token));
        let mut device_headers = headers.get_all(DEVICE_HEADER).iter();
        if let Some(value) = device_headers.next() {
            let mark = if device_headers.next().is_some() {
                DeviceMark::default()
            } else {
                value.to_str().map(DeviceMark::parse).unwrap_or_default()
            };
            return Self {
                mark,
                by_header: true,
                name,
                client_address,
                trusted_computer_hash,
            };
        }
        let mark = read_unique_cookie(headers, DEVICE_COOKIE)
            .ok()
            .flatten()
            .map(|value| DeviceMark::parse(&value))
            .unwrap_or_default();
        Self {
            mark,
            by_header: false,
            name,
            client_address,
            trusted_computer_hash,
        }
    }

    /// Browser and system, for the letters to the person.
    pub(crate) const fn name(&self) -> &DeviceName {
        &self.name
    }

    /// Exact fail-closed client IP for trusted-place checks (`None` when unknown or malformed XFF).
    pub(crate) const fn client_address(&self) -> Option<IpAddr> {
        self.client_address
    }

    /// Domain-separated hash of the presented trusted computer token, if any.
    pub(crate) fn trusted_computer_hash(&self) -> Option<&str> {
        self.trusted_computer_hash.as_deref()
    }

    /// Safe browser/system hint for the list of sessions, `None` when unrecognized.
    pub(crate) fn session_name(&self) -> Option<String> {
        self.name.known().map(str::to_owned)
    }

    /// Number of this device if the person has proved at least `required` on it.
    pub(crate) fn recognise(
        &self,
        state: &AuthRouterState,
        person: Uuid,
        required: DeviceLevel,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<DeviceNumber>> {
        let ring = state
            .sealing_keys
            .read()
            .map_err(|_| AuthError::SealingError("sealing lock poisoned".to_owned()))?;
        Ok(self.mark.recognise(&ring, person, required, now))
    }

    /// Header that makes this device known at `level`. Only after the person has proved it.
    pub(crate) fn remember(
        &self,
        state: &AuthRouterState,
        person: Uuid,
        level: DeviceLevel,
        now: DateTime<Utc>,
    ) -> AuthResult<(HeaderName, HeaderValue)> {
        let mark = {
            let ring = state
                .sealing_keys
                .read()
                .map_err(|_| AuthError::SealingError("sealing lock poisoned".to_owned()))?;
            self.mark
                .remember(&ring, person, level, &OsEntropy, now)?
                .encode()
        };
        if !self.by_header {
            return Ok((SET_COOKIE, device_cookie(&mark)?));
        }
        let mut value = HeaderValue::from_str(mark.expose_secret())
            .map_err(|_| AuthError::InvalidCookie("device mark".to_owned()))?;
        value.set_sensitive(true);
        Ok((HeaderName::from_static(DEVICE_HEADER), value))
    }
}

fn read_trusted_computer_token(headers: &HeaderMap) -> Option<String> {
    let mut header_vals = headers.get_all(TRUSTED_COMPUTER_HEADER).iter();
    if let Some(value) = header_vals.next() {
        if header_vals.next().is_some() {
            return None;
        }
        let trimmed = value.to_str().ok()?.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    read_unique_cookie(headers, TRUSTED_COMPUTER_COOKIE)
        .ok()
        .flatten()
}

impl<S> FromRequestParts<S> for ClientDevice
where
    Arc<AuthRouterState>: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_state = Arc::<AuthRouterState>::from_ref(state);
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| *addr);
        let client_address =
            resolve_client_address(peer, &parts.headers, &auth_state.trusted_proxies);
        Ok(Self::from_parts(&parts.headers, client_address))
    }
}
