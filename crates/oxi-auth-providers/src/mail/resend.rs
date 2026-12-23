//! Resend as the second way out for the same templates.

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use lettre::Address;
use lettre::message::Mailbox;
use oxi_auth_core::mail::{MailDelay, MailError, MailRefusal};
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use uuid::Uuid;

use super::message::service_headers;
use super::templates::RenderedMail;
use crate::http_client::build_pooled_rustls_client;

const MAX_ERROR_RESPONSE_BYTES: usize = 16 * 1024;

/// An account at Resend.
#[derive(Clone)]
pub struct ResendServer {
    /// `https://api.resend.com/emails`. Plain HTTP is accepted for a loopback address only.
    pub endpoint: String,
    pub api_key: SecretString,
}

impl fmt::Debug for ResendServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResendServer")
            .field("endpoint", &self.endpoint)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

impl ResendServer {
    /// Everything that can be checked without a request.
    pub fn validate(&self) -> AuthResult<()> {
        self.checked_endpoint().map(drop)
    }

    fn checked_endpoint(&self) -> AuthResult<Url> {
        let invalid = |what: &str| AuthError::InvalidConfig(format!("Resend: {what}"));
        let endpoint = Url::parse(&self.endpoint).map_err(|_| invalid("endpoint is not a URL"))?;
        let is_loopback = match endpoint.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            Some(Host::Domain(_)) | None => false,
        };
        let scheme_ok =
            endpoint.scheme() == "https" || (endpoint.scheme() == "http" && is_loopback);
        if !scheme_ok {
            return Err(invalid("endpoint must use https"));
        }
        if !endpoint.username().is_empty() || endpoint.password().is_some() {
            return Err(invalid("endpoint must not contain embedded credentials"));
        }
        if self.api_key.is_empty() {
            return Err(invalid("api_key must not be empty"));
        }
        Ok(endpoint)
    }
}

#[derive(Clone)]
pub(super) struct ResendTransport {
    http: Client,
    endpoint: Url,
    api_key: SecretString,
}

#[derive(Serialize)]
struct Payload<'a> {
    from: String,
    to: [&'a str; 1],
    #[serde(skip_serializing_if = "Option::is_none")]
    reply_to: Option<String>,
    subject: &'a str,
    text: &'a str,
    html: &'a str,
    headers: BTreeMap<&'a str, &'a str>,
}

#[derive(Default, Deserialize)]
struct Refusal {
    #[serde(default)]
    name: String,
}

impl ResendTransport {
    pub(super) fn new(server: ResendServer) -> AuthResult<Self> {
        let endpoint = server.checked_endpoint()?;
        Ok(Self {
            http: build_pooled_rustls_client(
                Duration::from_secs(5),
                Duration::from_secs(10),
                "oxi-auth-providers/0.1",
            )?,
            endpoint,
            api_key: server.api_key,
        })
    }

    pub(super) async fn send(
        &self,
        id: Uuid,
        from: &Mailbox,
        reply_to: Option<&Mailbox>,
        recipient: &Address,
        mail: &RenderedMail,
    ) -> Result<(), MailError> {
        let response = self
            .http
            .post(self.endpoint.as_str())
            .bearer_auth(self.api_key.expose_secret())
            .header("Idempotency-Key", id.to_string())
            .json(&Payload {
                from: from.to_string(),
                to: [recipient.as_ref()],
                reply_to: reply_to.map(ToString::to_string),
                subject: &mail.subject,
                text: &mail.text,
                html: &mail.html,
                headers: BTreeMap::from(service_headers(mail)),
            })
            .send()
            .await
            .map_err(|err| {
                MailError::later(if err.is_timeout() {
                    MailDelay::Timeout
                } else {
                    MailDelay::Unreachable
                })
            })?;
        let status = response.status();
        if status.is_success() {
            return Ok(());
        }
        let refusal = read_refusal(response).await;
        Err(classify(status, &refusal.name))
    }
}

async fn read_refusal(mut response: reqwest::Response) -> Refusal {
    if response
        .content_length()
        .is_some_and(|len| len > MAX_ERROR_RESPONSE_BYTES as u64)
    {
        return Refusal::default();
    }
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        if body.len().saturating_add(chunk.len()) > MAX_ERROR_RESPONSE_BYTES {
            return Refusal::default();
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).unwrap_or_default()
}

/// See <https://resend.com/docs/api-reference/errors>.
fn classify(status: StatusCode, name: &str) -> MailError {
    let later = |reason| MailError::Later {
        reason,
        status: Some(status.as_u16()),
    };
    let never = |reason| MailError::Never {
        reason,
        status: Some(status.as_u16()),
    };
    match (status.as_u16(), name) {
        (401 | 403, _) => later(MailDelay::Credentials),
        (_, "invalid_from_address") => later(MailDelay::Sender),
        (409, "invalid_idempotent_request") => never(MailRefusal::Duplicate),
        (400 | 413 | 422, _) => never(MailRefusal::Content),
        _ => later(MailDelay::Deferred),
    }
}
