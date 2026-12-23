//! Sign-in through external providers: code exchange, ID tokens, GitHub.

mod client_auth;
mod id_token;
mod jwks;

use std::time::Duration;

use chrono::{DateTime, Utc};
use oxi_auth_core::oauth::{
    OAuthClientAuth, OAuthCodeProtection, OAuthProviderConfig, OAuthProviderKind,
    VerifiedExternalIdentity,
};
use oxi_auth_core::ports::OAuthIdpClient;
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use reqwest::header::ACCEPT;
use reqwest::{Client, Response, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::http_client::{HttpTlsOptions, build_pooled_rustls_client_with_tls};
use client_auth::{apple_client_secret, encode_for_basic};
use jwks::ProviderKeys;

const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Pooled async OAuth 2.1 / OIDC client of external providers.
///
/// Supports Google, Apple, Telegram, GitHub (`/user` + `/user/emails`) and generic OIDC providers over
/// explicit `rustls` + `aws-lc-rs`. Reasons inside its errors are fixed codes for the audit log.
#[derive(Clone)]
pub struct PooledOAuthIdpClient {
    http: Client,
    keys: ProviderKeys,
}

impl std::fmt::Debug for PooledOAuthIdpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PooledOAuthIdpClient")
            .finish_non_exhaustive()
    }
}

impl PooledOAuthIdpClient {
    /// Build an OAuth/OIDC client enforcing strict TLS 1.3 (`X25519MLKEM768` preferred).
    pub fn new() -> AuthResult<Self> {
        Self::with_tls(HttpTlsOptions::strict_tls13())
    }

    /// Build an OAuth/OIDC client with explicit TLS policy (set `allow_legacy_tls12: true` only
    /// when a legacy external identity provider does not yet support TLS 1.3).
    pub fn with_tls(tls: HttpTlsOptions) -> AuthResult<Self> {
        let http = build_pooled_rustls_client_with_tls(
            Duration::from_secs(5),
            Duration::from_secs(10),
            "oxi-auth-providers/0.1",
            tls,
        )?;
        Ok(Self::with_client(http))
    }

    pub fn with_client(http: Client) -> Self {
        // `jsonwebtoken` picks its cryptography by crate features and panics when the host project
        // enables the other backend as well. An explicit choice prevents that; if the host has
        // already made its own, that one stays.
        let _ = jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER.install_default();
        Self {
            http,
            keys: ProviderKeys::default(),
        }
    }

    /// Check a registration before the first sign-in, the private key of Apple included.
    pub fn check_provider(provider: &OAuthProviderConfig, now: DateTime<Utc>) -> AuthResult<()> {
        provider.validate()?;
        if let OAuthClientAuth::ApplePrivateKey {
            team_id,
            key_id,
            private_key_pem,
        } = &provider.client_auth
        {
            apple_client_secret(team_id, key_id, private_key_pem, &provider.client_id, now)?;
        }
        Ok(())
    }

    async fn exchange_code(
        &self,
        provider: &OAuthProviderConfig,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&SecretString>,
        now: DateTime<Utc>,
    ) -> AuthResult<TokenResponse> {
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
        ];
        if let Some(verifier) = code_verifier {
            form.push(("code_verifier", verifier.expose_secret()));
        }

        let mut request = self
            .http
            .post(provider.token_endpoint.as_str())
            .header(ACCEPT, "application/json");
        let secret = match &provider.client_auth {
            OAuthClientAuth::None => None,
            OAuthClientAuth::ClientSecretPost { secret } => Some(secret.clone()),
            OAuthClientAuth::ApplePrivateKey {
                team_id,
                key_id,
                private_key_pem,
            } => Some(apple_client_secret(
                team_id,
                key_id,
                private_key_pem,
                &provider.client_id,
                now,
            )?),
            OAuthClientAuth::ClientSecretBasic { secret } => {
                let encoded_secret = SecretString::new(encode_for_basic(secret.expose_secret()));
                request = request.basic_auth(
                    encode_for_basic(&provider.client_id),
                    Some(encoded_secret.expose_secret()),
                );
                None
            }
        };
        // One way of authentication per request (RFC 6749, 2.3): with Basic the body names nobody.
        if !matches!(
            provider.client_auth,
            OAuthClientAuth::ClientSecretBasic { .. }
        ) {
            form.push(("client_id", &provider.client_id));
        }
        if let Some(secret) = &secret {
            form.push(("client_secret", secret.expose_secret()));
        }

        let resp = request
            .form(&form)
            .send()
            .await
            .map_err(|_| AuthError::OAuthUpstreamError("token_endpoint_unreachable"))?;
        // A refusal means a wrong code or wrong client credentials, not an outage.
        if matches!(
            resp.status(),
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED
        ) {
            return Err(AuthError::OAuthVerificationFailed("token_endpoint_refused"));
        }
        let tokens: TokenResponse = read_json(
            resp,
            "token_endpoint_http_error",
            "token_endpoint_malformed",
        )
        .await?;
        // Telegram and GitHub report a refusal with HTTP 200.
        if tokens.error.is_some() {
            return Err(AuthError::OAuthVerificationFailed("token_endpoint_refused"));
        }
        Ok(tokens)
    }

    async fn fetch_github_identity(
        &self,
        provider: &OAuthProviderConfig,
        access_token: &str,
    ) -> AuthResult<VerifiedExternalIdentity> {
        let user_url = provider
            .userinfo_endpoint
            .as_ref()
            .map_or("https://api.github.com/user", url::Url::as_str);
        let resp = self
            .github_get(user_url, access_token)
            .await
            .map_err(|_| AuthError::OAuthUpstreamError("userinfo_unreachable"))?;
        let user: GitHubUserResponse =
            read_json(resp, "userinfo_http_error", "userinfo_malformed").await?;

        // The confirmed primary address is informational ONLY, never used for linking!
        let emails_url = format!("{}/emails", user_url.trim_end_matches('/'));
        let mut email = user.email;
        let mut email_verified = false;
        if let Ok(resp) = self.github_get(&emails_url, access_token).await
            && let Ok(list) = read_json::<Vec<GitHubEmailEntry>>(
                resp,
                "userinfo_http_error",
                "userinfo_malformed",
            )
            .await
            && let Some(primary) = list.into_iter().find(|e| e.primary && e.verified)
        {
            email = Some(primary.email);
            email_verified = true;
        }

        Ok(VerifiedExternalIdentity {
            provider_kind: OAuthProviderKind::GitHub,
            issuer: provider.issuer.clone(),
            // Lossless numeric GitHub user ID represented as exact decimal string!
            subject: user.id.to_string(),
            email,
            email_verified,
            // GitHub OAuth is NOT OIDC; never fabricate an OIDC ID token!
            oidc_id_token_verified: false,
        })
    }

    async fn github_get(&self, url: &str, access_token: &str) -> reqwest::Result<Response> {
        self.http
            .get(url)
            .header(ACCEPT, "application/vnd.github+json")
            .bearer_auth(access_token)
            .send()
            .await
    }
}

impl OAuthIdpClient for PooledOAuthIdpClient {
    async fn exchange_and_verify(
        &self,
        provider: &OAuthProviderConfig,
        code: &str,
        redirect_uri: &str,
        code_verifier: Option<&SecretString>,
        expected_nonce: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<VerifiedExternalIdentity> {
        provider.validate()?;
        validate_code_verifier(provider.code_protection, code_verifier)?;
        let tokens = self
            .exchange_code(provider, code, redirect_uri, code_verifier, now)
            .await?;
        if !provider.kind.issues_id_token() {
            let access_token = tokens
                .access_token
                .ok_or(AuthError::OAuthUpstreamError("access_token_missing"))?;
            return self
                .fetch_github_identity(provider, access_token.expose_secret())
                .await;
        }
        let id_token = tokens
            .id_token
            .as_deref()
            .ok_or(AuthError::OAuthVerificationFailed("id_token_missing"))?;
        id_token::verify(
            &self.http,
            &self.keys,
            provider,
            id_token,
            expected_nonce,
            code_verifier.is_some(),
            now,
        )
        .await
    }
}

/// Validate RFC 7636 PKCE verifier presence and unreserved charset before contacting the token endpoint.
fn validate_code_verifier(
    protection: OAuthCodeProtection,
    code_verifier: Option<&SecretString>,
) -> AuthResult<()> {
    match (protection, code_verifier) {
        (OAuthCodeProtection::S256, None) => Err(AuthError::PkceViolation(
            "PKCE S256 code_verifier is required".to_owned(),
        )),
        (_, Some(verifier)) => {
            let raw = verifier.expose_secret();
            let valid_charset = raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
            if raw.is_empty() || raw.len() > 128 || !valid_charset {
                return Err(AuthError::PkceViolation(
                    "PKCE code_verifier has invalid length or characters".to_owned(),
                ));
            }
            Ok(())
        }
        (OAuthCodeProtection::OidcNonce, None) => Ok(()),
    }
}

/// Read a body without ever holding more than `limit` bytes of it. `None` when it is longer or the
/// connection breaks.
async fn read_limited(mut resp: Response, limit: usize) -> Option<Vec<u8>> {
    if resp.content_length().is_some_and(|len| len > limit as u64) {
        return None;
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if body.len().saturating_add(chunk.len()) > limit {
            return None;
        }
        body.extend_from_slice(&chunk);
    }
    Some(body)
}

async fn read_json<T: DeserializeOwned>(
    resp: Response,
    http_error: &'static str,
    malformed: &'static str,
) -> AuthResult<T> {
    if !resp.status().is_success() {
        return Err(AuthError::OAuthUpstreamError(http_error));
    }
    let body = read_limited(resp, MAX_RESPONSE_BYTES)
        .await
        .ok_or(AuthError::OAuthUpstreamError(malformed))?;
    serde_json::from_slice(&body).map_err(|_| AuthError::OAuthUpstreamError(malformed))
}

#[derive(Deserialize)]
struct TokenResponse {
    #[serde(default)]
    error: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    access_token: Option<SecretString>,
    #[serde(default)]
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct GitHubUserResponse {
    id: u64,
    #[serde(default)]
    email: Option<String>,
}

#[derive(Deserialize)]
struct GitHubEmailEntry {
    email: String,
    primary: bool,
    verified: bool,
}
