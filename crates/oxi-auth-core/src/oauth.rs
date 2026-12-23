use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::client::ClientKind;
use crate::error::{AuthError, AuthResult};
use crate::secret::{SecretString, random_base64url};

mod provider;
mod suggested_name;
mod telegram;

pub use provider::{
    IdTokenAlg, OAuthClientAuth, OAuthCodeProtection, OAuthProviderConfig, OAuthProviderKind,
};
pub use suggested_name::SuggestedName;
pub use telegram::{
    TELEGRAM_ISSUER, TelegramEnvironment, TelegramUserId, VerifiedTelegramUser,
    parse_strict_telegram_init_data, telegram_pinned_ed25519_key, verify_telegram_miniapp_ed25519,
    verify_telegram_miniapp_hmac,
};

/// Strictly S256-only PKCE verifier/challenge pair (`plain` is unconditionally rejected).
#[derive(Clone)]
pub struct PkcePair {
    pub code_verifier: SecretString,
    pub code_challenge: String,
    pub code_challenge_method: &'static str,
}

impl std::fmt::Debug for PkcePair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkcePair")
            .field("code_verifier", &"[REDACTED]")
            .field("code_challenge", &self.code_challenge)
            .field("code_challenge_method", &self.code_challenge_method)
            .finish()
    }
}

impl PkcePair {
    /// Generate a fresh RFC 7636 S256 PKCE verifier (256 bits) and derived challenge.
    pub fn generate_s256() -> Self {
        let code_verifier = SecretString::new(random_base64url(32));
        let code_challenge = compute_s256_challenge(code_verifier.expose_secret());
        Self {
            code_verifier,
            code_challenge,
            code_challenge_method: "S256",
        }
    }
}

pub fn compute_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Reject `plain` or any non-`S256` PKCE method.
pub fn validate_pkce_method(method: &str) -> AuthResult<()> {
    if method != "S256" {
        return Err(AuthError::PkceViolation(format!(
            "PKCE method '{method}' is forbidden; strictly 'S256' is required"
        )));
    }
    Ok(())
}

/// Explicit intent bound into single-use OAuth state (Login vs linking to an existing signed-in user).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "intent", rename_all = "snake_case")]
pub enum OAuthFlowIntent {
    Login,
    LinkAccount {
        person_id: Uuid,
        initiating_sid: String,
    },
}

/// Single-use server-side OAuth 2.1 state record bound to browser/session, tenant, provider, redirect, and nonce.
#[derive(Clone, Serialize, Deserialize)]
pub struct OAuthStateRecord {
    pub state: String,
    pub tenant_id: Uuid,
    pub provider_id: String,
    pub redirect_uri: String,
    pub nonce: String,
    /// Present when the code is protected with PKCE ([`OAuthCodeProtection::S256`]).
    pub code_verifier: Option<String>,
    pub browser_binding_hash: String,
    pub intent: OAuthFlowIntent,
    /// Named in the first request of this sign-in.
    pub client: ClientKind,
    /// See [`ExternalVisit::is_new_person`](crate::external::ExternalVisit::is_new_person).
    pub is_new_person: bool,
    /// The provider's form POST has already come. A second one ends the sign-in.
    pub form_received: bool,
    /// Name from that form, kept here so that it never travels in an address.
    pub suggested_name: Option<SuggestedName>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for OAuthStateRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthStateRecord")
            .field("tenant_id", &self.tenant_id)
            .field("provider_id", &self.provider_id)
            .field("intent", &self.intent)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Verified upstream external identity. The issuer and the subject name the person.
///
/// NEVER links accounts by email, display name, or handle!
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedExternalIdentity {
    pub provider_kind: OAuthProviderKind,
    /// Exact canonical issuer URI (or fixed namespace `https://github.com` for GitHub OAuth).
    pub issuer: String,
    /// Exact opaque upstream subject preserving issuer-specific case and bytes (or lossless numeric GitHub ID).
    pub subject: String,
    /// Optional email reported by provider (informational only — NEVER used for implicit account linking!).
    pub email: Option<String>,
    pub email_verified: bool,
    /// Whether this identity was proven via a cryptographically verified OIDC ID token.
    pub oidc_id_token_verified: bool,
}

impl fmt::Debug for VerifiedExternalIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedExternalIdentity")
            .field("provider_kind", &self.provider_kind)
            .field("issuer", &self.issuer)
            .field("email_verified", &self.email_verified)
            .field("oidc_id_token_verified", &self.oidc_id_token_verified)
            .finish_non_exhaustive()
    }
}
