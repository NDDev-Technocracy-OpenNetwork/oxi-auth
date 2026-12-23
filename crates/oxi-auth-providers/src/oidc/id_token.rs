//! Verification of an ID token. `jsonwebtoken` checks the signature, `exp`, `nbf`, `iss` and `aud`;
//! the rules it does not know are here.

use chrono::{DateTime, Utc};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Algorithm, Validation, decode, decode_header};
use oxi_auth_core::oauth::{
    IdTokenAlg, OAuthProviderConfig, OAuthProviderKind, TelegramUserId, VerifiedExternalIdentity,
};
use oxi_auth_core::secret::ct_eq_str;
use oxi_auth_core::{AuthError, AuthResult};
use reqwest::Client;
use serde::{Deserialize, Deserializer};

use super::jwks::ProviderKeys;

/// Allowed difference between our clock and the provider's.
const CLOCK_SKEW_SECS: u32 = 30;

#[derive(Deserialize)]
struct Claims {
    /// Only a single issuer: the workspace would also take a list that contains the right one.
    iss: String,
    sub: String,
    #[serde(rename = "aud", deserialize_with = "is_list_of_several")]
    several_audiences: bool,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    /// Telegram's number of the person. Other providers may put anything here.
    #[serde(default)]
    id: Option<serde_json::Value>,
    iat: i64,
    #[serde(default)]
    exp: Option<i64>,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default, deserialize_with = "confirmed")]
    email_verified: bool,
}

/// The library has compared the values, only their number is left to know.
fn is_list_of_several<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(value.as_array().is_some_and(|list| list.len() > 1))
}

/// Apple sends `true` or `"true"`. Anything else means that the address is not confirmed.
fn confirmed<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(value == true || value == "true")
}

pub(super) async fn verify(
    http: &Client,
    keys: &ProviderKeys,
    provider: &OAuthProviderConfig,
    id_token: &str,
    expected_nonce: &str,
    pkce_used: bool,
    now: DateTime<Utc>,
) -> AuthResult<VerifiedExternalIdentity> {
    let jwks_uri = provider
        .jwks_uri
        .as_ref()
        .ok_or_else(|| AuthError::InvalidConfig("jwks_uri is missing".to_owned()))?;
    let allowed: Vec<Algorithm> = provider
        .allowed_id_token_algs
        .iter()
        .map(|alg| library_alg(*alg))
        .collect();

    // The header is not trusted yet: it only names a key to look for among the provider's own.
    // A key or an address of a key inside the token is ignored.
    let header = decode_header(id_token)
        .map_err(|_| AuthError::OAuthVerificationFailed("id_token_malformed"))?;
    if !allowed.contains(&header.alg) {
        return Err(AuthError::OAuthVerificationFailed(
            "id_token_alg_not_allowed",
        ));
    }
    let kid = header
        .kid
        .as_deref()
        .ok_or(AuthError::OAuthVerificationFailed("id_token_without_kid"))?;
    let key = keys
        .find(http, jwks_uri.as_str(), kid, header.alg, now)
        .await?;
    if key.declared_alg.is_some_and(|alg| alg != header.alg) {
        return Err(AuthError::OAuthVerificationFailed(
            "id_token_alg_not_of_key",
        ));
    }

    // The accepted signatures come from the provider's settings, narrowed to the type of the key.
    let mut validation = Validation::new(header.alg);
    validation.algorithms = allowed
        .into_iter()
        .filter(|alg| alg.family() == key.key.family())
        .collect();
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.set_issuer(&[&provider.issuer]);
    validation.set_audience(&[&provider.client_id]);
    validation.validate_nbf = true;
    validation.leeway = u64::from(CLOCK_SKEW_SECS);
    let claims = decode::<Claims>(id_token, &key.key, &validation)
        .map_err(|err| AuthError::OAuthVerificationFailed(reason(err.kind())))?
        .claims;

    check_claims(&claims, provider, expected_nonce, pkce_used, now)
        .map_err(AuthError::OAuthVerificationFailed)?;
    let subject = match provider.kind {
        // Never `sub`: at Telegram it is another number, and every bot sees its own.
        OAuthProviderKind::Telegram => claims
            .id
            .and_then(|id| serde_json::from_value::<TelegramUserId>(id).ok())
            .ok_or(AuthError::OAuthVerificationFailed(
                "id_token_without_telegram_id",
            ))?
            .to_string(),
        _ => claims.sub,
    };
    Ok(VerifiedExternalIdentity {
        provider_kind: provider.kind,
        issuer: claims.iss,
        subject,
        email: claims.email,
        email_verified: claims.email_verified,
        oidc_id_token_verified: true,
    })
}

/// The settings know no shared-secret signatures, so none can appear here.
fn library_alg(alg: IdTokenAlg) -> Algorithm {
    match alg {
        IdTokenAlg::RS256 => Algorithm::RS256,
        IdTokenAlg::RS384 => Algorithm::RS384,
        IdTokenAlg::RS512 => Algorithm::RS512,
        IdTokenAlg::PS256 => Algorithm::PS256,
        IdTokenAlg::PS384 => Algorithm::PS384,
        IdTokenAlg::PS512 => Algorithm::PS512,
        IdTokenAlg::ES256 => Algorithm::ES256,
        IdTokenAlg::ES384 => Algorithm::ES384,
        IdTokenAlg::EdDSA => Algorithm::EdDSA,
    }
}

/// Rules of OIDC Core 3.1.3.7 beyond the workspace.
fn check_claims(
    claims: &Claims,
    provider: &OAuthProviderConfig,
    expected_nonce: &str,
    pkce_used: bool,
    now: DateTime<Utc>,
) -> Result<(), &'static str> {
    if claims.sub.trim().is_empty() {
        return Err("id_token_without_subject");
    }
    let nonce_matches = match &claims.nonce {
        Some(nonce) => !expected_nonce.trim().is_empty() && ct_eq_str(nonce, expected_nonce),
        // Telegram does not promise to return the nonce and was seen leaving it out. The code is
        // then protected by PKCE alone, which RFC 9700 (2.1.1) accepts. A wrong nonce never passes.
        None => provider.kind == OAuthProviderKind::Telegram && pkce_used,
    };
    if !nonce_matches {
        return Err("id_token_nonce_mismatch");
    }
    // `azp` must name us whenever it is present, and must be present for several audiences.
    if claims
        .azp
        .as_ref()
        .map_or(claims.several_audiences, |azp| *azp != provider.client_id)
    {
        return Err("id_token_azp_mismatch");
    }
    let skew = i64::from(CLOCK_SKEW_SECS);
    let now_ts = now.timestamp();
    if claims.iat > now_ts.saturating_add(skew) {
        return Err("id_token_issued_in_future");
    }
    if claims
        .exp
        .is_some_and(|exp| exp < now_ts.saturating_sub(skew))
    {
        return Err("id_token_expired");
    }
    if claims
        .nbf
        .is_some_and(|nbf| nbf > now_ts.saturating_add(skew))
    {
        return Err("id_token_not_valid_yet");
    }
    Ok(())
}

/// Fixed code for the audit log. The text of the workspace may quote the token, so it is not used.
fn reason(kind: &ErrorKind) -> &'static str {
    match kind {
        ErrorKind::InvalidSignature => "id_token_signature_invalid",
        ErrorKind::ExpiredSignature => "id_token_expired",
        ErrorKind::ImmatureSignature => "id_token_not_valid_yet",
        ErrorKind::InvalidIssuer => "id_token_issuer_mismatch",
        ErrorKind::InvalidAudience => "id_token_audience_mismatch",
        ErrorKind::MissingRequiredClaim(_) => "id_token_claim_missing",
        ErrorKind::InvalidAlgorithm => "id_token_alg_not_allowed",
        ErrorKind::Json(_)
        | ErrorKind::Base64(_)
        | ErrorKind::Utf8(_)
        | ErrorKind::InvalidToken
        | ErrorKind::InvalidClaimFormat(_) => "id_token_malformed",
        _ => "id_token_invalid",
    }
}
