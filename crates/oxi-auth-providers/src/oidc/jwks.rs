//! Public keys of external providers: storage, refresh and the limits on both.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::jwk::{AlgorithmParameters, Jwk, JwkSet, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey};
use oxi_auth_core::{AuthError, AuthResult};
use reqwest::Client;
use tokio::sync::{Mutex, RwLock};

use super::read_limited;

const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_KEYS: usize = 64;
/// How long a fetched set is used without asking again.
const FRESH_FOR: Duration = Duration::minutes(5);
/// Pause between requests caused by a key number that the stored set does not have.
const UNKNOWN_KEY_PAUSE: Duration = Duration::seconds(30);
/// Pause after a request that failed.
const FAILURE_PAUSE: Duration = Duration::seconds(5);

/// A signature key the provider publishes.
#[derive(Clone)]
pub(super) struct ProviderKey {
    kid: String,
    /// Signature the provider ties this key to, if it names one.
    pub(super) declared_alg: Option<Algorithm>,
    pub(super) key: DecodingKey,
}

/// Key sets of all providers. Each one refreshes on its own, so a slow provider holds only itself.
#[derive(Clone, Default)]
pub(super) struct ProviderKeys {
    sets: Arc<RwLock<HashMap<String, Arc<KeySet>>>>,
}

#[derive(Default)]
struct KeySet {
    stored: RwLock<Option<StoredKeys>>,
    /// Held during a request, so simultaneous sign-ins share one.
    last_request: Mutex<Option<LastRequest>>,
}

struct StoredKeys {
    keys: Vec<ProviderKey>,
    fetched_at: DateTime<Utc>,
}

#[derive(Clone, Copy)]
struct LastRequest {
    at: DateTime<Utc>,
    succeeded: bool,
}

impl ProviderKeys {
    /// Find the key a token names. Asks the provider when the stored set is old or lacks the key,
    /// but never more often than the pauses above allow.
    pub(super) async fn find(
        &self,
        http: &Client,
        jwks_uri: &str,
        kid: &str,
        alg: Algorithm,
        now: DateTime<Utc>,
    ) -> AuthResult<ProviderKey> {
        let set = self.set(jwks_uri).await;
        if let Some(key) = set.find_fresh(kid, alg, now).await {
            return Ok(key);
        }

        let mut last_request = set.last_request.lock().await;
        // Another sign-in may have brought the key while this one was waiting.
        if let Some(key) = set.find_fresh(kid, alg, now).await {
            return Ok(key);
        }
        if let Some(last) = *last_request {
            let elapsed = now.signed_duration_since(last.at);
            if last.succeeded && elapsed < UNKNOWN_KEY_PAUSE {
                return Err(AuthError::OAuthVerificationFailed("id_token_key_unknown"));
            }
            if !last.succeeded && elapsed < FAILURE_PAUSE {
                return Err(AuthError::OAuthUpstreamError("jwks_unavailable"));
            }
        }

        // Counts as failed until it succeeds, also when the caller goes away halfway.
        *last_request = Some(LastRequest {
            at: now,
            succeeded: false,
        });
        let keys = fetch(http, jwks_uri).await?;
        let found = find_key(&keys, kid, alg);
        *set.stored.write().await = Some(StoredKeys {
            keys,
            fetched_at: now,
        });
        *last_request = Some(LastRequest {
            at: now,
            succeeded: true,
        });
        found.ok_or(AuthError::OAuthVerificationFailed("id_token_key_unknown"))
    }

    async fn set(&self, jwks_uri: &str) -> Arc<KeySet> {
        if let Some(set) = self.sets.read().await.get(jwks_uri) {
            return Arc::clone(set);
        }
        let mut sets = self.sets.write().await;
        Arc::clone(sets.entry(jwks_uri.to_owned()).or_default())
    }
}

impl KeySet {
    async fn find_fresh(
        &self,
        kid: &str,
        alg: Algorithm,
        now: DateTime<Utc>,
    ) -> Option<ProviderKey> {
        let stored = self.stored.read().await;
        let stored = stored.as_ref()?;
        if now.signed_duration_since(stored.fetched_at) >= FRESH_FOR {
            return None;
        }
        find_key(&stored.keys, kid, alg)
    }
}

/// Key numbers may repeat between key types (RFC 7517, 4.5), hence the family.
fn find_key(keys: &[ProviderKey], kid: &str, alg: Algorithm) -> Option<ProviderKey> {
    keys.iter()
        .find(|key| key.kid == kid && key.key.family() == alg.family())
        .cloned()
}

async fn fetch(http: &Client, jwks_uri: &str) -> AuthResult<Vec<ProviderKey>> {
    let resp = http
        .get(jwks_uri)
        .send()
        .await
        .map_err(|_| AuthError::OAuthUpstreamError("jwks_unreachable"))?;
    if !resp.status().is_success() {
        return Err(AuthError::OAuthUpstreamError("jwks_http_error"));
    }
    let body = read_limited(resp, MAX_RESPONSE_BYTES)
        .await
        .ok_or(AuthError::OAuthUpstreamError("jwks_unreadable"))?;
    let set: JwkSet = serde_json::from_slice(&body)
        .map_err(|_| AuthError::OAuthUpstreamError("jwks_malformed"))?;
    if set.keys.len() > MAX_KEYS {
        return Err(AuthError::OAuthUpstreamError("jwks_too_many_keys"));
    }
    Ok(set.keys.iter().filter_map(usable_key).collect())
}

/// Keep numbered public signature keys. The rest cannot verify an ID token here: encryption keys,
/// unknown types, and shared secrets, which a public set must not contain at all.
fn usable_key(jwk: &Jwk) -> Option<ProviderKey> {
    let public = matches!(
        jwk.algorithm,
        AlgorithmParameters::RSA(_)
            | AlgorithmParameters::EllipticCurve(_)
            | AlgorithmParameters::OctetKeyPair(_)
    );
    let signs = matches!(
        jwk.common.public_key_use,
        None | Some(PublicKeyUse::Signature)
    );
    if !public || !signs {
        return None;
    }
    let declared_alg = match jwk.common.key_algorithm {
        Some(alg) => Some(Algorithm::try_from(alg).ok()?),
        None => None,
    };
    Some(ProviderKey {
        kid: jwk.common.key_id.clone()?,
        declared_alg,
        key: DecodingKey::from_jwk(jwk).ok()?,
    })
}
