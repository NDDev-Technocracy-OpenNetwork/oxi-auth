use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, RwLock, RwLockWriteGuard};

use aws_lc_rs::encoding::AsRawBytes;
use aws_lc_rs::signature::{
    KeyPair as AwsKeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, PqdsaKeyPair,
    PqdsaSigningAlgorithm,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use oxi_auth_verify_core::{Algorithm, PublicKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::claims::MAX_ACCESS_TOKEN_LIFETIME_SECS;
use crate::error::{AuthError, AuthResult};
use crate::ports::{KeyMetadataStore, KeyPromotion, SigningKeyMetadata};
use crate::secret::{SealingKeyRing, SecretBytes, SecretString};

/// How long a verifier may keep `/.well-known/jwks.json`. The response header is built from it.
pub const JWKS_MAX_AGE_SECS: i64 = 300;
/// How often a running copy re-reads the persisted keys, so also how fast it learns of a revocation.
pub const KEY_SYNC_INTERVAL_SECS: i64 = 5;
/// A new key starts signing this long after it is published: every cached key set has expired by
/// then, and two sync intervals gave the other copies time to publish the key too.
pub const SIGNING_START_DELAY_SECS: i64 = JWKS_MAX_AGE_SECS + 2 * KEY_SYNC_INTERVAL_SECS;
/// A copy that has not received the new key may sign with the retired one this long. A deployment
/// keeps the previous version warm for rollback for up to a day, with its old key file.
pub const RETIRED_SIGNING_SECS: i64 = 86_400;
/// A retired key verifies until the last token it could sign has expired, plus the largest
/// clock skew a verifier may be configured with.
pub const RETIRED_KEY_RETENTION_SECS: i64 =
    RETIRED_SIGNING_SECS + MAX_ACCESS_TOKEN_LIFETIME_SECS + 300;

/// Explicit cryptographic key domain preventing cross-format key sharing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyDomain {
    AccessJwt,
    IdJwt,
}

impl KeyDomain {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AccessJwt => "access_jwt",
            Self::IdJwt => "id_jwt",
        }
    }
}

/// Lifecycle state of a public key in an [`Ed25519KeyRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    /// Prepublished N+1 key published in JWKS before signing cutover.
    Staged,
    /// Currently active signing key N.
    Active,
    /// Retired key N-1 (or earlier) retained during token lifetime overlap.
    Retired,
    /// Emergency-revoked key permanently withdrawn from verification.
    Revoked,
}

impl KeyState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Staged => "staged",
            Self::Active => "active",
            Self::Retired => "retired",
            Self::Revoked => "revoked",
        }
    }

    /// Position in the life of a key. A key only ever moves to a higher rank.
    fn rank(self) -> u8 {
        match self {
            Self::Staged => 0,
            Self::Active => 1,
            Self::Retired => 2,
            Self::Revoked => 3,
        }
    }
}

/// Cryptographic signature algorithm for JWT signing keys.
///
/// Defaults to [`SigningAlgorithm::EdDsa`] (`"EdDSA"`, Ed25519) for backwards compatibility.
/// Post-quantum FIPS 204 variants [`SigningAlgorithm::MlDsa44`] and [`SigningAlgorithm::MlDsa65`]
/// follow RFC 9964 (`kty = "AKP"`).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
pub enum SigningAlgorithm {
    /// Ed25519 (`EdDSA`, RFC 8037). Default.
    #[default]
    #[serde(rename = "EdDSA")]
    EdDsa,
    /// Post-quantum FIPS 204 ML-DSA-44 (RFC 9964 `AKP`). Fits within the 4096-byte browser cookie budget.
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    /// Post-quantum FIPS 204 ML-DSA-65 (RFC 9964 `AKP`). For `Authorization: Bearer` / `DPoP`
    /// header transport only; signed JWTs (~4.7-5.3 KiB) exceed the 4096-byte browser cookie limit.
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
}

impl SigningAlgorithm {
    /// JWS `alg` header and RFC 9964 / RFC 8037 JWK `alg` string.
    #[must_use]
    pub const fn as_jws_alg(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
        }
    }

    /// Parse a JWS/JWK `alg` identifier (`"EdDSA"`, `"Ed25519"`, `"ML-DSA-44"`, `"ML-DSA-65"`).
    #[must_use]
    pub fn from_jws_alg(alg: &str) -> Option<Self> {
        match alg {
            "EdDSA" | "Ed25519" => Some(Self::EdDsa),
            "ML-DSA-44" => Some(Self::MlDsa44),
            "ML-DSA-65" => Some(Self::MlDsa65),
            _ => None,
        }
    }

    /// Convert to the corresponding [`oxi_auth_verify_core::Algorithm`].
    #[must_use]
    pub const fn to_verifier_algorithm(self) -> Algorithm {
        match self {
            Self::EdDsa => Algorithm::Ed25519,
            Self::MlDsa44 => Algorithm::MlDsa44,
            Self::MlDsa65 => Algorithm::MlDsa65,
        }
    }

    /// Convert from [`oxi_auth_verify_core::Algorithm`].
    #[must_use]
    pub const fn from_verifier_algorithm(alg: Algorithm) -> Option<Self> {
        match alg {
            Algorithm::Ed25519 => Some(Self::EdDsa),
            Algorithm::MlDsa44 => Some(Self::MlDsa44),
            Algorithm::MlDsa65 => Some(Self::MlDsa65),
            _ => None,
        }
    }

    /// Infer the algorithm from the exact raw public key byte length
    /// (32 B for Ed25519, 1312 B for ML-DSA-44, 1952 B for ML-DSA-65).
    #[must_use]
    pub const fn from_raw_public_key_len(len: usize) -> Option<Self> {
        match len {
            32 => Some(Self::EdDsa),
            1312 => Some(Self::MlDsa44),
            1952 => Some(Self::MlDsa65),
            _ => None,
        }
    }

    /// Raw public key byte length.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        self.to_verifier_algorithm().public_key_len()
    }

    /// Raw signature byte length.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        self.to_verifier_algorithm().signature_len()
    }

    /// Seed byte length (32 bytes for Ed25519, ML-DSA-44, and ML-DSA-65).
    #[must_use]
    pub const fn seed_len(self) -> usize {
        32
    }

    /// Whether access tokens signed with this algorithm fit within the 4096-byte RFC 6265
    /// browser cookie budget.
    #[must_use]
    pub const fn fits_browser_cookie(self) -> bool {
        matches!(self, Self::EdDsa | Self::MlDsa44)
    }

    const fn pqdsa_signing_algorithm(self) -> Option<&'static PqdsaSigningAlgorithm> {
        match self {
            Self::EdDsa => None,
            Self::MlDsa44 => Some(&ML_DSA_44_SIGNING),
            Self::MlDsa65 => Some(&ML_DSA_65_SIGNING),
        }
    }
}

impl fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_jws_alg())
    }
}

/// Algorithm-tagged public verifying key stored in [`KeyRingEntry`].
#[derive(Clone, PartialEq, Eq)]
pub enum PublicSigningKey {
    Ed25519(VerifyingKey),
    MlDsa44(PublicKey),
    MlDsa65(PublicKey),
}

impl PublicSigningKey {
    /// Parse and validate raw public key bytes for `algorithm`
    /// (32 B Ed25519, 1312 B ML-DSA-44, 1952 B ML-DSA-65).
    pub fn from_raw_bytes(algorithm: SigningAlgorithm, bytes: &[u8]) -> AuthResult<Self> {
        match algorithm {
            SigningAlgorithm::EdDsa => {
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    AuthError::InvalidConfig("invalid Ed25519 public key length".to_owned())
                })?;
                PublicKey::from_bytes(&arr).map_err(|_| {
                    AuthError::InvalidConfig("invalid or weak Ed25519 public key".to_owned())
                })?;
                let vk = VerifyingKey::from_bytes(&arr)
                    .map_err(|_| AuthError::InvalidConfig("invalid Ed25519 point".to_owned()))?;
                Ok(Self::Ed25519(vk))
            }
            SigningAlgorithm::MlDsa44 => {
                let pk = PublicKey::from_raw(Algorithm::MlDsa44, bytes).map_err(|_| {
                    AuthError::InvalidConfig("invalid ML-DSA-44 public key".to_owned())
                })?;
                Ok(Self::MlDsa44(pk))
            }
            SigningAlgorithm::MlDsa65 => {
                let pk = PublicKey::from_raw(Algorithm::MlDsa65, bytes).map_err(|_| {
                    AuthError::InvalidConfig("invalid ML-DSA-65 public key".to_owned())
                })?;
                Ok(Self::MlDsa65(pk))
            }
        }
    }

    /// Infer the algorithm from the raw public key length (32 / 1312 / 1952 bytes) and validate.
    pub fn from_raw_bytes_inferred(bytes: &[u8]) -> AuthResult<Self> {
        let alg = SigningAlgorithm::from_raw_public_key_len(bytes.len()).ok_or_else(|| {
            AuthError::InvalidConfig("invalid persisted signing key length".to_owned())
        })?;
        Self::from_raw_bytes(alg, bytes)
    }

    /// Parse raw public key bytes from hex for `algorithm`.
    pub fn from_hex(algorithm: SigningAlgorithm, hex_str: &str) -> AuthResult<Self> {
        let raw = hex::decode(hex_str.trim()).map_err(|_| {
            AuthError::InvalidConfig(format!("invalid {} public key hex", algorithm.as_jws_alg()))
        })?;
        Self::from_raw_bytes(algorithm, &raw)
    }

    /// Parse raw public key bytes from unpadded base64url for `algorithm`.
    pub fn from_base64url(algorithm: SigningAlgorithm, b64: &str) -> AuthResult<Self> {
        let raw = URL_SAFE_NO_PAD.decode(b64.trim()).map_err(|_| {
            AuthError::InvalidConfig(format!(
                "invalid {} public key base64url",
                algorithm.as_jws_alg()
            ))
        })?;
        Self::from_raw_bytes(algorithm, &raw)
    }

    #[must_use]
    pub const fn algorithm(&self) -> SigningAlgorithm {
        match self {
            Self::Ed25519(_) => SigningAlgorithm::EdDsa,
            Self::MlDsa44(_) => SigningAlgorithm::MlDsa44,
            Self::MlDsa65(_) => SigningAlgorithm::MlDsa65,
        }
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(vk) => vk.as_bytes(),
            Self::MlDsa44(pk) | Self::MlDsa65(pk) => pk.as_bytes(),
        }
    }

    #[must_use]
    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.as_bytes())
    }

    #[must_use]
    pub const fn as_ed25519(&self) -> Option<&VerifyingKey> {
        match self {
            Self::Ed25519(vk) => Some(vk),
            Self::MlDsa44(_) | Self::MlDsa65(_) => None,
        }
    }

    #[must_use]
    pub fn is_weak(&self) -> bool {
        match self {
            Self::Ed25519(vk) => vk.is_weak(),
            Self::MlDsa44(_) | Self::MlDsa65(_) => false,
        }
    }

    /// Convert to [`oxi_auth_verify_core::PublicKey`] for token verification.
    #[must_use]
    pub fn to_verifier_key(&self) -> Option<PublicKey> {
        match self {
            Self::Ed25519(vk) => PublicKey::from_bytes(vk.as_bytes()).ok(),
            Self::MlDsa44(pk) | Self::MlDsa65(pk) => Some(pk.clone()),
        }
    }
}

impl From<VerifyingKey> for PublicSigningKey {
    fn from(vk: VerifyingKey) -> Self {
        Self::Ed25519(vk)
    }
}

impl fmt::Debug for PublicSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicSigningKey")
            .field("algorithm", &self.algorithm())
            .field("bytes_len", &self.as_bytes().len())
            .finish()
    }
}

/// Metadata + public verifying key for a tracked `kid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRingEntry {
    pub kid: String,
    pub algorithm: SigningAlgorithm,
    pub public_key: PublicSigningKey,
    pub state: KeyState,
    pub added_at_generation: u64,
    pub published_at: Option<DateTime<Utc>>,
    pub promoted_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
    /// The state came from the key store. Until then the store may still correct it.
    persisted: bool,
}

impl KeyRingEntry {
    fn local(kid: String, public_key: PublicSigningKey, state: KeyState, generation: u64) -> Self {
        Self {
            kid,
            algorithm: public_key.algorithm(),
            public_key,
            state,
            added_at_generation: generation,
            published_at: None,
            promoted_at: None,
            retired_at: None,
            persisted: false,
        }
    }

    /// Return the Ed25519 verifying key if this entry uses `EdDSA`.
    #[must_use]
    pub const fn verifying_key(&self) -> Option<&VerifyingKey> {
        self.public_key.as_ed25519()
    }

    fn retired_for(&self, now: DateTime<Utc>, secs: i64) -> bool {
        self.state == KeyState::Retired
            && self
                .retired_at
                .is_some_and(|at| now.signed_duration_since(at) >= Duration::seconds(secs))
    }
}

/// Whether a key ring can sign right now, and if not, why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningStatus {
    /// The ring signs with the active key.
    Active,
    /// The ring still signs with a retired key because it has not received the new one.
    Retired { stops_at: DateTime<Utc> },
    /// The only private key here is published but may not sign yet.
    Waiting { starts_at: DateTime<Utc> },
    /// No key is allowed to sign.
    Missing,
}

/// Outcome of one [`sync_key_ring`] pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeySyncReport {
    pub signing: SigningStatus,
    /// When the received next key starts signing, if one is waiting.
    pub next_key_starts_at: Option<DateTime<Utc>>,
}

/// Ed25519 signing key paired with an explicit key identifier (`kid`) and domain.
///
/// `Debug` is redacted so private signing bytes are never logged.
pub struct Ed25519KeyPair {
    kid: String,
    domain: KeyDomain,
    signing_key: SigningKey,
}

impl Ed25519KeyPair {
    /// Generate a fresh Ed25519 key pair using the OS CSPRNG for `AccessJwt`.
    pub fn generate(kid: impl Into<String>) -> AuthResult<Self> {
        Self::generate_for_domain(kid, KeyDomain::AccessJwt)
    }

    /// Generate a fresh Ed25519 key pair bound to a specific [`KeyDomain`].
    pub fn generate_for_domain(kid: impl Into<String>, domain: KeyDomain) -> AuthResult<Self> {
        let kid = validate_kid(kid.into())?;
        let signing_key = SigningKey::generate(&mut OsRng);
        Ok(Self {
            kid,
            domain,
            signing_key,
        })
    }

    /// Construct from a 32-byte Ed25519 secret seed, zeroizing the stack copy immediately.
    pub fn from_seed(
        kid: impl Into<String>,
        domain: KeyDomain,
        mut seed: [u8; 32],
    ) -> AuthResult<Self> {
        let kid = validate_kid(kid.into())?;
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        Ok(Self {
            kid,
            domain,
            signing_key,
        })
    }

    /// Construct from a 64-character hex-encoded 32-byte Ed25519 seed, zeroizing intermediate buffers.
    pub fn from_seed_hex(
        kid: impl Into<String>,
        domain: KeyDomain,
        seed_hex: &str,
    ) -> AuthResult<Self> {
        let mut bytes = hex::decode(seed_hex.trim())
            .map_err(|_| AuthError::InvalidConfig("invalid Ed25519 hex seed".to_owned()))?;
        if bytes.len() != 32 {
            bytes.zeroize();
            return Err(AuthError::InvalidConfig(
                "Ed25519 seed must be exactly 32 bytes".to_owned(),
            ));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        bytes.zeroize();
        Self::from_seed(kid, domain, seed)
    }

    /// Construct from a zeroizing [`SecretString`] containing a 64-character hex seed.
    pub fn from_seed_hex_secret(
        kid: impl Into<String>,
        domain: KeyDomain,
        seed_hex: SecretString,
    ) -> AuthResult<Self> {
        Self::from_seed_hex(kid, domain, seed_hex.expose_secret())
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn domain(&self) -> KeyDomain {
        self.domain
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_key_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.verifying_key().as_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }
}

impl fmt::Debug for Ed25519KeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519KeyPair")
            .field("kid", &self.kid)
            .field("domain", &self.domain)
            .field("public_x", &self.public_key_base64url())
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

enum SigningKeyMaterial {
    Ed25519(SigningKey),
    Pqdsa {
        algorithm: SigningAlgorithm,
        key_pair: PqdsaKeyPair,
        public_key: PublicKey,
    },
}

/// Algorithm-agile JWT signing key pair supporting `EdDSA` (Ed25519), `ML-DSA-44`, and `ML-DSA-65`.
///
/// `Debug` is redacted so private signing bytes are never logged. Intermediate seed and private-key
/// buffers are zeroized immediately; `ed25519_dalek::SigningKey` zeroizes on drop and AWS-LC
/// cleanses `EVP_PKEY` private key memory on free.
pub struct SigningKeyPair {
    kid: String,
    domain: KeyDomain,
    material: SigningKeyMaterial,
}

impl SigningKeyPair {
    /// Generate a fresh signing key pair for `domain` and `algorithm`.
    pub fn generate(
        kid: impl Into<String>,
        domain: KeyDomain,
        algorithm: SigningAlgorithm,
    ) -> AuthResult<Self> {
        let kid = validate_kid(kid.into())?;
        let material = match algorithm {
            SigningAlgorithm::EdDsa => {
                SigningKeyMaterial::Ed25519(SigningKey::generate(&mut OsRng))
            }
            SigningAlgorithm::MlDsa44 | SigningAlgorithm::MlDsa65 => {
                let pq_alg = algorithm.pqdsa_signing_algorithm().ok_or_else(|| {
                    AuthError::InvalidConfig("unsupported ML-DSA algorithm".to_owned())
                })?;
                let key_pair = PqdsaKeyPair::generate(pq_alg).map_err(|_| {
                    AuthError::InvalidConfig(format!(
                        "failed generating {} key pair",
                        algorithm.as_jws_alg()
                    ))
                })?;
                let public_key = PublicKey::from_raw(
                    algorithm.to_verifier_algorithm(),
                    key_pair.public_key().as_ref(),
                )
                .map_err(|_| {
                    AuthError::InvalidConfig(format!(
                        "generated {} public key failed validation",
                        algorithm.as_jws_alg()
                    ))
                })?;
                SigningKeyMaterial::Pqdsa {
                    algorithm,
                    key_pair,
                    public_key,
                }
            }
        };
        Ok(Self {
            kid,
            domain,
            material,
        })
    }

    /// Deterministically derive a signing key pair from a 32-byte seed, zeroizing the stack copy.
    pub fn from_seed(
        kid: impl Into<String>,
        domain: KeyDomain,
        algorithm: SigningAlgorithm,
        mut seed: [u8; 32],
    ) -> AuthResult<Self> {
        let kid = match validate_kid(kid.into()) {
            Ok(kid) => kid,
            Err(err) => {
                seed.zeroize();
                return Err(err);
            }
        };
        let material = match algorithm {
            SigningAlgorithm::EdDsa => {
                let sk = SigningKey::from_bytes(&seed);
                seed.zeroize();
                SigningKeyMaterial::Ed25519(sk)
            }
            SigningAlgorithm::MlDsa44 | SigningAlgorithm::MlDsa65 => {
                let Some(pq_alg) = algorithm.pqdsa_signing_algorithm() else {
                    seed.zeroize();
                    return Err(AuthError::InvalidConfig(
                        "unsupported ML-DSA algorithm".to_owned(),
                    ));
                };
                let key_pair = PqdsaKeyPair::from_seed(pq_alg, &seed);
                seed.zeroize();
                let key_pair = key_pair.map_err(|_| {
                    AuthError::InvalidConfig(format!(
                        "failed deriving {} key from seed",
                        algorithm.as_jws_alg()
                    ))
                })?;
                let public_key = PublicKey::from_raw(
                    algorithm.to_verifier_algorithm(),
                    key_pair.public_key().as_ref(),
                )
                .map_err(|_| {
                    AuthError::InvalidConfig(format!(
                        "derived {} public key failed validation",
                        algorithm.as_jws_alg()
                    ))
                })?;
                SigningKeyMaterial::Pqdsa {
                    algorithm,
                    key_pair,
                    public_key,
                }
            }
        };
        Ok(Self {
            kid,
            domain,
            material,
        })
    }

    /// Construct from a 64-character hex-encoded 32-byte seed, zeroizing intermediate buffers.
    pub fn from_seed_hex(
        kid: impl Into<String>,
        domain: KeyDomain,
        algorithm: SigningAlgorithm,
        seed_hex: &str,
    ) -> AuthResult<Self> {
        let mut bytes = hex::decode(seed_hex.trim()).map_err(|_| {
            AuthError::InvalidConfig(format!("invalid {} hex seed", algorithm.as_jws_alg()))
        })?;
        if bytes.len() != algorithm.seed_len() {
            bytes.zeroize();
            return Err(AuthError::InvalidConfig(format!(
                "{} seed must be exactly {} bytes",
                algorithm.as_jws_alg(),
                algorithm.seed_len()
            )));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes);
        bytes.zeroize();
        Self::from_seed(kid, domain, algorithm, seed)
    }

    /// Construct from a zeroizing [`SecretString`] containing a 64-character hex seed.
    pub fn from_seed_hex_secret(
        kid: impl Into<String>,
        domain: KeyDomain,
        algorithm: SigningAlgorithm,
        seed_hex: SecretString,
    ) -> AuthResult<Self> {
        Self::from_seed_hex(kid, domain, algorithm, seed_hex.expose_secret())
    }

    /// Load a signing key pair from PKCS#8 DER bytes (`Ed25519`, `ML-DSA-44`, or `ML-DSA-65`).
    pub fn from_pkcs8(
        kid: impl Into<String>,
        domain: KeyDomain,
        algorithm: SigningAlgorithm,
        pkcs8: &[u8],
    ) -> AuthResult<Self> {
        let kid = validate_kid(kid.into())?;
        let material = match algorithm {
            SigningAlgorithm::EdDsa => {
                let sk = SigningKey::from_pkcs8_der(pkcs8).map_err(|_| {
                    AuthError::InvalidConfig("invalid Ed25519 PKCS#8 private key".to_owned())
                })?;
                SigningKeyMaterial::Ed25519(sk)
            }
            SigningAlgorithm::MlDsa44 | SigningAlgorithm::MlDsa65 => {
                let pq_alg = algorithm.pqdsa_signing_algorithm().ok_or_else(|| {
                    AuthError::InvalidConfig("unsupported ML-DSA algorithm".to_owned())
                })?;
                let key_pair = PqdsaKeyPair::from_pkcs8(pq_alg, pkcs8).map_err(|_| {
                    AuthError::InvalidConfig(format!(
                        "invalid {} PKCS#8 private key",
                        algorithm.as_jws_alg()
                    ))
                })?;
                let public_key = PublicKey::from_raw(
                    algorithm.to_verifier_algorithm(),
                    key_pair.public_key().as_ref(),
                )
                .map_err(|_| {
                    AuthError::InvalidConfig(format!(
                        "loaded {} public key failed validation",
                        algorithm.as_jws_alg()
                    ))
                })?;
                SigningKeyMaterial::Pqdsa {
                    algorithm,
                    key_pair,
                    public_key,
                }
            }
        };
        Ok(Self {
            kid,
            domain,
            material,
        })
    }

    /// Load a signing key pair from zeroizing [`SecretBytes`] containing PKCS#8 DER bytes.
    pub fn from_pkcs8_secret(
        kid: impl Into<String>,
        domain: KeyDomain,
        algorithm: SigningAlgorithm,
        pkcs8: SecretBytes,
    ) -> AuthResult<Self> {
        Self::from_pkcs8(kid, domain, algorithm, pkcs8.expose_secret())
    }

    /// Load a signing key pair from raw private key bytes (32-byte seed for Ed25519,
    /// expanded raw private key bytes for ML-DSA-44 / ML-DSA-65).
    pub fn from_raw_private_key(
        kid: impl Into<String>,
        domain: KeyDomain,
        algorithm: SigningAlgorithm,
        raw_private_key: &[u8],
    ) -> AuthResult<Self> {
        match algorithm {
            SigningAlgorithm::EdDsa => {
                let mut seed = [0u8; 32];
                if raw_private_key.len() != 32 {
                    return Err(AuthError::InvalidConfig(
                        "Ed25519 raw private key must be exactly 32 bytes".to_owned(),
                    ));
                }
                seed.copy_from_slice(raw_private_key);
                Self::from_seed(kid, domain, algorithm, seed)
            }
            SigningAlgorithm::MlDsa44 | SigningAlgorithm::MlDsa65 => {
                let kid = validate_kid(kid.into())?;
                let pq_alg = algorithm.pqdsa_signing_algorithm().ok_or_else(|| {
                    AuthError::InvalidConfig("unsupported ML-DSA algorithm".to_owned())
                })?;
                let key_pair = PqdsaKeyPair::from_raw_private_key(pq_alg, raw_private_key)
                    .map_err(|_| {
                        AuthError::InvalidConfig(format!(
                            "invalid {} raw private key",
                            algorithm.as_jws_alg()
                        ))
                    })?;
                let public_key = PublicKey::from_raw(
                    algorithm.to_verifier_algorithm(),
                    key_pair.public_key().as_ref(),
                )
                .map_err(|_| {
                    AuthError::InvalidConfig(format!(
                        "loaded {} public key failed validation",
                        algorithm.as_jws_alg()
                    ))
                })?;
                Ok(Self {
                    kid,
                    domain,
                    material: SigningKeyMaterial::Pqdsa {
                        algorithm,
                        key_pair,
                        public_key,
                    },
                })
            }
        }
    }

    /// Load a signing key pair from zeroizing [`SecretBytes`] containing raw private key bytes.
    pub fn from_raw_private_key_secret(
        kid: impl Into<String>,
        domain: KeyDomain,
        algorithm: SigningAlgorithm,
        raw_private_key: SecretBytes,
    ) -> AuthResult<Self> {
        Self::from_raw_private_key(kid, domain, algorithm, raw_private_key.expose_secret())
    }

    /// Export PKCS#8 v1 DER private key bytes inside a zeroizing [`SecretBytes`].
    pub fn to_pkcs8_der(&self) -> AuthResult<SecretBytes> {
        match &self.material {
            SigningKeyMaterial::Ed25519(sk) => {
                let doc = sk.to_pkcs8_der().map_err(|_| {
                    AuthError::Serialization("failed serializing Ed25519 PKCS#8 key".to_owned())
                })?;
                Ok(SecretBytes::new(doc.as_bytes().to_vec()))
            }
            SigningKeyMaterial::Pqdsa {
                algorithm,
                key_pair,
                ..
            } => {
                let doc = key_pair.to_pkcs8v1().map_err(|_| {
                    AuthError::Serialization(format!(
                        "failed serializing {} PKCS#8 key (seed unavailable)",
                        algorithm.as_jws_alg()
                    ))
                })?;
                Ok(SecretBytes::new(doc.as_ref().to_vec()))
            }
        }
    }

    /// Export raw private key bytes (32-byte seed for Ed25519, expanded raw key for ML-DSA)
    /// inside a zeroizing [`SecretBytes`].
    pub fn raw_private_key_bytes(&self) -> AuthResult<SecretBytes> {
        match &self.material {
            SigningKeyMaterial::Ed25519(sk) => {
                let mut raw = sk.to_bytes();
                let out = SecretBytes::new(raw.to_vec());
                raw.zeroize();
                Ok(out)
            }
            SigningKeyMaterial::Pqdsa {
                algorithm,
                key_pair,
                ..
            } => {
                let raw = key_pair.private_key().as_raw_bytes().map_err(|_| {
                    AuthError::Serialization(format!(
                        "failed serializing {} raw private key",
                        algorithm.as_jws_alg()
                    ))
                })?;
                Ok(SecretBytes::new(raw.as_ref().to_vec()))
            }
        }
    }

    /// Export the 32-byte seed inside a zeroizing [`SecretBytes`], if available.
    pub fn seed_bytes(&self) -> AuthResult<SecretBytes> {
        match &self.material {
            SigningKeyMaterial::Ed25519(sk) => {
                let mut raw = sk.to_bytes();
                let out = SecretBytes::new(raw.to_vec());
                raw.zeroize();
                Ok(out)
            }
            SigningKeyMaterial::Pqdsa {
                algorithm,
                key_pair,
                ..
            } => {
                let seed = key_pair.seed().map_err(|_| {
                    AuthError::Serialization(format!(
                        "{} seed unavailable for expanded-only key",
                        algorithm.as_jws_alg()
                    ))
                })?;
                Ok(SecretBytes::new(seed.as_ref().to_vec()))
            }
        }
    }

    #[must_use]
    pub fn kid(&self) -> &str {
        &self.kid
    }

    #[must_use]
    pub const fn domain(&self) -> KeyDomain {
        self.domain
    }

    #[must_use]
    pub const fn algorithm(&self) -> SigningAlgorithm {
        match &self.material {
            SigningKeyMaterial::Ed25519(_) => SigningAlgorithm::EdDsa,
            SigningKeyMaterial::Pqdsa { algorithm, .. } => *algorithm,
        }
    }

    /// Algorithm-tagged public key corresponding to this signer.
    #[must_use]
    pub fn public_signing_key(&self) -> PublicSigningKey {
        match &self.material {
            SigningKeyMaterial::Ed25519(sk) => PublicSigningKey::Ed25519(sk.verifying_key()),
            SigningKeyMaterial::Pqdsa {
                algorithm: SigningAlgorithm::MlDsa44,
                public_key,
                ..
            } => PublicSigningKey::MlDsa44(public_key.clone()),
            SigningKeyMaterial::Pqdsa {
                algorithm: SigningAlgorithm::MlDsa65 | SigningAlgorithm::EdDsa,
                public_key,
                ..
            } => PublicSigningKey::MlDsa65(public_key.clone()),
        }
    }

    /// Unpadded base64url encoding of the raw public key bytes.
    #[must_use]
    pub fn public_key_base64url(&self) -> String {
        self.public_signing_key().to_base64url()
    }

    /// Return the [`oxi_auth_verify_core::PublicKey`] for verifying signatures from this key.
    #[must_use]
    pub fn verifier_public_key(&self) -> Option<PublicKey> {
        self.public_signing_key().to_verifier_key()
    }

    /// Sign `message` and return the raw signature bytes (64 B Ed25519, 2420 B ML-DSA-44,
    /// 3309 B ML-DSA-65).
    pub fn sign_bytes(&self, message: &[u8]) -> AuthResult<Vec<u8>> {
        match &self.material {
            SigningKeyMaterial::Ed25519(sk) => Ok(sk.sign(message).to_bytes().to_vec()),
            SigningKeyMaterial::Pqdsa {
                algorithm,
                key_pair,
                ..
            } => {
                let expected = algorithm.signature_len();
                let mut sig = vec![0u8; expected];
                let written = key_pair.sign(message, &mut sig).map_err(|_| {
                    AuthError::InvalidConfig(format!("{} signing failed", algorithm.as_jws_alg()))
                })?;
                if written != expected {
                    return Err(AuthError::InvalidConfig(format!(
                        "{} signature length mismatch",
                        algorithm.as_jws_alg()
                    )));
                }
                Ok(sig)
            }
        }
    }
}

impl From<Ed25519KeyPair> for SigningKeyPair {
    fn from(pair: Ed25519KeyPair) -> Self {
        Self {
            kid: pair.kid,
            domain: pair.domain,
            material: SigningKeyMaterial::Ed25519(pair.signing_key),
        }
    }
}

impl fmt::Debug for SigningKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeyPair")
            .field("kid", &self.kid)
            .field("domain", &self.domain)
            .field("algorithm", &self.algorithm())
            .field(
                "public_key_len",
                &self.public_signing_key().as_bytes().len(),
            )
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

/// Type alias emphasizing that [`Ed25519KeyRing`] supports crypto-agile `EdDSA`, `ML-DSA-44`, and
/// `ML-DSA-65` keys with zero-downtime cross-algorithm rotation.
pub type SigningKeyRing = Ed25519KeyRing;

/// Asymmetric signing key ring supporting `EdDSA` (Ed25519), `ML-DSA-44`, and `ML-DSA-65` keys
/// with N-1 / N / N+1+ overlap, prepublished key promotion, monotonic set generations, and
/// permanent emergency revocation.
///
/// Invariants:
/// - Bound to a single [`KeyDomain`]: refuses keys from another domain.
/// - Prepublishing N+1 via [`Self::stage_next_key`] publishes its public material in JWKS.
/// - Promoting N+1 via [`Self::promote_staged_key`] succeeds ONLY when the private key's
///   public material and algorithm match the exact staged public key (never silently overwrites!).
/// - Retired or revoked `kid`s can NEVER be reinstated or reused.
///
/// The methods that change keys here act on this process only. A server shares its keys with the
/// other copies through a [`KeyMetadataStore`]: hand a new private key to
/// [`Self::offer_signing_key`] and run [`sync_key_ring`] regularly.
pub struct Ed25519KeyRing {
    domain: KeyDomain,
    set_generation: u64,
    signer: Option<SigningKeyPair>,
    /// Private key that takes over once the store allows it.
    next_signer: Option<SigningKeyPair>,
    entries: BTreeMap<String, KeyRingEntry>,
    ever_seen_kids: BTreeSet<String>,
    /// Revoked keys, with their public part when it was known here.
    revoked: BTreeMap<String, Option<KeyRingEntry>>,
}

impl Ed25519KeyRing {
    /// Create a key ring initialized with a single active signing key
    /// ([`Ed25519KeyPair`] or [`SigningKeyPair`]).
    pub fn new(active: impl Into<SigningKeyPair>) -> Self {
        let active = active.into();
        let kid = active.kid().to_owned();
        let entry = KeyRingEntry::local(
            kid.clone(),
            active.public_signing_key(),
            KeyState::Active,
            1,
        );
        Self {
            domain: active.domain(),
            set_generation: 1,
            signer: Some(active),
            next_signer: None,
            entries: BTreeMap::from([(kid.clone(), entry)]),
            ever_seen_kids: BTreeSet::from([kid]),
            revoked: BTreeMap::new(),
        }
    }

    /// Convenience helper generating a single fresh Ed25519 key pair for `domain`.
    pub fn generate(kid: impl Into<String>, domain: KeyDomain) -> AuthResult<Self> {
        Ok(Self::new(Ed25519KeyPair::generate_for_domain(kid, domain)?))
    }

    /// Generate a fresh key ring initialized with a signing key for `algorithm`.
    pub fn generate_with_algorithm(
        kid: impl Into<String>,
        domain: KeyDomain,
        algorithm: SigningAlgorithm,
    ) -> AuthResult<Self> {
        Ok(Self::new(SigningKeyPair::generate(kid, domain, algorithm)?))
    }

    pub fn domain(&self) -> KeyDomain {
        self.domain
    }

    pub fn set_generation(&self) -> u64 {
        self.set_generation
    }

    /// Prepublish an N+1 public verifying key into JWKS before promoting its private key.
    ///
    /// Accepts either [`VerifyingKey`] (Ed25519) or [`PublicSigningKey`] (`EdDSA`, `ML-DSA-44`,
    /// `ML-DSA-65`). Rejects duplicate, previously seen, or weak keys (never silently overwrites).
    pub fn stage_next_key(
        &mut self,
        kid: impl Into<String>,
        public_key: impl Into<PublicSigningKey>,
    ) -> AuthResult<u64> {
        let kid = validate_kid(kid.into())?;
        let public_key = public_key.into();
        if public_key.is_weak() {
            return Err(AuthError::InvalidConfig(
                "refusing to stage weak Ed25519 verifying key".to_owned(),
            ));
        }
        if self.knows(&kid) {
            return Err(AuthError::KeyRotationMismatch(format!(
                "kid '{kid}' was already used or staged and cannot be reused"
            )));
        }
        self.insert_local(kid, public_key, KeyState::Staged);
        Ok(self.set_generation)
    }

    /// Promote a previously staged N+1 key to `Active` ONLY when its public material and algorithm
    /// match the staged verifying key exactly. Transitions current `Active` key N to `Retired`.
    pub fn promote_staged_key(
        &mut self,
        next_active: impl Into<SigningKeyPair>,
    ) -> AuthResult<u64> {
        let next_active = next_active.into();
        self.ensure_domain(&next_active)?;
        let next_kid = next_active.kid().to_owned();
        if self.is_revoked(&next_kid) {
            return Err(AuthError::KeyRotationMismatch(format!(
                "cannot promote permanently revoked kid '{next_kid}'"
            )));
        }
        let staged_entry = self.entries.get(&next_kid).ok_or_else(|| {
            AuthError::KeyRotationMismatch(format!(
                "kid '{next_kid}' is not staged; stage N+1 before promoting"
            ))
        })?;
        if staged_entry.state != KeyState::Staged {
            return Err(AuthError::KeyRotationMismatch(format!(
                "kid '{next_kid}' is in state {:?}, expected Staged",
                staged_entry.state
            )));
        }
        if staged_entry.public_key != next_active.public_signing_key() {
            return Err(AuthError::KeyRotationMismatch(format!(
                "public key material for staged kid '{next_kid}' does not match private signer"
            )));
        }
        self.replace_signer(next_active, None);
        Ok(self.set_generation)
    }

    /// Rotate directly to a brand-new unseen key (convenience when immediate cutover is desired).
    /// Supports cross-algorithm rotation (`EdDSA` <-> `ML-DSA-44` <-> `ML-DSA-65`).
    /// Rejects any previously seen, retired, or revoked `kid`.
    pub fn rotate(&mut self, next_active: impl Into<SigningKeyPair>) -> AuthResult<u64> {
        let next_active = next_active.into();
        self.ensure_domain(&next_active)?;
        let next_kid = next_active.kid().to_owned();
        if self
            .entries
            .get(&next_kid)
            .is_some_and(|e| e.state == KeyState::Staged)
        {
            return self.promote_staged_key(next_active);
        }
        if self.knows(&next_kid) {
            return Err(AuthError::KeyRotationMismatch(format!(
                "key id '{next_kid}' already existed and cannot be reused or overwritten"
            )));
        }
        self.insert_local(next_kid, next_active.public_signing_key(), KeyState::Active);
        self.replace_signer(next_active, None);
        Ok(self.set_generation)
    }

    /// Hand over the private key this ring should sign with. A key that is not signing yet waits
    /// until [`sync_key_ring`] may promote it; the current key keeps signing meanwhile. Offering
    /// the current key again cancels a waiting one.
    pub fn offer_signing_key(&mut self, key: impl Into<SigningKeyPair>) -> AuthResult<()> {
        let key = key.into();
        self.ensure_domain(&key)?;
        let kid = key.kid().to_owned();
        let pub_key = key.public_signing_key();
        match self.entries.get(&kid) {
            Some(entry) if entry.public_key != pub_key => {
                return Err(AuthError::KeyRotationMismatch(format!(
                    "public key material for kid '{kid}' does not match private signer"
                )));
            }
            Some(_) if self.active_kid() == Some(kid.as_str()) => {
                self.next_signer = None;
                return Ok(());
            }
            Some(entry) if entry.state == KeyState::Retired => {
                return Err(AuthError::KeyRotationMismatch(format!(
                    "refusing to reinstate previously retired kid '{kid}'"
                )));
            }
            Some(_) => {}
            None if self.knows(&kid) => {
                return Err(AuthError::KeyRotationMismatch(format!(
                    "kid '{kid}' was already retired or revoked and cannot be reused"
                )));
            }
            None => self.insert_local(kid, pub_key, KeyState::Staged),
        }
        self.next_signer = Some(key);
        Ok(())
    }

    /// Register a historical `Retired` verifying key at startup (e.g. from persisted key metadata).
    /// Never overwrites an existing `kid` or reinstates a revoked `kid`.
    pub fn add_historical_verifying_key(
        &mut self,
        kid: impl Into<String>,
        public_key: impl Into<PublicSigningKey>,
    ) -> AuthResult<u64> {
        let kid = validate_kid(kid.into())?;
        let public_key = public_key.into();
        if public_key.is_weak() {
            return Err(AuthError::InvalidConfig(
                "refusing to add weak Ed25519 verifying key".to_owned(),
            ));
        }
        if self.is_revoked(&kid) {
            return Err(AuthError::KeyRotationMismatch(format!(
                "cannot reinstate permanently revoked kid '{kid}'"
            )));
        }
        if let Some(existing) = self.entries.get(&kid) {
            if existing.public_key == public_key {
                return Ok(self.set_generation);
            }
            return Err(AuthError::KeyRotationMismatch(format!(
                "conflicting public material for existing kid '{kid}'"
            )));
        }
        self.insert_local(kid, public_key, KeyState::Retired);
        Ok(self.set_generation)
    }

    /// Remove a `Retired` key once its overlap window has elapsed.
    /// Keeps `kid` in `ever_seen_kids` so it can never be reused.
    pub fn remove_retired_key(&mut self, kid: &str) -> AuthResult<bool> {
        if self.active_kid() == Some(kid) {
            return Err(AuthError::InvalidConfig(
                "cannot remove currently active signing key".to_owned(),
            ));
        }
        if let Some(entry) = self.entries.get(kid)
            && entry.state != KeyState::Retired
        {
            return Err(AuthError::InvalidConfig(format!(
                "cannot remove non-retired key '{kid}' in state {:?}",
                entry.state
            )));
        }
        let removed = self.entries.remove(kid).is_some();
        if removed {
            self.bump_generation();
        }
        Ok(removed)
    }

    /// Emergency revocation of a non-active (`Staged` or `Retired`) key: immediately withdraws
    /// it from verification and permanently blocks future reinstatement.
    ///
    /// Acts on this process; [`KeyMetadataStore::revoke_key`] revokes the key for every copy.
    pub fn emergency_revoke_key(&mut self, kid: &str) -> AuthResult<u64> {
        if self.active_kid() == Some(kid) {
            return Err(AuthError::InvalidConfig(
                "use emergency_rotate_and_revoke to replace and revoke the active signing key"
                    .to_owned(),
            ));
        }
        self.withdraw_revoked(kid);
        Ok(self.set_generation)
    }

    /// Atomically replace a compromised active signing key with `replacement` and immediately
    /// revoke the compromised key from all verification (zero overlap for compromised signer).
    pub fn emergency_rotate_and_revoke(
        &mut self,
        replacement: impl Into<SigningKeyPair>,
    ) -> AuthResult<u64> {
        let compromised_kid = self.active_kid().map(str::to_owned);
        self.rotate(replacement)?;
        if let Some(kid) = compromised_kid {
            self.withdraw_revoked(&kid);
        }
        Ok(self.set_generation)
    }

    /// `kid` of the key this ring signs with, if any key is allowed to sign.
    pub fn active_kid(&self) -> Option<&str> {
        self.signer.as_ref().map(SigningKeyPair::kid)
    }

    /// Signing algorithm of the currently active signer, if any.
    #[must_use]
    pub fn active_algorithm(&self) -> Option<SigningAlgorithm> {
        self.signer.as_ref().map(SigningKeyPair::algorithm)
    }

    /// Signing algorithms of all private keys held by this ring (both active and pending
    /// `next_signer`), used for startup fail-closed checks before database key sync promotes
    /// the initial signer.
    #[must_use]
    pub fn configured_algorithms(&self) -> Vec<SigningAlgorithm> {
        let mut algs = Vec::with_capacity(2);
        if let Some(signer) = &self.signer {
            algs.push(signer.algorithm());
        }
        if let Some(next) = &self.next_signer {
            let alg = next.algorithm();
            if !algs.contains(&alg) {
                algs.push(alg);
            }
        }
        algs
    }

    /// `(kid, algorithm)` profiles of all private signers (active and pending `next_signer`) plus
    /// staged upcoming keys in this ring, used for unified worst-case cookie-budget validation.
    #[must_use]
    pub fn signing_and_staged_key_profiles(&self) -> Vec<(String, SigningAlgorithm)> {
        let mut profiles = Vec::new();
        let mut push_unique = |kid: &str, alg: SigningAlgorithm| {
            if !profiles.iter().any(|(k, a)| k == kid && *a == alg) {
                profiles.push((kid.to_owned(), alg));
            }
        };
        if let Some(signer) = &self.signer {
            push_unique(signer.kid(), signer.algorithm());
        }
        if let Some(next) = &self.next_signer {
            push_unique(next.kid(), next.algorithm());
        }
        for entry in self.entries.values() {
            if entry.state == KeyState::Staged {
                push_unique(&entry.kid, entry.algorithm);
            }
        }
        profiles
    }

    /// The key to sign with. Fails when the last one was revoked or a new one still has to wait.
    pub fn active_signing_key(&self) -> AuthResult<&SigningKeyPair> {
        self.signer.as_ref().ok_or(AuthError::NoSigningKey)
    }

    /// Whether this ring holds a private signing key (either currently active or staged awaiting
    /// database confirmation via [`sync_key_ring`]).
    #[must_use]
    pub fn has_configured_signer(&self) -> bool {
        self.signer.is_some() || self.next_signer.is_some()
    }

    /// Configured private signing key id (active signer, or unconfirmed staged signer before sync).
    #[must_use]
    pub fn configured_signer_kid(&self) -> Option<&str> {
        self.signer
            .as_ref()
            .or(self.next_signer.as_ref())
            .map(SigningKeyPair::kid)
    }

    /// Ed25519 verifying key of the configured private signer (active or staged), if Ed25519.
    #[must_use]
    pub fn configured_signer_verifying_key(&self) -> Option<VerifyingKey> {
        self.signer
            .as_ref()
            .or(self.next_signer.as_ref())
            .and_then(|signer| signer.public_signing_key().as_ed25519().copied())
    }

    /// Base64url-encoded public key (`x` for Ed25519 / `pub` for ML-DSA) of the configured private signer.
    #[must_use]
    pub fn configured_signer_public_x_b64(&self) -> Option<String> {
        self.signer
            .as_ref()
            .or(self.next_signer.as_ref())
            .map(SigningKeyPair::public_key_base64url)
    }

    /// Whether the ring can sign right now, and if not, why.
    pub fn signing_status(&self) -> SigningStatus {
        let Some(signer) = &self.signer else {
            return match self.next_key_starts_at() {
                Some(starts_at) => SigningStatus::Waiting { starts_at },
                None => SigningStatus::Missing,
            };
        };
        match self.entries.get(signer.kid()).and_then(|e| e.retired_at) {
            Some(at) => SigningStatus::Retired {
                stops_at: at
                    .checked_add_signed(Duration::seconds(RETIRED_SIGNING_SECS))
                    .unwrap_or(DateTime::<Utc>::MAX_UTC),
            },
            None => SigningStatus::Active,
        }
    }

    /// When the offered next key starts signing. `None` while there is none or it is unpublished.
    pub fn next_key_starts_at(&self) -> Option<DateTime<Utc>> {
        let next = self.next_signer.as_ref()?;
        let published_at = self.entries.get(next.kid())?.published_at?;
        Some(
            published_at
                .checked_add_signed(Duration::seconds(SIGNING_START_DELAY_SECS))
                .unwrap_or(DateTime::<Utc>::MAX_UTC),
        )
    }

    /// Whether this `kid` was ever used here, including retired and revoked keys.
    pub fn knows(&self, kid: &str) -> bool {
        self.ever_seen_kids.contains(kid)
    }

    pub fn is_revoked(&self, kid: &str) -> bool {
        self.revoked.contains_key(kid)
    }

    pub fn entry(&self, kid: &str) -> Option<&KeyRingEntry> {
        self.entries.get(kid)
    }

    /// The key that checks tokens signed as `kid` (`EdDSA`, `ML-DSA-44`, or `ML-DSA-65`).
    /// A revoked key is gone for good.
    pub fn public_key(&self, kid: &str) -> Option<PublicKey> {
        self.entries.get(kid)?.public_key.to_verifier_key()
    }

    pub fn entries(&self) -> &BTreeMap<String, KeyRingEntry> {
        &self.entries
    }

    /// Export the keys of this ring, including the revoked ones, as [`SigningKeyMetadata`]
    /// records for persistence into PostgreSQL `signing_keys`.
    pub fn list_metadata(&self, now: DateTime<Utc>) -> Vec<SigningKeyMetadata> {
        self.entries
            .values()
            .chain(self.revoked.values().flatten())
            .map(|entry| {
                let at = |state, time: Option<DateTime<Utc>>| {
                    time.or_else(|| (entry.state == state).then_some(now))
                };
                SigningKeyMetadata {
                    kid: entry.kid.clone(),
                    domain: self.domain,
                    public_x_b64: entry.public_key.to_base64url(),
                    state: entry.state,
                    set_generation: self.set_generation,
                    created_at: entry.published_at.unwrap_or(now),
                    promoted_at: at(KeyState::Active, entry.promoted_at),
                    retired_at: at(KeyState::Retired, entry.retired_at),
                    revoked_at: at(KeyState::Revoked, None),
                }
            })
            .collect()
    }

    /// Merge persisted `signing_keys` metadata from PG into this ring.
    ///
    /// Revocations are applied first and always, even when another record is invalid. Fails when
    /// the private key given to this ring turns out to be retired or revoked, or when a `kid`
    /// carries other public material than persisted.
    pub fn reconcile_persisted_metadata(
        &mut self,
        persisted: &[SigningKeyMetadata],
    ) -> AuthResult<()> {
        let mut rejected = None;
        let domain = self.domain;
        for meta in persisted.iter().filter(|m| m.domain == domain) {
            if meta.state == KeyState::Revoked && !self.is_revoked(&meta.kid) {
                if self.is_unconfirmed_signer(&meta.kid) {
                    rejected.get_or_insert(AuthError::KeyRotationMismatch(format!(
                        "refusing to start/reload with permanently revoked active kid '{}'",
                        meta.kid
                    )));
                }
                self.withdraw_revoked(&meta.kid);
            }
        }
        for meta in persisted.iter().filter(|m| m.domain == domain) {
            if !self.is_revoked(&meta.kid)
                && let Err(err) = self.merge_persisted(meta)
            {
                rejected.get_or_insert(err);
            }
        }
        rejected.map_or(Ok(()), Err)
    }

    fn merge_persisted(&mut self, meta: &SigningKeyMetadata) -> AuthResult<()> {
        let raw = URL_SAFE_NO_PAD
            .decode(&meta.public_x_b64)
            .map_err(|_| AuthError::InvalidConfig("invalid persisted key base64url".to_owned()))?;
        let public_key = PublicSigningKey::from_raw_bytes_inferred(&raw)?;

        self.set_generation = self.set_generation.max(meta.set_generation);
        self.ever_seen_kids.insert(meta.kid.clone());
        let unconfirmed_signer = self.is_unconfirmed_signer(&meta.kid);
        let entry = self.entries.entry(meta.kid.clone()).or_insert_with(|| {
            KeyRingEntry::local(
                meta.kid.clone(),
                public_key.clone(),
                meta.state,
                meta.set_generation,
            )
        });
        if entry.public_key != public_key {
            // A key only this process knows must not be published under a taken `kid`.
            if !entry.persisted {
                self.entries.remove(&meta.kid);
                self.drop_private_key(&meta.kid);
            }
            return Err(AuthError::KeyRotationMismatch(format!(
                "conflicting public key material for kid '{}'",
                meta.kid
            )));
        }
        if !entry.persisted || meta.state.rank() >= entry.state.rank() {
            entry.state = meta.state;
            entry.published_at = Some(meta.created_at);
            entry.promoted_at = meta.promoted_at;
            // Without a date the key counts as retired since it appeared, never as fresh.
            entry.retired_at = (meta.state == KeyState::Retired)
                .then(|| meta.retired_at.unwrap_or(meta.created_at));
            entry.persisted = true;
        }
        let state = entry.state;
        if unconfirmed_signer && state == KeyState::Retired {
            self.drop_private_key(&meta.kid);
            return Err(AuthError::KeyRotationMismatch(format!(
                "refusing to reinstate previously retired active kid '{}'",
                meta.kid
            )));
        }
        if state == KeyState::Staged && self.active_kid() == Some(meta.kid.as_str()) {
            self.next_signer = self.signer.take();
        }
        Ok(())
    }

    /// Apply the time limits of retired keys: they stop signing, then verifying.
    fn expire_retired(&mut self, now: DateTime<Utc>) {
        for entry in self.entries.values_mut() {
            if entry.state == KeyState::Retired {
                entry.retired_at.get_or_insert(now);
            }
        }
        self.entries
            .retain(|_, e| !e.retired_for(now, RETIRED_KEY_RETENTION_SECS));
        let entries = &self.entries;
        self.signer.take_if(|key| {
            entries
                .get(key.kid())
                .is_none_or(|e| e.retired_for(now, RETIRED_SIGNING_SECS))
        });
    }

    /// Only the store decides who signs, so a private key it has not confirmed has to wait for
    /// [`sync_key_ring`]. Until then nothing is signed.
    pub fn hold_unconfirmed_signer(&mut self) {
        let Some(signer) = &self.signer else { return };
        if let Some(entry) = self.entries.get_mut(signer.kid())
            && !entry.persisted
        {
            entry.state = KeyState::Staged;
            self.next_signer = self.signer.take();
        }
    }

    fn is_unconfirmed_signer(&self, kid: &str) -> bool {
        self.next_signer.as_ref().is_some_and(|k| k.kid() == kid)
            || self.active_kid() == Some(kid) && self.entries.get(kid).is_some_and(|e| !e.persisted)
    }

    fn replace_signer(&mut self, next: SigningKeyPair, now: Option<DateTime<Utc>>) {
        for entry in self.entries.values_mut() {
            if entry.kid == next.kid() {
                entry.state = KeyState::Active;
                entry.promoted_at = entry.promoted_at.or(now);
            } else if entry.state == KeyState::Active {
                entry.state = KeyState::Retired;
                entry.retired_at = now;
            }
        }
        self.signer = Some(next);
        self.bump_generation();
    }

    /// The store promoted the waiting key `kid`.
    fn activate_next_signer(&mut self, kid: &str, now: DateTime<Utc>) {
        if let Some(next) = self.next_signer.take_if(|k| k.kid() == kid) {
            self.replace_signer(next, Some(now));
            if let Some(entry) = self.entries.get_mut(kid) {
                entry.persisted = true;
            }
        }
    }

    fn insert_local(&mut self, kid: String, public_key: PublicSigningKey, state: KeyState) {
        self.bump_generation();
        self.ever_seen_kids.insert(kid.clone());
        self.entries.insert(
            kid.clone(),
            KeyRingEntry::local(kid, public_key, state, self.set_generation),
        );
    }

    fn withdraw_revoked(&mut self, kid: &str) {
        self.drop_private_key(kid);
        self.ever_seen_kids.insert(kid.to_owned());
        let entry = self.entries.remove(kid).map(|entry| KeyRingEntry {
            state: KeyState::Revoked,
            ..entry
        });
        let known = self.revoked.entry(kid.to_owned()).or_default();
        *known = known.take().or(entry);
        self.bump_generation();
    }

    fn drop_private_key(&mut self, kid: &str) {
        self.signer.take_if(|k| k.kid() == kid);
        self.next_signer.take_if(|k| k.kid() == kid);
    }

    fn ensure_domain(&self, key: &SigningKeyPair) -> AuthResult<()> {
        if key.domain() == self.domain {
            return Ok(());
        }
        Err(AuthError::KeyRotationMismatch(format!(
            "cannot use key for domain {:?} in {:?} key ring",
            key.domain(),
            self.domain
        )))
    }

    fn bump_generation(&mut self) {
        self.set_generation = self.set_generation.saturating_add(1);
    }
}

impl fmt::Debug for Ed25519KeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids: Vec<(&str, SigningAlgorithm, KeyState)> = self
            .entries
            .values()
            .map(|e| (e.kid.as_str(), e.algorithm, e.state))
            .collect();
        f.debug_struct("Ed25519KeyRing")
            .field("domain", &self.domain)
            .field("set_generation", &self.set_generation)
            .field("active_kid", &self.active_kid())
            .field("entries", &kids)
            .field("revoked_count", &self.revoked.len())
            .finish()
    }
}

/// A key ring that several parts of a server share.
pub type SharedKeyRing = Arc<RwLock<Ed25519KeyRing>>;

/// Every key of one server. Clones share the same keys.
#[derive(Clone)]
pub struct KeyRings {
    access: SharedKeyRing,
    id: SharedKeyRing,
    sealing: Arc<RwLock<SealingKeyRing>>,
    refresh: Arc<RwLock<SealingKeyRing>>,
}

impl KeyRings {
    /// Refuses key rings of the wrong domain and a `kid` that both of them use: the store keeps the
    /// keys of both domains under one set of names.
    pub fn new(
        access: SharedKeyRing,
        id: SharedKeyRing,
        sealing: Arc<RwLock<SealingKeyRing>>,
        refresh: Arc<RwLock<SealingKeyRing>>,
    ) -> AuthResult<Self> {
        check_domains(&access, &id)?;
        Ok(Self {
            access,
            id,
            sealing,
            refresh,
        })
    }

    /// Signs access tokens.
    pub const fn access(&self) -> &SharedKeyRing {
        &self.access
    }

    /// Signs ID tokens.
    pub const fn id(&self) -> &SharedKeyRing {
        &self.id
    }

    pub const fn sealing(&self) -> &Arc<RwLock<SealingKeyRing>> {
        &self.sealing
    }

    /// Signs refresh tokens. A ring of its own: changing its keys signs people out and touches
    /// nothing else.
    pub const fn refresh(&self) -> &Arc<RwLock<SealingKeyRing>> {
        &self.refresh
    }

    /// The rings the store knows about, for [`sync_key_ring`].
    pub fn signing(&self) -> [SharedKeyRing; 2] {
        [Arc::clone(&self.access), Arc::clone(&self.id)]
    }
}

impl fmt::Debug for KeyRings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRings").finish_non_exhaustive()
    }
}

pub(crate) fn check_domains(access: &SharedKeyRing, id: &SharedKeyRing) -> AuthResult<()> {
    let poisoned = |_| AuthError::InvalidConfig("signing key ring lock poisoned".to_owned());
    let access = access.read().map_err(poisoned)?;
    let id = id.read().map_err(poisoned)?;
    if access.domain() != KeyDomain::AccessJwt || id.domain() != KeyDomain::IdJwt {
        return Err(AuthError::InvalidConfig(
            "a key ring belongs to another kind of tokens".to_owned(),
        ));
    }
    if let Some(kid) = id.entries().keys().find(|kid| access.knows(kid)) {
        return Err(AuthError::KeyRotationMismatch(format!(
            "kid '{kid}' is used for access tokens and for ID tokens"
        )));
    }
    Ok(())
}

/// Seconds left until `at` for a message to people, rounded up: 0 means the time has come.
pub fn seconds_until(at: DateTime<Utc>, now: DateTime<Utc>) -> i64 {
    let millis = at.signed_duration_since(now).num_milliseconds();
    millis.saturating_add(999).div_euclid(1000).max(0)
}

/// Bring one key ring and the key store together. Run it once before serving requests and then
/// every [`KEY_SYNC_INTERVAL_SECS`].
///
/// One pass applies revocations, publishes keys other copies have staged, records keys only this
/// copy knows, promotes the waiting key when the store allows it, and drops expired retired keys.
/// The time limits apply even when the store cannot be read. An error leaves the ring in a safe
/// state, and the next pass tries again.
pub async fn sync_key_ring<S: KeyMetadataStore + ?Sized>(
    store: &S,
    ring: &RwLock<Ed25519KeyRing>,
    now: DateTime<Utc>,
) -> AuthResult<KeySyncReport> {
    let domain = {
        let mut ring = write_ring(ring)?;
        ring.expire_retired(now);
        ring.hold_unconfirmed_signer();
        ring.domain()
    };

    let persisted = store.list_key_metadata(domain).await?;
    let (unrecorded, next_kid) = {
        let mut ring = write_ring(ring)?;
        let merged = ring.reconcile_persisted_metadata(&persisted);
        ring.expire_retired(now);
        merged?;
        let mut unrecorded = ring.list_metadata(now);
        unrecorded.retain(
            |own| match persisted.iter().find(|known| known.kid == own.kid) {
                Some(known) => own.state == KeyState::Revoked && known.state != KeyState::Revoked,
                None => true,
            },
        );
        (unrecorded, ring.next_signer.as_ref().map(|k| k.kid.clone()))
    };

    let mut changed = !unrecorded.is_empty();
    for meta in unrecorded {
        store.upsert_key_metadata(meta).await?;
    }
    if let Some(kid) = next_kid {
        let published_before = now
            .checked_sub_signed(Duration::seconds(SIGNING_START_DELAY_SECS))
            .unwrap_or(DateTime::<Utc>::MIN_UTC);
        match store
            .promote_key(domain, &kid, published_before, now)
            .await?
        {
            KeyPromotion::Active => {
                write_ring(ring)?.activate_next_signer(&kid, now);
                changed = true;
            }
            KeyPromotion::TooEarly => {}
        }
    }
    // Another copy may have revoked a key while this one was writing.
    if changed {
        let persisted = store.list_key_metadata(domain).await?;
        let mut ring = write_ring(ring)?;
        let merged = ring.reconcile_persisted_metadata(&persisted);
        ring.expire_retired(now);
        merged?;
    }

    let ring = write_ring(ring)?;
    Ok(KeySyncReport {
        signing: ring.signing_status(),
        next_key_starts_at: ring.next_key_starts_at(),
    })
}

fn write_ring(ring: &RwLock<Ed25519KeyRing>) -> AuthResult<RwLockWriteGuard<'_, Ed25519KeyRing>> {
    ring.write()
        .map_err(|_| AuthError::StoreUnavailable("signing key ring lock poisoned".to_owned()))
}

pub fn validate_kid(kid: String) -> AuthResult<String> {
    let trimmed = kid.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AuthError::InvalidConfig(
            "kid must be 1..=64 ASCII [A-Za-z0-9._-] characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_algorithm_jws_names_and_sizes() {
        assert_eq!(SigningAlgorithm::default(), SigningAlgorithm::EdDsa);
        assert_eq!(SigningAlgorithm::EdDsa.as_jws_alg(), "EdDSA");
        assert_eq!(SigningAlgorithm::MlDsa44.as_jws_alg(), "ML-DSA-44");
        assert_eq!(SigningAlgorithm::MlDsa65.as_jws_alg(), "ML-DSA-65");

        assert_eq!(SigningAlgorithm::EdDsa.public_key_len(), 32);
        assert_eq!(SigningAlgorithm::MlDsa44.public_key_len(), 1312);
        assert_eq!(SigningAlgorithm::MlDsa65.public_key_len(), 1952);

        assert_eq!(SigningAlgorithm::EdDsa.signature_len(), 64);
        assert_eq!(SigningAlgorithm::MlDsa44.signature_len(), 2420);
        assert_eq!(SigningAlgorithm::MlDsa65.signature_len(), 3309);

        assert!(SigningAlgorithm::EdDsa.fits_browser_cookie());
        assert!(SigningAlgorithm::MlDsa44.fits_browser_cookie());
        assert!(!SigningAlgorithm::MlDsa65.fits_browser_cookie());

        assert_eq!(
            SigningAlgorithm::from_jws_alg("EdDSA"),
            Some(SigningAlgorithm::EdDsa)
        );
        assert_eq!(
            SigningAlgorithm::from_jws_alg("Ed25519"),
            Some(SigningAlgorithm::EdDsa)
        );
        assert_eq!(
            SigningAlgorithm::from_jws_alg("ML-DSA-44"),
            Some(SigningAlgorithm::MlDsa44)
        );
        assert_eq!(
            SigningAlgorithm::from_jws_alg("ML-DSA-65"),
            Some(SigningAlgorithm::MlDsa65)
        );
        assert_eq!(SigningAlgorithm::from_jws_alg("RS256"), None);
    }

    #[test]
    fn pqdsa_keygen_seed_pkcs8_raw_roundtrip_and_redacted_debug() {
        for alg in [
            SigningAlgorithm::EdDsa,
            SigningAlgorithm::MlDsa44,
            SigningAlgorithm::MlDsa65,
        ] {
            let generated = SigningKeyPair::generate("gen-1", KeyDomain::AccessJwt, alg).unwrap();
            assert_eq!(generated.algorithm(), alg);
            assert_eq!(
                generated.public_signing_key().as_bytes().len(),
                alg.public_key_len()
            );

            let seed = generated.seed_bytes().unwrap();
            assert_eq!(seed.len(), 32);
            let seed_hex = hex::encode(seed.expose_secret());

            let from_seed = SigningKeyPair::from_seed_hex_secret(
                "gen-1",
                KeyDomain::AccessJwt,
                alg,
                SecretString::new(seed_hex.clone()),
            )
            .unwrap();
            assert_eq!(
                generated.public_signing_key(),
                from_seed.public_signing_key()
            );

            let pkcs8 = generated.to_pkcs8_der().unwrap();
            let from_pkcs8 =
                SigningKeyPair::from_pkcs8_secret("gen-1", KeyDomain::AccessJwt, alg, pkcs8)
                    .unwrap();
            assert_eq!(
                generated.public_signing_key(),
                from_pkcs8.public_signing_key()
            );

            let raw_priv = generated.raw_private_key_bytes().unwrap();
            let from_raw = SigningKeyPair::from_raw_private_key_secret(
                "gen-1",
                KeyDomain::AccessJwt,
                alg,
                raw_priv,
            )
            .unwrap();
            assert_eq!(
                generated.public_signing_key(),
                from_raw.public_signing_key()
            );

            // Debug must never reveal private seed/key bytes.
            let dbg = format!("{from_seed:?}");
            assert!(dbg.contains("[REDACTED]"), "{dbg}");
            assert!(!dbg.contains(&seed_hex), "Debug leaked seed hex: {dbg}");

            // Signatures verify through oxi-auth-verify-core PublicKey.
            let sig = from_raw.sign_bytes(b"post-quantum test").unwrap();
            assert_eq!(sig.len(), alg.signature_len());
            assert!(from_raw.verifier_public_key().is_some());
        }
    }

    #[test]
    fn keyring_rotates_and_reconciles_across_eddsa_mldsa44_mldsa65() {
        let now = Utc::now();
        let k_ed = SigningKeyPair::from_seed(
            "k-ed",
            KeyDomain::AccessJwt,
            SigningAlgorithm::EdDsa,
            [1; 32],
        )
        .unwrap();
        let k_44 = SigningKeyPair::from_seed(
            "k-44",
            KeyDomain::AccessJwt,
            SigningAlgorithm::MlDsa44,
            [2; 32],
        )
        .unwrap();
        let k_65 = SigningKeyPair::from_seed(
            "k-65",
            KeyDomain::AccessJwt,
            SigningAlgorithm::MlDsa65,
            [3; 32],
        )
        .unwrap();

        let mut ring = Ed25519KeyRing::new(k_ed);
        ring.stage_next_key("k-44", k_44.public_signing_key())
            .unwrap();
        ring.promote_staged_key(k_44).unwrap();
        ring.stage_next_key("k-65", k_65.public_signing_key())
            .unwrap();
        ring.promote_staged_key(k_65).unwrap();

        assert_eq!(ring.active_kid(), Some("k-65"));
        assert_eq!(ring.active_algorithm(), Some(SigningAlgorithm::MlDsa65));
        assert_eq!(ring.entries().len(), 3);
        assert_eq!(
            ring.public_key("k-ed").unwrap().algorithm(),
            Algorithm::Ed25519
        );
        assert_eq!(
            ring.public_key("k-44").unwrap().algorithm(),
            Algorithm::MlDsa44
        );
        assert_eq!(
            ring.public_key("k-65").unwrap().algorithm(),
            Algorithm::MlDsa65
        );

        // Persisted metadata round-trip preserves exact algorithms and public keys across replicas.
        let metadata = ring.list_metadata(now);
        assert_eq!(metadata.len(), 3);
        let k_65_replica = SigningKeyPair::from_seed(
            "k-65",
            KeyDomain::AccessJwt,
            SigningAlgorithm::MlDsa65,
            [3; 32],
        )
        .unwrap();
        let mut replica = Ed25519KeyRing::new(k_65_replica);
        replica.reconcile_persisted_metadata(&metadata).unwrap();
        assert_eq!(
            replica.public_key("k-ed").unwrap().algorithm(),
            Algorithm::Ed25519
        );
        assert_eq!(
            replica.public_key("k-44").unwrap().algorithm(),
            Algorithm::MlDsa44
        );
        assert_eq!(
            replica.public_key("k-65").unwrap().algorithm(),
            Algorithm::MlDsa65
        );

        // Mismatched algorithm for an already-staged kid must fail closed.
        let wrong_alg = SigningKeyPair::from_seed(
            "k-44",
            KeyDomain::AccessJwt,
            SigningAlgorithm::MlDsa65,
            [2; 32],
        )
        .unwrap();
        assert!(matches!(
            replica.offer_signing_key(wrong_alg),
            Err(AuthError::KeyRotationMismatch(_))
        ));
    }
}
