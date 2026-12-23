use std::collections::BTreeMap;
use std::fmt;
use std::ops::{Deref, DerefMut};

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use aws_lc_rs::hkdf::{HKDF_SHA256, KeyType, Salt};
use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Deserializer, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{AuthError, AuthResult};

/// Envelope schema version for HKDF-SHA256 + AES-256-GCM sealed payloads bound to `deployment_realm`.
pub const SEALED_ENVELOPE_VERSION: u16 = 2;

/// Maximum byte length of a deployment realm identifier bound into HKDF-AEAD contexts.
pub const MAX_DEPLOYMENT_REALM_BYTES: usize = 256;

/// Validate a deployment realm bound into HKDF-AEAD key derivation and AEAD AAD.
///
/// Rejects empty or whitespace-only strings, leading/trailing whitespace (preventing silent
/// canonicalization drift between deployments and CLI tools), control/line-break/bidi characters,
/// and values longer than [`MAX_DEPLOYMENT_REALM_BYTES`].
pub fn validate_deployment_realm(realm: &str) -> AuthResult<&str> {
    if realm.is_empty() || realm.trim().is_empty() {
        return Err(AuthError::InvalidConfig(
            "deployment_realm must not be empty".to_owned(),
        ));
    }
    if realm.len() > MAX_DEPLOYMENT_REALM_BYTES {
        return Err(AuthError::InvalidConfig(format!(
            "deployment_realm exceeds maximum length of {MAX_DEPLOYMENT_REALM_BYTES} bytes"
        )));
    }
    if realm != realm.trim() {
        return Err(AuthError::InvalidConfig(
            "deployment_realm must not have leading or trailing whitespace".to_owned(),
        ));
    }
    if realm.chars().any(crate::text::is_forbidden_text_char) {
        return Err(AuthError::InvalidConfig(
            "deployment_realm contains a control, line-break, or bidirectional override character"
                .to_owned(),
        ));
    }
    Ok(realm)
}

/// Zeroized UTF-8 secret wrapper whose `Debug` and `Display` always emit `[REDACTED]`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Constant-time comparison against another `SecretString`.
    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq_bytes(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl std::str::FromStr for SecretString {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(s.to_owned()))
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self(raw))
    }
}

/// Zeroized byte-buffer secret wrapper whose `Debug` always emits `[REDACTED]`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn expose_secret(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq_bytes(&self.0, &other.0)
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Constant-time byte-slice comparison using `subtle::ConstantTimeEq`.
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Constant-time UTF-8 string comparison using `subtle::ConstantTimeEq`.
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    ct_eq_bytes(a.as_bytes(), b.as_bytes())
}

/// Fill a new vector with `len` cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    OsRng.fill_bytes(&mut buf);
    buf
}

/// Zeroized UTF-8 secret wrapper whose `Debug` always emits `[REDACTED]`, transparent in serde
/// for internal single-use record fields that must be serialized only after clearing their ID.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub(crate) struct ZeroizedString(String);

impl ZeroizedString {
    pub(crate) fn new(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl Deref for ZeroizedString {
    type Target = String;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ZeroizedString {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl fmt::Debug for ZeroizedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Generate `byte_len` CSPRNG bytes encoded as unpadded URL-safe Base64.
pub fn random_base64url(byte_len: usize) -> String {
    let mut raw = random_bytes(byte_len);
    let encoded = URL_SAFE_NO_PAD.encode(&raw);
    raw.zeroize();
    encoded
}

/// Generate `byte_len` CSPRNG bytes formatted as `<prefix><base64url>` in a [`ZeroizedString`].
pub(crate) fn prefixed_random_zeroized(prefix: &str, byte_len: usize) -> ZeroizedString {
    let mut encoded = random_base64url(byte_len);
    let mut out = String::with_capacity(prefix.len() + encoded.len());
    out.push_str(prefix);
    out.push_str(&encoded);
    encoded.zeroize();
    ZeroizedString::new(out)
}

/// Domain-separated 32-byte BLAKE3 digest encoded as 64 lowercase hex characters.
pub fn domain_hash_hex(context: &str, input: &[u8]) -> String {
    let digest = blake3::derive_key(context, input);
    hex::encode(digest)
}

/// Dedicated versioned 256-bit master sealing key (strictly independent from JWT/cookie keys).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SealingKey {
    #[zeroize(skip)]
    key_id: String,
    key_bytes: [u8; 32],
}

impl SealingKey {
    /// Generate a fresh 256-bit sealing key from OS CSPRNG.
    pub fn generate(key_id: impl Into<String>) -> AuthResult<Self> {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self::from_bytes(key_id, bytes)
    }

    /// Construct from 32 raw bytes, zeroizing the caller stack copy.
    pub fn from_bytes(key_id: impl Into<String>, mut key_bytes: [u8; 32]) -> AuthResult<Self> {
        let key_id = validate_sealing_key_id(key_id.into())?;
        let out = Self { key_id, key_bytes };
        key_bytes.zeroize();
        Ok(out)
    }

    /// Construct from a 64-character hex string.
    pub fn from_hex(key_id: impl Into<String>, hex_str: &str) -> AuthResult<Self> {
        let mut raw = hex::decode(hex_str.trim())
            .map_err(|_| AuthError::InvalidConfig("invalid sealing key hex".to_owned()))?;
        if raw.len() != 32 {
            raw.zeroize();
            return Err(AuthError::InvalidConfig(
                "sealing key must be exactly 32 bytes (64 hex chars)".to_owned(),
            ));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        raw.zeroize();
        Self::from_bytes(key_id, arr)
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Constant-time comparison of the raw 256-bit key material without exposing key bytes.
    #[must_use]
    pub fn same_material(&self, other: &Self) -> bool {
        ct_eq_bytes(&self.key_bytes, &other.key_bytes)
    }
}

impl fmt::Debug for SealingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealingKey")
            .field("key_id", &self.key_id)
            .field("key_bytes", &"[REDACTED]")
            .finish()
    }
}

/// Versioned sealing key ring supporting active sealing and overlap decryption during rotation.
#[derive(Clone)]
pub struct SealingKeyRing {
    active_key_id: String,
    keys: BTreeMap<String, SealingKey>,
}

impl fmt::Debug for SealingKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<&str> = self.keys.keys().map(String::as_str).collect();
        f.debug_struct("SealingKeyRing")
            .field("active_key_id", &self.active_key_id)
            .field("key_ids", &ids)
            .finish()
    }
}

/// Unambiguous HKDF key-derivation and AEAD AAD context binding
/// `(deployment_realm, purpose, tenant, family, generation)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealingKeyScope<'a> {
    pub deployment_realm: &'a str,
    pub purpose: &'a str,
    pub tenant_id: &'a str,
    pub family_id: &'a str,
    pub generation: u64,
}

/// Self-describing AEAD-sealed envelope persisted in PG.
///
/// Contains zero plaintext secrets. `Debug` intentionally omits ciphertext bytes.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedEnvelope {
    pub version: u16,
    pub key_id: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub deadline_unix_ms: Option<i64>,
}

impl fmt::Debug for SealedEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SealedEnvelope")
            .field("version", &self.version)
            .field("key_id", &self.key_id)
            .field("deadline_unix_ms", &self.deadline_unix_ms)
            .field("ciphertext", &"[REDACTED]")
            .finish()
    }
}

struct Aes256KeyLen;

impl KeyType for Aes256KeyLen {
    fn len(&self) -> usize {
        32
    }
}

impl SealingKeyRing {
    pub fn new(active: SealingKey) -> Self {
        let active_key_id = active.key_id().to_owned();
        let mut keys = BTreeMap::new();
        keys.insert(active_key_id.clone(), active);
        Self {
            active_key_id,
            keys,
        }
    }

    pub fn generate(key_id: impl Into<String>) -> AuthResult<Self> {
        Ok(Self::new(SealingKey::generate(key_id)?))
    }

    /// Add a previous/overlap sealing key without changing the active sealing key.
    pub fn add_decryption_key(&mut self, key: SealingKey) -> AuthResult<()> {
        if self.keys.contains_key(key.key_id()) {
            return Err(AuthError::InvalidConfig(format!(
                "sealing key '{}' already exists",
                key.key_id()
            )));
        }
        self.keys.insert(key.key_id().to_owned(), key);
        Ok(())
    }

    /// Promote a fresh sealing key as active while retaining previous keys for decryption overlap.
    pub fn rotate(&mut self, next_active: SealingKey) -> AuthResult<()> {
        let next_id = next_active.key_id().to_owned();
        if self.keys.contains_key(&next_id) {
            return Err(AuthError::InvalidConfig(format!(
                "sealing key '{next_id}' already exists"
            )));
        }
        self.keys.insert(next_id.clone(), next_active);
        self.active_key_id = next_id;
        Ok(())
    }

    pub fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    /// Whether this ring holds a key with `key_id` (active or overlap).
    #[must_use]
    pub fn knows(&self, key_id: &str) -> bool {
        self.keys.contains_key(key_id)
    }

    /// Every `key_id` currently held by this ring (active and overlap), in deterministic order.
    pub fn key_ids(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }

    /// Whether `envelope` should be rewrapped to the ring's active key and current schema version.
    #[must_use]
    pub fn needs_rewrap(&self, envelope: &SealedEnvelope) -> bool {
        envelope.key_id != self.active_key_id || envelope.version != SEALED_ENVELOPE_VERSION
    }

    /// Return every `(key_id, count)` with `count > 0` whose key is missing from this ring.
    #[must_use]
    pub fn missing_keys(&self, counts: &BTreeMap<String, u64>) -> BTreeMap<String, u64> {
        counts
            .iter()
            .filter(|(key_id, count)| **count > 0 && !self.knows(key_id))
            .map(|(key_id, count)| (key_id.clone(), *count))
            .collect()
    }

    /// Return every `key_id` present in both rings whose raw 256-bit key material differs
    /// (compared in constant time, in deterministic order).
    #[must_use]
    pub fn mismatched_key_ids(&self, other: &Self) -> Vec<String> {
        self.keys
            .iter()
            .filter_map(|(id, current)| {
                let next = other.keys.get(id)?;
                (!current.same_material(next)).then(|| id.clone())
            })
            .collect()
    }

    /// Open `envelope` with its recorded key and immediately seal the plaintext under the ring's
    /// active key, preserving `scope`, `aad_parts`, and `deadline_unix_ms`.
    pub fn rewrap(
        &self,
        envelope: &SealedEnvelope,
        scope: &SealingKeyScope<'_>,
        aad_parts: &[&[u8]],
        now: DateTime<Utc>,
    ) -> AuthResult<SealedEnvelope> {
        let plaintext = self.open(envelope, scope, aad_parts, now)?;
        self.seal(
            scope,
            aad_parts,
            plaintext.expose_secret(),
            envelope.deadline_unix_ms,
        )
    }

    /// HMAC-SHA256 key derived with HKDF-SHA256 from the key `key_id`, or `None` when the ring
    /// does not hold it.
    ///
    /// `purpose` separates this key from the AEAD keys and from any other MAC on the same ring.
    pub(crate) fn derive_mac_key(
        &self,
        key_id: &str,
        salt: &[u8],
        purpose: &str,
    ) -> Option<hmac::Key> {
        let master = self.keys.get(key_id)?;
        let info = encode_length_prefixed(&[purpose.as_bytes(), key_id.as_bytes()]);
        let prk = Salt::new(HKDF_SHA256, salt).extract(&master.key_bytes);
        // `expand` fails only above 255 hash blocks; this output is one block.
        let key = prk.expand(&[&info], hmac::HMAC_SHA256).ok()?.into();
        Some(key)
    }

    /// Seal `plaintext` with an HKDF-SHA256 derived AES-256-GCM key scoped to `scope`,
    /// binding `aad_parts` + `(version, key_id, deployment_realm, deadline_unix_ms)` into AEAD AAD.
    pub fn seal(
        &self,
        scope: &SealingKeyScope<'_>,
        aad_parts: &[&[u8]],
        plaintext: &[u8],
        deadline_unix_ms: Option<i64>,
    ) -> AuthResult<SealedEnvelope> {
        let deployment_realm = validate_deployment_realm(scope.deployment_realm)?;
        let active_key = self
            .keys
            .get(&self.active_key_id)
            .ok_or_else(|| AuthError::SealingError("active sealing key missing".to_owned()))?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);

        let aead_key = derive_scoped_aead_key(active_key, scope, &nonce_bytes)?;
        let aad_buf = build_envelope_aad(
            SEALED_ENVELOPE_VERSION,
            active_key.key_id(),
            deployment_realm,
            deadline_unix_ms,
            aad_parts,
        );

        let mut in_out = plaintext.to_vec();
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let seal_res = aead_key.seal_in_place_append_tag(nonce, Aad::from(&aad_buf), &mut in_out);
        if seal_res.is_err() {
            in_out.zeroize();
            return Err(AuthError::SealingError("AEAD seal failed".to_owned()));
        }

        let envelope = SealedEnvelope {
            version: SEALED_ENVELOPE_VERSION,
            key_id: active_key.key_id().to_owned(),
            nonce_b64: URL_SAFE_NO_PAD.encode(nonce_bytes),
            ciphertext_b64: URL_SAFE_NO_PAD.encode(&in_out),
            deadline_unix_ms,
        };
        in_out.zeroize();
        Ok(envelope)
    }

    /// Open `envelope` using the key named in `envelope.key_id`, validating deployment realm,
    /// version, AAD, AEAD tag, and explicit `deadline_unix_ms` against authoritative `now` (if set).
    pub fn open(
        &self,
        envelope: &SealedEnvelope,
        scope: &SealingKeyScope<'_>,
        aad_parts: &[&[u8]],
        now: DateTime<Utc>,
    ) -> AuthResult<SecretBytes> {
        let deployment_realm = validate_deployment_realm(scope.deployment_realm)?;
        if envelope.version != SEALED_ENVELOPE_VERSION {
            return Err(AuthError::SealingError(format!(
                "unsupported sealed envelope version {}",
                envelope.version
            )));
        }
        if let Some(deadline_ms) = envelope.deadline_unix_ms
            && now.timestamp_millis() >= deadline_ms
        {
            return Err(AuthError::SealingError(
                "sealed envelope deadline expired".to_owned(),
            ));
        }

        let key = self.keys.get(&envelope.key_id).ok_or_else(|| {
            AuthError::SealingError(format!("unknown sealing key id '{}'", envelope.key_id))
        })?;

        let nonce_vec = URL_SAFE_NO_PAD
            .decode(&envelope.nonce_b64)
            .map_err(|_| AuthError::SealingError("invalid envelope nonce encoding".to_owned()))?;
        let nonce_bytes: [u8; NONCE_LEN] = nonce_vec
            .try_into()
            .map_err(|_| AuthError::SealingError("invalid envelope nonce length".to_owned()))?;

        let mut ciphertext = URL_SAFE_NO_PAD
            .decode(&envelope.ciphertext_b64)
            .map_err(|_| {
                AuthError::SealingError("invalid envelope ciphertext encoding".to_owned())
            })?;

        let aead_key = derive_scoped_aead_key(key, scope, &nonce_bytes)?;
        let aad_buf = build_envelope_aad(
            envelope.version,
            &envelope.key_id,
            deployment_realm,
            envelope.deadline_unix_ms,
            aad_parts,
        );
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let opened = match aead_key.open_in_place(nonce, Aad::from(&aad_buf), &mut ciphertext) {
            Ok(pt) => pt.to_vec(),
            Err(_) => {
                ciphertext.zeroize();
                return Err(AuthError::SealingError(
                    "AEAD authentication tag verification failed".to_owned(),
                ));
            }
        };
        ciphertext.zeroize();
        Ok(SecretBytes::new(opened))
    }
}

/// Derive a unique per-(deployment_realm, purpose, tenant, family, generation, nonce) 256-bit
/// AES-GCM key via HKDF-SHA256.
///
/// Including the 96-bit OS CSPRNG nonce in the HKDF salt guarantees key+nonce uniqueness across
/// concurrent losing proposals, multiple replicas, and restarts without cross-node nonce counters.
fn derive_scoped_aead_key(
    master: &SealingKey,
    scope: &SealingKeyScope<'_>,
    nonce_salt: &[u8; NONCE_LEN],
) -> AuthResult<LessSafeKey> {
    let salt = Salt::new(HKDF_SHA256, nonce_salt);
    let prk = salt.extract(&master.key_bytes);

    let info_buf = encode_length_prefixed(&[
        b"oxi-auth.hkdf-aead.v2",
        master.key_id.as_bytes(),
        scope.deployment_realm.as_bytes(),
        scope.purpose.as_bytes(),
        scope.tenant_id.as_bytes(),
        scope.family_id.as_bytes(),
        &scope.generation.to_be_bytes(),
    ]);
    let info_slices = [info_buf.as_slice()];
    let okm = prk
        .expand(&info_slices, Aes256KeyLen)
        .map_err(|_| AuthError::SealingError("HKDF expand failed".to_owned()))?;
    let mut derived = [0u8; 32];
    let fill_res = okm.fill(&mut derived);
    if fill_res.is_err() {
        derived.zeroize();
        return Err(AuthError::SealingError("HKDF fill failed".to_owned()));
    }
    let unbound = UnboundKey::new(&AES_256_GCM, &derived)
        .map_err(|_| AuthError::SealingError("failed constructing AES-256-GCM key".to_owned()));
    derived.zeroize();
    Ok(LessSafeKey::new(unbound?))
}

fn build_envelope_aad(
    version: u16,
    key_id: &str,
    deployment_realm: &str,
    deadline_unix_ms: Option<i64>,
    extra: &[&[u8]],
) -> Vec<u8> {
    let ver_bytes = version.to_be_bytes();
    let deadline_flag: [u8; 1] = [u8::from(deadline_unix_ms.is_some())];
    let deadline_bytes = deadline_unix_ms.unwrap_or(0).to_be_bytes();
    let mut parts: Vec<&[u8]> = Vec::with_capacity(6 + extra.len());
    parts.push(b"oxi-auth.sealed-envelope.aad.v2");
    parts.push(&ver_bytes);
    parts.push(key_id.as_bytes());
    parts.push(deployment_realm.as_bytes());
    parts.push(&deadline_flag);
    parts.push(&deadline_bytes);
    parts.extend_from_slice(extra);
    encode_length_prefixed(&parts)
}

fn encode_length_prefixed(parts: &[&[u8]]) -> Vec<u8> {
    let total: usize = 8 + parts.iter().map(|p| 8 + p.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(parts.len() as u64).to_be_bytes());
    for part in parts {
        out.extend_from_slice(&(part.len() as u64).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn validate_sealing_key_id(key_id: String) -> AuthResult<String> {
    let trimmed = key_id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AuthError::InvalidConfig(
            "sealing key_id must be 1..=64 ASCII [A-Za-z0-9._-] characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Human-readable refusal naming every sealing key that cannot be removed because stored secrets
/// are still encrypted with it, together with the exact remaining counts. Contains zero PII.
#[must_use]
pub fn format_missing_sealing_keys(missing: &BTreeMap<String, u64>) -> String {
    if missing.len() == 1
        && let Some((key_id, count)) = missing.iter().next()
    {
        let noun = if *count == 1 {
            "secret is"
        } else {
            "secrets are"
        };
        return format!(
            "sealing key '{key_id}' cannot be removed: {count} {noun} still sealed with it; \
             run rewrap-secrets before removing it"
        );
    }
    let total: u64 = missing.values().copied().sum();
    let list = missing
        .iter()
        .map(|(key_id, count)| format!("'{key_id}' ({count})"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "sealing keys cannot be removed while secrets are still sealed with them: {list} \
         ({total} remaining); run rewrap-secrets before removing them"
    )
}
