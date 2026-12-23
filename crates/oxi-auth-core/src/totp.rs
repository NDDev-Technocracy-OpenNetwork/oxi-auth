use std::fmt;

use chrono::{DateTime, Utc};
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Builder, Totp};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::client::ClientKind;
use crate::error::{AuthError, AuthResult};
use crate::secret::{
    SealedEnvelope, SealingKeyRing, SealingKeyScope, SecretString, ct_eq_str, domain_hash_hex,
    random_base64url, random_bytes, validate_deployment_realm,
};
use crate::text::{MAX_TOTP_ACCOUNT_CHARS, MAX_TOTP_ISSUER_CHARS, check_single_line};

const MAX_TOTP_CODE_INPUT_BYTES: usize = 64;
const MAX_RECOVERY_CODE_INPUT_BYTES: usize = 128;

const RECOVERY_HASH_CONTEXT: &str = "oxi-auth.totp-recovery.v2";
const TOTP_SEED_SEAL_PURPOSE: &str = "totp-seed-v1";
/// 16 OS CSPRNG bytes = 128 bits of entropy (>= 64-bit NIST SP 800-63B-4 §4.2.1.1 floor).
pub const RECOVERY_CODE_ENTROPY_BYTES: usize = 16;
/// Base32-nopad length of 16 bytes is exactly 26 uppercase characters.
pub const RECOVERY_CODE_NORMALIZED_LEN: usize = 26;
/// Default TTL for single-use login MFA challenges (5 minutes).
pub const DEFAULT_MFA_CHALLENGE_TTL_SECS: i64 = 300;
/// Default TTL for staged pending TOTP replacements awaiting confirmation (10 minutes).
pub const DEFAULT_PENDING_TOTP_TTL_SECS: i64 = 600;
/// Default TTL for tightly scoped mandatory MFA enrollment sessions (10 minutes).
pub const DEFAULT_MFA_ENROLLMENT_SESSION_TTL_SECS: i64 = 600;

/// Supported RFC 6238 TOTP HMAC hash algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
}

impl TotpAlgorithm {
    pub fn as_uri_param(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
        }
    }

    pub fn recommended_secret_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
        }
    }

    fn library(self) -> Algorithm {
        match self {
            Self::Sha1 => Algorithm::SHA1,
            Self::Sha256 => Algorithm::SHA256,
        }
    }
}

/// RFC 6238 TOTP configuration (30s step, 6 or 8 digits, +/-1 drift window).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpConfig {
    pub issuer: String,
    pub algorithm: TotpAlgorithm,
    pub digits: u8,
    pub period_secs: u64,
    pub skew_steps: u16,
}

impl TotpConfig {
    pub fn new(issuer: impl Into<String>, algorithm: TotpAlgorithm) -> AuthResult<Self> {
        let issuer = issuer.into();
        let trimmed = check_single_line(&issuer, "totp issuer", MAX_TOTP_ISSUER_CHARS)
            .map_err(|err| AuthError::InvalidTotpConfig(err.to_string()))?;
        if trimmed.contains(':') {
            return Err(AuthError::InvalidTotpConfig(
                "issuer must be non-empty and must not contain ':'".to_owned(),
            ));
        }
        Ok(Self {
            issuer: trimmed.to_owned(),
            algorithm,
            digits: 6,
            period_secs: 30,
            skew_steps: 1,
        })
    }

    pub fn with_digits(mut self, digits: u8) -> AuthResult<Self> {
        if !matches!(digits, 6 | 8) {
            return Err(AuthError::InvalidTotpConfig(
                "digits must be 6 or 8".to_owned(),
            ));
        }
        self.digits = digits;
        Ok(self)
    }

    pub fn with_period_secs(mut self, period_secs: u64) -> AuthResult<Self> {
        if !(15..=120).contains(&period_secs) {
            return Err(AuthError::InvalidTotpConfig(
                "period_secs must be in 15..=120".to_owned(),
            ));
        }
        self.period_secs = period_secs;
        Ok(self)
    }

    pub fn with_skew_steps(mut self, skew_steps: u16) -> AuthResult<Self> {
        if skew_steps > 2 {
            return Err(AuthError::InvalidTotpConfig(
                "skew_steps must be <= 2".to_owned(),
            ));
        }
        self.skew_steps = skew_steps;
        Ok(self)
    }
}

/// Zeroized TOTP shared secret with redacted `Debug`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TotpSecret {
    raw: Vec<u8>,
}

impl TotpSecret {
    /// Generate a fresh CSPRNG secret sized appropriately for `algorithm`.
    pub fn generate(algorithm: TotpAlgorithm) -> Self {
        Self {
            raw: random_bytes(algorithm.recommended_secret_len()),
        }
    }

    pub fn from_bytes(mut bytes: Vec<u8>) -> AuthResult<Self> {
        if bytes.len() < 20 {
            bytes.zeroize();
            return Err(AuthError::InvalidTotpConfig(
                "TOTP secret must be at least 20 bytes (160 bits)".to_owned(),
            ));
        }
        Ok(Self { raw: bytes })
    }

    pub fn from_base32(encoded: &str) -> AuthResult<Self> {
        let normalized = Zeroizing::new(encoded.trim().trim_end_matches('=').to_ascii_uppercase());
        let bytes = BASE32_NOPAD
            .decode(normalized.as_bytes())
            .map_err(|_| AuthError::InvalidTotpConfig("invalid base32 TOTP secret".to_owned()))?;
        Self::from_bytes(bytes)
    }

    pub fn to_base32(&self) -> SecretString {
        SecretString::new(BASE32_NOPAD.encode(&self.raw))
    }

    pub fn expose_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Encrypt this TOTP seed at rest via HKDF-AEAD bound to the deployment realm, person, and
    /// version. No organization: the same code works wherever the person takes part inside the
    /// same deployment realm, while ciphertexts never open in another realm.
    pub fn seal_at_rest(
        &self,
        ring: &SealingKeyRing,
        deployment_realm: &str,
        person_id: Uuid,
        credential_version: u64,
    ) -> AuthResult<SealedEnvelope> {
        with_totp_seal_context(
            deployment_realm,
            person_id,
            credential_version,
            |scope, aad_parts| ring.seal(scope, aad_parts, &self.raw, None),
        )
    }

    /// Decrypt an at-rest TOTP seed envelope bound to `deployment_realm`, `person_id`, and
    /// `credential_version`.
    pub fn open_from_rest(
        ring: &SealingKeyRing,
        envelope: &SealedEnvelope,
        deployment_realm: &str,
        person_id: Uuid,
        credential_version: u64,
        now: DateTime<Utc>,
    ) -> AuthResult<Self> {
        let plaintext = with_totp_seal_context(
            deployment_realm,
            person_id,
            credential_version,
            |scope, aad_parts| ring.open(envelope, scope, aad_parts, now),
        )?;
        Self::from_bytes(plaintext.expose_secret().to_vec())
    }

    /// Re-encrypt an at-rest TOTP seed envelope under `ring`'s active sealing key while preserving
    /// the exact `(deployment_realm, person_id, credential_version)` HKDF scope and AEAD AAD binding.
    pub fn rewrap_at_rest(
        ring: &SealingKeyRing,
        envelope: &SealedEnvelope,
        deployment_realm: &str,
        person_id: Uuid,
        credential_version: u64,
        now: DateTime<Utc>,
    ) -> AuthResult<SealedEnvelope> {
        with_totp_seal_context(
            deployment_realm,
            person_id,
            credential_version,
            |scope, aad_parts| ring.rewrap(envelope, scope, aad_parts, now),
        )
    }
}

fn with_totp_seal_context<T>(
    deployment_realm: &str,
    person_id: Uuid,
    credential_version: u64,
    f: impl FnOnce(&SealingKeyScope<'_>, &[&[u8]]) -> AuthResult<T>,
) -> AuthResult<T> {
    let deployment_realm = validate_deployment_realm(deployment_realm)?;
    let person = person_id.to_string();
    let ver_bytes = credential_version.to_be_bytes();
    let scope = SealingKeyScope {
        deployment_realm,
        purpose: TOTP_SEED_SEAL_PURPOSE,
        tenant_id: "",
        family_id: &person,
        generation: credential_version,
    };
    f(&scope, &[person.as_bytes(), &ver_bytes])
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpSecret([REDACTED])")
    }
}

/// Staged pending TOTP enrollment / replacement awaiting confirmation. A person has one at a time.
///
/// Never overwrites active TOTP or recovery codes until confirmed with a live code.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTotpEnrollment {
    pub enrollment_id: Uuid,
    pub person_id: Uuid,
    pub next_credential_version: u64,
    pub algorithm: TotpAlgorithm,
    pub encrypted_seed: SealedEnvelope,
    pub recovery_code_hashes: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for PendingTotpEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingTotpEnrollment")
            .field("enrollment_id", &self.enrollment_id)
            .field("person_id", &self.person_id)
            .field("next_credential_version", &self.next_credential_version)
            .field("algorithm", &self.algorithm)
            .field("encrypted_seed", &self.encrypted_seed)
            .field("recovery_code_count", &self.recovery_code_hashes.len())
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Persisted active TOTP credential with encrypted seed, monotonic version, and durable replay step.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveTotpCredential {
    pub person_id: Uuid,
    pub credential_version: u64,
    pub algorithm: TotpAlgorithm,
    pub encrypted_seed: SealedEnvelope,
    pub recovery_code_hashes: Vec<String>,
    pub last_accepted_step: Option<u64>,
    pub activated_at: DateTime<Utc>,
}

impl fmt::Debug for ActiveTotpCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveTotpCredential")
            .field("person_id", &self.person_id)
            .field("credential_version", &self.credential_version)
            .field("algorithm", &self.algorithm)
            .field("encrypted_seed", &self.encrypted_seed)
            .field("recovery_code_count", &self.recovery_code_hashes.len())
            .field("last_accepted_step", &self.last_accepted_step)
            .field("activated_at", &self.activated_at)
            .finish()
    }
}

/// RFC 6238 TOTP engine on top of `totp-rs`.
///
/// `totp-rs` computes and checks codes and builds the provisioning URI, but accepts the same code
/// again: single use is enforced here by the matched time step.
#[derive(Debug, Clone)]
pub struct TotpEngine {
    config: TotpConfig,
}

impl TotpEngine {
    pub fn new(config: TotpConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &TotpConfig {
        &self.config
    }

    /// Generate a fresh TOTP secret and RFC-compliant `otpauth://` provisioning URI.
    pub fn generate_enrollment(
        &self,
        account_name: &str,
    ) -> AuthResult<(TotpSecret, SecretString)> {
        let account_name =
            check_single_line(account_name, "totp account_name", MAX_TOTP_ACCOUNT_CHARS)
                .map_err(|err| AuthError::InvalidTotpConfig(err.to_string()))?;
        let secret = TotpSecret::generate(self.config.algorithm);
        let uri = self.provisioning_uri(account_name, &secret)?;
        Ok((secret, uri))
    }

    /// Build an `otpauth://totp/...` provisioning URI (redacted via [`SecretString`]).
    ///
    /// The URI format reserves `:` as the label separator, so a `:` in `account_name` is shown as
    /// `-`. The label is display-only and never identifies the user.
    pub fn provisioning_uri(
        &self,
        account_name: &str,
        secret: &TotpSecret,
    ) -> AuthResult<SecretString> {
        let account_name =
            check_single_line(account_name, "totp account_name", MAX_TOTP_ACCOUNT_CHARS)
                .map_err(|err| AuthError::InvalidTotpConfig(err.to_string()))?;
        let builder = self
            .builder(secret)
            .with_issuer(Some(self.config.issuer.as_str()))
            .with_account_name(account_name.replace(':', "-"));
        // The library error carries the account name, so it is never passed on.
        build(builder)?
            .to_url()
            .map(SecretString::new)
            .map_err(|_| {
                AuthError::InvalidTotpConfig("cannot build the provisioning URI".to_owned())
            })
    }

    /// Compute the TOTP code for a specific UTC timestamp.
    pub fn generate_code(&self, secret: &TotpSecret, at: DateTime<Utc>) -> AuthResult<String> {
        let totp = build(self.builder(secret))?;
        Ok(totp.generate(unix_secs(at)?).to_string())
    }

    /// Verify a code across `[-skew_steps, +skew_steps]` in constant time over the full window
    /// and return the earliest fresh matched time step (caller must persist/record `step`
    /// atomically against replay!).
    pub fn verify_code_pure(
        &self,
        secret: &TotpSecret,
        candidate_code: &str,
        now: DateTime<Utc>,
        last_accepted_step: Option<u64>,
    ) -> AuthResult<u64> {
        let totp = build(self.builder(secret))?;
        if candidate_code.len() > MAX_TOTP_CODE_INPUT_BYTES {
            return Err(AuthError::InvalidTotpCode);
        }
        let candidate = candidate_code.trim();
        let origin = unix_secs(now)?
            .checked_div(self.config.period_secs)
            .ok_or_else(|| AuthError::InvalidConfig("TOTP period_secs must be > 0".to_owned()))?;
        let skew = u64::from(self.config.skew_steps);
        let start = origin.saturating_sub(skew);
        let end = origin.saturating_add(skew);

        let mut fresh_match: Option<u64> = None;
        let mut replay_matched = false;
        for step in start..=end {
            let Some(ts) = step.checked_mul(self.config.period_secs) else {
                continue;
            };
            let mut expected = totp.generate(ts).to_string();
            let matched = ct_eq_str(expected.as_str(), candidate);
            expected.zeroize();
            if matched {
                if last_accepted_step.is_some_and(|last| step <= last) {
                    replay_matched = true;
                } else if fresh_match.is_none() {
                    fresh_match = Some(step);
                }
            }
        }
        if let Some(step) = fresh_match {
            return Ok(step);
        }
        if replay_matched {
            return Err(AuthError::TotpReplayDetected);
        }
        Err(AuthError::InvalidTotpCode)
    }

    fn builder(&self, secret: &TotpSecret) -> Builder {
        Builder::new()
            .with_algorithm(self.config.algorithm.library())
            .with_digits(self.config.digits)
            .with_step_duration(self.config.period_secs)
            .with_skew(self.config.skew_steps)
            .with_secret(secret.expose_bytes())
    }

    /// Recommended replay-cache TTL in seconds covering the full skew window plus margin.
    pub fn replay_ttl_secs(&self) -> u64 {
        self.config
            .period_secs
            .saturating_mul(u64::from(self.config.skew_steps) * 2 + 2)
            .max(60)
    }
}

fn build(builder: Builder) -> AuthResult<Totp> {
    builder.build().map_err(|_| {
        AuthError::InvalidTotpConfig("TOTP settings do not comply with RFC 6238".to_owned())
    })
}

fn unix_secs(at: DateTime<Utc>) -> AuthResult<u64> {
    u64::try_from(at.timestamp())
        .map_err(|_| AuthError::InvalidTotpConfig("negative unix timestamp".to_owned()))
}

/// Stored 128-bit single-use recovery code hashes (plaintext recovery codes are NEVER persisted).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCodeSet {
    hashes: Vec<String>,
}

impl RecoveryCodeSet {
    /// Generate `count` single-use 128-bit recovery codes (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXXXX`),
    /// returning the plaintext codes once alongside the hashed [`RecoveryCodeSet`].
    pub fn generate(count: usize) -> AuthResult<(Vec<SecretString>, Self)> {
        if !(1..=32).contains(&count) {
            return Err(AuthError::InvalidTotpConfig(
                "recovery code count must be in 1..=32".to_owned(),
            ));
        }
        let mut plaintext_codes = Vec::with_capacity(count);
        let mut hashes = Vec::with_capacity(count);
        for _ in 0..count {
            let raw = random_recovery_code_128bit();
            let digest = hash_recovery_code(raw.expose_secret());
            plaintext_codes.push(raw);
            hashes.push(digest);
        }
        Ok((plaintext_codes, Self { hashes }))
    }

    pub fn from_hashes(hashes: Vec<String>) -> Self {
        Self { hashes }
    }

    pub fn hashes(&self) -> &[String] {
        &self.hashes
    }

    pub fn into_hashes(self) -> Vec<String> {
        self.hashes
    }

    pub fn remaining(&self) -> usize {
        self.hashes.len()
    }

    /// Constant-time verification across all remaining hashes; burns the matching code on success.
    pub fn consume(&mut self, candidate: &str) -> AuthResult<String> {
        if candidate.len() > MAX_RECOVERY_CODE_INPUT_BYTES {
            return Err(AuthError::InvalidRecoveryCode);
        }
        let normalized = Zeroizing::new(normalize_recovery_code(candidate));
        if normalized.len() != RECOVERY_CODE_NORMALIZED_LEN {
            return Err(AuthError::InvalidRecoveryCode);
        }
        let candidate_hash = hash_recovery_code(&normalized);

        let mut matched_idx: Option<usize> = None;
        for (idx, stored_hash) in self.hashes.iter().enumerate() {
            if ct_eq_str(stored_hash, &candidate_hash) && matched_idx.is_none() {
                matched_idx = Some(idx);
            }
        }
        let idx = matched_idx.ok_or(AuthError::InvalidRecoveryCode)?;
        let burned = self.hashes.swap_remove(idx);
        Ok(burned)
    }
}

/// Generate a 128-bit CSPRNG recovery code formatted as `XXXX-XXXX-XXXX-XXXX-XXXX-XXXXXX` (26 Base32 chars).
fn random_recovery_code_128bit() -> SecretString {
    let mut entropy = random_bytes(RECOVERY_CODE_ENTROPY_BYTES);
    let encoded = Zeroizing::new(BASE32_NOPAD.encode(&entropy));
    entropy.zeroize();
    let mut formatted = String::with_capacity(31);
    for (idx, ch) in encoded.chars().enumerate() {
        if idx > 0 && idx < 24 && idx % 4 == 0 {
            formatted.push('-');
        }
        formatted.push(ch);
    }
    SecretString::new(formatted)
}

pub fn normalize_recovery_code(input: &str) -> String {
    input
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '\t'))
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn hash_recovery_code(code: &str) -> String {
    let normalized = Zeroizing::new(normalize_recovery_code(code));
    domain_hash_hex(RECOVERY_HASH_CONTEXT, normalized.as_bytes())
}

/// Server-side single-use MFA login challenge state created after password verification
/// for users with TOTP 2FA enabled.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaChallengeRecord {
    pub challenge_id: String,
    pub tenant_id: Uuid,
    pub person_id: Uuid,
    pub client_id: String,
    /// Named in the first request of this sign-in.
    pub client: ClientKind,
    pub issue_id_token: bool,
    /// OIDC nonce from the first step, preserved when issuing an ID token after step two.
    #[serde(default)]
    pub nonce: Option<String>,
    /// Person security epoch at challenge creation; `None` only in records from an earlier release.
    #[serde(default)]
    pub person_epoch: Option<u64>,
    /// Membership session epoch at challenge creation; `None` only in records from an earlier release.
    #[serde(default)]
    pub membership_epoch: Option<u64>,
    pub sender_binding_hash: Option<String>,
    pub methods: Vec<String>,
    pub primary_amr: Vec<String>,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for MfaChallengeRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaChallengeRecord")
            .field("tenant_id", &self.tenant_id)
            .field("client", &self.client)
            .field("methods", &self.methods)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl MfaChallengeRecord {
    /// Generate a fresh high-entropy challenge ID (`mfa_<base64url>`).
    pub fn generate_id() -> String {
        format!("mfa_{}", random_base64url(24))
    }
}

/// Server-side tightly scoped mandatory MFA enrollment session.
///
/// Issued when `mfa_enforced == true` and the user has no MFA factor enrolled yet.
/// Permits ONLY MFA enrollment & confirmation endpoints and is consumed atomically
/// upon upgrade to a full authenticated interactive session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MfaEnrollmentSessionRecord {
    pub enrollment_sid: String,
    pub tenant_id: Uuid,
    pub person_id: Uuid,
    pub client_id: String,
    /// Named in the first request of this sign-in.
    pub client: ClientKind,
    pub primary_amr: Vec<String>,
    pub sender_binding_hash: Option<String>,
    pub issue_id_token: bool,
    pub nonce: Option<String>,
    pub user_security_epoch: u64,
    /// Membership session epoch at enrollment start; `None` only in records from an earlier release.
    #[serde(default)]
    pub membership_epoch: Option<u64>,
    pub auth_time: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl MfaEnrollmentSessionRecord {
    /// Generate a fresh high-entropy enrollment session ID (`mfae_<base64url>`).
    pub fn generate_sid() -> String {
        format!("mfae_{}", random_base64url(24))
    }
}

impl fmt::Debug for MfaEnrollmentSessionRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaEnrollmentSessionRecord")
            .field("enrollment_sid", &"[REDACTED]")
            .field("tenant_id", &self.tenant_id)
            .field("person_id", &self.person_id)
            .field("client_id", &self.client_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}
