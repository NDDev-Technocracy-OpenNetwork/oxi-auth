use std::fmt;
use std::sync::Arc;

use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroize;

use crate::error::{AuthError, AuthResult};
use crate::imported_password::{IMPORTED_PREFIX, ImportedHash};
use crate::ports::{BreachChecker, BreachListKind, BreachLookup, DynBreachChecker};
use crate::screen_pin::AdmittedPin;
use crate::secret::{SecretString, random_bytes};
use crate::weak_password::WeakPasswordList;

/// OWASP recommended minimum Argon2id memory cost: 19 MiB (19,456 KiB).
pub const OWASP_MIN_MEMORY_KIB: u32 = 19_456;
/// Upper DoS bound on Argon2id memory cost accepted during verification (256 MiB).
pub const MAX_VERIFICATION_MEMORY_KIB: u32 = 262_144;
/// OWASP recommended minimum Argon2id iteration count: 2.
pub const OWASP_MIN_ITERATIONS: u32 = 2;
/// Upper DoS bound on Argon2id iterations accepted during verification.
pub const MAX_VERIFICATION_ITERATIONS: u32 = 10;
/// OWASP recommended minimum Argon2id parallelism: 1.
pub const OWASP_MIN_PARALLELISM: u32 = 1;
/// Upper DoS bound on Argon2id parallelism accepted during verification.
pub const MAX_VERIFICATION_PARALLELISM: u32 = 8;
/// Minimum cryptographically random salt size in bytes (128 bits).
pub const MIN_SALT_BYTES: usize = 16;
/// Output hash length in bytes (256 bits).
pub const HASH_OUTPUT_BYTES: usize = 32;
/// Upper bound on raw password bytes (supports >= 64 chars without silent truncation while guarding DoS).
pub const MAX_PASSWORD_BYTES: usize = 1024;
/// Upper bound on stored PHC hash length to prevent memory/parsing DoS.
pub const MAX_PHC_BYTES: usize = 512;
/// NIST SP 800-63B-4 minimum length for single-factor password-only accounts.
pub const NIST_MIN_SINGLE_FACTOR_CHARS: usize = 15;
/// NIST SP 800-63B-4 minimum length when cryptographic MFA is enforced.
pub const NIST_MIN_MFA_ENFORCED_CHARS: usize = 8;
/// NIST SP 800-63B-4 minimum supported maximum length.
pub const NIST_MIN_SUPPORTED_MAX_CHARS: usize = 64;

/// A project may ask for longer passwords, but not for more characters than this.
pub const MAX_CONFIGURED_MIN_CHARS: usize = NIST_MIN_SUPPORTED_MAX_CHARS;

/// Strictly validated Argon2id parameter policy conforming to OWASP minimums and DoS upper caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Policy {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for Argon2Policy {
    fn default() -> Self {
        Self::owasp_default()
    }
}

impl Argon2Policy {
    /// OWASP default Argon2id profile: 19 MiB memory, 2 iterations, 1 lane.
    pub const fn owasp_default() -> Self {
        Self {
            memory_kib: OWASP_MIN_MEMORY_KIB,
            iterations: OWASP_MIN_ITERATIONS,
            parallelism: OWASP_MIN_PARALLELISM,
        }
    }

    /// High-security Argon2id profile: 64 MiB memory, 3 iterations, 1 lane.
    pub const fn hardened() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }

    /// Construct a custom Argon2id policy; rejects anything weaker than OWASP minimums or above DoS caps.
    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> AuthResult<Self> {
        if !(OWASP_MIN_MEMORY_KIB..=MAX_VERIFICATION_MEMORY_KIB).contains(&memory_kib) {
            return Err(AuthError::InvalidConfig(format!(
                "argon2id memory_kib ({memory_kib}) must be in {OWASP_MIN_MEMORY_KIB}..={MAX_VERIFICATION_MEMORY_KIB}"
            )));
        }
        if !(OWASP_MIN_ITERATIONS..=MAX_VERIFICATION_ITERATIONS).contains(&iterations) {
            return Err(AuthError::InvalidConfig(format!(
                "argon2id iterations ({iterations}) must be in {OWASP_MIN_ITERATIONS}..={MAX_VERIFICATION_ITERATIONS}"
            )));
        }
        if !(OWASP_MIN_PARALLELISM..=MAX_VERIFICATION_PARALLELISM).contains(&parallelism) {
            return Err(AuthError::InvalidConfig(format!(
                "argon2id parallelism ({parallelism}) must be in {OWASP_MIN_PARALLELISM}..={MAX_VERIFICATION_PARALLELISM}"
            )));
        }
        let _ = Params::new(memory_kib, iterations, parallelism, Some(HASH_OUTPUT_BYTES))
            .map_err(|e| AuthError::InvalidConfig(format!("invalid argon2id params: {e}")))?;
        Ok(Self {
            memory_kib,
            iterations,
            parallelism,
        })
    }

    fn to_params(self) -> AuthResult<Params> {
        Params::new(
            self.memory_kib,
            self.iterations,
            self.parallelism,
            Some(HASH_OUTPUT_BYTES),
        )
        .map_err(|e| AuthError::InvalidConfig(format!("invalid argon2id params: {e}")))
    }
}

/// NIST SP 800-63B-4 password enrollment / change validation context.
///
/// Separate from login verification so existing users can always authenticate and
/// transparently rehash without being locked out by policy upgrades.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordEnrollmentContext<'a> {
    pub mfa_enforced: bool,
    pub contextual_terms: Vec<&'a str>,
}

/// Normalize a raw password with Unicode NFC consistently (never truncating silently).
pub fn normalize_password_nfc(password: &SecretString) -> AuthResult<SecretString> {
    if password.is_empty() {
        return Err(AuthError::InvalidPasswordInput(
            "password must not be empty".to_owned(),
        ));
    }
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(AuthError::InvalidPasswordInput(format!(
            "password length exceeds {MAX_PASSWORD_BYTES} bytes"
        )));
    }
    let normalized = SecretString::new(password.expose_secret().nfc().collect::<String>());
    if normalized.len() > MAX_PASSWORD_BYTES {
        return Err(AuthError::InvalidPasswordInput(format!(
            "normalized password exceeds {MAX_PASSWORD_BYTES} bytes"
        )));
    }
    Ok(normalized)
}

/// A new password that passed every check. Only [`PasswordGate::admit`] creates one, and only an
/// admitted password can be hashed for storage, so no room can forget the check.
#[derive(Debug)]
pub struct AdmittedPassword(SecretString);

/// The single way for a person to set a password: length, own short list, breached passwords.
///
/// Sign-in never goes through it: people keep signing in with a password they already have.
#[derive(Clone)]
pub struct PasswordGate {
    breached: Arc<DynBreachChecker<'static>>,
    weak: WeakPasswordList,
    min_chars: Option<usize>,
}

impl PasswordGate {
    pub fn new(breached: Arc<DynBreachChecker<'static>>, weak: WeakPasswordList) -> Self {
        Self {
            breached,
            weak,
            min_chars: None,
        }
    }

    /// Set the smallest length of a new password for everybody, with a second factor or without.
    /// Without it the lengths of NIST SP 800-63B-4 apply: 15, or 8 when MFA is enforced.
    pub fn with_min_chars(mut self, min_chars: usize) -> AuthResult<Self> {
        if !(NIST_MIN_MFA_ENFORCED_CHARS..=MAX_CONFIGURED_MIN_CHARS).contains(&min_chars) {
            return Err(AuthError::InvalidConfig(format!(
                "the smallest password length ({min_chars}) must be in {NIST_MIN_MFA_ENFORCED_CHARS}..={MAX_CONFIGURED_MIN_CHARS}"
            )));
        }
        self.min_chars = Some(min_chars);
        Ok(self)
    }

    /// Admit a newly chosen password (NIST SP 800-63B-4 §§3.1.1, 3.1.2, 4.2).
    ///
    /// - Applies NFC Unicode normalization without silent truncation or forced composition rules.
    /// - Requires `>= 15` Unicode code points for single-factor, or `>= 8` when MFA is enforced,
    ///   unless the project set its own length with [`Self::with_min_chars`].
    /// - Rejects what is easy to guess and what has already leaked, each with its own error.
    /// - A check that could not run is an error of its own and never counts as a good password.
    pub async fn admit(
        &self,
        password: &SecretString,
        ctx: &PasswordEnrollmentContext<'_>,
    ) -> AuthResult<AdmittedPassword> {
        let normalized = normalize_password_nfc(password)?;
        let min_chars = self.min_chars.unwrap_or(if ctx.mfa_enforced {
            NIST_MIN_MFA_ENFORCED_CHARS
        } else {
            NIST_MIN_SINGLE_FACTOR_CHARS
        });
        if normalized.expose_secret().chars().count() < min_chars {
            return Err(AuthError::PasswordPolicyViolation(format!(
                "password must contain at least {min_chars} characters"
            )));
        }
        self.weak.check(&normalized, ctx)?;
        match self.breached.lookup(&normalized).await {
            Ok(BreachLookup::NotListed) => Ok(AdmittedPassword(normalized)),
            Ok(BreachLookup::Listed) => Err(AuthError::PasswordBreached),
            Err(cause) => Err(AuthError::PasswordCheckUnavailable(cause.to_string())),
        }
    }

    /// Look up a password that has just signed a person in. The answer never blocks the sign-in,
    /// it only tells whether it is time to choose another password.
    pub async fn is_breached(&self, password: &SecretString) -> AuthResult<bool> {
        let normalized = normalize_password_nfc(password)?;
        match self.breached.lookup(&normalized).await {
            Ok(answer) => Ok(answer == BreachLookup::Listed),
            Err(cause) => Err(AuthError::PasswordCheckUnavailable(cause.to_string())),
        }
    }

    /// Whether the breached passwords come from a real list or from the tiny one for tests.
    pub fn breach_list_kind(&self) -> BreachListKind {
        self.breached.list_kind()
    }
}

impl fmt::Debug for PasswordGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordGate")
            .field("breach_list_kind", &self.breach_list_kind())
            .finish_non_exhaustive()
    }
}

/// Answer to a password typed at sign-in.
pub enum PasswordCheck {
    /// Wrong password, or the person has none that can be checked.
    Refused,
    Accepted {
        /// The hash to store instead of the checked one, if that one is still stored.
        replacement: Option<String>,
    },
}

/// Pure, zero-I/O Argon2id password hasher and strict verifier (no Tokio dependency in core).
///
/// Async runtimes wrap this via `oxi_auth_providers::TokioPasswordHasher`, moving an owned
/// semaphore permit INTO the `spawn_blocking` closure so cancellation never leaks concurrency.
#[derive(Debug, Clone, Copy)]
pub struct PasswordHasher {
    policy: Argon2Policy,
}

impl Default for PasswordHasher {
    fn default() -> Self {
        Self::new(Argon2Policy::owasp_default())
    }
}

impl PasswordHasher {
    pub const fn new(policy: Argon2Policy) -> Self {
        Self { policy }
    }

    pub const fn policy(&self) -> Argon2Policy {
        self.policy
    }

    /// Hash a new password that passed [`PasswordGate::admit`].
    pub fn hash_new_password(&self, password: &AdmittedPassword) -> AuthResult<String> {
        self.hash_secret(&password.0)
    }

    /// Hash the PIN of a screen, the way a password is.
    pub fn hash_screen_pin(&self, pin: &AdmittedPin) -> AuthResult<String> {
        self.hash_secret(pin.keyed())
    }

    /// Check a password typed at sign-in against what is stored for the person.
    ///
    /// `None`, an erased person's mark, and any text that is not a hash refuse every password after
    /// the same work as a real check. After a correct password the answer carries a new hash if the
    /// stored one is imported or weaker than today's parameters. It is not a new password, so the
    /// rules for new passwords do not apply.
    pub fn check_sign_in(
        &self,
        password: &SecretString,
        stored_hash: Option<&str>,
    ) -> AuthResult<PasswordCheck> {
        let Ok(normalized) = normalize_password_nfc(password) else {
            return Ok(PasswordCheck::Refused);
        };
        let stored = stored_hash.unwrap_or_default();
        if let Some(imported) = stored
            .strip_prefix(IMPORTED_PREFIX)
            .and_then(ImportedHash::parse)
        {
            return self.check_imported(password, &normalized, &imported);
        }
        let Ok(own) = parse_and_validate_phc(stored) else {
            self.hash_secret(&normalized)?;
            return Ok(PasswordCheck::Refused);
        };
        if Argon2::default()
            .verify_password(normalized.expose_secret().as_bytes(), &own)
            .is_err()
        {
            return Ok(PasswordCheck::Refused);
        }
        let replacement = if self.is_weaker_than_policy(&own)? {
            Some(self.hash_secret(&normalized)?)
        } else {
            None
        };
        Ok(PasswordCheck::Accepted { replacement })
    }

    /// The person may have set the password in either Unicode form, so both are tried.
    fn check_imported(
        &self,
        typed: &SecretString,
        normalized: &SecretString,
        imported: &ImportedHash<'_>,
    ) -> AuthResult<PasswordCheck> {
        let is_right = imported.matches(typed.expose_secret())
            || (unicode_forms(typed) > 1 && imported.matches(normalized.expose_secret()));
        if !is_right {
            return Ok(PasswordCheck::Refused);
        }
        Ok(PasswordCheck::Accepted {
            replacement: Some(self.hash_secret(normalized)?),
        })
    }

    /// Argon2id (v0x13) over the NFC form with a 16-byte CSPRNG salt.
    fn hash_secret(&self, password: &SecretString) -> AuthResult<String> {
        let normalized = normalize_password_nfc(password)?;
        let params = self.policy.to_params()?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut salt_raw = random_bytes(MIN_SALT_BYTES);
        let salt = SaltString::encode_b64(&salt_raw)
            .map_err(|e| AuthError::PasswordHashFailed(format!("salt encoding failed: {e}")))?;
        salt_raw.zeroize();

        let phc = argon2
            .hash_password(normalized.expose_secret().as_bytes(), &salt)
            .map_err(|e| AuthError::PasswordHashFailed(e.to_string()))?
            .to_string();
        Ok(phc)
    }

    /// Verify a plaintext password (NFC-normalized) against a PHC hash string.
    ///
    /// Fails closed on any non-Argon2id hash, non-v19 version, short salt, weak parameters,
    /// or excessive DoS parameters.
    pub fn verify_password(&self, password: &SecretString, phc_hash: &str) -> AuthResult<()> {
        let normalized = normalize_password_nfc(password)?;
        let parsed = parse_and_validate_phc(phc_hash)?;

        let verifier = Argon2::default();
        verifier
            .verify_password(normalized.expose_secret().as_bytes(), &parsed)
            .map_err(|_| AuthError::InvalidCredentials)
    }

    fn is_weaker_than_policy(&self, hash: &PasswordHash<'_>) -> AuthResult<bool> {
        let params = Params::try_from(hash)
            .map_err(|e| AuthError::WeakPasswordHash(format!("invalid argon2 params: {e}")))?;
        Ok(params.m_cost() < self.policy.memory_kib
            || params.t_cost() < self.policy.iterations
            || params.p_cost() < self.policy.parallelism)
    }
}

/// How many Unicode forms of a typed password an imported hash is checked against: 1 or 2.
///
/// It depends only on what was typed and never on the account. Inputs outside
/// `1..=MAX_PASSWORD_BYTES` are refused before hashing and never normalized here.
pub fn unicode_forms(typed: &SecretString) -> u32 {
    let raw = typed.expose_secret();
    if raw.is_empty() || raw.len() > MAX_PASSWORD_BYTES {
        return 1;
    }
    if raw.nfc().eq(raw.chars()) { 1 } else { 2 }
}

fn parse_and_validate_phc(phc_hash: &str) -> AuthResult<PasswordHash<'_>> {
    if phc_hash.len() > MAX_PHC_BYTES {
        return Err(AuthError::WeakPasswordHash(format!(
            "PHC hash exceeds maximum length of {MAX_PHC_BYTES} bytes"
        )));
    }
    if !phc_hash.starts_with("$argon2id$") {
        return Err(AuthError::WeakPasswordHash(
            "only $argon2id$ PHC hashes are permitted".to_owned(),
        ));
    }
    let parsed = PasswordHash::new(phc_hash)
        .map_err(|e| AuthError::WeakPasswordHash(format!("malformed PHC hash: {e}")))?;

    if parsed.algorithm != Algorithm::Argon2id.ident() {
        return Err(AuthError::WeakPasswordHash(
            "hash algorithm must be argon2id".to_owned(),
        ));
    }
    if parsed.version != Some(Version::V0x13.into()) {
        return Err(AuthError::WeakPasswordHash(
            "argon2id version must be v=19 (0x13)".to_owned(),
        ));
    }
    let salt = parsed
        .salt
        .ok_or_else(|| AuthError::WeakPasswordHash("missing PHC salt".to_owned()))?;
    let mut salt_buf = [0u8; 64];
    let decoded_salt = salt
        .decode_b64(&mut salt_buf)
        .map_err(|e| AuthError::WeakPasswordHash(format!("invalid PHC salt: {e}")))?;
    if decoded_salt.len() < MIN_SALT_BYTES {
        return Err(AuthError::WeakPasswordHash(format!(
            "salt length {} bytes is below minimum {MIN_SALT_BYTES} bytes",
            decoded_salt.len()
        )));
    }

    let params = Params::try_from(&parsed)
        .map_err(|e| AuthError::WeakPasswordHash(format!("invalid argon2 parameters: {e}")))?;
    if params.m_cost() < OWASP_MIN_MEMORY_KIB || params.m_cost() > MAX_VERIFICATION_MEMORY_KIB {
        return Err(AuthError::WeakPasswordHash(format!(
            "memory cost {} KiB outside allowed range {OWASP_MIN_MEMORY_KIB}..={MAX_VERIFICATION_MEMORY_KIB}",
            params.m_cost()
        )));
    }
    if params.t_cost() < OWASP_MIN_ITERATIONS || params.t_cost() > MAX_VERIFICATION_ITERATIONS {
        return Err(AuthError::WeakPasswordHash(format!(
            "iterations {} outside allowed range {OWASP_MIN_ITERATIONS}..={MAX_VERIFICATION_ITERATIONS}",
            params.t_cost()
        )));
    }
    if params.p_cost() < OWASP_MIN_PARALLELISM || params.p_cost() > MAX_VERIFICATION_PARALLELISM {
        return Err(AuthError::WeakPasswordHash(format!(
            "parallelism {} outside allowed range {OWASP_MIN_PARALLELISM}..={MAX_VERIFICATION_PARALLELISM}",
            params.p_cost()
        )));
    }

    let hash_output = parsed
        .hash
        .ok_or_else(|| AuthError::WeakPasswordHash("missing hash digest".to_owned()))?;
    if hash_output.len() < HASH_OUTPUT_BYTES {
        return Err(AuthError::WeakPasswordHash(format!(
            "digest length {} bytes is below minimum {HASH_OUTPUT_BYTES} bytes",
            hash_output.len()
        )));
    }

    Ok(parsed)
}
