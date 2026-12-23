use std::fmt;

use aws_lc_rs::hmac::{HMAC_SHA256, Key as HmacKey, sign as hmac_sign};
use chrono::{DateTime, Utc};
use rand::rngs::OsRng;
use rand::{CryptoRng, Rng};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::client::ClientKind;
use crate::error::{AuthError, AuthResult};
use crate::one_time::CodePurpose;
use crate::secret::SecretString;

const EMAIL_OTP_MAC_KEY_CONTEXT: &str = "oxi-auth.email-otp-mac-key.v2";
const EMAIL_OTP_MAC_MSG_PREFIX: &str = "oxi-auth.email-otp-mac.v2";

/// Maximum number of scopes accepted in a single OAuth authorization or token request.
pub const MAX_OAUTH_SCOPES: usize = 64;
/// Maximum byte length of a single OAuth scope name.
pub const MAX_OAUTH_SCOPE_BYTES: usize = 128;
/// Maximum number of active WebAuthn passkeys permitted per person.
pub const MAX_PASSKEYS_PER_PERSON: usize = 64;

/// Purpose binding for Email OTP codes (strictly NEVER MFA or step-up per NIST SP 800-63B-4 §3.1.3).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum EmailOtpPurpose {
    AddressValidation,
    AccountRecovery,
    /// Opens a session. The room of sign-in checks it.
    SignIn,
    /// The second step of a sign-in that has begun, or a confirmation of an important action. The
    /// room of sign-in sends and checks it.
    SecondStep,
    /// Makes this device known, so a password guesser elsewhere no longer stands in its way.
    DeviceConfirmation,
}

impl EmailOtpPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AddressValidation => "address_validation",
            Self::AccountRecovery => "account_recovery",
            Self::SignIn => "sign_in",
            Self::SecondStep => "second_step",
            Self::DeviceConfirmation => "device_confirmation",
        }
    }

    /// Email OTP can NEVER grant MFA credit or satisfy step-up authentication.
    pub const fn satisfies_mfa(self) -> bool {
        false
    }
}

/// Generate a fresh CSPRNG 8-digit Email OTP code and its keyed HMAC-SHA256 MAC digest.
pub fn generate_email_otp(
    tenant_id: Uuid,
    email_hash: &str,
    purpose: impl Into<CodePurpose>,
    mac_secret: &[u8],
) -> (SecretString, String) {
    let digits = random_email_otp_digits(&mut OsRng);
    let digest = hash_email_otp(tenant_id, email_hash, purpose, &digits, mac_secret);
    (SecretString::new(digits), digest)
}

/// Draw 8 decimal digits, every code equally likely.
fn random_email_otp_digits(rng: &mut (impl CryptoRng + Rng)) -> String {
    format!("{:08}", rng.gen_range(0..100_000_000_u32))
}

/// Compute a keyed, domain-separated, purpose- and tenant-bound HMAC-SHA256 digest of an Email OTP code.
///
/// Uses a server-only secret key derived with an independent domain label so a copy of the database
///  cannot brute-force the 8-digit OTP space offline.
pub fn hash_email_otp(
    tenant_id: Uuid,
    email_hash: &str,
    purpose: impl Into<CodePurpose>,
    code: &str,
    mac_secret: &[u8],
) -> String {
    let purpose = purpose.into();
    let kdf_key = HmacKey::new(HMAC_SHA256, EMAIL_OTP_MAC_KEY_CONTEXT.as_bytes());
    let derived_subkey = hmac_sign(&kdf_key, mac_secret);
    let mac_key = HmacKey::new(HMAC_SHA256, derived_subkey.as_ref());
    let material = Zeroizing::new(format!(
        "{EMAIL_OTP_MAC_MSG_PREFIX}:{tenant_id}:{}:{email_hash}:{}",
        purpose.as_str(),
        code.trim()
    ));
    let tag = hmac_sign(&mac_key, material.as_bytes());
    hex::encode(tag.as_ref())
}

/// Stored WebAuthn Level 3 Passkey credential record with backup flags (`BE`/`BS`) and counter.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyRecord {
    pub id: Uuid,
    pub person_id: Uuid,
    pub rp_id: String,
    /// Base64url-encoded credential ID, unique per `rp_id`.
    pub credential_id: String,
    /// Serialized `webauthn_rs::prelude::Passkey` JSON payload.
    pub credential_json: serde_json::Value,
    pub sign_count: u32,
    /// WebAuthn Level 3 Backup Eligibility (`BE`) flag.
    pub backup_eligible: bool,
    /// WebAuthn Level 3 Backup State (`BS`) flag.
    pub backup_state: bool,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for PasskeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyRecord")
            .field("id", &self.id)
            .field("rp_id", &self.rp_id)
            .field("sign_count", &self.sign_count)
            .field("backup_state", &self.backup_state)
            .field("revoked_at", &self.revoked_at)
            .finish_non_exhaustive()
    }
}

/// Validate a WebAuthn Level 3 authentication counter & backup flag transition.
///
/// Synced multi-device passkeys (`backup_eligible == true` / `backup_state == true`) commonly
/// report zero counters (`0 -> 0`) without indicating cloning; non-zero counters must strictly advance.
pub fn validate_passkey_counter_update(
    stored: &PasskeyRecord,
    new_sign_count: u32,
    new_backup_state: bool,
) -> AuthResult<()> {
    if stored.revoked_at.is_some() {
        return Err(AuthError::PasskeyError("passkey is revoked".to_owned()));
    }
    if new_backup_state && !stored.backup_eligible {
        return Err(AuthError::PasskeyError(
            "invalid WebAuthn backup state transition: BS=true while BE=false".to_owned(),
        ));
    }
    // If both counters are 0 (synced passkeys or authenticators without counter support), permit.
    if stored.sign_count == 0 && new_sign_count == 0 {
        return Ok(());
    }
    // Otherwise, counter MUST strictly increase to detect cloned hardware authenticators.
    if new_sign_count <= stored.sign_count {
        return Err(AuthError::PasskeyError(
            "WebAuthn authenticator sign_count did not advance (possible cloned credential)"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Server-side single-use WebAuthn ceremony state (NEVER client cookies).
#[derive(Clone, Serialize, Deserialize)]
pub struct StoredPasskeyChallenge {
    pub challenge_id: String,
    pub tenant_id: Uuid,
    pub person_id: Option<Uuid>,
    pub initiating_sid: Option<String>,
    pub rp_id: String,
    pub purpose: PasskeyCeremonyPurpose,
    /// Named in the first request of this sign-in.
    pub client: ClientKind,
    pub state_json: serde_json::Value,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for StoredPasskeyChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredPasskeyChallenge")
            .field("challenge_id", &"[REDACTED]")
            .field("tenant_id", &self.tenant_id)
            .field("rp_id", &self.rp_id)
            .field("purpose", &self.purpose)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasskeyCeremonyPurpose {
    Registration,
    Authentication,
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::random_email_otp_digits;

    /// The seed is fixed, so the outcome is the same on every run. `byte % 10` scores 365 with
    /// this seed; 45 is the 1-in-a-million bound for 9 degrees of freedom.
    #[test]
    fn email_otp_digits_are_uniform() {
        const CODES: u32 = 100_000;
        let mut rng = StdRng::seed_from_u64(57);
        let mut counts = [[0_u32; 10]; 8];
        for _ in 0..CODES {
            let code = random_email_otp_digits(&mut rng);
            assert_eq!(code.len(), 8);
            for (position, digit) in code.bytes().enumerate() {
                counts[position][usize::from(digit - b'0')] += 1;
            }
        }

        let chi_square = |observed: &[u32], expected: f64| -> f64 {
            observed
                .iter()
                .map(|&count| (f64::from(count) - expected).powi(2) / expected)
                .sum()
        };
        let total: Vec<u32> = (0..10)
            .map(|digit| counts.iter().map(|position| position[digit]).sum())
            .collect();
        let overall = chi_square(&total, f64::from(CODES) * 0.8);
        assert!(overall < 45.0, "chi-square {overall}, counts {total:?}");
        for (position, observed) in counts.iter().enumerate() {
            let score = chi_square(observed, f64::from(CODES) / 10.0);
            assert!(score < 45.0, "position {position}: chi-square {score}");
        }
    }
}
