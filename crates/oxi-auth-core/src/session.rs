//! Sessions: what a sign-in opens, what every request learns about it, how it is prolonged, and the
//! proof a project's own web server sends.
//!
//! A session has a place, and it lives while two versions stay the same: the one of the person
//! (a new password, a sign-out everywhere, a block) and the one of the membership (a sign-out
//! here, a suspension, an exit). The database compares them on every request, so nothing has to be
//! told to other copies of the server.

use std::net::IpAddr;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use uuid::Uuid;

use crate::client::ClientKind;
use crate::clock::Clock;
use crate::error::{AuthError, AuthResult};
use crate::letters::DeviceName;
use crate::people::Member;
use crate::refresh::{RefreshLimits, RefreshRefusal, RefreshRow, RefreshTheftReason, RefreshToken};
use crate::screen_pin::PinProof;
use crate::secret::{SealingKeyRing, SecretString, ct_eq_bytes, domain_hash_hex};
use crate::sign_in::TrustedPlaces;
use crate::text::{MAX_DEVICE_NAME_CHARS, check_optional_single_line};

const SENDER_BINDING_CONTEXT: &str = "oxi-auth.sender-binding.v1";
const BFF_REPLAY_CONTEXT: &str = "oxi-auth.bff-nonce.v1";
/// Maximum permitted age of a BFF cryptographic sender proof in seconds.
pub const MAX_SENDER_PROOF_AGE_SECS: i64 = 60;

/// A session to open.
#[derive(Debug, Clone)]
pub struct NewSession {
    pub tenant_id: Uuid,
    pub place_id: Uuid,
    pub membership_id: Uuid,
    pub person_id: Uuid,
    /// Its number, its site, and the state of its refresh token.
    pub refresh: RefreshRow,
    pub client_id: String,
    pub client: ClientKind,
    /// Versions of the person and of the membership this sign-in was checked against.
    pub person_epoch: u64,
    pub membership_epoch: u64,
    /// What exactly the person proved: `pwd`, `totp`, `passkey`, `oauth:apple`.
    pub methods: Vec<String>,
    /// What the person will recognise in the list of their sessions: `Chrome, Windows`.
    pub device_name: Option<String>,
    /// Set when the web server of a project signs in for its pages.
    pub sender_binding_hash: Option<String>,
    /// RFC 7638 SHA-256 JWK thumbprint (`jkt`) when the session is bound to a DPoP client key.
    pub dpop_jkt: Option<String>,
    /// Set when the person has not used this device before. They get a letter about it, except
    /// after their very first sign-in.
    pub new_device: Option<DeviceName>,
    pub now: DateTime<Utc>,
    pub idle_ttl: Duration,
    pub lifetime: Duration,
}

/// A session that works right now, with everything a request needs. One read of the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveSession {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub place_id: Uuid,
    pub membership_id: Uuid,
    pub person_id: Uuid,
    pub client_id: String,
    pub methods: Vec<String>,
    pub authenticated_at: DateTime<Utc>,
    pub second_factor_at: Option<DateTime<Utc>>,
    /// The last fresh confirmation before an important action.
    pub confirmed_at: DateTime<Utc>,
    /// The screen is locked: the session stays, and nothing works until it is unlocked.
    pub locked_at: Option<DateTime<Utc>>,
    /// RFC 7638 SHA-256 JWK thumbprint (`jkt`) when this session is bound to a DPoP client key.
    pub dpop_jkt: Option<String>,
    pub idle_expires_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Rights may be kept in memory for as long as both stay the same.
    pub membership_version: u64,
    pub access_version: u64,
}

/// One line in the list a person has of their own sessions, at every organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnSession {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub place_id: Uuid,
    pub place_name: String,
    /// Address of the site it was opened on.
    pub origin: String,
    /// `browser` or `app`, or a kind a newer version has written.
    pub platform: String,
    pub device_name: Option<String>,
    pub authenticated_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    /// When it ends if nobody uses it.
    pub expires_at: DateTime<Utc>,
    pub locked: bool,
}

/// Whose session a refresh token belongs to. Only a token that would be renewed right now gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Presented {
    pub session_id: Uuid,
    pub tenant_id: Uuid,
    pub person_id: Uuid,
    pub locked: bool,
}

/// Non-secret metadata of an active session, safe to show its owner in a personal data export.
///
/// Never carries refresh secrets, tokens, counters, or cryptographic binding hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSessionSummary {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub place_id: Uuid,
    pub client_id: String,
    pub origin: String,
    pub platform: String,
    pub methods: Vec<String>,
    pub authenticated_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub idle_expires_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub locked_at: Option<DateTime<Utc>>,
}

/// A request to prolong a session.
#[derive(Clone)]
pub struct RefreshAttempt {
    pub token: RefreshToken,
    /// The site the request came to.
    pub origin: String,
    pub sender_binding_hash: Option<String>,
    /// The PIN was right: unlock the screen together with the refresh.
    pub unlock: Option<PinProof>,
    /// Verified RFC 7638 JWK thumbprint (`jkt`) from the refresh request's `DPoP` proof, if any.
    pub dpop_jkt: Option<String>,
    pub keys: SealingKeyRing,
    pub limits: RefreshLimits,
    pub idle_ttl: Duration,
    /// Read after the session is locked: the wait may be long.
    pub clock: Arc<dyn Clock>,
    /// Exact client IP (if known) for checking `only_from_trusted` memberships without closing the session.
    pub client_address: Option<IpAddr>,
    /// Hash of the trusted computer token sent with the refresh request, if any.
    pub trusted_computer_hash: Option<String>,
    /// Project-wide trusted networks and rule (`Either` / `Both`), merged with organization networks.
    pub trusted_places: TrustedPlaces,
}

/// Outside the server a theft and a refusal must look the same.
#[derive(Debug, Clone)]
pub enum RefreshOutcome {
    Renewed(Box<RenewedSession>),
    /// The session stays as it was.
    Refused(RefreshRefusal),
    /// The session is closed, and the audit log says why.
    Theft(RefreshTheftReason),
}

/// Outcome of [`crate::ports::SessionStore::unlock_screen_with_proof`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockOutcome {
    /// The session was locked and has been atomically unlocked.
    Unlocked,
    /// The session is live and belongs to the caller, and is already unlocked (`locked_at IS NULL`).
    AlreadyUnlocked,
    /// The PIN was removed or changed since `PinProof` was issued, or the proof does not match
    /// `(session_id, person_id)`.
    PinChanged,
    /// No active person or live (unrevoked) session matched `(tenant_id, session_id, person_id)`.
    NotFound,
}

/// What the new pair of tokens is made of.
#[derive(Debug, Clone)]
pub struct RenewedSession {
    pub session_id: Uuid,
    pub place_id: Uuid,
    pub client_id: String,
    pub methods: Vec<String>,
    pub authenticated_at: DateTime<Utc>,
    pub member: Member,
    pub refresh_token: SecretString,
    /// RFC 7638 JWK thumbprint (`jkt`) bound to this session, to embed as `cnf.jkt` in the new
    /// access token.
    pub dpop_jkt: Option<String>,
    /// The client lost the previous answer and gets the same refresh token again.
    pub repeated: bool,
}

/// Validate an optional session `device_name`: at most 64 single-line characters once trimmed,
/// rejecting control characters, line breaks, and bidi overrides before trimming. Empty or
/// whitespace-only strings normalize to `None` so callers cannot store a blank label that violates
/// the SQL `CHECK (device_name IS NULL OR (char_length(device_name) BETWEEN 1 AND 64))` rule.
pub fn validate_device_name(raw: Option<&str>) -> AuthResult<Option<&str>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = check_optional_single_line(raw, "device_name", MAX_DEVICE_NAME_CHARS)?;
    Ok((!trimmed.is_empty()).then_some(trimmed))
}

/// Whether one of the methods is a second factor. A code by email never is
/// (NIST SP 800-63B-4, 3.1.3).
pub fn has_second_factor(methods: &[String]) -> bool {
    methods
        .iter()
        .any(|method| matches!(method.as_str(), "totp" | "passkey" | "recovery_code"))
}

/// Compute a domain-separated sender-binding digest from a proven BFF client credential
/// (the authenticated BFF instance; NEVER IP or User-Agent).
pub fn hash_sender_binding(proven_client_proof: &str) -> String {
    domain_hash_hex(SENDER_BINDING_CONTEXT, proven_client_proof.as_bytes())
}

/// Verified cryptographic sender-binding proof (authenticated BFF HMAC assertion).
///
/// Replaces any unproven plaintext header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSenderProof {
    /// Stable cryptographic sender binding digest derived from the BFF ID.
    pub sender_binding_hash: String,
    /// Domain-separated single-use replay digest (from the BFF `nonce`) to record once.
    pub replay_digest: String,
    /// Proof authentication mechanism (`"bff_hmac"`).
    pub mechanism: &'static str,
}

/// Configured HMAC-SHA256 BFF signing key for verifying `X-Oxi-Bff-Proof` assertions.
#[derive(Clone)]
pub struct BffSigningKey {
    pub bff_id: String,
    pub secret: SecretString,
}

impl std::fmt::Debug for BffSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BffSigningKey")
            .field("bff_id", &self.bff_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Sign a BFF sender-binding assertion (`v1.<bff_id>.<unix_ts>.<nonce>.<hmac_b64url>`) for use in
/// `X-Oxi-Bff-Proof` when a trusted server-side BFF coordinates browser refresh retries.
pub fn sign_bff_sender_proof(
    key: &BffSigningKey,
    htm: &str,
    htu: &str,
    nonce: &str,
    now: DateTime<Utc>,
) -> AuthResult<String> {
    if key.bff_id.trim().is_empty()
        || key.bff_id.contains('.')
        || nonce.trim().is_empty()
        || nonce.contains('.')
    {
        return Err(AuthError::InvalidConfig(
            "invalid BFF id or nonce".to_owned(),
        ));
    }
    let ts = now.timestamp();
    let msg = format!(
        "v1\n{}\n{}\n{}\n{ts}\n{nonce}",
        key.bff_id,
        htm.to_ascii_uppercase(),
        htu
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(key.secret.expose_secret().as_bytes())
        .map_err(|e| AuthError::InvalidConfig(format!("invalid BFF HMAC key: {e}")))?;
    mac.update(msg.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("v1.{}.{ts}.{nonce}.{sig_b64}", key.bff_id))
}

/// Verify an HMAC-SHA256 BFF assertion (`X-Oxi-Bff-Proof`) against configured [`BffSigningKey`]s.
pub fn verify_bff_sender_proof(
    raw_header: &str,
    keys: &[BffSigningKey],
    expected_htm: &str,
    expected_htu: &str,
    now: DateTime<Utc>,
) -> AuthResult<VerifiedSenderProof> {
    let parts: Vec<&str> = raw_header.trim().split('.').collect();
    let &["v1", bff_id, ts_str, nonce, sig_b64] = parts.as_slice() else {
        return Err(AuthError::InvalidToken(
            "malformed BFF sender proof header".to_owned(),
        ));
    };
    if nonce.is_empty() || nonce.len() > 128 {
        return Err(AuthError::InvalidToken(
            "invalid BFF sender proof nonce".to_owned(),
        ));
    }
    let ts: i64 = ts_str
        .parse()
        .map_err(|_| AuthError::InvalidToken("invalid BFF proof timestamp".to_owned()))?;
    let now_s = now.timestamp();
    if ts > now_s.saturating_add(30) || now_s.saturating_sub(ts) > MAX_SENDER_PROOF_AGE_SECS {
        return Err(AuthError::InvalidToken(
            "BFF proof timestamp outside freshness window".to_owned(),
        ));
    }

    let key = keys
        .iter()
        .find(|k| k.bff_id == bff_id)
        .ok_or_else(|| AuthError::InvalidToken("unknown BFF signing key id".to_owned()))?;

    let msg = format!(
        "v1\n{bff_id}\n{}\n{expected_htu}\n{ts}\n{nonce}",
        expected_htm.to_ascii_uppercase()
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(key.secret.expose_secret().as_bytes())
        .map_err(|e| AuthError::InvalidConfig(format!("invalid BFF HMAC key: {e}")))?;
    mac.update(msg.as_bytes());
    let expected = mac.finalize().into_bytes();
    let provided = URL_SAFE_NO_PAD.decode(sig_b64).map_err(|_| {
        AuthError::InvalidToken("the BFF proof signature is not base64url".to_owned())
    })?;
    if !ct_eq_bytes(expected.as_slice(), &provided) {
        return Err(AuthError::InvalidToken(
            "BFF sender proof HMAC verification failed".to_owned(),
        ));
    }

    let sender_binding_hash = hash_sender_binding(&format!("bff:{bff_id}"));
    let replay_digest = domain_hash_hex(
        BFF_REPLAY_CONTEXT,
        format!("{bff_id}:{ts}:{nonce}").as_bytes(),
    );
    Ok(VerifiedSenderProof {
        sender_binding_hash,
        replay_digest,
        mechanism: "bff_hmac",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_device_name_enforces_length_and_forbids_control_or_bidi() {
        assert_eq!(validate_device_name(None).unwrap(), None);
        assert_eq!(validate_device_name(Some("")).unwrap(), None);
        assert_eq!(validate_device_name(Some("   ")).unwrap(), None);
        assert_eq!(
            validate_device_name(Some("  Chrome, Windows  ")).unwrap(),
            Some("Chrome, Windows")
        );

        let exact = crate::test_text::get("device_character").repeat(MAX_DEVICE_NAME_CHARS);
        assert_eq!(
            validate_device_name(Some(&exact)).unwrap(),
            Some(exact.as_str())
        );

        let too_long = "a".repeat(MAX_DEVICE_NAME_CHARS + 1);
        assert!(matches!(
            validate_device_name(Some(&too_long)),
            Err(AuthError::InvalidConfig(_))
        ));
        let huge_padding = format!("{}Chrome", " ".repeat(512));
        assert!(matches!(
            validate_device_name(Some(&huge_padding)),
            Err(AuthError::InvalidConfig(_))
        ));

        for bad in [
            "Chrome\nWindows",
            "Chrome\rWindows",
            "Chrome\tWindows",
            "Chrome\0Windows",
            "Chrome\u{2028}Windows",
            "Chrome\u{2029}Windows",
            "Chrome\u{202E}Windows",
            "Chrome\u{2066}Windows",
            "\u{200E}Chrome",
        ] {
            assert!(
                matches!(
                    validate_device_name(Some(bad)),
                    Err(AuthError::InvalidConfig(_))
                ),
                "expected rejection for {bad:?}"
            );
        }
    }
}
