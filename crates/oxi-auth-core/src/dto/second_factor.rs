//! DTOs for MFA completion, TOTP and recovery codes.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use super::LoginResponse;
use crate::mail::Language;

/// MFA completion request DTO (`POST /v1/auth/mfa/complete`; `Debug` redacts secrets).
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct MfaCompleteRequest {
    pub mfa_challenge_id: String,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub code: Option<String>,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub recovery_code: Option<String>,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub password: Option<String>,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub email_challenge_id: Option<String>,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub email_code: Option<String>,
}

impl fmt::Debug for MfaCompleteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaCompleteRequest")
            .field("mfa_challenge_id", &"[REDACTED]")
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .field(
                "recovery_code",
                &self.recovery_code.as_ref().map(|_| "[REDACTED]"),
            )
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field(
                "email_challenge_id",
                &self.email_challenge_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "email_code",
                &self.email_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Request a second-step email code for an active MFA challenge (`POST /v1/auth/mfa/email/start`).
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct MfaEmailStartRequest {
    pub mfa_challenge_id: String,
    /// Language of the letter, for example `kk` or `ru-KZ`. Without one the language of the person is used.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    #[ts(as = "Option<String>", optional = nullable)]
    pub language: Option<Language>,
}

impl fmt::Debug for MfaEmailStartRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaEmailStartRequest")
            .field("mfa_challenge_id", &"[REDACTED]")
            .field("language", &self.language)
            .finish()
    }
}

/// Response after sending the second-step email code.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MfaEmailStartResponse {
    pub email_challenge_id: String,
    pub expires_in_secs: u64,
}

impl fmt::Debug for MfaEmailStartResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaEmailStartResponse")
            .field("email_challenge_id", &"[REDACTED]")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// TOTP staged enrollment response DTO (active TOTP is NEVER overwritten until confirmed!).
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct TotpEnrollResponse {
    pub enrollment_id: Uuid,
    pub otpauth_uri: String,
    pub secret_base32: String,
    pub recovery_codes: Vec<String>,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for TotpEnrollResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollResponse")
            .field("enrollment_id", &self.enrollment_id)
            .field("otpauth_uri", &"[REDACTED]")
            .field("secret_base32", &"[REDACTED]")
            .field("recovery_codes_count", &self.recovery_codes.len())
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// TOTP pending enrollment confirmation request DTO.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct TotpConfirmRequest {
    pub enrollment_id: Uuid,
    pub code: String,
}

impl fmt::Debug for TotpConfirmRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfirmRequest")
            .field("enrollment_id", &self.enrollment_id)
            .field("code", &"[REDACTED]")
            .finish()
    }
}

/// TOTP confirmation / verification response DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct TotpVerifyResponse {
    pub verified: bool,
    pub accepted_step: u64,
    pub credential_version: u64,
    /// Present ONLY when confirming TOTP completes a mandatory MFA enrollment session,
    /// atomically upgrading the caller to a full authenticated interactive session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<LoginResponse>,
}

/// TOTP step-up verification request DTO.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct TotpVerifyRequest {
    pub code: String,
}

impl fmt::Debug for TotpVerifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpVerifyRequest")
            .field("code", &"[REDACTED]")
            .finish()
    }
}

/// Recovery code consumption request DTO.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct RecoveryCodeVerifyRequest {
    pub recovery_code: String,
}

impl fmt::Debug for RecoveryCodeVerifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryCodeVerifyRequest")
            .field("recovery_code", &"[REDACTED]")
            .finish()
    }
}

/// Recovery code consumption response DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct RecoveryCodeVerifyResponse {
    pub verified: bool,
    pub remaining_recovery_codes: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_ids_are_redacted_in_debug() {
        let mfa_secret = "mfa_sentinel_secret_id_918273";
        let email_secret = "eotp_sentinel_secret_id_645342";

        let complete = MfaCompleteRequest {
            mfa_challenge_id: mfa_secret.to_owned(),
            code: Some("123456".to_owned()),
            recovery_code: None,
            password: None,
            email_challenge_id: Some(email_secret.to_owned()),
            email_code: Some("654321".to_owned()),
        };
        let complete_dbg = format!("{complete:?}");
        assert!(!complete_dbg.contains(mfa_secret), "{complete_dbg}");
        assert!(!complete_dbg.contains(email_secret), "{complete_dbg}");
        assert!(complete_dbg.contains("[REDACTED]"), "{complete_dbg}");

        let start_req = MfaEmailStartRequest {
            mfa_challenge_id: mfa_secret.to_owned(),
            language: None,
        };
        let start_req_dbg = format!("{start_req:?}");
        assert!(!start_req_dbg.contains(mfa_secret), "{start_req_dbg}");
        assert!(start_req_dbg.contains("[REDACTED]"), "{start_req_dbg}");

        let start_resp = MfaEmailStartResponse {
            email_challenge_id: email_secret.to_owned(),
            expires_in_secs: 600,
        };
        let start_resp_dbg = format!("{start_resp:?}");
        assert!(!start_resp_dbg.contains(email_secret), "{start_resp_dbg}");
        assert!(start_resp_dbg.contains("[REDACTED]"), "{start_resp_dbg}");
    }
}
