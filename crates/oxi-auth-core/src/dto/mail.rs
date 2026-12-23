//! DTOs for one-time email codes.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::factors::EmailOtpPurpose;
use crate::mail::Language;
use crate::recovery::RecentAddition;

/// Email OTP issuance request DTO (strictly non-MFA / non-step-up).
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct EmailOtpStartRequest {
    pub tenant_id: Uuid,
    /// Address the letter goes to. With the purpose `address_validation` this is somebody who is
    /// about to sign up.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub email: Option<String>,
    /// Instead of `email`: a contact the signed-in person wants to prove. Only with the purpose
    /// `address_validation`.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub contact_id: Option<Uuid>,
    pub purpose: EmailOtpPurpose,
    /// Language of the letter, for example `kk` or `ru-KZ`. The project decides when it is absent.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    #[ts(as = "Option<String>", optional = nullable)]
    pub language: Option<Language>,
}

impl fmt::Debug for EmailOtpStartRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailOtpStartRequest")
            .field("tenant_id", &self.tenant_id)
            .field("email", &"[REDACTED]")
            .field("contact_id", &self.contact_id)
            .field("purpose", &self.purpose)
            .field("language", &self.language)
            .finish()
    }
}

/// Answer to `POST /v1/auth/email-otp/start`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct EmailOtpStartResponse {
    pub challenge_id: String,
    /// Always `false`: a code by email is never a second factor.
    pub mfa_credit: bool,
    pub expires_in_secs: u64,
}

impl fmt::Debug for EmailOtpStartResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailOtpStartResponse")
            .field("challenge_id", &"[REDACTED]")
            .field("mfa_credit", &self.mfa_credit)
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// Email OTP verification request DTO.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct EmailOtpVerifyRequest {
    pub challenge_id: String,
    /// What the caller is about to do. A code asked for anything else is refused.
    pub purpose: EmailOtpPurpose,
    pub code: String,
}

impl fmt::Debug for EmailOtpVerifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailOtpVerifyRequest")
            .field("challenge_id", &"[REDACTED]")
            .field("purpose", &self.purpose)
            .field("code", &"[REDACTED]")
            .finish()
    }
}

/// Answer to a right code. `recovery_token` comes only with `account_recovery`, and the three fields
/// before it only with `address_validation`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct EmailOtpVerifyResponse {
    pub verified: bool,
    pub purpose: EmailOtpPurpose,
    /// Always `false`: a code by email is no second factor.
    pub satisfies_mfa: bool,
    /// The contact of the signed-in person that is proved now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub contact_id: Option<Uuid>,
    /// For the server of the project: it creates one new person with this address. Works once and
    /// for ten minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub address_proof: Option<String>,
    /// The address already belongs to somebody, so its owner signs in instead of signing up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub existing_account: Option<bool>,
    /// For `POST /v1/auth/recovery/password`. Works once and for ten minutes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub recovery_token: Option<String>,
    /// Entrances and second factors added recently (after the recovery contact and within 7 days)
    /// that can be removed when setting a new password with `remove_recent: true`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<RecentAddition>>", optional)]
    pub recent_additions: Vec<RecentAddition>,
    /// An unproved record from an older system waits under this address. Offer either signing in
    /// with the older password or creating a new account with `address_proof`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub older_account: bool,
}

impl fmt::Debug for EmailOtpVerifyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailOtpVerifyResponse")
            .field("purpose", &self.purpose)
            .field("contact_id", &self.contact_id)
            .field("existing_account", &self.existing_account)
            .field("older_account", &self.older_account)
            .finish_non_exhaustive()
    }
}
