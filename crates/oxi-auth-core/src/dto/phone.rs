//! DTOs for one-time phone codes (voice call with fallback SMS).

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::client::ClientKind;
use crate::dto::LoginResponse;
use crate::factors::EmailOtpPurpose;
use crate::mail::Language;
use crate::recovery::RecentAddition;

fn default_phone_purpose() -> EmailOtpPurpose {
    EmailOtpPurpose::SignIn
}

/// Request to send a one-time code to a phone number (strictly non-MFA / non-step-up).
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct PhoneCodeStartRequest {
    pub tenant_id: Uuid,
    /// Phone number in international or default-country format.
    #[serde(default)]
    #[ts(optional)]
    pub phone: Option<String>,
    /// Instead of `phone`: a phone contact the signed-in person wants to prove. Only with the
    /// purpose `address_validation`.
    #[serde(default)]
    #[ts(optional)]
    pub contact_id: Option<Uuid>,
    /// Defaults to `sign_in` when omitted.
    #[serde(default = "default_phone_purpose")]
    #[ts(as = "Option<EmailOtpPurpose>", optional)]
    pub purpose: EmailOtpPurpose,
    /// Language of the voice prompt or SMS, for example `kk` or `ru-KZ`.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    #[ts(type = "string", optional)]
    pub language: Option<Language>,
}

impl fmt::Debug for PhoneCodeStartRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhoneCodeStartRequest")
            .field("tenant_id", &self.tenant_id)
            .field("phone", &"[REDACTED]")
            .field("contact_id", &self.contact_id)
            .field("purpose", &self.purpose)
            .field("language", &self.language)
            .finish()
    }
}

/// Answer after requesting a one-time phone code.
///
/// Identical for known and unknown phone numbers when unknown-address disclosure is disabled.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct PhoneCodeStartResponse {
    pub challenge_id: String,
    /// Always `false`: a phone code is never a second factor.
    pub mfa_credit: bool,
    pub expires_in_secs: i64,
}

impl fmt::Debug for PhoneCodeStartResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhoneCodeStartResponse")
            .field("challenge_id", &"[REDACTED]")
            .field("mfa_credit", &self.mfa_credit)
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// Request to verify a one-time phone code.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct PhoneCodeVerifyRequest {
    pub challenge_id: String,
    /// What the caller is about to do. A code asked for anything else is refused.
    #[serde(default = "default_phone_purpose")]
    #[ts(as = "Option<EmailOtpPurpose>", optional)]
    pub purpose: EmailOtpPurpose,
    pub code: String,
    /// Used when `purpose` is `sign_in`.
    #[serde(default)]
    #[ts(optional)]
    pub client_id: Option<String>,
    /// An application gets the refresh token in the answer. A browser gets a cookie.
    #[serde(default)]
    #[ts(as = "Option<ClientKind>", optional)]
    pub client: ClientKind,
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub issue_id_token: bool,
    #[serde(default)]
    #[ts(optional)]
    pub nonce: Option<String>,
}

impl fmt::Debug for PhoneCodeVerifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhoneCodeVerifyRequest")
            .field("challenge_id", &"[REDACTED]")
            .field("purpose", &self.purpose)
            .field("code", &"[REDACTED]")
            .field("client", &self.client)
            .field("issue_id_token", &self.issue_id_token)
            .finish()
    }
}

/// Answer to a verified non-login phone code (address validation, device confirmation, recovery).
///
/// When `purpose` is `sign_in`, the endpoint completes sign-in and returns a
/// [`LoginResponse`](crate::dto::LoginResponse) or an MFA follow-up response instead.
#[derive(Clone, Serialize, ToSchema, TS)]
pub struct PhoneCodeVerifyResponse {
    pub verified: bool,
    pub purpose: EmailOtpPurpose,
    /// Always `false`: a phone code is never a second factor.
    pub satisfies_mfa: bool,
    /// The phone contact of the signed-in person that is proved now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub contact_id: Option<Uuid>,
    /// For the server of the project: it creates one new person with this phone number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub address_proof: Option<String>,
    /// The phone number already belongs to somebody, so its owner signs in instead of signing up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub existing_account: Option<bool>,
    /// For setting a new password after verifying a recovery code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub recovery_token: Option<String>,
    /// Entrances and second factors added recently (after the recovery contact and within 7 days)
    /// that can be removed when setting a new password with `remove_recent: true`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<RecentAddition>>", optional)]
    pub recent_additions: Vec<RecentAddition>,
}

impl fmt::Debug for PhoneCodeVerifyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PhoneCodeVerifyResponse")
            .field("purpose", &self.purpose)
            .field("contact_id", &self.contact_id)
            .field("existing_account", &self.existing_account)
            .finish_non_exhaustive()
    }
}

/// `200 OK` response returned by `POST /v1/auth/phone-code/verify`: [`LoginResponse`] when
/// `purpose` is `sign_in`, or [`PhoneCodeVerifyResponse`] for all other purposes.
#[derive(Debug, Clone, Serialize, ToSchema, TS)]
#[serde(untagged)]
pub enum PhoneCodeVerifySuccess {
    Login(LoginResponse),
    Verified(PhoneCodeVerifyResponse),
}
