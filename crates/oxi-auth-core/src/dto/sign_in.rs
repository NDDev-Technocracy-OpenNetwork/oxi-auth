//! DTOs for password sign-in and its follow-up responses.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::client::ClientKind;
use crate::contact::ContactKind;
use crate::sign_in::FirstStep;

/// Password login request DTO (manual `Debug` redacts `password`).
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct LoginRequest {
    pub tenant_id: Uuid,
    pub identifier: String,
    pub password: String,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub client_id: Option<String>,
    /// An application gets the refresh token in the answer. A browser gets a cookie.
    #[serde(default)]
    #[ts(as = "Option<ClientKind>", optional)]
    pub client: ClientKind,
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub issue_id_token: bool,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub nonce: Option<String>,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("tenant_id", &self.tenant_id)
            .field("identifier", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("issue_id_token", &self.issue_id_token)
            .finish()
    }
}

/// Sign-in with a one-time code sent by email: `POST /v1/auth/login/code`
/// (manual `Debug` redacts `code`).
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct LoginCodeRequest {
    pub challenge_id: String,
    pub code: String,
    /// An application gets the refresh token in the answer. A browser gets a cookie.
    #[serde(default)]
    #[ts(as = "Option<ClientKind>", optional)]
    pub client: ClientKind,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub client_id: Option<String>,
}

impl fmt::Debug for LoginCodeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginCodeRequest")
            .field("challenge_id", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .field("client", &self.client)
            .finish()
    }
}

/// Login response DTO issuing a strict v1 `at+jwt` Ed25519 access token
/// (plus optional distinct `id_token_jwt`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct LoginResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_jwt: Option<String>,
    /// Only for a client that said it is an application.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub session_id: Uuid,
    pub tenant_id: Uuid,
    pub place_id: Uuid,
    pub membership_id: Uuid,
    pub person_id: Uuid,
    /// The password works, but it is time to choose another one because it has leaked. Present
    /// only in the answer to the password itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub password_change_advised: bool,
}

impl fmt::Debug for LoginResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("session_id", &self.session_id)
            .field("tenant_id", &self.tenant_id)
            .finish()
    }
}

/// Returned with `403 Forbidden` by `POST /v1/auth/login` when the password matches, but the
/// address came unproved from an older system (`awaits_proof`).
///
/// A one-time code has been sent to that address; once verified via
/// `POST /v1/auth/email-otp/verify` (`purpose: "address_validation"`), repeating the login opens
/// a session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct AddressProofRequiredResponse {
    pub error: String,
    pub message: String,
    pub challenge_id: String,
    pub expires_in_secs: u64,
}

impl fmt::Debug for AddressProofRequiredResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AddressProofRequiredResponse")
            .field("error", &self.error)
            .field("message", &self.message)
            .field("challenge_id", &"[REDACTED]")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// Server-side MFA challenge response returned by `POST /v1/auth/login` when TOTP 2FA is enabled.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MfaChallengeResponse {
    pub mfa_required: bool,
    pub mfa_challenge_id: String,
    pub methods: Vec<String>,
    pub expires_in_secs: u64,
    pub tenant_id: Uuid,
    pub person_id: Uuid,
    /// The password works, but it is time to choose another one because it has leaked. Present
    /// only in the answer to the password itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub password_change_advised: bool,
}

impl fmt::Debug for MfaChallengeResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaChallengeResponse")
            .field("mfa_required", &self.mfa_required)
            .field("mfa_challenge_id", &"[REDACTED]")
            .field("methods", &self.methods)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("tenant_id", &self.tenant_id)
            .field("password_change_advised", &self.password_change_advised)
            .finish()
    }
}

/// Tightly scoped mandatory MFA enrollment response returned when `mfa_enforced == true`
/// and the user has no MFA factor enrolled yet. Carries NO full access token or refresh cookie.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MfaEnrollmentRequiredResponse {
    pub mfa_enrollment_required: bool,
    pub enrollment_token: String,
    pub token_type: String,
    pub expires_in_secs: u64,
    pub allowed_methods: Vec<String>,
    pub session_id: String,
    pub tenant_id: Uuid,
    pub person_id: Uuid,
    /// The password works, but it is time to choose another one because it has leaked. Present
    /// only in the answer to the password itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub password_change_advised: bool,
}

impl fmt::Debug for MfaEnrollmentRequiredResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaEnrollmentRequiredResponse")
            .field("mfa_enrollment_required", &self.mfa_enrollment_required)
            .field("enrollment_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("allowed_methods", &self.allowed_methods)
            .field("tenant_id", &self.tenant_id)
            .finish()
    }
}

/// Public sign-in methods configured for this router: `GET /v1/auth/sign-in/methods`.
///
/// Says nothing about any person, even if an email or other query parameter is supplied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct SignInMethodsResponse {
    /// Allowed first steps in the order the screen shows them.
    pub ways: Vec<FirstStep>,
    /// Address kinds accepted for sign-in and recovery.
    pub addresses: Vec<ContactKind>,
    /// Days a device may skip the second step when the person asks for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub remember_days: Option<i64>,
    /// Whether "this is my own device" starts ticked.
    pub remember_by_default: bool,
    /// Configured OAuth provider IDs (empty when `FirstStep::External` is off).
    pub oauth_providers: Vec<String>,
    /// Configured Telegram bot IDs (empty when `FirstStep::External` is off).
    pub telegram_bots: Vec<String>,
}

/// `202 Accepted` response returned when primary sign-in requires completing or enrolling a second
/// factor before issuing a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(untagged)]
pub enum MfaRequiredResponse {
    Challenge(MfaChallengeResponse),
    Enrollment(MfaEnrollmentRequiredResponse),
}
