//! DTOs for the sign-in methods screen (`GET /v1/auth/sign-in-methods`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::oauth::OAuthProviderKind;

/// External accounts, passkeys, and authenticator-app TOTP currently attached to the signed-in
/// person, each with when it was added. Never includes secrets, hashes, or provider subjects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct AccountSignInMethodsResponse {
    pub external_accounts: Vec<ExternalAccountMethod>,
    pub passkeys: Vec<PasskeyMethod>,
    pub totp: Option<TotpMethod>,
}

/// One linked external account that can sign the person in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ExternalAccountMethod {
    pub id: Uuid,
    pub provider: OAuthProviderKind,
    pub issuer: String,
    pub linked_at: DateTime<Utc>,
    /// When this external account will be unlinked automatically, if waiting out the 7-day grace
    /// period.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub leaves_at: Option<DateTime<Utc>>,
}

/// One active passkey of the person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct PasskeyMethod {
    pub id: Uuid,
    pub label: String,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last_used_at: Option<DateTime<Utc>>,
}

/// Active authenticator-app second factor (TOTP) of the person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct TotpMethod {
    pub activated_at: DateTime<Utc>,
    pub recovery_codes_remaining: usize,
}
