//! DTOs for OAuth and Telegram sign-in.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use super::sign_in::LoginResponse;
use crate::client::ClientKind;
use crate::oauth::SuggestedName;

/// OAuth 2.1 authorization start request DTO (exact pre-registered redirect_uri + allowlisted scopes).
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct OAuthStartRequest {
    pub tenant_id: Uuid,
    pub provider_id: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub link_current_user: bool,
    /// Optional invitation token authorizing new external-identity enrollment.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub invite_token: Option<String>,
    /// "I am a new person": offer it only after the answer `existing_account`, to somebody whose
    /// address used to belong to another person. They get an account of their own.
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub new_person: bool,
    /// Where the refresh token goes. Named here once, the last step does not name it again.
    #[serde(default)]
    #[ts(as = "Option<ClientKind>", optional)]
    pub client: ClientKind,
}

impl fmt::Debug for OAuthStartRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthStartRequest")
            .field("tenant_id", &self.tenant_id)
            .field("provider_id", &self.provider_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("link_current_user", &self.link_current_user)
            .field(
                "invite_token",
                &self.invite_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// OAuth 2.1 authorization start response DTO.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct OAuthStartResponse {
    pub authorization_url: String,
    pub state: String,
}

impl fmt::Debug for OAuthStartResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthStartResponse")
            .field("authorization_url", &"[REDACTED]")
            .field("state", &"[REDACTED]")
            .finish()
    }
}

/// OAuth 2.1 account-link completion response DTO (`OAuthFlowIntent::LinkAccount`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct OAuthLinkResponse {
    pub linked: bool,
    pub issuer: String,
    pub subject: String,
    pub person_id: Uuid,
}

impl fmt::Debug for OAuthLinkResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthLinkResponse")
            .field("linked", &self.linked)
            .field("issuer", &self.issuer)
            .field("subject", &"[REDACTED]")
            .field("person_id", &self.person_id)
            .finish()
    }
}

/// OAuth 2.1 callback completion request DTO.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct OAuthCallbackRequest {
    pub state: String,
    pub code: String,
    pub redirect_uri: String,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub invite_token: Option<String>,
}

impl fmt::Debug for OAuthCallbackRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthCallbackRequest")
            .field("state", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field(
                "invite_token",
                &self.invite_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Session issued by the OAuth 2.1 callback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct OAuthLoginResponse {
    #[serde(flatten)]
    pub session: LoginResponse,
    /// Only when this sign-in created the account and the provider reported a name. This is the
    /// single chance to keep it: Apple does not send it again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_name: Option<SuggestedName>,
}

/// `200 OK` response returned by `POST /v1/auth/oauth/callback` for either sign-in or account
/// linking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(untagged)]
pub enum OAuthCallbackResponse {
    Login(OAuthLoginResponse),
    Link(OAuthLinkResponse),
}

/// Fields of the form a provider posts from its own site (`response_mode=form_post`).
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct OAuthFormPostRequest {
    pub state: String,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub code: Option<String>,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub error: Option<String>,
    /// Unsigned JSON with the person's name, sent by Apple on the first sign-in only.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub user: Option<String>,
}

impl fmt::Debug for OAuthFormPostRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OAuthFormPostRequest([REDACTED])")
    }
}

/// Sign-in from a Telegram Mini App with its launch data. On a website Telegram is an ordinary
/// provider of `/v1/auth/oauth/start`.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct TelegramAuthRequest {
    pub tenant_id: Uuid,
    pub bot_id: String,
    pub mini_app_init_data: String,
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub use_ed25519_third_party: bool,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub invite_token: Option<String>,
}

impl fmt::Debug for TelegramAuthRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TelegramAuthRequest")
            .field("tenant_id", &self.tenant_id)
            .field("bot_id", &self.bot_id)
            .field("use_ed25519_third_party", &self.use_ed25519_third_party)
            .field(
                "invite_token",
                &self.invite_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}
