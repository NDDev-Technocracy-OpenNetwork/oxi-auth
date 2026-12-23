//! DTOs for WebAuthn passkey registration and authentication.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::client::ClientKind;

use super::LoginResponse;

/// Passkey registration start request DTO. Both names are what the device shows next to the key.
#[derive(Clone, Default, Serialize, Deserialize, ToSchema, TS)]
pub struct PasskeyRegisterStartRequest {
    /// Main contact of the person by default.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub username: Option<String>,
    /// Name of the person by default.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub display_name: Option<String>,
}

impl fmt::Debug for PasskeyRegisterStartRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyRegisterStartRequest")
            .field("username", &self.username.as_ref().map(|_| "[REDACTED]"))
            .field(
                "display_name",
                &self.display_name.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Passkey registration start response DTO carrying WebAuthn challenge JSON.
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct PasskeyRegisterStartResponse {
    pub challenge_id: String,
    #[schema(value_type = Object)]
    pub options: serde_json::Value,
}

impl fmt::Debug for PasskeyRegisterStartResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyRegisterStartResponse")
            .field("challenge_id", &"[REDACTED]")
            .field("options", &"[REDACTED]")
            .finish()
    }
}

/// Passkey registration finish request DTO.
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct PasskeyRegisterFinishRequest {
    pub challenge_id: String,
    pub label: String,
    #[schema(value_type = Object)]
    pub credential: serde_json::Value,
}

impl fmt::Debug for PasskeyRegisterFinishRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyRegisterFinishRequest")
            .field("challenge_id", &"[REDACTED]")
            .field("label", &"[REDACTED]")
            .field("credential", &"[REDACTED]")
            .finish()
    }
}

/// Passkey registration finish response DTO.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct PasskeyRegisterFinishResponse {
    pub registered: bool,
    pub credential_id: String,
    pub label: String,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: DateTime<Utc>,
    /// Present ONLY when registering a passkey completes a mandatory MFA enrollment session,
    /// atomically upgrading the caller to a full authenticated interactive session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<LoginResponse>,
}

impl fmt::Debug for PasskeyRegisterFinishResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyRegisterFinishResponse")
            .field("registered", &self.registered)
            .field("credential_id", &"[REDACTED]")
            .field("label", &"[REDACTED]")
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("created_at", &self.created_at)
            .field("session", &self.session)
            .finish()
    }
}

/// Passkey authentication start request DTO.
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct PasskeyAuthStartRequest {
    pub tenant_id: Uuid,
    pub identifier: String,
    /// Where the refresh token goes. Named here once, the last step does not name it again.
    #[serde(default)]
    #[ts(as = "Option<ClientKind>", optional)]
    pub client: ClientKind,
}

impl fmt::Debug for PasskeyAuthStartRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyAuthStartRequest")
            .field("tenant_id", &self.tenant_id)
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

/// Passkey authentication start response DTO.
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct PasskeyAuthStartResponse {
    pub challenge_id: String,
    #[schema(value_type = Object)]
    pub options: serde_json::Value,
}

impl fmt::Debug for PasskeyAuthStartResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyAuthStartResponse")
            .field("challenge_id", &"[REDACTED]")
            .field("options", &"[REDACTED]")
            .finish()
    }
}

/// Passkey authentication finish request DTO.
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct PasskeyAuthFinishRequest {
    pub challenge_id: String,
    #[schema(value_type = Object)]
    pub credential: serde_json::Value,
}

impl fmt::Debug for PasskeyAuthFinishRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyAuthFinishRequest")
            .field("challenge_id", &"[REDACTED]")
            .field("credential", &"[REDACTED]")
            .finish()
    }
}
