//! DTOs for services, keys, and tokens of services.

use std::collections::BTreeSet;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

/// A token for a service, asked for with its key in `Authorization`.
#[derive(Debug, Clone, Default, Deserialize, ToSchema, TS)]
#[serde(deny_unknown_fields)]
pub struct ServiceTokenRequest {
    /// The API the service goes to. Without one it is the module itself.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub audience: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct ServiceTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in_secs: u64,
}

impl fmt::Debug for ServiceTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceTokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
#[serde(deny_unknown_fields)]
pub struct AddServiceRequest {
    /// The name in tokens. It is chosen once.
    pub client_id: String,
    pub name: String,
    #[serde(default)]
    #[ts(as = "Option<BTreeSet<String>>", optional)]
    pub audiences: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema, TS)]
pub struct ServiceView {
    pub id: Uuid,
    pub client_id: String,
    pub name: String,
    pub active: bool,
    pub audiences: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, Deserialize, ToSchema, TS)]
#[serde(deny_unknown_fields)]
pub struct IssueKeyRequest {
    /// The first moment the key no longer works. Without one it has no end.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
#[serde(deny_unknown_fields)]
pub struct ReplaceKeyRequest {
    #[serde(default)]
    #[ts(optional = nullable)]
    pub expires_at: Option<DateTime<Utc>>,
    /// How long the old key still works, up to 30 days. 0 revokes it at once, as after a leak.
    #[serde(default = "a_day")]
    #[ts(as = "Option<u32>", optional)]
    pub overlap_secs: u32,
}

const fn a_day() -> u32 {
    86_400
}

/// A key in a list: enough to find it, nothing to sign in with.
#[derive(Debug, Clone, Serialize, ToSchema, TS)]
pub struct KeyView {
    pub id: Uuid,
    /// The beginning of the key.
    pub begins_with: String,
    /// `live`, `expired`, or `revoked`.
    pub state: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// Exact to a minute.
    pub last_used_at: Option<DateTime<Utc>>,
}

/// The only answer that ever has the whole key.
#[derive(Clone, Serialize, ToSchema, TS)]
pub struct IssuedKeyResponse {
    pub key: String,
    #[serde(flatten)]
    pub view: KeyView,
}

impl fmt::Debug for IssuedKeyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedKeyResponse")
            .field("key", &"[REDACTED]")
            .field("view", &self.view)
            .finish()
    }
}
