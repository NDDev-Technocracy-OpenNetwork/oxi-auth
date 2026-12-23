//! DTOs for refresh, logout and the caller profile.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::principal::PrincipalKind;

/// Refresh request DTO. Mixed cookie + body credentials are strictly rejected.
#[derive(Clone, Default, Deserialize, ToSchema, TS)]
pub struct RefreshRequest {
    #[serde(default)]
    #[ts(optional = nullable)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub issue_id_token: bool,
}

impl fmt::Debug for RefreshRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshRequest")
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("issue_id_token", &self.issue_id_token)
            .finish()
    }
}

/// Refresh rotation response DTO.
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct RefreshResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_jwt: Option<String>,
    /// Returned ONLY for native/non-cookie transport; browser sessions receive `__Host-` `Set-Cookie`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    pub session_id: Uuid,
}

impl fmt::Debug for RefreshResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("session_id", &self.session_id)
            .finish()
    }
}

/// The screen is locked: a refresh together with the PIN.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct UnlockRequest {
    pub pin: String,
    /// As in [`RefreshRequest`]: a page sends the cookie instead.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub issue_id_token: bool,
}

impl fmt::Debug for UnlockRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnlockRequest")
            .field("pin", &"[REDACTED]")
            .field("issue_id_token", &self.issue_id_token)
            .finish_non_exhaustive()
    }
}

/// Own sessions of the caller at every organization, the last used first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct SessionsResponse {
    pub sessions: Vec<SessionLine>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct SessionLine {
    pub session_id: Uuid,
    /// The one this request came with.
    pub is_current: bool,
    pub tenant_id: Uuid,
    pub place_id: Uuid,
    pub place_name: String,
    /// Address of the site it was opened on.
    pub site: String,
    /// `browser` or `app`.
    pub client: String,
    /// `Chrome, Windows`, or what an application calls itself. A hint, not a proof.
    pub device_name: Option<String>,
    pub signed_in_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub is_locked: bool,
}

/// Logout request DTO.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, TS)]
pub struct LogoutRequest {
    #[serde(default)]
    #[ts(optional = nullable)]
    pub session_id: Option<Uuid>,
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub revoke_all_sessions: bool,
}

/// Logout response DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct LogoutResponse {
    pub revoked: bool,
    pub revoked_sessions: u64,
}

/// Authenticated caller profile DTO for `GET /v1/auth/me`. What the caller may do depends on the place
/// and is asked separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MeResponse {
    pub principal_kind: PrincipalKind,
    pub subject: String,
    pub tenant_id: Uuid,
    pub scopes: Vec<String>,
    pub amr: Vec<String>,
    pub session_id: Option<String>,
    pub auth_method: String,
    /// Absent for a service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<MePerson>,
}

/// Who the caller is here, and where they signed in.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MePerson {
    pub person_id: Uuid,
    pub membership_id: Uuid,
    pub place_id: Uuid,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    /// Everything but this answer and signing out is closed until the screen is unlocked.
    pub screen_locked: bool,
}

impl fmt::Debug for MePerson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MePerson")
            .field("person_id", &self.person_id)
            .field("membership_id", &self.membership_id)
            .field("place_id", &self.place_id)
            .field(
                "display_name",
                &self.display_name.as_ref().map(|_| "[REDACTED]"),
            )
            .field("locale", &self.locale)
            .field("screen_locked", &self.screen_locked)
            .finish()
    }
}
