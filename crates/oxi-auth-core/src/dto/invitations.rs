//! DTOs for invitations and server-side unfinished registration.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use super::LoginResponse;
use crate::client::ClientKind;
use crate::mail::Language;

/// Create an invitation to a place of the caller's organization: `POST /v1/auth/invitations`.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct CreateInvitationRequest {
    pub place_id: Uuid,
    pub email: String,
    /// Role given at `place_id` when accepted. Never the owner role.
    pub role_id: Uuid,
    /// Optional language tag of the letter and initial account locale (e.g. `kk`, `ru`).
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    #[ts(type = "string", optional)]
    pub locale: Option<Language>,
    /// Optional pre-filled name for the unfinished registration state on the server.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub display_name: Option<String>,
    /// Whether the invited member must enroll a second factor upon joining.
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub requires_second_factor: bool,
    /// How long the invitation stays open, in seconds (60 seconds to 90 days; default 7 days).
    #[serde(default)]
    #[ts(optional = nullable)]
    pub expires_in_secs: Option<u64>,
    /// Explicit expiration timestamp (mutually exclusive with `expires_in_secs`).
    #[serde(default)]
    #[ts(optional = nullable)]
    pub expires_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for CreateInvitationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateInvitationRequest")
            .field("place_id", &self.place_id)
            .field("role_id", &self.role_id)
            .field("locale", &self.locale)
            .field("requires_second_factor", &self.requires_second_factor)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Renew an open invitation with a new token and deadline:
/// `POST /v1/auth/invitations/{invitation_id}/renew`.
#[derive(Debug, Clone, Default, Deserialize, ToSchema, TS)]
pub struct RenewInvitationRequest {
    /// New lifetime in seconds from now (60 seconds to 90 days; default 7 days).
    #[serde(default)]
    #[ts(optional = nullable)]
    pub expires_in_secs: Option<u64>,
    /// Explicit new expiration timestamp (mutually exclusive with `expires_in_secs`).
    #[serde(default)]
    #[ts(optional = nullable)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// One open invitation or counter onboarding draft returned to authorized staff. Never exposes the
/// secret token or its hash.
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct InvitationResponse {
    pub id: Uuid,
    pub place_id: Uuid,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub locale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub role_id: Option<Uuid>,
    pub invited_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for InvitationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvitationResponse")
            .field("id", &self.id)
            .field("place_id", &self.place_id)
            .field("role_id", &self.role_id)
            .field("invited_by", &self.invited_by)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// List of open invitations of the organization: `GET /v1/auth/invitations`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct InvitationListResponse {
    pub invitations: Vec<InvitationResponse>,
}

/// Inspect an open invitation and any saved server-side registration progress:
/// `POST /v1/auth/invitations/inspect`.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct InspectInvitationRequest {
    pub tenant_id: Uuid,
    pub token: String,
}

impl fmt::Debug for InspectInvitationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InspectInvitationRequest")
            .field("tenant_id", &self.tenant_id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

/// Save or update unfinished registration progress on the server:
/// `POST /v1/auth/invitations/registration`.
///
/// Never accepts or persists passwords.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct SaveRegistrationRequest {
    pub tenant_id: Uuid,
    pub token: String,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub display_name: Option<String>,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    #[ts(type = "string", optional)]
    pub locale: Option<Language>,
}

impl fmt::Debug for SaveRegistrationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveRegistrationRequest")
            .field("tenant_id", &self.tenant_id)
            .field("locale", &self.locale)
            .field("token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

/// Server-side state of an open invitation / unfinished registration returned to the holder of the
/// secret invitation token.
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct InvitationInspectResponse {
    pub place_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub role_id: Option<Uuid>,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub locale: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub display_name: Option<String>,
    pub requires_second_factor: bool,
    pub expires_at: DateTime<Utc>,
    /// `true` if a verified account already owns this email: the person should sign in with that
    /// account to accept the invitation without overwriting their address.
    pub existing_account: bool,
}

impl fmt::Debug for InvitationInspectResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvitationInspectResponse")
            .field("place_id", &self.place_id)
            .field("role_id", &self.role_id)
            .field("requires_second_factor", &self.requires_second_factor)
            .field("expires_at", &self.expires_at)
            .field("existing_account", &self.existing_account)
            .finish_non_exhaustive()
    }
}

/// Complete registration and accept an invitation: `POST /v1/auth/invitations/accept`.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct AcceptInvitationRequest {
    pub tenant_id: Uuid,
    pub token: String,
    /// Required for a new account; omitted when an already-signed-in existing account joins.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub password: Option<String>,
    /// Overrides any pre-filled or saved draft display name.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub display_name: Option<String>,
    /// Overrides any pre-filled or saved draft locale.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    #[ts(type = "string", optional)]
    pub locale: Option<Language>,
    /// Where the refresh token goes (`browser` cookie or `app` JSON body).
    #[serde(default)]
    #[ts(as = "Option<ClientKind>", optional)]
    pub client: ClientKind,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub client_id: Option<String>,
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub issue_id_token: bool,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub nonce: Option<String>,
}

impl fmt::Debug for AcceptInvitationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptInvitationRequest")
            .field("tenant_id", &self.tenant_id)
            .field("token", &"[REDACTED]")
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("locale", &self.locale)
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

/// Interactive session returned after accepting an invitation when no mandatory second-factor
/// enrollment step is pending.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct AcceptInvitationResponse {
    #[serde(flatten)]
    pub session: LoginResponse,
    /// `true` if the invitation's role was granted; `false` if there was no role or the author
    /// lost the right to grant it before acceptance.
    pub role_granted: bool,
}
