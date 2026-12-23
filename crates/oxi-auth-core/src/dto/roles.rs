//! DTOs for checking rights (`POST /v1/auth/can`, `GET /v1/auth/rights`) and managing roles.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::rights::PersonalEffect;

/// Maximum number of permission questions accepted in a single `POST /v1/auth/can` call.
pub const MAX_CAN_QUESTIONS: usize = 50;

/// One permission question at a specific place.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct CanQuestion {
    pub permission: String,
    pub place_id: Uuid,
}

/// Request body for `POST /v1/auth/can`.
///
/// A service passes the caller's `subject_token` (requiring `auth.rights.ask`). An interactive
/// user omits `subject_token` to ask about themselves.
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct CanRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_token: Option<String>,
    pub questions: Vec<CanQuestion>,
}

impl fmt::Debug for CanRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanRequest")
            .field(
                "subject_token",
                &self.subject_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("question_count", &self.questions.len())
            .finish()
    }
}

/// Answer to one question of `POST /v1/auth/can`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct CanAnswer {
    pub allowed: bool,
    /// Stable refusal code from `docs/refusals.md` when `allowed` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response body for `POST /v1/auth/can`.
///
/// An inactive, revoked, locked, foreign-organization, or malformed `subject_token` returns
/// `active: false` with no answers and no identifying details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct CanResponse {
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership_id: Option<Uuid>,
    #[serde(default)]
    pub answers: Vec<CanAnswer>,
}

/// Caller's effective permissions at a single place (`GET /v1/auth/rights`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct RightsResponse {
    pub place_id: Uuid,
    pub is_owner: bool,
    pub place_closed: bool,
    pub permissions: Vec<String>,
}

/// One active role of an organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct RoleItem {
    pub id: Uuid,
    pub name: String,
    pub is_owner: bool,
    pub permissions: Vec<String>,
}

/// Response body for `GET /v1/auth/roles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct RolesListResponse {
    pub roles: Vec<RoleItem>,
}

/// Request body for `POST /v1/auth/roles/create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct CreateRoleRequest {
    pub name: String,
    #[serde(default)]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub permissions: Vec<String>,
}

/// Response body returning the UUID of a newly created role, assignment, or personal permission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct CreatedIdResponse {
    pub id: Uuid,
}

/// Request body for `PATCH /v1/auth/roles/{role_id}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct EditRoleRequest {
    #[serde(default)]
    #[ts(optional = nullable)]
    pub name: Option<String>,
    #[serde(default)]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub add: Vec<String>,
    #[serde(default)]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub remove: Vec<String>,
}

/// Request body for `POST /v1/auth/roles/assignments`.
///
/// Exactly one of `membership_id` or `service_client_id` must be provided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct AssignRoleRequest {
    #[serde(default)]
    #[ts(optional = nullable)]
    pub membership_id: Option<Uuid>,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub service_client_id: Option<String>,
    pub role_id: Uuid,
    pub place_id: Uuid,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Effect of a personal permission row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum PersonalEffectDto {
    Add,
    Deny,
}

impl From<PersonalEffectDto> for PersonalEffect {
    fn from(value: PersonalEffectDto) -> Self {
        match value {
            PersonalEffectDto::Add => Self::Add,
            PersonalEffectDto::Deny => Self::Deny,
        }
    }
}

/// Request body for `POST /v1/auth/roles/personal`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct SetPersonalPermissionRequest {
    pub membership_id: Uuid,
    pub permission: String,
    pub effect: PersonalEffectDto,
    pub place_id: Uuid,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub expires_at: Option<DateTime<Utc>>,
    /// Free-text note for role managers at the place. Never copied to the audit log.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub reason: Option<String>,
}

impl fmt::Debug for SetPersonalPermissionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SetPersonalPermissionRequest")
            .field("membership_id", &self.membership_id)
            .field("permission", &self.permission)
            .field("effect", &self.effect)
            .field("place_id", &self.place_id)
            .field("expires_at", &self.expires_at)
            .field("reason", &self.reason.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}
