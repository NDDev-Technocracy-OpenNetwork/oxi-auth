//! DTOs for organization members, counter onboarding, and employee-assisted recovery.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use super::ContactResponse;
use crate::mail::Language;
use crate::rights::{MembershipStatus, PersonStatus};

/// One live role assignment shown on a member's card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MemberRoleResponse {
    pub assignment_id: Uuid,
    pub role_id: Uuid,
    pub role_name: String,
    pub is_owner: bool,
    pub place_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Summary or card of a member of an organization.
#[derive(Clone, Serialize, ToSchema, TS)]
pub struct MemberCardResponse {
    pub membership_id: Uuid,
    pub person_id: Uuid,
    pub tenant_id: Uuid,
    #[schema(value_type = String)]
    #[ts(type = "\"absent\" | \"active\" | \"suspended\" | \"ended\" | \"unrecognized\"")]
    pub status: MembershipStatus,
    #[schema(value_type = String)]
    #[ts(
        type = "\"active\" | \"blocked\" | \"leaving\" | \"merged\" | \"erased\" | \"unrecognized\""
    )]
    pub person_status: PersonStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub locale: Option<String>,
    pub requires_second_factor: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub recovery_pending_since: Option<DateTime<Utc>>,
    pub assignments: Vec<MemberRoleResponse>,
    /// Present on the member card (`GET /v1/auth/members/{membership_id}`) for active or suspended
    /// members; omitted on ended memberships and list views.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub contacts: Option<Vec<ContactResponse>>,
}

impl fmt::Debug for MemberCardResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemberCardResponse")
            .field("membership_id", &self.membership_id)
            .field("person_id", &self.person_id)
            .field("tenant_id", &self.tenant_id)
            .field("status", &self.status)
            .field("person_status", &self.person_status)
            .field("assignments", &self.assignments.len())
            .finish_non_exhaustive()
    }
}

/// Page of members of an organization: `GET /v1/auth/members`.
#[derive(Debug, Clone, Serialize, ToSchema, TS)]
pub struct MemberListResponse {
    pub members: Vec<MemberCardResponse>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub next_after: Option<Uuid>,
}

/// Start onboarding a person at the counter: `POST /v1/auth/members/onboard`.
///
/// Creates a server-side unfinished registration (with an invitation when `role_id` is set) and
/// sends the confirmation/invitation link to `email`. Never overwrites an existing account or
/// verified contact and never grants rights above the employee's own.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct OnboardMemberRequest {
    pub place_id: Uuid,
    pub email: String,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub display_name: Option<String>,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    #[ts(type = "string", optional)]
    pub locale: Option<Language>,
    /// Optional starting role at `place_id`. Never the owner role.
    #[serde(default)]
    #[ts(optional = nullable)]
    pub role_id: Option<Uuid>,
    #[serde(default)]
    #[ts(as = "Option<bool>", optional)]
    pub requires_second_factor: bool,
    /// Link lifetime in seconds (60 seconds to 90 days; default 7 days).
    #[serde(default)]
    #[ts(optional = nullable)]
    pub expires_in_secs: Option<u64>,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub expires_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for OnboardMemberRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnboardMemberRequest")
            .field("place_id", &self.place_id)
            .field("role_id", &self.role_id)
            .field("locale", &self.locale)
            .field("requires_second_factor", &self.requires_second_factor)
            .finish_non_exhaustive()
    }
}

/// Result of starting counter onboarding: `POST /v1/auth/members/onboard`. Never exposes the secret
/// link token.
#[derive(Clone, Serialize, Deserialize, ToSchema, TS)]
pub struct OnboardMemberResponse {
    pub invitation_id: Uuid,
    pub place_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub role_id: Option<Uuid>,
    pub email: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub locale: Option<String>,
    pub requires_second_factor: bool,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for OnboardMemberResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OnboardMemberResponse")
            .field("invitation_id", &self.invitation_id)
            .field("place_id", &self.place_id)
            .field("role_id", &self.role_id)
            .field("requires_second_factor", &self.requires_second_factor)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Start replacing a lost email address for a member who takes part only in this organization:
/// `POST /v1/auth/members/{membership_id}/recover-contact`.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct RecoverMemberContactRequest {
    pub lost_contact_id: Uuid,
    pub new_email: String,
}

impl fmt::Debug for RecoverMemberContactRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoverMemberContactRequest")
            .field("lost_contact_id", &self.lost_contact_id)
            .field("new_email", &"[REDACTED]")
            .finish()
    }
}

/// Challenge returned when an employee starts replacing a member's lost email.
///
/// The employee never sees the verification code: the member receives it at `new_email` and
/// completes verification via `POST /v1/auth/email-otp/verify` with purpose `account_recovery`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct RecoverMemberContactResponse {
    pub challenge_id: String,
    pub expires_in_secs: i64,
}

impl fmt::Debug for RecoverMemberContactResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoverMemberContactResponse")
            .field("challenge_id", &"[REDACTED]")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}
