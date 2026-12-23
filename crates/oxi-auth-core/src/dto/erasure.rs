//! DTOs for personal data erasure, cancellation, and self-service data export.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use super::AcceptedText;
use crate::contact::ContactKind;
use crate::erasure::{Erasure, KnownStep, PersonSees, StepBook};
use crate::oauth::OAuthProviderKind;
use crate::privacy::ErasureJurisdiction;

/// Maximum number of items returned per collection in [`PersonalDataExportResponse`] and the
/// backing store queries (`list_active_sessions_of`, `list_external_identities`) to prevent
/// unbounded memory or response DoS.
pub const MAX_EXPORT_ITEMS: usize = 500;

/// Request to start erasing the authenticated person's data.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema, TS)]
pub struct RequestErasureRequest {
    /// Optional statutory jurisdiction used to compute `due_by` (shown to people/operators,
    /// never triggers erasure by itself).
    #[serde(default)]
    #[ts(optional = nullable)]
    pub jurisdiction: Option<ErasureJurisdiction>,
    /// Optional grace period in seconds during which the person can come back (`0` asks for
    /// immediate sealing, requiring fresh confirmation). Defaults to 24 hours (capped to
    /// `due_by - now` if a jurisdiction deadline is shorter).
    #[serde(default)]
    #[ts(optional = nullable)]
    pub grace_secs: Option<u64>,
}

/// Request to cancel a waiting erasure (`POST /v1/auth/privacy/erasure/{erasure_id}/cancel`).
///
/// Entering `leaving` revokes all active sessions, so a leaving person proves who they are with
/// fresh credentials (`tenant_id`, `identifier`, `password`, and `totp_code` or `recovery_code`
/// when TOTP is active). Active callers may alternatively send an empty JSON body `{}` with a
/// fresh `Authorization: Bearer` header; mixing both is rejected.
#[derive(Clone, Default, Deserialize, ToSchema, TS)]
pub struct CancelErasureRequest {
    #[serde(default)]
    #[ts(optional = nullable)]
    pub tenant_id: Option<Uuid>,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub identifier: Option<String>,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub password: Option<String>,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub totp_code: Option<String>,
    #[serde(default)]
    #[ts(optional = nullable)]
    pub recovery_code: Option<String>,
}

impl fmt::Debug for CancelErasureRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelErasureRequest")
            .field("tenant_id", &self.tenant_id)
            .field(
                "identifier",
                &self.identifier.as_ref().map(|_| "[REDACTED]"),
            )
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("totp_code", &self.totp_code.as_ref().map(|_| "[REDACTED]"))
            .field(
                "recovery_code",
                &self.recovery_code.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// What the person sees about their erasure request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ErasureStatusResponse {
    pub erasure_id: Uuid,
    /// `can_come_back`, `being_erased`, `erased`, or `came_back`.
    pub stage: String,
    pub asked_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub until: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub due_by: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<String>>", optional)]
    pub held: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub erased_at: Option<DateTime<Utc>>,
}

impl ErasureStatusResponse {
    /// Build the person-facing status response from an [`Erasure`] and its optional [`StepBook`].
    pub fn from_erasure(erasure: &Erasure, book: Option<&StepBook>, known: &[KnownStep]) -> Self {
        let (stage, until, held, erased_at) = match erasure.for_person(book, known) {
            PersonSees::CanComeBack { until, held } => (
                "can_come_back".to_owned(),
                Some(until),
                held.into_iter().map(String::from).collect(),
                None,
            ),
            PersonSees::BeingErased { held } => (
                "being_erased".to_owned(),
                None,
                held.into_iter().map(String::from).collect(),
                None,
            ),
            PersonSees::Erased { at } => ("erased".to_owned(), None, Vec::new(), Some(at)),
            PersonSees::CameBack => ("came_back".to_owned(), None, Vec::new(), None),
        };
        Self {
            erasure_id: erasure.id,
            stage,
            asked_at: erasure.asked_at,
            until,
            due_by: erasure.due_by,
            held,
            erased_at,
        }
    }
}

/// Exported personal profile (`GET /v1/auth/privacy/export`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ExportedProfile {
    pub person_id: Uuid,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub name_confirmed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub locale: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl fmt::Debug for ExportedProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportedProfile")
            .field("person_id", &self.person_id)
            .field("status", &self.status)
            .field(
                "display_name",
                &self.display_name.as_ref().map(|_| "[REDACTED]"),
            )
            .field("locale", &self.locale)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Exported contact address (email or phone) of the caller.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ExportedContact {
    pub id: Uuid,
    pub kind: ContactKind,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub verified_at: Option<DateTime<Utc>>,
    pub is_primary: bool,
    pub used_for: String,
}

impl fmt::Debug for ExportedContact {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportedContact")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("value", &"[REDACTED]")
            .field("is_primary", &self.is_primary)
            .field("used_for", &self.used_for)
            .finish()
    }
}

/// Exported organization membership of the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ExportedMembership {
    pub tenant_id: Uuid,
    pub membership_id: Uuid,
    pub status: String,
}

/// Exported consent record of the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ExportedConsent {
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub organization_id: Option<Uuid>,
    pub at: DateTime<Utc>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub basis: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub accepted: Option<AcceptedText>,
}

/// Exported active session metadata (strictly no tokens, salts, counters, or binding hashes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ExportedSession {
    pub session_id: Uuid,
    pub tenant_id: Uuid,
    pub place_id: Uuid,
    pub client_id: String,
    pub origin: String,
    pub platform: String,
    pub methods: Vec<String>,
    pub authenticated_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub idle_expires_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub locked_at: Option<DateTime<Utc>>,
}

/// Exported linked external provider account (strictly no OAuth tokens or secrets).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ExportedExternalIdentity {
    pub id: Uuid,
    pub provider_kind: OAuthProviderKind,
    pub issuer: String,
    pub subject: String,
    pub used_for: String,
    pub linked_at: DateTime<Utc>,
}

impl fmt::Debug for ExportedExternalIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportedExternalIdentity")
            .field("id", &self.id)
            .field("provider_kind", &self.provider_kind)
            .field("issuer", &self.issuer)
            .field("subject", &"[REDACTED]")
            .field("used_for", &self.used_for)
            .field("linked_at", &self.linked_at)
            .finish()
    }
}

/// Exported passkey metadata (strictly no raw public key JSON or credential blobs).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct ExportedPasskey {
    pub id: Uuid,
    pub rp_id: String,
    pub label: String,
    pub backup_eligible: bool,
    pub backup_state: bool,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub last_used_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for ExportedPasskey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportedPasskey")
            .field("id", &self.id)
            .field("rp_id", &self.rp_id)
            .field("label", &"[REDACTED]")
            .field("backup_eligible", &self.backup_eligible)
            .field("backup_state", &self.backup_state)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// Complete personal data export of the authenticated caller (`GET /v1/auth/privacy/export`).
///
/// Each list collection is bounded to [`MAX_EXPORT_ITEMS`] (500) entries in deterministic order
/// (active sessions newest first; contacts, memberships, consents, external identities, and
/// passkeys in stable store order) to prevent unbounded memory or response DoS.
///
/// Strictly excludes password hashes, TOTP seeds, recovery codes, tokens, one-time codes/values,
/// raw WebAuthn keys, and any data of other people or organizations where the caller does not
/// participate.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct PersonalDataExportResponse {
    pub exported_at: DateTime<Utc>,
    pub profile: ExportedProfile,
    pub contacts: Vec<ExportedContact>,
    pub memberships: Vec<ExportedMembership>,
    pub consents: Vec<ExportedConsent>,
    pub sessions: Vec<ExportedSession>,
    pub external_identities: Vec<ExportedExternalIdentity>,
    pub passkeys: Vec<ExportedPasskey>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub open_erasure: Option<ErasureStatusResponse>,
}

impl fmt::Debug for PersonalDataExportResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersonalDataExportResponse")
            .field("exported_at", &self.exported_at)
            .field("profile", &self.profile)
            .field("contacts_count", &self.contacts.len())
            .field("memberships_count", &self.memberships.len())
            .field("consents_count", &self.consents.len())
            .field("sessions_count", &self.sessions.len())
            .field("external_identities_count", &self.external_identities.len())
            .field("passkeys_count", &self.passkeys.len())
            .field("has_open_erasure", &self.open_erasure.is_some())
            .finish()
    }
}
