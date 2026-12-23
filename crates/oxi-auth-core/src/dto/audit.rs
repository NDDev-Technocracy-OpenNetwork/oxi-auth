//! DTOs for reading and exporting the tenant audit log.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::audit::AuditRecord;

/// Filters and cursor for reading one page of the audit log (`GET /v1/auth/audit`).
///
/// At most one of `(subject_kind, subject_id)`, `actor_id`, `on_behalf_of`, or `target_id` may be
/// set at a time.
#[derive(Debug, Clone, Default, Deserialize, IntoParams, ToSchema, TS)]
#[into_params(parameter_in = Query)]
#[ts(optional_fields)]
pub struct AuditListQuery {
    /// Narrow to one place where the caller holds `auth.journal.view`. When omitted, every place
    /// visible to the caller is included (plus placeless entries if the caller holds the right at
    /// the root).
    pub place_id: Option<Uuid>,
    /// Subject kind, must come together with `subject_id`.
    pub subject_kind: Option<String>,
    /// Subject identifier, must come together with `subject_kind`.
    pub subject_id: Option<String>,
    /// Entries performed by this person, service, or agent.
    pub actor_id: Option<Uuid>,
    /// Entries performed by an agent on behalf of this person.
    pub on_behalf_of: Option<Uuid>,
    /// Entries targeting this person.
    pub target_id: Option<Uuid>,
    /// Exact action code such as `auth.login_failed` or `cases.opened`.
    pub action: Option<String>,
    /// Inclusive lower bound on `at` (RFC 3339).
    pub since: Option<DateTime<Utc>>,
    /// Inclusive upper bound on `at` (RFC 3339).
    pub until: Option<DateTime<Utc>>,
    /// Opaque cursor returned by a previous page or entry; yields strictly older entries.
    pub cursor: Option<String>,
    /// Page size from 1 to 500, usually 100.
    pub limit: Option<u16>,
}

/// Filters and optional resume cursor for streaming NDJSON export (`GET /v1/auth/audit/export`).
///
/// At most one of `(subject_kind, subject_id)`, `actor_id`, `on_behalf_of`, or `target_id` may be
/// set at a time.
#[derive(Debug, Clone, Default, Deserialize, IntoParams, ToSchema, TS)]
#[into_params(parameter_in = Query)]
#[ts(optional_fields)]
pub struct AuditExportQuery {
    pub place_id: Option<Uuid>,
    pub subject_kind: Option<String>,
    pub subject_id: Option<String>,
    pub actor_id: Option<Uuid>,
    pub on_behalf_of: Option<Uuid>,
    pub target_id: Option<Uuid>,
    pub action: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    /// Resume an interrupted export strictly before this entry cursor.
    pub cursor: Option<String>,
    /// Optional total cap on exported entries (must be at least 1 when set). When omitted, all
    /// matching entries are streamed in cursor-paginated chunks.
    pub limit: Option<u32>,
}

/// One entry of the organization's audit log.
///
/// Codes remain strings so entries written by another release stay readable.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema, TS)]
pub struct AuditEntryView {
    pub id: Uuid,
    pub at: DateTime<Utc>,
    /// Opaque cursor of this entry; pass as `cursor` to continue with older entries.
    pub cursor: String,
    pub action: String,
    pub result: String,
    pub actor_kind: String,
    pub actor_id: Option<Uuid>,
    /// For an agent, the person it acted for and the delegation.
    pub on_behalf_of: Option<Uuid>,
    pub delegation_id: Option<Uuid>,
    pub session_id: Option<Uuid>,
    pub permission: Option<String>,
    pub basis: Option<String>,
    pub basis_id: Option<Uuid>,
    pub reason: Option<String>,
    pub place_id: Option<Uuid>,
    pub subject_kind: Option<String>,
    pub subject_id: Option<String>,
    pub target_id: Option<Uuid>,
    pub details: serde_json::Value,
}

impl From<AuditRecord> for AuditEntryView {
    fn from(record: AuditRecord) -> Self {
        let cursor = record.cursor().encode();
        Self {
            id: record.id,
            at: record.at,
            cursor,
            action: record.action,
            result: record.result,
            actor_kind: record.actor_kind,
            actor_id: record.actor_id,
            on_behalf_of: record.on_behalf_of,
            delegation_id: record.delegation_id,
            session_id: record.session_id,
            permission: record.permission,
            basis: record.basis,
            basis_id: record.basis_id,
            reason: record.reason,
            place_id: record.place_id,
            subject_kind: record.subject_kind,
            subject_id: record.subject_id,
            target_id: record.target_id,
            details: record.details,
        }
    }
}

/// One page of the audit log, newest entries first.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema, TS)]
pub struct AuditPageResponse {
    pub entries: Vec<AuditEntryView>,
    /// Pass as `cursor` to read the next older page. Absent when no further entries follow.
    pub next_cursor: Option<String>,
}
