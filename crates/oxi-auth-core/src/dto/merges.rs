//! DTOs for joining two records of one person and undoing a merge.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::mail::Language;
use crate::merge::{ConfirmFrom, Fingerprint};
use crate::secret::SecretString;

/// Preview what joining two records of one person would do.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct PlanMergeRequest {
    /// The record that stays.
    pub kept: Uuid,
    /// The record that is joined into `kept`.
    pub gone: Uuid,
    /// Fresh access token of the second record when the caller is merging two of their own records.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    #[ts(as = "Option<String>", optional = nullable)]
    pub second_access_token: Option<SecretString>,
}

impl fmt::Debug for PlanMergeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlanMergeRequest")
            .field("kept", &self.kept)
            .field("gone", &self.gone)
            .field("second_access_token", &"[REDACTED]")
            .finish()
    }
}

/// Whose confirmation code the project rule requires before carrying out the merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(rename_all = "snake_case")]
pub enum MergeConfirmFrom {
    Kept,
    Gone,
    Both,
}

impl From<ConfirmFrom> for MergeConfirmFrom {
    fn from(from: ConfirmFrom) -> Self {
        match from {
            ConfirmFrom::Kept => Self::Kept,
            ConfirmFrom::Gone => Self::Gone,
            ConfirmFrom::Both => Self::Both,
        }
    }
}

/// Permissions one record had at a place that the joined record will lose due to a deny.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MergeNarrowedEntry {
    pub record: Uuid,
    pub organization: Uuid,
    pub place: Uuid,
    pub permissions: Vec<String>,
}

/// What joining `kept` and `gone` would do.
///
/// For an administrator, organization-scoped lists contain only the caller's own organization;
/// any additional organizations are reported solely as `other_organizations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MergePlanResponse {
    pub kept: Uuid,
    pub gone: Uuid,
    pub status: String,
    #[schema(value_type = String)]
    #[ts(type = "string")]
    pub fingerprint: Fingerprint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub confirmation_needed: Option<MergeConfirmFrom>,
    pub entrances_moved: usize,
    pub left_behind: Vec<Uuid>,
    pub organizations: Vec<Uuid>,
    pub other_organizations: usize,
    pub narrowed: Vec<MergeNarrowedEntry>,
}

/// Ask the server to email a confirmation code bound to the shown plan fingerprint.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct MergeConfirmationRequest {
    pub kept: Uuid,
    pub gone: Uuid,
    /// Which of the two records (`kept` or `gone`) receives the confirmation code.
    pub record: Uuid,
    #[schema(value_type = String)]
    #[ts(type = "string")]
    pub fingerprint: Fingerprint,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    #[ts(as = "Option<String>", optional = nullable)]
    pub second_access_token: Option<SecretString>,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    #[ts(as = "Option<String>", optional = nullable)]
    pub language: Option<Language>,
}

impl fmt::Debug for MergeConfirmationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MergeConfirmationRequest")
            .field("kept", &self.kept)
            .field("gone", &self.gone)
            .field("record", &self.record)
            .field("second_access_token", &"[REDACTED]")
            .field("language", &self.language)
            .finish_non_exhaustive()
    }
}

/// Confirmation challenge issued for one record of a merge plan.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MergeConfirmationResponse {
    pub challenge_id: String,
    pub expires_in_secs: i64,
}

impl fmt::Debug for MergeConfirmationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MergeConfirmationResponse")
            .field("challenge_id", &"[REDACTED]")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish()
    }
}

/// One confirmation code received by email for a merge plan.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct MergeConfirmationCode {
    pub challenge_id: String,
    pub code: String,
}

impl fmt::Debug for MergeConfirmationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MergeConfirmationCode")
            .field("challenge_id", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .finish()
    }
}

/// Carry out a previously shown merge plan.
#[derive(Clone, Deserialize, ToSchema, TS)]
pub struct ExecuteMergeRequest {
    pub kept: Uuid,
    pub gone: Uuid,
    #[schema(value_type = String)]
    #[ts(type = "string")]
    pub fingerprint: Fingerprint,
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    #[ts(as = "Option<String>", optional = nullable)]
    pub second_access_token: Option<SecretString>,
    #[serde(default)]
    #[ts(as = "Option<Vec<MergeConfirmationCode>>", optional)]
    pub confirmations: Vec<MergeConfirmationCode>,
}

impl fmt::Debug for ExecuteMergeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecuteMergeRequest")
            .field("kept", &self.kept)
            .field("gone", &self.gone)
            .field("second_access_token", &"[REDACTED]")
            .field("confirmations_count", &self.confirmations.len())
            .finish_non_exhaustive()
    }
}

/// Result of a completed merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MergeResponse {
    pub id: Uuid,
    pub number: u64,
    pub kept: Uuid,
    pub gone: Uuid,
    pub merged_at: DateTime<Utc>,
    pub undo_until: DateTime<Utc>,
    pub organizations: Vec<Uuid>,
    pub other_organizations: usize,
}

/// One merge in a person's history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MergeHistoryEntry {
    pub id: Uuid,
    pub number: u64,
    pub kept: Uuid,
    pub gone: Uuid,
    pub merged_at: DateTime<Utc>,
    pub undo_until: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub undone_at: Option<DateTime<Utc>>,
}

/// List of merges visible to the caller, newest first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MergeHistoryResponse {
    pub merges: Vec<MergeHistoryEntry>,
}

/// A row that stays where it is when a merge is undone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct MergeStayedEntry {
    pub row: String,
    pub id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub organization: Option<Uuid>,
    pub reason: String,
}

/// Preview of undoing a merge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct SeparationPlanResponse {
    pub merge_id: Uuid,
    #[schema(value_type = String)]
    #[ts(type = "string")]
    pub fingerprint: Fingerprint,
    pub gone_cannot_sign_in: bool,
    pub organizations: Vec<Uuid>,
    pub other_organizations: usize,
    pub stayed: Vec<MergeStayedEntry>,
    pub denies_copied: usize,
    pub rows_revoked: usize,
}

/// Carry out a previously shown separation plan.
#[derive(Debug, Clone, Deserialize, ToSchema, TS)]
pub struct ExecuteSeparationRequest {
    #[schema(value_type = String)]
    #[ts(type = "string")]
    pub fingerprint: Fingerprint,
}

/// Result of a completed separation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
pub struct SeparationResponse {
    pub merge_id: Uuid,
    pub kept: Uuid,
    pub gone: Uuid,
    pub separated_at: DateTime<Utc>,
    pub organizations: Vec<Uuid>,
    pub other_organizations: usize,
}
