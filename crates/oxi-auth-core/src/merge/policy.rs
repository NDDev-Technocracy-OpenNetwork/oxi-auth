//! The port for the rule of a project: may these two records be merged at all.

use std::future::Future;

use chrono::{DateTime, Utc};
use thiserror::Error;
use uuid::Uuid;

use super::change::MergedBy;
use super::fingerprint::Fingerprint;
use super::record::Strength;
use crate::rights::PersonStatus;

/// One of the two records, as the rule of the project sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeSide {
    pub record: Uuid,
    pub status: PersonStatus,
    pub created_at: DateTime<Utc>,
    pub sign_in: Strength,
    /// Verified addresses and external accounts, former ones not counted.
    pub entrances: usize,
    pub memberships: usize,
}

/// What the rule judges. The module has already allowed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeCase {
    pub kept: MergeSide,
    pub gone: MergeSide,
    pub by: MergedBy,
}

/// Whose confirmation is needed. The module sends it to an entrance of that record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmFrom {
    Kept,
    Gone,
    Both,
}

/// The rule only narrows what the module allows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeRuling {
    Allowed,
    NeedsConfirmation(ConfirmFrom),
    Refused { rule: String, reason: String },
}

/// The rule could not answer. It counts as a refusal. The text goes to the journal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("the merge rule failed: {0}")]
pub struct MergePolicyError(pub String);

/// The rule of the project about a merge. It is not asked when Operator merges.
#[dynosaur::dynosaur(pub DynMergePolicy = dyn(box) MergePolicy)]
pub trait MergePolicy: Send + Sync {
    fn judge(
        &self,
        case: &MergeCase,
    ) -> impl Future<Output = Result<MergeRuling, MergePolicyError>> + Send;
}

/// The rule of a project that has none: whatever the module allows is allowed.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowMerges;

impl MergePolicy for AllowMerges {
    async fn judge(&self, _: &MergeCase) -> Result<MergeRuling, MergePolicyError> {
        Ok(MergeRuling::Allowed)
    }
}

/// The holder of a record agreed to the merge, for example by a code from the mail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consent {
    pub record: Uuid,
    /// The plan they agreed to. A consent to another plan is not a consent.
    pub plan: Fingerprint,
}
