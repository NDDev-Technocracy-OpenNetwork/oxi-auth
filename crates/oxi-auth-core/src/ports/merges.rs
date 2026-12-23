//! Port for joining two records of one person and undoing it.

use std::future::Future;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use super::Actor;
use crate::error::AuthResult;
use crate::merge::{
    Consent, DynMergePolicy, Fingerprint, FreshProof, Judged, Merge, Separation, Undo,
};

/// Who asks to join or to separate.
#[derive(Debug, Clone)]
pub enum MergeAsker {
    Themself {
        /// Sign-ins made right now, one for every record.
        proofs: Vec<FreshProof>,
        /// Entrances of the joined record that go on signing in. Empty for an undo.
        keep_entrances: Vec<Uuid>,
    },
    /// Must be able to manage people in every organization of both records.
    Administrator {
        actor: Actor,
        /// Whether the administrator's current session proved a second factor (`totp` or
        /// `passkey`). Required when any target organization demands a second step for this
        /// administrator's membership.
        second_factor: bool,
    },
    /// Operator, from inside the operator, with the number of its key.
    Operator { key: Uuid },
}

/// Two records of one person.
#[derive(Debug, Clone)]
pub struct MergeOrder {
    /// The record that stays.
    pub kept: Uuid,
    /// The record that is joined into it.
    pub gone: Uuid,
    pub by: MergeAsker,
}

/// What was agreed to after the plan had been shown.
#[derive(Debug, Clone)]
pub struct MergeAgreement {
    pub shown: Fingerprint,
    pub consents: Vec<Consent>,
    /// How long the merge can be undone.
    pub undo_for: Duration,
}

/// One merge in the history of a person, without its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredMerge {
    pub id: Uuid,
    /// Grows with every merge.
    pub number: u64,
    pub kept: Uuid,
    pub gone: Uuid,
    pub merged_at: DateTime<Utc>,
    pub undo_until: DateTime<Utc>,
    pub undone_at: Option<DateTime<Utc>>,
}

/// Rust 2024 RPITIT port for merges. Everything not joined or separated for a reason answers
/// [`NotMerged`](crate::AuthError::NotMerged), and nothing is written then.
#[dynosaur::dynosaur(pub DynMergeStore = dyn(box) MergeStore)]
pub trait MergeStore: Send + Sync {
    /// What the merge would do, for the screen. Nothing is locked and nothing is written.
    fn plan_merge(
        &self,
        order: MergeOrder,
        policy: &DynMergePolicy<'_>,
    ) -> impl Future<Output = AuthResult<Judged>> + Send;

    /// Join the records, if the plan is still the one that was shown.
    fn merge(
        &self,
        order: MergeOrder,
        agreement: MergeAgreement,
        policy: &DynMergePolicy<'_>,
    ) -> impl Future<Output = AuthResult<Merge>> + Send;

    /// What the undo would do, for the screen.
    fn plan_separation(
        &self,
        merge_id: Uuid,
        by: MergeAsker,
    ) -> impl Future<Output = AuthResult<Undo>> + Send;

    /// Undo the merge, if the plan is still the one that was shown.
    fn separate(
        &self,
        merge_id: Uuid,
        by: MergeAsker,
        shown: Fingerprint,
    ) -> impl Future<Output = AuthResult<Separation>> + Send;

    /// Every merge this record took part in, directly or through others, undone ones too, the last
    /// one first. Who is one person now, says [`joined_records`](crate::merge::joined_records).
    fn merges_of(
        &self,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Vec<StoredMerge>>> + Send;
}
