//! Port for moving people here from an older system.

use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::AuthResult;
use crate::import::{
    ImportAnswer, ImportKey, ImportedPerson, Rehearsal, RollbackOptions, RollbackReport,
};

/// What is left after the end of a move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FinishedImport {
    /// People about whom the storage forgot what the import wrote.
    pub forgotten: u64,
    /// People who have not signed in yet and still have a hash of the older system.
    pub imported_passwords: u64,
}

/// Rust 2024 RPITIT port for imports. The answers stand in the order of the records.
#[dynosaur::dynosaur(pub DynImportStore = dyn(box) ImportStore)]
pub trait ImportStore: Send + Sync {
    /// Write one portion under an automatically generated batch identifier. A record the database
    /// refuses does not take the others with it.
    fn import_people(
        &self,
        key: &ImportKey,
        records: &[ImportedPerson],
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Vec<ImportAnswer>>> + Send;

    /// Write one portion belonging to an explicit import batch (`batch_id`). All portions of one
    /// run share `batch_id` so the batch can be audited or rolled back cleanly.
    fn import_people_batch(
        &self,
        batch_id: Uuid,
        key: &ImportKey,
        records: &[ImportedPerson],
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Vec<ImportAnswer>>> + Send;

    /// Say what [`Self::import_people`] would answer, and write nothing. Keep the rehearsal from
    /// portion to portion: two people with one address may stand far apart.
    fn rehearse_import(
        &self,
        key: &ImportKey,
        records: &[ImportedPerson],
        rehearsal: &mut Rehearsal,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Vec<ImportAnswer>>> + Send;

    /// Fail-closed rollback of one previously imported batch (`batch_id`).
    ///
    /// Eligible people (never signed in, no sessions, merges, erasures, factors, or post-import
    /// changes, and not the last permanent owner of an organization) are removed cleanly in a
    /// transaction. Any active or modified person is left untouched and reported in
    /// [`RollbackReport::skipped_active`].
    fn rollback_import_batch(
        &self,
        batch_id: Uuid,
        key: &ImportKey,
        options: RollbackOptions,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<RollbackReport>> + Send;

    /// The move is over: forget what the imports wrote. A later import refuses all these people.
    fn finish_import(&self) -> impl Future<Output = AuthResult<FinishedImport>> + Send;
}
