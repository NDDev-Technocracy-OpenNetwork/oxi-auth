//! Ports for step-by-step personal data erasure and post-restore replay.

use std::future::Future;

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

use crate::code::Code;
use crate::erasure::{
    Acknowledged, By, Erasure, Grace, Hold, JournalLine, KnownStep, Recovery, ReplayStop, SealWith,
    StepAnswer, StepBook, StepFailure, StepOrder,
};
use crate::error::AuthResult;

/// Maximum number of historical waiting requests imported in a single transaction.
pub const MAX_WAITING_IMPORT_BATCH: usize = 500;

/// Request to start erasing a person, with who asks and how long they may come back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureAsk {
    /// Random id of the erasure (never derived from `person`).
    pub id: Uuid,
    pub person: Uuid,
    pub by: By,
    pub grace: Grace,
    pub due_by: Option<DateTime<Utc>>,
}

/// Historical waiting request imported from an older system with explicit `asked_at` and `until`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportWaitingErasure {
    /// Random id of the erasure (never derived from `person`).
    pub id: Uuid,
    pub person: Uuid,
    pub asked_at: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub due_by: Option<DateTime<Utc>>,
}

/// One erasure together with its current step book (once acknowledged by the journal) and the
/// installation's known steps.
#[derive(Debug, Clone, PartialEq)]
pub struct ErasureSnapshot {
    pub erasure: Erasure,
    pub book: Option<StepBook>,
    pub known_steps: Vec<KnownStep>,
}

/// Erasure readiness state read from the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErasureReadinessState {
    /// The mark stored in this database, compared against the expected mark to notice a restore.
    pub base_mark: Uuid,
    /// The latest recovery record, if one was started.
    pub recovery: Option<Recovery>,
    /// Why the latest recovery stopped, if it hit an unreadable, missing, or conflicting line.
    pub stop: Option<ReplayStop>,
}

/// Pure-Rust RPITIT hexagonal port for step-by-step erasure, step books, tombstones, and recovery.
///
/// Operates exclusively in the identity mode: erasure tables are never exposed to the tenant role.
#[dynosaur::dynosaur(pub DynErasureStore = dyn(box) ErasureStore)]
pub trait ErasureStore: Send + Sync {
    /// Register the steps this version has code for before serving.
    fn register_steps(
        &self,
        steps: Vec<KnownStep>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Permanently mark a step retired so no erasure waits for it any more.
    fn retire_step(
        &self,
        step: Code,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// All steps registered in the database across current and neighbouring releases.
    fn known_steps(&self) -> impl Future<Output = AuthResult<Vec<KnownStep>>> + Send;

    /// Open a waiting erasure request: marks the person `leaving`, bumps `security_epoch`, closes
    /// sessions, revokes one-time state, ends agent delegations, and emits `ErasureEvent::Requested`.
    fn request_erasure(
        &self,
        ask: ErasureAsk,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Erasure>> + Send;

    /// Batch-import historical waiting requests with explicit `asked_at` and `until` (as Operator).
    fn import_waiting_erasures(
        &self,
        items: Vec<ImportWaitingErasure>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Vec<Erasure>>> + Send;

    /// Read an erasure request together with its step book and known steps.
    fn find_erasure(
        &self,
        erasure_id: Uuid,
    ) -> impl Future<Output = AuthResult<Option<ErasureSnapshot>>> + Send;

    /// Find the open (`waiting` or `sending`) erasure of a person, if any.
    fn find_open_erasure_of(
        &self,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Option<ErasureSnapshot>>> + Send;

    /// Bring a leaving person back before the point of no return.
    fn give_back(
        &self,
        erasure_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Erasure>> + Send;

    /// Drop the remaining wait period; holds still apply.
    fn erase_now(
        &self,
        erasure_id: Uuid,
        by: By,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Erasure>> + Send;

    fn place_hold(
        &self,
        erasure_id: Uuid,
        hold: Hold,
        by: By,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Erasure>> + Send;

    fn lift_hold(
        &self,
        erasure_id: Uuid,
        hold_id: Uuid,
        by: By,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Erasure>> + Send;

    fn confirm_holds(
        &self,
        erasure_id: Uuid,
        recovery_id: Uuid,
        by: By,
    ) -> impl Future<Output = AuthResult<Erasure>> + Send;

    fn bring_forward(
        &self,
        erasure_id: Uuid,
        date: DateTime<Utc>,
        by: By,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Erasure>> + Send;

    /// Point of no return: persist `Stage::Sending(line)` before calling `Eraser::send`.
    fn seal_erasure(
        &self,
        erasure_id: Uuid,
        with: SealWith,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<JournalLine>> + Send;

    /// Persist `Stage::Erasing`, create the first-round `StepBook`, and record permanent tombstones.
    fn acknowledge_erasure(
        &self,
        erasure_id: Uuid,
        line: Acknowledged,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<StepBook>> + Send;

    /// Claim the next ready step this server has code for and persist `StepState::Running` before
    /// calling `Eraser::run`.
    fn claim_ready_step(
        &self,
        erasure_id: Uuid,
        mine: Vec<Code>,
        lease: Duration,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<StepOrder>>> + Send;

    /// Record the result of `Eraser::run`, emit failure alarms if needed, and finish the erasure
    /// once all steps are done.
    fn record_step(
        &self,
        erasure_id: Uuid,
        order: StepOrder,
        answer: Result<StepAnswer, StepFailure>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<ErasureSnapshot>> + Send;

    /// List erasures that are still `waiting`, `sending`, or `erasing`.
    fn list_active_erasures(&self) -> impl Future<Output = AuthResult<Vec<Erasure>>> + Send;

    /// Whether `person_id` is permanently recorded as erased and must never be re-created.
    fn is_erased_person(&self, person_id: Uuid) -> impl Future<Output = AuthResult<bool>> + Send;

    /// Read the database mark and latest recovery state for [`crate::erasure::readiness`].
    fn readiness_state(&self) -> impl Future<Output = AuthResult<ErasureReadinessState>> + Send;

    /// Return whichever `(erasure_id, line_digest_hex)` entries from the external journal are not
    /// known here in `sending`, `erasing`, or `erased` with a matching line digest.
    fn unknown_journal_lines(
        &self,
        lines: Vec<(Uuid, String)>,
    ) -> impl Future<Output = AuthResult<Vec<Uuid>>> + Send;

    /// Start a post-restore recovery. Keeps readiness closed until [`Self::finish_recovery`].
    fn begin_recovery(
        &self,
        recovery_id: Uuid,
        copy_made_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Recovery>> + Send;

    /// Close all sessions, one-time tokens/codes, and service credentials from the restored copy.
    fn close_all_access_for_recovery(
        &self,
        recovery_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Recovery>> + Send;

    /// Revoke all signing keys from the restored copy so pre-restore revocations cannot be undone.
    fn replace_signing_keys_for_recovery(
        &self,
        recovery_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Recovery>> + Send;

    /// Restart the return grace period of every waiting/sending request not in the journal.
    fn restart_waiting_for_recovery(
        &self,
        recovery_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Recovery>> + Send;

    /// Finish recovery if every replayed erasure is clean inside, optionally updating the base mark.
    fn finish_recovery(
        &self,
        recovery_id: Uuid,
        new_base_mark: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<bool>> + Send;
}
