//! Erasing a person step by step: the decision without the storage.
//!
//! No storage, no network, no clock: rows and the moment come as arguments. The project brings the
//! journal ([`ErasureJournal`]) and its steps ([`ErasureStep`]).
//!
//! # The way of a request
//!
//! | stage | what it means | way back |
//! |---|---|---|
//! | [`Stage::Waiting`] | the sign-in is closed, nothing is erased, the journal knows nothing | yes |
//! | [`Stage::Sending`] | the line is fixed and goes to the journal | no: it may be there already |
//! | [`Stage::Erasing`] | the journal has the line, steps run | no |
//! | [`Stage::Erased`] | every step has answered `Done` | no |
//!
//! The point of no return is the transaction with [`Erasure::seal`], not a moment on the clock.
//! Before the journal answers, no step can get an order: [`StepOrder`] is made only from
//! [`Acknowledged`], and that only from a receipt for this very line.
//!
//! Signing in while the request waits brings nobody back by itself: an old phone would do it for
//! the person. They choose between coming back and [`Erasure::erase_now`].
//!
//! # Steps
//!
//! | answer | the erasure | steps of the module | a restored service |
//! |---|---|---|---|
//! | done | goes on | go on | may open |
//! | waits for an external system | not finished | go on | may open |
//! | held by the law | not finished | go on | may open |
//! | failed | not finished, an alarm after three | wait | stays closed |
//!
//! A failed step of the project keeps the module, because the data of the module may be the last
//! way to find those of the project.
//!
//! # After a restore
//!
//! A copy of the database has forgotten what came later. So:
//!
//! 1. All sessions and access keys are closed, signing keys are replaced: later revocations are
//!    lost.
//! 2. The whole journal is replayed. It is right whatever the copy says. Merges of the copy that
//!    contradict a line are undone first, see [`Replay::undo_first`].
//! 3. Every request the journal does not have gets its whole time again, and the person gets a
//!    letter. They may have come back after the copy.
//! 4. No request passes the point of no return until the operator has confirmed the holds. One
//!    placed after the copy is lost.
//! 5. Every step of every line runs again. Marks of the copy are not trusted.
//!
//! The service opens when all of it is done, see [`readiness`].
//!
//! # Why a number stays forever
//!
//! The row of the person stays with nothing but its number, and so does the erasure. The number was
//! made at random and leads to nobody once everything around it is gone. Records of
//! organizations point to it, a replay needs it, and a person with this number must never be
//! made again: an import or an old message of another system would bring the erased one back.
//!
//! # What the caller must do
//!
//! 1. Lock the person, read the rows, decide, and write everything with the effects in one
//!    transaction. Save the stage [`Stage::Sending`] before [`Eraser::send`], and the row of a step
//!    before [`Eraser::run`].
//! 2. Check that whoever asks may do it. An administrator manages the person in every organization
//!    the person belongs to.
//! 3. Neither merge nor separate somebody who is leaving. Their status is [`LEAVING_STATUS`].
//! 4. Write the steps of this version to the database before serving, and never take one out
//!    without marking it retired.
//! 5. Refuse to create a person with a number from any [`StepBook::people`].
//! 6. Stop every old server before a restore: one that lives on would send lines and answers of
//!    the abandoned database. Start a [`Recovery`] by a command, and keep a mark by which a restored database is noticed.
//! 7. In a replay, undo [`Replay::undo_first`] whatever their term is, before the steps of that
//!    line and before the next line.
//! 8. Remove a line of the journal only when [`keep_line`] says so.
//! 9. Tell somebody when a request stays in [`Stage::Sending`]: the journal is silent, and
//!    [`JournalLine::sealed_at`] says since when.
//! 10. Prove with [`check_coverage`] that every table with data of people has its step.

mod coverage;
mod eraser;
mod event;
mod journal;
mod recovery;
mod request;
mod steps;
mod view;

pub use crate::code::{Code, NotACode};
pub use coverage::{CoverageGap, TableTreatment, Treatment, check_coverage};
pub use eraser::{Eraser, EraserError, SendError, UNKNOWN_STEP};
pub use event::{Closing, Effect, ErasureEvent, LEAVING_STATUS, Reach};
pub use journal::{
    Acknowledged, DynErasureJournal, ErasureJournal, ForeignLine, JOURNAL_LINE_FORMAT,
    JournalEntry, JournalError, JournalLine, JournalPage, KeepLine, LineDigest, LineError,
    MODULE_ORIGIN, ProjectNumbers, Receipt, ReceiptError, keep_line,
};
pub use recovery::{
    BaseMark, JournalCheck, NotReady, Readiness, Recovery, RecoveryTask, Replay, ReplayStop,
    WaitingAfterRestore, readiness, replay,
};
pub use request::{
    Ask, By, Erasure, Grace, Hold, ImportedWaiting, NotFinished, NotYet, RequestRefusal, Restart,
    SealWith, Stage, StageError,
};
pub use steps::{
    ALARM_AFTER_FAILURES, DynErasureStep, ErasureStep, FINAL_MODULE_STEP, KnownStep, OrderError,
    PendingStep, StepAnswer, StepBook, StepFailure, StepOrder, StepOwner, StepRow, StepState,
};
pub use view::{OrganizationSees, PersonSees};
