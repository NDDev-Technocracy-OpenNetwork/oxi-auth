//! Handing work to an agent, and receipts for its results.
//!
//! No storage, no network, no clock: rows and the moment come as arguments, and every decision
//! returns the rows and the events to write.
//!
//! # A subject, its generations and its states
//!
//! The project chooses the subject: a trial of a case, for example. A subject has at most one
//! active delegation. Each new one gets the next generation and ends the one before it. An ended
//! delegation never works again, whatever comes back: the agent, the place or the membership.
//!
//! Independently of who works, the subject has a chain of accepted states. A result says where it
//! started and where it came. It is accepted only from the last state, whoever brings it: an
//! agent, a person or a service. So a late result has nowhere to go: its agent lost the
//! delegation, or its parent is no longer the last one. A state is named by its number and key
//! together, because a subject may return to an earlier state.
//!
//! The first result has no parent. Of two first results at once, one wins and the other learns
//! the state to start again from.
//!
//! # Repeats
//!
//! A repeat of an accepted command gets the same receipt, also after the delegation ended. It is
//! a repeat only when everything matches: the command, the parent, the result and who did it,
//! down to the delegation and the generation. The same command key with anything else is a
//! conflict. The same agent under a newer delegation has no need of a repeat: the
//! delegation itself names the last accepted state.
//!
//! # What the caller must do
//!
//! 1. Enters the shared queue of the organization (`rely_on_rights`), then creates the row of the
//!    subject if there is none without failing when somebody else has just done it, and locks it.
//!    Two first commands meet at this lock. The row is never deleted: its generation would start
//!    again.
//! 2. Reads the clock, the rights and the known delegation or receipt after the lock is
//!    taken. While waiting, a term may end and a right may go.
//! 3. Asks [`crate::rights`] about the very one who acts, at the place of the subject. For an
//!    agent the delegation comes from [`SubjectRow::rights_row`].
//! 4. Writes everything the decision returned, events included, in the same transaction.
//! 5. Whoever suspends a membership or place, blocks a person, or disables an agent takes the
//!    exclusive queue of the organization (`change_rights`) first, changes that row, and then ends
//!    active delegations under it. Because issuing runs under the shared lock of the same queue,
//!    no delegation issued at the same moment can survive a suspension or block.
//! 6. After a suspension, an end or a block passes every subject with an active delegation it may
//!    concern to [`SubjectRow::end_by`], in the same transaction, in one order for all.
//! 7. Keeps in the storage what a decision relies on: one row for a delegation id, for a command,
//!    a number and a generation of a subject.
//! 8. Sends a retry as it was, the term included: a request with another term is another request.
//! 9. Stores and checks the result before asking for the receipt, so that the state can be found
//!    by its key.
//! 10. Never makes a key from personal data. A digest of a phone is still a phone.
//! 11. Shows only [`Rejection::for_caller`]. [`Rejection::for_journal`] is for the journal.

mod actor;
mod event;
mod keys;
mod rejection;
mod request;
mod rows;
mod subject;

pub use actor::{Acting, Actor};
pub use event::{Event, EventKind};
pub(crate) use keys::check_subject_names;
pub use keys::{CommandKey, KeyError, StateKey, SubjectKey};
pub use rejection::{Rejection, RejectionAnswer, RejectionCause};
pub use request::{Answered, Asker, DelegationOrder, ReceiptPage, SubjectName};
pub use rows::{AcceptedState, AgentRow, AgentStatus, Delegation, EndReason, Ending, Receipt};
pub use subject::{
    Acceptance, AcceptedResult, Cause, DisabledAgent, Ended, Issue, IssueRequest, Issued,
    ResultCommand, Revocation, SubjectError, SubjectRow,
};
