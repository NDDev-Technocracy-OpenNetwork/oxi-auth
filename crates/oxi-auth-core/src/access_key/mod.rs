//! Keys of agents, of services and of Operator.
//!
//! No storage, no network, no clock: rows and the moment come as arguments, and every change
//! returns the rows and the events to write.
//!
//! # A key is not a token
//!
//! Only the module checks a key, with the row in the database, on every call. So a revocation
//! works from the next call on. A service exchanges its key for a short access token when it goes
//! to somebody who has no database at hand. An agent and Operator get no tokens.
//!
//! | key | who comes in | what it opens |
//! |---|---|---|
//! | `oxi_agent_…` | an agent of one organization | nothing by itself: only work handed to it, see [`crate::delegation`] |
//! | `oxi_service_…` | a service of one organization | what its roles give, see [`crate::rights`] |
//! | `oxi_operator_…` | Operator, in the whole project | everything, but only at the local operator door |
//!
//! The text says what the key is for, and so do its digest and its row. A key put into the
//! wrong place is refused by each of the three.
//!
//! # The local operator door
//!
//! A key proves only that somebody has the key, and keys leak. What holds Operator inside the operator
//! is the way in: a door that cannot be reached from the network. At the ordinary address the key
//! of Operator is answered like any wrong key, and [`Alarm::OperatorKeyOutside`] tells us about the leak.
//! The door stays shut while no key of Operator works, see [`DoorState`].
//!
//! # What Operator may do
//!
//! Everything an owner of an organization may do and everything the server commands do. Rules of
//! [`crate::rights`] do not stop it: closed places, confirmations, the last owner. It is told
//! what it has done instead, see [`Warning`]. Only what the database holds for everybody holds for
//! Operator too: an erased person does not come back, the journal and receipts are not rewritten.
//!
//! # What the caller must do
//!
//! 1. Finds the row by [`PresentedKey::purpose`] and [`PresentedKey::code`], and passes `None` when
//!    there is none. Never answers from a cache: a revoked key would go on working.
//! 2. When the database does not answer, says so with 503. That is not a refusal, and there is no
//!    second key for such a day: with the database down Operator repairs the server over SSH.
//! 3. Shows [`KeyRefusal::for_caller`] only. [`KeyRefusal::for_journal`] and [`KeyRefusal::alarm`]
//!    are for us.
//! 4. Counts refusals by address like other failed sign-ins.
//! 5. Changes keys of one holder one by one, in the queue of the organization, or of the project
//!    for Operator, and reads the rows after it got its turn.
//! 6. Asks [`crate::rights::Rights::may_take_key_of`] before a person gets a key of a service: with
//!    the key they have all its rights.
//! 7. Never changes the row of a key but for its last use. An end is a row of its own, only added.
//!    [`KeyRow::ended`] puts them together. Tokens of a service got before its latest revocation
//!    are refused: this moment comes from the same rows, see [`ServiceRow::refuse_tokens_until`].
//! 8. Writes the rows and [`KeyEvent`] in one transaction. A change of a key of Operator goes to the
//!    journal of every organization, although other actions of Operator do not, see
//!    [`crate::audit::Authorship`].
//! 9. Shows the text of a new key once and never writes it anywhere.
//! 10. Lets only a server command change keys of Operator. No route does it, not even at the door.

mod check;
mod event;
mod holder;
mod operator;
mod service;
mod text;

pub use check::{Admitted, Alarm, Caller, Door, KeyAnswer, KeyRefusal, KeyRefusalCause, check_key};
pub use event::{KeyChange, KeyEvent};
pub use holder::{
    Holder, HolderKeys, HolderStatus, IssuedKey, KeyChangeError, KeyEnd, KeyEndReason, KeyRow,
    KeyState, MAX_LIVE_KEYS, MAX_OVERLAP_DAYS, ReplacedKey, RevokedKey, StoredKey,
};
pub use operator::{DoorState, LAST_KEY_WARNING_DAYS, Warning, warning_about_owners};
pub use service::{
    DEFAULT_SERVICE_TOKEN_SECS, MAX_SERVICE_TOKEN_SECS, ServiceRow, ServiceToken, ServiceTokenError,
};
pub use text::{KEY_PATTERN, KeyCode, KeyDigest, KeyTextError, NewKey, PresentedKey, Purpose};
