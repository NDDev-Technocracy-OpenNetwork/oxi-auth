//! Whether somebody who has proved something may come in, or has to do one more step.
//!
//! No I/O: every way to sign in asks [`decide`] after its own check has passed, and every important
//! action asks [`confirm`]. What a project may choose is in [`SignInRules`].
//!
//! # Two steps
//!
//! A second step is needed when the membership requires one or the person has turned on codes from
//! an application. A passkey counts for both steps by itself. Otherwise two different things have
//! to be proved, in any order:
//!
//! | Has a passkey or codes from an application | What completes the sign-in |
//! |---|---|
//! | yes | the passkey, or a code from the application (or a recovery code) after any first step |
//! | no | a password together with something else, or an email code after a first step it is independent of |
//!
//! Weaker ways do not count for somebody who has a stronger one: they would be a way around it. An
//! email code after an external account does not count unless the project says so: the mailbox often
//! belongs to the same account.
//!
//! A name of the project, such as the number of a member card, is no proof: it is printed on the
//! card. A sign-in that has it is decided as if it had not.
//!
//! A way the project has turned off counts for nothing, whoever has it and wherever it comes from.
//!
//! # What the caller has to keep
//!
//! - Ask [`SignInRules::is_open`] or [`SignInRules::starts_with`] before checking anything, and
//!   [`SignInRules::admits_address`] before looking for the owner of an address. The answer to a
//!   way that is turned off says nothing about the person.
//! - Call [`decide`] only with what has been checked just now, and tell its answer only to whoever
//!   has proved a first step. It says a lot about the person.
//! - Give no session, and nothing that works like one, before [`Decision::Enter`].
//! - Remember a device only after [`SecondStep::Proved`], and bind the memory to the security epoch
//!   of the person: a new password and "sign out everywhere" have to end it.
//! - [`SetUp::Password`] is offered only to somebody who has none. Look again under the lock of the
//!   person before writing it: otherwise the owner of a stolen mailbox would replace a password here
//!   and pass by the recovery.

mod decide;
mod place;
mod proof;
mod rules;

pub use decide::{
    Confirmation, Confirmed, Decision, ImportantAction, Remembered, SecondStep, SetUp,
    SignInAttempt, Ways, confirm, decide,
};
pub use place::{
    MAX_TRUSTED_COMPUTER_IDLE_DAYS, Network, PlaceError, TrustedComputerRecord,
    TrustedNetworkRecord, TrustedPlaceRule, TrustedPlaces, Whereabouts,
    generate_trusted_computer_token, hash_trusted_computer_token, trusted_computer_idle_duration,
};
pub use proof::{Proof, Proofs};
pub use rules::{ConfirmingStep, DEFAULT_REMEMBER_DAYS, FirstStep, SignInRules};
