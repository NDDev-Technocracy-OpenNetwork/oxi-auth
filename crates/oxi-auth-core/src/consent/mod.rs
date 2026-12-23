//! Consents: the decision without the storage.
//!
//! No storage, no network, no clock: rows and the moment come as arguments, rows to write go out.
//! The module knows no law. Which documents there are, which of them are mandatory, how long a
//! consent lasts, and who decides for a child, the project says.
//!
//! # Why a consent holds no person
//!
//! An erasure leaves the row of a person with nothing but their number. A consent that held this
//! number, or a digest of it, would lead back to the person: whoever knows the number computes the
//! digest again. So the ledger holds a random [`DossierId`], and one row, the [`Link`], says whose
//! it is. The erasure deletes the link. What was accepted, in which language, when and how stays.
//!
//! # A new version
//!
//! | the project marks it | whoever accepted an earlier one |
//! |---|---|
//! | `accept_again` | is asked again from the day it comes into force |
//! | not | is not asked: a misprint was corrected |
//!
//! It may be accepted before that day. A translation that was finished later belongs to the same
//! version.
//!
//! # Taking back
//!
//! A withdrawal takes back every earlier acceptance of the document. Whether the consent was
//! mandatory is another variant of [`Withdrawal`], because the project then has to do something with
//! the account. A late retry of an old acceptance does not bring the consent back.
//!
//! # Before the account
//!
//! Acceptances wait under the digest of a random [`PendingSecret`] and are claimed once, by whoever
//! has it. They keep their time: one that is older than a withdrawal in the account stays taken
//! back.
//!
//! # Two records of one person
//!
//! Joining moves nothing. The dossiers are read together, and the later word counts, whichever
//! record it was said under. An undo reads them apart again. A withdrawal made in between is
//! written to both, so an undo is not a way around it; an acceptance stays with the record that is
//! kept, and the other one is asked again.
//!
//! # Tables
//!
//! Everything belongs to the identity mode. The tenant mode sees none of these tables: what is open
//! once can never be closed, and a table for organizations can be added at any time.
//!
//! | table | identity | |
//! |---|---|---|
//! | `consent_document` | read, add | [`DocumentKey`] |
//! | `consent_version` | read, add | [`Version`]; unique number and label in a document |
//! | `consent_text` | read, add | [`Text`]; one for a version and a language |
//! | `consent_dossier` | read, add, delete | [`Link`]; one for a person; the only personal one |
//! | `consent_entry` | read, add | [`Entry`]; no foreign key to the dossier, or it could not go; one to the text, so an accepted text is always a published one |
//! | `consent_pending` | read, add, delete | [`Pending`], deleted when claimed or expired |
//!
//! # What the caller must do
//!
//! 1. Lock the active (surviving) person, and the representative if there is one, in id order
//!    before reading. Consents are written only under the lock of the surviving record, so merged
//!    records do not need locks of their own; two answers at once would otherwise get the same
//!    number in the dossier.
//! 2. Read the clock and the rows after the lock, and write everything in the same transaction.
//! 3. Make the request key when the screen is shown, not when the button is pressed.
//! 4. Check that a representative may decide for this very person. Here only the end of it is
//!    checked.
//! 5. Never write a dossier number or a request key next to the number of a person: not to a log,
//!    not to the journal, not to an event. For the same reason the journal does not repeat consents: a row with
//!    the person and the same moment would lead to them.
//! 6. Delete the pending rows in the transaction that claims them, lock them first, and delete
//!    expired ones.
//! 7. On an erasure delete the links of the person and of everybody joined to them
//!    ([`links_to_delete`]). A project that keeps scans or its own copies erases them in its step.
//! 8. Show the text by its digest: check what the storage of the project gives with [`TextDigest`].

mod decide;
mod document;
mod dossier;
mod pending;
mod proof;
mod refusal;
mod words;

pub use crate::code::{Code, NotACode};
pub use decide::{
    Acceptance, Ask, Consents, Demand, Due, NotPublished, Rows, Weight, WhoseWord, Why, Withdrawal,
    WithdrawalRequest, WithdrawalRule,
};
pub use document::{Document, DocumentKey, NewVersion, PublishError, Published, Text, Version};
pub use dossier::{
    BrokenDossier, Dossier, DossierId, Entry, Link, Speaker, Statement, links_to_delete,
};
pub use pending::{
    MAX_PENDING_DAYS, MAX_PENDING_ENTRIES, Pending, PendingAcceptance, PendingEntry, PendingKey,
    PendingSecret,
};
pub use proof::{Proof, ProofError};
pub use refusal::Refusal;
pub use words::{Language, TextDigest, TextLink, VersionLabel, WordError};
