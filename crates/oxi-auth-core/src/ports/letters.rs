//! Port for letters that warn a person about their account.

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::clock::Clock;
use crate::error::AuthResult;
use crate::letters::{Occasion, SecurityEvent, SecurityLetter};
use crate::mail::DynMailSender;

/// Ports and clock needed to run the background courier of security letters.
#[derive(Clone)]
pub struct LetterDelivery {
    pub store: Arc<DynLetterStore<'static>>,
    pub sender: Option<Arc<DynMailSender<'static>>>,
    pub clock: Arc<dyn Clock>,
}

impl fmt::Debug for LetterDelivery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LetterDelivery")
            .field("has_sender", &self.sender.is_some())
            .finish_non_exhaustive()
    }
}

/// Rust 2024 RPITIT port for the queue of security letters.
///
/// Operations that change something write their letters themselves, in the same transaction. Several
/// copies of the server take letters at once and do not get the same one.
#[dynosaur::dynosaur(pub DynLetterStore = dyn(box) LetterStore)]
pub trait LetterStore: Send + Sync {
    /// Warn a person about something that is no change of a row, such as too many failures.
    fn warn_person(
        &self,
        person_id: Uuid,
        event: SecurityEvent,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Forget letters older than [`LETTER_LIFETIME`](crate::letters::LETTER_LIFETIME) and tell how
    /// many there were.
    fn drop_old_letters(&self, now: DateTime<Utc>) -> impl Future<Output = AuthResult<u64>> + Send;

    /// Letters that are due, taken for [`LETTER_LEASE`](crate::letters::LETTER_LEASE). One that is
    /// neither finished nor put off by then is due again: its server has stopped in the middle.
    fn take_letters(
        &self,
        now: DateTime<Utc>,
        limit: u16,
    ) -> impl Future<Output = AuthResult<Vec<SecurityLetter>>> + Send;

    /// The letter is sent, or never will be. Either way the store forgets it.
    fn finish_letter(&self, id: Uuid) -> impl Future<Output = AuthResult<()>> + Send;

    /// Sending has failed, and the letter waits for the next attempt.
    fn put_off_letter(
        &self,
        id: Uuid,
        next_try_at: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Complete scheduled contact removals and external account unlinks whose `leaves_at <= now`.
    /// Returns how many entrances were finalized.
    fn finish_leaving_entrances(
        &self,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<u64>> + Send;
}
