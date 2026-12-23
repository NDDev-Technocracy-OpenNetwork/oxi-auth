//! Port for emails and phone numbers of people.

use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::contact::Contact;
use crate::error::AuthResult;
use crate::letters::Occasion;
use crate::people::StoredContact;
use crate::recovery::{RemovalOutcome, RemovalProof};

/// Rust 2024 RPITIT port for contacts.
///
/// Anybody can add any address. Only a proved one is unique, signs in, and receives codes.
/// The value of a row never changes: another address is another row. A row of a kind this version
/// does not know is passed over, it is not an error.
#[dynosaur::dynosaur(pub DynContactStore = dyn(box) ContactStore)]
pub trait ContactStore: Send + Sync {
    fn contacts_of(
        &self,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Vec<StoredContact>>> + Send;

    /// Who has proved this address. A former address of a merged record is found too.
    fn find_by_contact(
        &self,
        contact: &Contact,
    ) -> impl Future<Output = AuthResult<Option<StoredContact>>> + Send;

    /// An unproved address from an older system (`awaits_proof`), when nobody has proved it yet.
    fn find_waiting_contact(
        &self,
        contact: &Contact,
    ) -> impl Future<Output = AuthResult<Option<StoredContact>>> + Send;

    /// Add an address nobody has proved yet. Adding it again returns the same one.
    fn add_contact(
        &self,
        person_id: Uuid,
        contact: &Contact,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<StoredContact>> + Send;

    /// The person has proved the address. Somebody was faster: [`ContactTaken`].
    ///
    /// The same person may already have it as a former address of a merged record. Then that row
    /// signs in again and the unproved one goes away: an address is never proved twice.
    ///
    /// [`ContactTaken`]: crate::AuthError::ContactTaken
    fn confirm_contact(
        &self,
        person_id: Uuid,
        contact_id: Uuid,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<StoredContact>> + Send;

    /// Letters go to the main address. It has to be proved.
    fn make_primary(
        &self,
        person_id: Uuid,
        contact_id: Uuid,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Remove a contact immediately when unproved, when another non-leaving entrance is older than
    /// 7 days, or when confirmed by a second factor older than 7 days. Otherwise schedules removal
    /// for 7 days later. The last way to sign in stays: [`LastAuthMethodGuard`].
    ///
    /// [`LastAuthMethodGuard`]: crate::AuthError::LastAuthMethodGuard
    fn remove_contact(
        &self,
        person_id: Uuid,
        contact_id: Uuid,
        proof: RemovalProof,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<RemovalOutcome>> + Send;

    /// Cancel a scheduled removal before it takes effect.
    fn cancel_contact_removal(
        &self,
        person_id: Uuid,
        contact_id: Uuid,
    ) -> impl Future<Output = AuthResult<()>> + Send;
}
