//! Port for people.

use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::error::AuthResult;
use crate::people::{Member, NewMembership, NewPerson, Person};

/// Rust 2024 RPITIT port for people. Nothing here is limited to one organization.
#[dynosaur::dynosaur(pub DynPeopleStore = dyn(box) PeopleStore)]
pub trait PeopleStore: Send + Sync {
    /// Somebody else has already proved a verified contact: [`ContactTaken`].
    ///
    /// [`ContactTaken`]: crate::AuthError::ContactTaken
    fn create_person(
        &self,
        person: NewPerson,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Person>> + Send;

    /// A person together with their first membership: both or neither.
    fn create_member(
        &self,
        person: NewPerson,
        membership: NewMembership,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Member>> + Send;

    fn find_person(
        &self,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Option<Person>>> + Send;

    /// How the person recognises their own account in a list: the main contact, or the name.
    fn account_name(
        &self,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Option<String>>> + Send;

    /// The person has typed or approved this name.
    fn rename(
        &self,
        person_id: Uuid,
        display_name: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    fn set_locale(
        &self,
        person_id: Uuid,
        locale: Option<&str>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Close every organization to the person and end their sessions.
    fn block_person(
        &self,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Only a blocked person comes back. A merged or erased one does not.
    fn unblock_person(
        &self,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// End every session of the person. Returns the new security epoch.
    fn sign_out_everywhere(
        &self,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<u64>> + Send;

    fn health_check(&self) -> impl Future<Output = AuthResult<()>> + Send;
}
