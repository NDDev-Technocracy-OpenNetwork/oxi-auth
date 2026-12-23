//! Ports for passwords and linked external identities.

use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::contact::Contact;
use crate::error::AuthResult;
use crate::external::{
    ExternalAccount, ExternalSignIn, ExternalVisit, LinkedExternalAccount, PersonHere,
};
use crate::letters::Occasion;
use crate::people::{PasswordSubject, StoredPassword};
use crate::recovery::{RemovalOutcome, RemovalProof};
use crate::secret::SecretString;

/// Pure-Rust RPITIT hexagonal port for password hashes and external accounts.
#[dynosaur::dynosaur(pub DynCredentialStore = dyn(box) CredentialStore)]
pub trait CredentialStore: Send + Sync {
    /// The member who has proved this address, together with their password. A former address of a
    /// merged record finds nobody.
    fn find_for_password(
        &self,
        tenant_id: Uuid,
        contact: &Contact,
    ) -> impl Future<Output = AuthResult<Option<PasswordSubject>>> + Send;

    /// Stored password of a person the room has already identified, for the second step.
    fn password_of(
        &self,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Option<StoredPassword>>> + Send;

    /// A new password. It ends every session of the person. Returns the new security epoch.
    fn set_password(
        &self,
        person_id: Uuid,
        hash: SecretString,
        must_change: bool,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<u64>> + Send;

    /// A stronger digest of the same password. Nothing happens when the password has changed since
    /// `version` was read.
    fn upgrade_password_hash(
        &self,
        person_id: Uuid,
        version: u64,
        hash: SecretString,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Sign in with a proved external account, and let the person in when they may come in. All of
    /// it is one transaction.
    fn sign_in_externally(
        &self,
        visit: &ExternalVisit,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<ExternalSignIn>> + Send;

    /// Link a proved account to a person who is signed in. One that belongs to somebody else is
    /// refused: [`IdentityAlreadyLinked`](crate::AuthError::IdentityAlreadyLinked).
    fn link_external(
        &self,
        who: PersonHere,
        account: &ExternalAccount,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Linked external accounts of a person that currently sign them in, oldest first.
    fn list_external(
        &self,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Vec<LinkedExternalAccount>>> + Send;

    /// Unlink immediately when the account is fresh (within 7 days) or confirmed by a second
    /// factor older than 7 days; otherwise schedule unlink for 7 days later.
    /// The last way to sign in stays:
    /// [`LastAuthMethodGuard`](crate::AuthError::LastAuthMethodGuard).
    fn unlink_external(
        &self,
        who: PersonHere,
        issuer: &str,
        subject: &str,
        proof: RemovalProof,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<RemovalOutcome>> + Send;

    /// Cancel a scheduled external account unlink before it takes effect.
    fn cancel_external_unlink(
        &self,
        who: PersonHere,
        issuer: &str,
        subject: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Unlink an external account by its row ID under the same 7-day "older wins" rule. The last
    /// way to sign in stays: [`LastAuthMethodGuard`](crate::AuthError::LastAuthMethodGuard).
    fn unlink_external_by_id(
        &self,
        who: PersonHere,
        account_id: Uuid,
        proof: RemovalProof,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<RemovalOutcome>> + Send;

    /// Cancel a scheduled external account unlink by its row ID before it takes effect.
    fn cancel_external_unlink_by_id(
        &self,
        who: PersonHere,
        account_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// External provider accounts linked to the person, oldest first, bounded to
    /// [`MAX_EXPORT_ITEMS`](crate::dto::MAX_EXPORT_ITEMS) (500) rows (without tokens or secrets).
    fn list_external_identities(
        &self,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Vec<LinkedExternalAccount>>> + Send;
}
