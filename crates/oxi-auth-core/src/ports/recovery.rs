//! Port for getting an account back.

use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::Actor;
use crate::audit::AuditActor;
use crate::error::AuthResult;
use crate::letters::Occasion;
use crate::recovery::{ContactReplacement, RecentAddition, RecoveryOrigin};
use crate::secret::SecretString;

/// Rust 2024 RPITIT port for recovery. No operation here asks who may do it.
#[dynosaur::dynosaur(pub DynRecoveryStore = dyn(box) RecoveryStore)]
pub trait RecoveryStore: Send + Sync {
    /// Whether every new password of a person has to be confirmed by somebody of this organization
    /// before the person signs in here. Off until it is turned on. It says nothing about recoveries
    /// that have been before.
    fn ask_for_confirmation(
        &self,
        tenant_id: Uuid,
        asked: bool,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// List entrances and second factors added recently relative to `origin` (within 7 days and,
    /// for an own contact, strictly newer than that contact).
    fn recent_additions(
        &self,
        person_id: Uuid,
        origin: RecoveryOrigin,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Vec<RecentAddition>>> + Send;

    /// Exchange the token of a [`RecoveryPass`](crate::recovery::RecoveryPass) for a new password
    /// and end every session. Cancels pending entrance removals and, when `remove_recent` is true,
    /// removes recent additions relative to the recovery origin. Whoever is refused keeps the token.
    ///
    /// Answers [`InvalidRecoveryToken`](crate::AuthError::InvalidRecoveryToken) for one that is
    /// unknown, used, too old, or whose originating address no longer belongs to the person.
    /// Returns the person.
    fn reset_password(
        &self,
        token: &str,
        hash: SecretString,
        remove_recent: bool,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<Uuid>> + Send;

    /// Give the person a new password and end every session. No organization has to confirm it:
    /// whoever calls this stands above all of them and has made sure who the person is.
    fn renew_password(
        &self,
        person_id: Uuid,
        hash: SecretString,
        by: AuditActor,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Put a new contact in place of a lost one and end every session. The new one counts as
    /// proved, so an address has to be proved before this. Returns the ID of the new contact.
    ///
    /// Answers [`TakesPartElsewhere`](crate::AuthError::TakesPartElsewhere) to an employee when the
    /// person takes part in another organization, or is suspended there.
    fn replace_contact(
        &self,
        replacement: &ContactReplacement,
        occasion: &Occasion,
    ) -> impl Future<Output = AuthResult<Uuid>> + Send;

    /// Somebody of the organization has made sure that this is the person: they may sign in here
    /// again. Nobody does it for themselves.
    fn confirm_recovery(
        &self,
        tenant_id: Uuid,
        person_id: Uuid,
        by: AuditActor,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Confirm recovery on behalf of an employee actor inside the organization queue transaction,
    /// enforcing `auth.members.recover` + `may_recover` and recording session, place, and ground
    /// on the `RecoveryConfirmed` audit entry.
    fn confirm_recovery_by_actor(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;
}
