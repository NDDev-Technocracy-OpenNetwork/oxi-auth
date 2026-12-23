//! Port for invitations to a place of an organization.

use std::fmt;
use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{Actor, ByServer};
use crate::contact::Email;
use crate::error::AuthResult;
use crate::invitation::{
    AcceptedInvitation, CheckedInvitation, CounterDraft, NewInvitation, OpenInvitation,
    RegistrationDraft,
};
use crate::people::{Member, NewPerson};

/// Parameters for renewing an open invitation with a new token and deadline.
#[derive(Clone)]
pub struct InvitationRenewal {
    pub invitation_id: Uuid,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for InvitationRenewal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InvitationRenewal")
            .field("invitation_id", &self.invitation_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Parameters for starting counter onboarding atomically with transactional auditing.
#[derive(Clone)]
pub struct CounterOnboarding {
    pub invitation_id: Uuid,
    pub tenant_id: Uuid,
    pub place_id: Uuid,
    pub email: Email,
    pub display_name: Option<String>,
    pub locale: Option<String>,
    pub role_id: Option<Uuid>,
    pub requires_second_factor: bool,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
}

impl fmt::Debug for CounterOnboarding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CounterOnboarding")
            .field("invitation_id", &self.invitation_id)
            .field("tenant_id", &self.tenant_id)
            .field("place_id", &self.place_id)
            .field("role_id", &self.role_id)
            .field("requires_second_factor", &self.requires_second_factor)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Result of atomically validating an open invitation/counter draft and saving unfinished
/// registration progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SavedRegistration {
    WithRole {
        invitation: CheckedInvitation,
        draft: RegistrationDraft,
    },
    Counter(CounterDraft),
}

/// Rust 2024 RPITIT port for single-use invitations.
#[dynosaur::dynosaur(pub DynInvitationStore = dyn(box) InvitationStore)]
pub trait InvitationStore: Send + Sync {
    fn invite(
        &self,
        by: ByServer,
        invitation: NewInvitation,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Create an invitation checked against `actor`'s rights under the organization queue lock:
    /// requires `auth.members.invite` at `place_id`, rejects the owner role, and enforces the
    /// handing-out rule so no invitation grants more than the author holds.
    fn invite_by_actor(
        &self,
        actor: Actor,
        invitation: NewInvitation,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Send the letter again: the former token stops working.
    fn renew_invitation(
        &self,
        tenant_id: Uuid,
        invitation_id: Uuid,
        token_hash: String,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Renew an open invitation after verifying `actor`'s right at the invitation's place and
    /// enforcing the handing-out rule for the invitation's role.
    fn renew_invitation_by_actor(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        renewal: InvitationRenewal,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<OpenInvitation>> + Send;

    fn revoke_invitation(
        &self,
        tenant_id: Uuid,
        invitation_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Revoke an open invitation or roleless counter onboarding draft after verifying `actor`'s
    /// right at its place.
    fn revoke_invitation_by_actor(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        invitation_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Those that can still be accepted, the newest first.
    fn open_invitations(
        &self,
        tenant_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Vec<OpenInvitation>>> + Send;

    /// Open roleless counter onboarding drafts of the organization, newest first.
    fn open_counter_drafts(
        &self,
        tenant_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Vec<CounterDraft>>> + Send;

    /// Read an open invitation by its token digest without consuming it.
    fn inspect_invitation(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<CheckedInvitation>> + Send;

    /// Start counter onboarding (with an optional starting role) and write the `MemberOnboarded`
    /// audit entry in one atomic transaction.
    fn onboard_by_actor(
        &self,
        actor: Actor,
        onboarding: CounterOnboarding,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Atomically verify that the invitation (or counter draft) is still open and save unfinished
    /// registration fields, preserving `requires_second_factor` from the `invitation` row.
    fn save_registration_draft(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        display_name: Option<String>,
        locale: Option<String>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<SavedRegistration>> + Send;

    /// Spend an invitation and let this person in with its roles. The person exists already.
    /// [`AuthError::AccessDenied`]: there is no such invitation, or it is used, revoked, or
    /// expired, and nothing is written.
    ///
    /// [`AuthError::AccessDenied`]: crate::error::AuthError::AccessDenied
    fn accept_invitation(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Member>> + Send;

    /// Create a new person (proving the invited email from the open invitation) and accept the
    /// invitation in one atomic transaction. If the author lost rights before acceptance, the
    /// person is still admitted without the role.
    fn register_with_invitation(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        person: NewPerson,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<AcceptedInvitation>> + Send;

    /// Accept an invitation for an already-existing person, returning whether the starting role
    /// was granted.
    fn accept_invitation_for_member(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<AcceptedInvitation>> + Send;

    /// Consume a roleless counter onboarding draft and create the new person + membership in one
    /// atomic transaction.
    fn register_with_counter_draft(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        person: NewPerson,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Member>> + Send;

    /// Consume a roleless counter onboarding draft for an already-existing person in one atomic
    /// transaction.
    fn accept_counter_draft_for_member(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Member>> + Send;

    /// Erase addresses and languages of expired invitations of all organizations, some at a time.
    /// Returns how many; zero means that nothing is left.
    fn forget_expired_invitations(
        &self,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<u64>> + Send;
}
