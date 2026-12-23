//! Port for memberships.

use std::future::Future;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::{Actor, ByServer};
use crate::contact::Contact;
use crate::error::AuthResult;
use crate::people::{Member, Membership, NewMembership};
use crate::rights::MembershipStatus;

/// Filter for listing members of an organization.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemberFilter {
    /// If `Some`, restrict to members who have at least one live assignment or personal
    /// permission at any of these places.
    pub places: Option<Vec<Uuid>>,
    /// If `Some`, restrict to this membership status. If `None`, returns active and suspended
    /// members (excluding ended).
    pub status: Option<MembershipStatus>,
    /// Keyset cursor (`membership_id`).
    pub after: Option<Uuid>,
    /// Maximum number of members to return (1..=200).
    pub limit: u16,
}

/// One active role assignment shown on a member's card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRoleInfo {
    pub assignment_id: Uuid,
    pub role_id: Uuid,
    pub role_name: String,
    pub is_owner: bool,
    pub place_id: Uuid,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Member together with their live role assignments in the organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberSummary {
    pub member: Member,
    pub assignments: Vec<MemberRoleInfo>,
}

/// Rust 2024 RPITIT port for memberships: people at one organization.
#[dynosaur::dynosaur(pub DynMembershipStore = dyn(box) MembershipStore)]
pub trait MembershipStore: Send + Sync {
    /// The member, active or suspended: look at [`Member::is_active`]. Somebody whose membership has
    /// ended is not found.
    fn find_member(
        &self,
        tenant_id: Uuid,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Option<Member>>> + Send;

    /// One membership of the organization by its `membership_id`, together with its live role
    /// assignments. Includes ended memberships (with person fields hidden by RLS).
    fn find_member_by_id(
        &self,
        tenant_id: Uuid,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Option<MemberSummary>>> + Send;

    /// Members of the organization matching `filter`, ordered by `membership_id`.
    fn list_members(
        &self,
        tenant_id: Uuid,
        filter: MemberFilter,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Vec<MemberSummary>>> + Send;

    /// The member who has proved this address and may sign in with it.
    fn find_member_by_contact(
        &self,
        tenant_id: Uuid,
        contact: &Contact,
    ) -> impl Future<Output = AuthResult<Option<Member>>> + Send;

    /// Let an existing person in. Somebody whose membership has ended comes back with a new start:
    /// earlier sessions stay closed.
    fn add_member(
        &self,
        person_id: Uuid,
        membership: NewMembership,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<Member>> + Send;

    /// Stop the person here for a while and end their sessions here. The last owner of an
    /// organization is neither stopped nor sent away.
    fn suspend_member(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Suspend a member on behalf of `actor`, checking `auth.members.manage`, the handing-out
    /// rule, and the last-owner guard, closing sessions and ending agent delegations atomically.
    fn suspend_member_as(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Bring a suspended member back. An ended membership does not come back this way.
    fn resume_member(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Resume a suspended member on behalf of `actor`, checking `auth.members.manage` and that
    /// `actor` could grant every right the member regains.
    fn resume_member_as(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// End the membership and take all rights away: a new invitation does not bring them back.
    fn end_member(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// End a membership on behalf of `actor`, checking `auth.members.manage`, the handing-out
    /// rule, and the last-owner guard, revoking roles, sessions, open invitations, and agent
    /// delegations atomically.
    fn end_member_as(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// End the sessions of the person at this organization only.
    fn sign_out_here(
        &self,
        tenant_id: Uuid,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Sign a member out of this organization on behalf of `actor`, checking `auth.members.manage`.
    fn sign_out_member_as(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Members in the order of their membership ids, starting after `after`.
    fn members_page(
        &self,
        tenant_id: Uuid,
        after: Option<Uuid>,
        limit: u16,
    ) -> impl Future<Output = AuthResult<Vec<Member>>> + Send;

    /// Everywhere the person takes part or has taken part.
    fn memberships_of(
        &self,
        person_id: Uuid,
    ) -> impl Future<Output = AuthResult<Vec<Membership>>> + Send;
}
