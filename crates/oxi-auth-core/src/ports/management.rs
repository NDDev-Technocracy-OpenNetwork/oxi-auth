//! Port for members, invitations, and places changed by somebody.

use std::future::Future;

use uuid::Uuid;

use super::Actor;
use crate::error::AuthResult;
use crate::invitation::NewInvitation;

/// Said out loud by code that acts for the server itself, such as a merge, an erasure, or a project
/// that describes its own places.
///
/// Such an operation asks nobody's rights and is limited by nothing but the database. When a person
/// asked for it, take the operation of [`ManagementStore`] with the same name and `_by`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByServer;

/// Rust 2024 RPITIT port for what people do to the members and places of their organization.
///
/// Each asks whether the actor may, and gives nobody more than the actor has. The operations of the
/// other ports with [`ByServer`] ask nobody.
#[dynosaur::dynosaur(pub DynManagementStore = dyn(box) ManagementStore)]
pub trait ManagementStore: Send + Sync {
    /// Stop a member for a while. Their roles stay with them.
    fn suspend_member_by(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Bring a member back with the roles they had, each of which the actor has to be able to give.
    fn resume_member_by(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// End a membership together with everything it gave.
    fn end_member_by(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Invite somebody with a role the actor could give at the place right now.
    fn invite_by(
        &self,
        actor: Actor,
        invitation: NewInvitation,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Put a place under another one, with everything below it.
    fn move_place_by(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        place_id: Uuid,
        under: Uuid,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    fn suspend_place_by(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        place_id: Uuid,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Open a suspended place again. The right is asked for at the place above it.
    fn resume_place_by(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        place_id: Uuid,
    ) -> impl Future<Output = AuthResult<()>> + Send;
}
