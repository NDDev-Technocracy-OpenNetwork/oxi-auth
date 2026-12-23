//! Ports for roles: what they give, and handing them out.

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::access_key::Warning;
use crate::error::AuthResult;
use crate::rights::{Confirmation, HeldRights, PermissionCatalog, PersonalEffect};
use crate::text::{
    MAX_REASON_CHARS, MAX_ROLE_NAME_CHARS, check_optional_single_line, check_single_line,
};

/// Validate a role name (1..=100 chars, no control/line-break/bidi characters).
pub fn validate_role_name(raw: &str) -> AuthResult<&str> {
    check_single_line(raw, "role name", MAX_ROLE_NAME_CHARS)
}

/// Validate a personal-permission reason (0..=300 chars, no control/line-break/bidi characters).
pub fn validate_personal_reason(raw: &str) -> AuthResult<&str> {
    check_optional_single_line(raw, "reason", MAX_REASON_CHARS)
}

/// Who changes the rights of others.
#[derive(Debug, Clone, Copy)]
pub struct Actor {
    pub person_id: Uuid,
    /// Handing out needs a fresh one.
    pub confirmation: Confirmation,
    /// Session that requested the change, recorded in the audit log when present.
    pub session: Option<Uuid>,
}

/// Who changes roles, assignments, and personal permissions.
#[derive(Debug, Clone, Copy)]
pub enum RoleActor {
    /// A member of the organization, bound by their rights, confirmation, and the handout rule.
    Person(Actor),
    /// Operator through the local operator door. Rights, confirmations, suspended places, and the
    /// rule of handing out do not stop it, and its work does not go to the client's audit log.
    Operator { key: Uuid },
}

impl From<Actor> for RoleActor {
    fn from(actor: Actor) -> Self {
        Self::Person(actor)
    }
}

/// Who gets a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleHolder {
    /// By the membership.
    Member(Uuid),
    /// By the `client_id`.
    Service(String),
}

/// A role as it is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRole {
    pub id: Uuid,
    pub name: String,
    /// It gives everything, and its list is empty.
    pub is_owner: bool,
    pub permissions: Vec<String>,
}

/// What changes in a role. The rest stays as it is at the moment of the change, also permissions
/// that only a newer release knows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoleChange {
    pub name: Option<String>,
    pub add: Vec<String>,
    pub remove: Vec<String>,
}

/// A role to be given at a place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewAssignment {
    pub holder: RoleHolder,
    pub role_id: Uuid,
    pub place_id: Uuid,
    /// The first moment the role no longer works.
    pub expires_at: Option<DateTime<Utc>>,
}

/// One permission to be added to a member or denied to them at a place.
#[derive(Clone, PartialEq, Eq)]
pub struct NewPersonal {
    pub membership_id: Uuid,
    pub permission: String,
    pub effect: PersonalEffect,
    pub place_id: Uuid,
    pub expires_at: Option<DateTime<Utc>>,
    /// For those who assign roles at the place, up to 300 characters.
    pub reason: Option<String>,
}

impl NewPersonal {
    /// Validate the optional reason against control, line-break, bidi, and length limits.
    pub fn validate_reason(&self) -> AuthResult<Option<&str>> {
        self.reason
            .as_deref()
            .map(validate_personal_reason)
            .transpose()
    }
}

impl fmt::Debug for NewPersonal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewPersonal")
            .field("membership_id", &self.membership_id)
            .field("permission", &self.permission)
            .field("effect", &self.effect)
            .field("place_id", &self.place_id)
            .field("expires_at", &self.expires_at)
            .field("reason", &self.reason.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Rust 2024 RPITIT port for roles.
#[dynosaur::dynosaur(pub DynRoleStore = dyn(box) RoleStore)]
pub trait RoleStore: Send + Sync {
    /// The permissions this store was opened with. Whoever checks rights takes them from here, so
    /// they are never checked against other ones.
    fn catalog(&self) -> Arc<PermissionCatalog>;

    /// What is needed to say what the person may do at these places. Somebody who is not a member
    /// has no rows, which refuses everything.
    fn rights_of(
        &self,
        tenant_id: Uuid,
        person_id: Uuid,
        places: Vec<Uuid>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<HeldRights>> + Send;

    /// The same for a service by its `client_id`. One that is switched off is refused everything,
    /// one that does not exist is an error.
    fn rights_of_service(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        places: Vec<Uuid>,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<HeldRights>> + Send;

    /// Roles of the organization that are not closed, by name.
    fn roles_of(&self, tenant_id: Uuid)
    -> impl Future<Output = AuthResult<Vec<StoredRole>>> + Send;

    /// A new role with these permissions. Nobody has it yet.
    fn create_role(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        name: String,
        permissions: Vec<String>,
    ) -> impl Future<Output = AuthResult<Uuid>> + Send;

    fn edit_role(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        role_id: Uuid,
        change: RoleChange,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    /// Close a role nobody has and nobody is invited with.
    fn retire_role(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        role_id: Uuid,
    ) -> impl Future<Output = AuthResult<()>> + Send;

    fn assign_role(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        assignment: NewAssignment,
    ) -> impl Future<Output = AuthResult<Uuid>> + Send;

    /// Revoke an assignment. When Operator removes the last permanent owner of an organization, the
    /// change still succeeds and returns [`Warning::NoOwnerLeft`].
    fn revoke_assignment(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        assignment_id: Uuid,
    ) -> impl Future<Output = AuthResult<Option<Warning>>> + Send;

    fn set_personal(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        personal: NewPersonal,
    ) -> impl Future<Output = AuthResult<Uuid>> + Send;

    fn lift_personal(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        personal_id: Uuid,
    ) -> impl Future<Output = AuthResult<()>> + Send;
}
