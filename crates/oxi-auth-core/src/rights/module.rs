//! Permissions of the module itself. Every project gets them next to its own.

use super::catalog::{ConfirmationRule, Performer, PermissionSpec, Scope};

/// Codes that begin with this belong to the module.
pub const MODULE_PREFIX: &str = "auth.";

/// Codes of the module, for checks in rooms and projects.
pub mod auth {
    /// See the employees of a place and their roles.
    pub const MEMBERS_VIEW: &str = "auth.members.view";
    /// Invite a person to a place with a role.
    pub const MEMBERS_INVITE: &str = "auth.members.invite";
    /// Suspend, return, or end a membership, and sign the person out of the organization.
    pub const MEMBERS_MANAGE: &str = "auth.members.manage";
    /// Help a person who has lost their mail or phone back into the account, and confirm that it was
    /// them who set a new password.
    pub const MEMBERS_RECOVER: &str = "auth.members.recover";
    /// Create roles and tick their permissions.
    pub const ROLES_EDIT: &str = "auth.roles.edit";
    /// Give and take roles, additions, and denies at a place.
    pub const ROLES_ASSIGN: &str = "auth.roles.assign";
    /// Change the tree of places, suspend and reopen them.
    pub const PLACES_MANAGE: &str = "auth.places.manage";
    /// Read the journal of a place.
    pub const JOURNAL_VIEW: &str = "auth.journal.view";
    /// Add and disable agents, and issue and revoke their keys.
    pub const AGENTS_MANAGE: &str = "auth.agents.manage";
    /// Add and disable services, give them roles, and issue and revoke their keys.
    pub const SERVICES_MANAGE: &str = "auth.services.manage";
    /// Hand work to an agent and take it back.
    pub const WORK_DELEGATE: &str = "auth.work.delegate";
    /// Read the accepted results of a subject.
    pub const RECEIPTS_VIEW: &str = "auth.receipts.view";
    /// Ask about the rights of somebody else. For services of the project.
    pub const RIGHTS_ASK: &str = "auth.rights.ask";
    /// Manage trusted networks, trusted computers, and who may sign in only from them.
    pub const TRUSTED_PLACES_MANAGE: &str = "auth.trusted_places.manage";
}

/// The permissions of the module.
///
/// Codes, scopes, and what comes with a permission are fixed for good since 0.2.0: the previous
/// release works next to this one and would read them differently. Another meaning is another
/// code. Who may use a permission and whether it asks for a confirmation may change.
///
/// None of them is for an agent. Work can be handed over, the administration cannot.
pub fn module_permissions() -> Vec<PermissionSpec> {
    use ConfirmationRule::{NotNeeded, Person as Confirmed};
    use Performer::{Person, Service};
    use Scope::{Organization, Place};

    let spec = |code: &str, scope, implies: &[&str], confirmation, performers: &[Performer]| {
        PermissionSpec {
            code: code.to_owned(),
            scope,
            implies: implies.iter().map(|code| (*code).to_owned()).collect(),
            confirmation,
            performers: performers.to_vec(),
        }
    };
    vec![
        spec(auth::MEMBERS_VIEW, Place, &[], NotNeeded, &[Person]),
        spec(auth::MEMBERS_INVITE, Place, &[], NotNeeded, &[Person]),
        spec(
            auth::MEMBERS_MANAGE,
            Organization,
            &[],
            Confirmed,
            &[Person],
        ),
        spec(
            auth::MEMBERS_RECOVER,
            Organization,
            &[],
            Confirmed,
            &[Person],
        ),
        spec(auth::ROLES_EDIT, Organization, &[], Confirmed, &[Person]),
        spec(
            auth::ROLES_ASSIGN,
            Place,
            &[auth::MEMBERS_VIEW],
            Confirmed,
            &[Person],
        ),
        spec(auth::PLACES_MANAGE, Place, &[], Confirmed, &[Person]),
        spec(auth::JOURNAL_VIEW, Place, &[], NotNeeded, &[Person]),
        spec(auth::AGENTS_MANAGE, Organization, &[], Confirmed, &[Person]),
        spec(
            auth::SERVICES_MANAGE,
            Organization,
            &[],
            Confirmed,
            &[Person],
        ),
        spec(auth::WORK_DELEGATE, Place, &[], NotNeeded, &[Person]),
        spec(
            auth::RECEIPTS_VIEW,
            Place,
            &[],
            NotNeeded,
            &[Person, Service],
        ),
        spec(auth::RIGHTS_ASK, Organization, &[], NotNeeded, &[Service]),
        spec(
            auth::TRUSTED_PLACES_MANAGE,
            Organization,
            &[],
            Confirmed,
            &[Person],
        ),
    ]
}
