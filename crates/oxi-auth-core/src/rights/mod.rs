//! Who may do what and where: the calculation of rights and the rule of handing them out.
//!
//! No storage, no network, no clock: rows and the moment come as arguments.
//!
//! # How rights add up
//!
//! A permission works at a place when a role or a personal addition stands there or above, and no
//! personal deny stands there or above. Everything else is refused. A deny also closes every
//! permission that brings the denied one: without `cases.view` there is no `cases.edit`.
//!
//! Depth does not matter between a grant and a deny: an addition below a deny does not break
//! through it. With root > branch > point, and `next` for a neighbour branch, a role or an
//! addition works at:
//!
//! | given at | no deny | denied at root | denied at branch | denied at point |
//! |---|---|---|---|---|
//! | root | root, branch, point, next | nowhere | root, next | root, branch, next |
//! | branch | branch, point | nowhere | nowhere | branch |
//! | point | point | nowhere | nowhere | nowhere |
//!
//! A permission of [`Scope::Organization`] works everywhere from a grant at any depth. It is
//! denied only at the root, and then it is closed everywhere. Organizations never add up.
//!
//! # An owner is not a role with every permission
//!
//! | | owner | role with every permission |
//! |---|---|---|
//! | a permission of the next version | works at once | works after somebody ticks it, and only an owner can |
//! | a personal deny | cannot be written and is not read | works |
//! | a permission this version does not know | gives nothing, the owner role is still handed out | gives nothing, the role is not handed out |
//! | making or removing an owner | yes, only at the root | no, even when the known permissions are equal |
//!
//! # Retired permissions
//!
//! A project names the codes it has given up in [`PermissionCatalog::of_project`]. A retired
//! permission gives nothing and is not given anew, but a role that still contains it is handed
//! out as before. A code that just disappears becomes an unknown one and blocks such a role.
//!
//! # Suspended places and ended memberships
//!
//! The calculation looks at them itself. [`MemberRows`] cannot be written without both states,
//! and [`PlaceTree`] does not accept a place without everything above it. The rule of handing out
//! ignores these states: a place comes back, and the rights at it come back too.
//!
//! # Where the rows come from
//!
//! [`crate::ports::RoleStore`] reads everything one question needs into [`HeldRights`]. A catalog is
//! compared with what earlier releases recorded, see [`PermissionCatalog::conflicts`].
//!
//! # What the caller must do
//!
//! The calculation sees only what it is given. Whoever reads the rows and writes the changes:
//!
//! 1. Reads the rows, asks, and writes in one transaction. Changes of roles and places of one
//!    organization go one by one under its lock.
//! 2. Passes everybody the function names, suspended people included. An open invitation with a
//!    role is a wearer of that role: otherwise permissions are added to the role between the
//!    invitation and its acceptance.
//! 3. Checks with [`Rights::check`] that the actor may manage roles or places at all. The
//!    project names that permission, the rule of handing out only limits how much is given.
//! 4. Writes exactly the rows it asked about.
//! 5. Never lets a new permission come with a released one. The previous version cannot see that a
//!    deny of the new permission closes the old one. The scope of a released permission does not
//!    change either: a new permission is made instead.
//! 6. Asks [`PermissionCatalog::delegation_confirmations`] before a delegation, and demands
//!    a fresh confirmation when the answer is not empty.
//! 7. Shows the refused one only [`Denial::for_caller`]. [`Denial::for_journal`] is for the journal.
//! 8. Uses [`Rights::check_subject`] where the project has a rule about the subject. Handing out
//!    looks only at roles: somebody who may not edit a closed case can still give a role to
//!    the one who may.
//! 9. Asks for the right to reopen a suspended place at the place above it: at a closed place
//!    everything is refused, to an owner too. The root is reopened by a server command.
//! 10. Makes the first owner of an organization by a server command, past the rule.
//! 11. Asks [`check_operator`] about Operator and does not ask the rule of handing out at all. Tells it
//!     what it has done with [`crate::access_key::warning_about_owners`].
//!
//! A move of a place is not compared with delegations standing above the new parent. An agent
//! may reach the moved place, but never with more than the person it acts for has there.

mod access;
mod calc;
mod catalog;
mod handout;
mod held;
mod module;
mod operator;
mod place;
mod released;
mod rows;
mod set;
mod subject;
mod templates;

pub use access::{Access, Denial, DenialAnswer, DenialCause, Source};
pub use calc::{Confirmation, Question, Rights};
pub use catalog::{
    CatalogError, ConfirmationRule, Performer, PermissionCatalog, PermissionSpec, Scope,
};
pub(crate) use handout::leaves_no_owner_between;
pub use handout::{Refusal, RoleEdit, is_last_permanent_owner};
pub use held::HeldRights;
pub use module::{MODULE_PREFIX, auth, module_permissions};
pub use operator::check_operator;
pub use place::{PlaceError, PlacePath, PlaceRow, PlaceStatus, PlaceTree};
pub use released::{CatalogConflict, ReleasedPermission};
pub use rows::{
    AssignmentRow, DelegationRow, Holder, MemberRows, MembershipStatus, PersonStatus,
    PersonalEffect, PersonalRow, RoleRow, Term,
};
pub use set::MAX_PERMISSIONS;
pub use subject::{DynSubjectRule, Ruling, Subject, SubjectCase, SubjectRule, SubjectRuleError};
pub use templates::RoleTemplate;
