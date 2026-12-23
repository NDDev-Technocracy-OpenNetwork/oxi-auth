//! What the staff may do. The project brings the list and starter role templates; the module
//! keeps who holds what.

use oxi_auth_core::AuthResult;
use oxi_auth_core::rights::{
    ConfirmationRule, Performer, PermissionCatalog, PermissionSpec, RoleTemplate, Scope,
};

/// Read the bikes standing at a branch.
pub const BIKES_VIEW: &str = "bikes.view";
/// Give a bike of a branch to a rider.
pub const BIKES_HAND_OUT: &str = "bikes.hand_out";
/// Stable code of the starter mechanic role template.
pub const ROLE_MECHANIC: &str = "mechanic";
/// Display name of the starter mechanic role created for every organization.
pub const MECHANIC_NAME: &str = "Mechanic";
/// Stable code of the starter viewer role template.
pub const ROLE_VIEWER: &str = "viewer";
/// Display name of the starter viewer role created for every organization.
pub const VIEWER_NAME: &str = "Branch viewer";

/// A released code keeps its meaning for good. A code that is not needed any more moves to the
/// second list and never disappears. Starter templates are copied into every organization on
/// creation and follow later template versions until the organization edits them by hand.
pub fn staff() -> AuthResult<PermissionCatalog> {
    let view = PermissionSpec {
        code: BIKES_VIEW.to_owned(),
        scope: Scope::Place,
        implies: Vec::new(),
        confirmation: ConfirmationRule::NotNeeded,
        performers: vec![Performer::Person, Performer::Service],
    };
    let hand_out = PermissionSpec {
        code: BIKES_HAND_OUT.to_owned(),
        scope: Scope::Place,
        implies: vec![BIKES_VIEW.to_owned()],
        confirmation: ConfirmationRule::NotNeeded,
        performers: vec![Performer::Person],
    };
    let templates = vec![
        RoleTemplate {
            code: ROLE_MECHANIC.to_owned(),
            name: MECHANIC_NAME.to_owned(),
            permissions: vec![BIKES_HAND_OUT.to_owned()],
            version: 1,
        },
        RoleTemplate {
            code: ROLE_VIEWER.to_owned(),
            name: VIEWER_NAME.to_owned(),
            permissions: vec![BIKES_VIEW.to_owned()],
            version: 1,
        },
    ];
    Ok(
        PermissionCatalog::of_project(vec![view, hand_out], Vec::new())?
            .with_templates(templates)?,
    )
}

/// Riders have no roles.
pub fn riders() -> AuthResult<PermissionCatalog> {
    Ok(PermissionCatalog::module_only()?)
}
