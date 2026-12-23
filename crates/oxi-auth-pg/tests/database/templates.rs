//! Roles a project gives every organization to begin with.

use oxi_auth_core::ports::{Actor, RoleChange, RoleStore, StoredRole};
use oxi_auth_core::rights::{Confirmation, PermissionCatalog, RoleTemplate};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use super::rights::{EDIT, VIEW, cases};
use super::support::{Database, MIGRATOR, Target, member, tenant};
use crate::{DEFAULT_LOCK_WAIT, MigrationReport, PgAuthStore, migrate};

fn template(code: &str, name: &str, permissions: &[&str], version: u32) -> RoleTemplate {
    RoleTemplate {
        code: code.to_owned(),
        name: name.to_owned(),
        permissions: permissions.iter().map(|code| (*code).to_owned()).collect(),
        version,
    }
}

fn target(templates: Vec<RoleTemplate>) -> Target {
    let catalog = PermissionCatalog::of_project(cases(), vec![]).unwrap();
    Target {
        catalog: std::sync::Arc::new(catalog.with_templates(templates).unwrap()),
        ..Target::reader()
    }
}

async fn apply(database: &Database, target: &Target) -> AuthResult<MigrationReport> {
    let (options, wait) = (database.options(MIGRATOR), DEFAULT_LOCK_WAIT);
    migrate(
        &options,
        &target.schema,
        &target.rule,
        &target.catalog,
        wait,
    )
    .await
}

/// Name and permissions of every role but the one of the owner.
async fn roles(store: &PgAuthStore, organization: Uuid) -> Vec<(String, Vec<String>)> {
    let ours = |role: &StoredRole| !role.is_owner;
    let roles = store.roles_of(organization).await.unwrap();
    let roles = roles.into_iter().filter(ours);
    roles.map(|role| (role.name, role.permissions)).collect()
}

fn list(roles: &[(&str, &[&str])]) -> Vec<(String, Vec<String>)> {
    let owned = |codes: &[&str]| codes.iter().map(|code| (*code).to_owned()).collect();
    roles
        .iter()
        .map(|(name, codes)| ((*name).to_owned(), owned(codes)))
        .collect()
}

#[tokio::test]
async fn organizations_follow_the_template_until_they_change_the_role() {
    let first = target(vec![template("editor", "Editor", &[VIEW], 1)]);
    let database = Database::with(&first).await;
    let store = database.connect(&first).await.unwrap();
    let (follows, changed) = (tenant(&store).await, tenant(&store).await);
    assert_eq!(roles(&store, follows).await, list(&[("Editor", &[VIEW])]));

    // One organization renames its copy, and makes a role of its own with a name we use later.
    let owner = Actor {
        person_id: member(&store, changed, "bob").await.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let copy = store.roles_of(changed).await.unwrap();
    let copy = copy.iter().find(|role| !role.is_owner).unwrap().id;
    let rename = RoleChange {
        name: Some("Head editor".to_owned()),
        ..RoleChange::default()
    };
    store.edit_role(changed, owner, copy, rename).await.unwrap();
    let own = store.create_role(changed, owner, "reader".to_owned(), vec![]);
    own.await.unwrap();

    let second = target(vec![
        template("editor", "Case editor", &[VIEW, EDIT], 2),
        template("reader", "Reader", &[VIEW], 1),
    ]);
    apply(&database, &second).await.unwrap();
    let newest = list(&[("Case editor", &[VIEW, EDIT]), ("Reader", &[VIEW])]);
    assert_eq!(roles(&store, follows).await, newest);
    assert_eq!(
        roles(&store, changed).await,
        list(&[("Head editor", &[VIEW]), ("reader", &[])])
    );

    // The earlier release comes back: it changes nothing, and the organizations it creates get the
    // newest roles too.
    apply(&database, &first).await.unwrap();
    assert_eq!(roles(&store, follows).await, newest);
    assert_eq!(roles(&store, tenant(&store).await).await, newest);
    // The row rules are back in force.
    store.verify_readiness().await.unwrap();

    let silent = target(vec![template("editor", "Case editor", &[VIEW], 2)]);
    let refused = apply(&database, &silent).await;
    let Err(AuthError::InvalidConfig(text)) = refused else {
        panic!("{refused:?}");
    };
    assert!(
        text.contains("editor") && text.contains("version"),
        "{text}"
    );
    assert_eq!(roles(&store, follows).await, newest);
}

#[test]
fn a_wrong_template_is_refused_at_start() {
    let refused = |templates| {
        let catalog = PermissionCatalog::of_project(cases(), vec![]).unwrap();
        catalog.with_templates(templates).unwrap_err().to_string()
    };
    for (templates, named) in [
        (
            vec![template("a", "A", &["cases.unheard"], 1)],
            "cases.unheard",
        ),
        (vec![template("a", "A", &[VIEW], 0)], "version"),
        (vec![template("a", "owner", &[VIEW], 1)], "name"),
        (
            vec![template("a", "A", &[], 1), template("b", "a", &[], 1)],
            "name",
        ),
        (
            vec![template("a", "A", &[], 1), template("a", "B", &[], 1)],
            "code",
        ),
    ] {
        let text = refused(templates);
        assert!(text.contains(named), "{named}: {text}");
    }
}

#[tokio::test]
async fn empty_role_edit_does_not_freeze_a_template_role() {
    let first = target(vec![template("editor", "Editor", &[VIEW], 1)]);
    let database = Database::with(&first).await;
    let store = database.connect(&first).await.unwrap();
    let a = tenant(&store).await;
    let owner = member(&store, a, "alice").await;
    let actor = Actor {
        person_id: owner.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let editor = store
        .roles_of(a)
        .await
        .unwrap()
        .into_iter()
        .find(|role| role.name == "Editor")
        .unwrap()
        .id;
    store
        .edit_role(a, actor, editor, RoleChange::default())
        .await
        .unwrap();

    let second = target(vec![template("editor", "Senior Editor", &[VIEW, EDIT], 2)]);
    apply(&database, &second).await.unwrap();
    assert_eq!(
        roles(&store, a).await,
        list(&[("Senior Editor", &[VIEW, EDIT])])
    );
}
