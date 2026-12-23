//! Rights read from the tables, and what the tables refuse by themselves.

use std::sync::Arc;

use chrono::Utc;
use oxi_auth_core::AuthError;
use oxi_auth_core::people::{Member, NewMembership};
use oxi_auth_core::ports::{
    Actor, ByServer, MembershipStore, NewAssignment, NewPersonal, PeopleStore, PlaceSpec,
    PlaceStore, RoleHolder, RoleStore,
};
use oxi_auth_core::rights::{
    Access, Confirmation, DenialAnswer, DenialCause, HeldRights, MembershipStatus, Performer,
    PermissionCatalog, PermissionSpec, PersonalEffect, Question, Refusal, Scope, auth,
};
use sqlx::AssertSqlSafe;
use uuid::Uuid;

use super::support::{Database, Target, code, member, person, tenant};
use crate::store::{require, rights_of_membership};
use crate::{AuthTx, PgAuthStore, Tenant};

pub const VIEW: &str = "cases.view";
pub const EDIT: &str = "cases.edit";

pub fn spec(code: &str, scope: Scope, implies: &[&str]) -> PermissionSpec {
    PermissionSpec {
        code: code.to_owned(),
        scope,
        implies: implies.iter().map(|code| (*code).to_owned()).collect(),
        confirmation: Default::default(),
        performers: vec![Performer::Person],
    }
}

pub fn catalog(specs: Vec<PermissionSpec>, retired: &[&str]) -> Arc<PermissionCatalog> {
    let retired = retired.iter().map(|code| (*code).to_owned()).collect();
    Arc::new(PermissionCatalog::of_project(specs, retired).unwrap())
}

pub fn cases() -> Vec<PermissionSpec> {
    vec![
        spec(VIEW, Scope::Place, &[]),
        spec(EDIT, Scope::Place, &[VIEW]),
    ]
}

/// Organizations A and B. A has two branches, and Alice may edit cases at both.
pub struct Site {
    pub target: Target,
    pub store: PgAuthStore,
    pub a: Uuid,
    pub b: Uuid,
    pub left: Uuid,
    pub right: Uuid,
    pub alice: Member,
    pub role: Uuid,
    pub database: Database,
}

impl Site {
    pub async fn start() -> Self {
        let mut target = Target::reader();
        target.catalog = catalog(cases(), &[]);
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let (a, b) = (tenant(&store).await, tenant(&store).await);
        let (left, right) = (Uuid::now_v7(), Uuid::now_v7());
        let branch = |id| PlaceSpec {
            id,
            parent_id: a,
            kind: "branch".to_owned(),
            name: "Branch".to_owned(),
        };
        let branches = vec![branch(left), branch(right)];
        store
            .put_places(ByServer, a, branches, Utc::now())
            .await
            .unwrap();
        // Not an owner: an owner may do everything everywhere.
        let ordinary = NewMembership {
            tenant_id: a,
            requires_second_factor: false,
            role: None,
        };
        let alice = store.create_member(person("alice"), ordinary, Utc::now());
        let alice = alice.await.unwrap();
        let site = Self {
            alice,
            role: Uuid::now_v7(),
            database,
            target,
            store,
            a,
            b,
            left,
            right,
        };
        let editor = format!(
            "INSERT INTO role (id, tenant_id, name, permissions)
             VALUES ('{}', '{a}', 'Editor', '{{{EDIT}}}')",
            site.role
        );
        site.of_a(editor).await.unwrap();
        site.give(left).await;
        site.give(right).await;
        site
    }

    /// Run a statement of organization A and keep what it did.
    pub async fn of_a(&self, sql: String) -> Result<u64, sqlx::Error> {
        let mut tx = self.store.db().tenant_write(self.a).await.unwrap();
        let done = sqlx::raw_sql(AssertSqlSafe(sql)).execute(tx.conn()).await?;
        tx.commit().await.unwrap();
        Ok(done.rows_affected())
    }

    pub async fn give(&self, place: Uuid) {
        let sql = format!(
            "INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id)
             VALUES (uuidv7(), '{}', '{}', '{}', '{place}')",
            self.a, self.alice.membership_id, self.role
        );
        self.of_a(sql).await.unwrap();
    }

    pub async fn held(&self, tenant_id: Uuid, place: Uuid) -> HeldRights {
        self.store
            .rights_of(tenant_id, self.alice.person_id, vec![place], Utc::now())
            .await
            .unwrap()
    }

    pub async fn can(&self, tenant_id: Uuid, place: Uuid) -> Access {
        let question = Question {
            permission: EDIT,
            place,
            confirmation: Confirmation::Absent,
        };
        let held = self.held(tenant_id, place).await;
        held.check(&self.store.db().catalog(), question)
    }

    pub async fn refused(&self, tenant_id: Uuid, place: Uuid) -> DenialAnswer {
        match self.can(tenant_id, place).await {
            Access::Allowed(source) => panic!("allowed by {source:?}"),
            Access::Denied(denial) => denial.for_caller(),
        }
    }
}

#[tokio::test]
async fn a_role_taken_at_one_branch_is_gone_with_the_next_question() {
    let site = Site::start().await;
    // Another copy of the server, with pools of its own.
    let other = site.database.connect(&site.target).await.unwrap();
    assert!(matches!(
        site.can(site.a, site.left).await,
        Access::Allowed(_)
    ));
    let mut tx = other.db().tenant_write(site.a).await.unwrap();
    sqlx::query("UPDATE role_assignment SET revoked_at = now() WHERE place_id = $1")
        .bind(site.left)
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let answer = site.refused(site.a, site.left).await;
    assert_eq!(answer, DenialAnswer::PermissionMissing);
    assert!(matches!(
        site.can(site.a, site.right).await,
        Access::Allowed(_)
    ));
}

#[tokio::test]
async fn a_right_in_one_organization_opens_nothing_in_another() {
    let site = Site::start().await;
    for (tenant_id, place, what) in [
        (site.b, site.b, "the other organization"),
        (site.b, site.left, "her branch, asked in the other one"),
        (site.a, site.b, "the other organization, asked in hers"),
        (site.a, Uuid::now_v7(), "a place that does not exist"),
    ] {
        let answer = site.refused(tenant_id, place).await;
        assert_eq!(answer, DenialAnswer::PlaceNotFound, "{what}");
    }
    let stranger = site.held(site.b, site.b).await;
    assert_eq!(stranger.rows.membership, MembershipStatus::Absent);
    assert_eq!(stranger.membership_id, None);

    let mut tx = site.store.db().tenant_read(site.b).await.unwrap();
    let id = site.alice.membership_id;
    let by_number = rights_of_membership(&mut tx, site.b, id, &[site.b], Utc::now()).await;
    assert!(
        matches!(by_number, Err(AuthError::NotFound(_))),
        "{by_number:?}"
    );
    tx.rollback().await.unwrap();
    let mut tx = site.store.db().tenant_read(site.a).await.unwrap();
    let by_number = rights_of_membership(&mut tx, site.a, id, &[site.left], Utc::now()).await;
    assert_eq!(
        by_number.unwrap().rows,
        site.held(site.a, site.left).await.rows
    );
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn an_ended_membership_leaves_no_rights_and_a_suspended_one_keeps_them() {
    let site = Site::start().await;
    let (a, id) = (site.a, site.alice.membership_id);
    let personal = |effect: &str, code: &str, end: &str| {
        format!(
            "INSERT INTO personal_permission
                 (id, tenant_id, membership_id, permission, effect, place_id, expires_at)
             VALUES (uuidv7(), '{a}', '{id}', '{code}', '{effect}', '{a}', {end})"
        )
    };
    site.of_a(personal("add", VIEW, "now() + interval '1 day'"))
        .await
        .unwrap();
    site.of_a(personal("deny", "auth.journal.view", "NULL"))
        .await
        .unwrap();

    site.store
        .suspend_member(ByServer, a, id, Utc::now())
        .await
        .unwrap();
    let answer = site.refused(a, site.left).await;
    assert_eq!(answer, DenialAnswer::AccountInactive);
    site.store
        .resume_member(ByServer, a, id, Utc::now())
        .await
        .unwrap();
    let held = site.held(a, site.left).await;
    assert_eq!(
        (held.rows.assignments.len(), held.rows.personal.len()),
        (2, 2)
    );
    assert!(matches!(site.can(a, site.left).await, Access::Allowed(_)));

    site.store
        .end_member(ByServer, a, id, Utc::now())
        .await
        .unwrap();
    let held = site.held(a, site.left).await;
    assert_eq!(held.rows.membership, MembershipStatus::Ended);
    assert_eq!(
        site.refused(a, site.left).await,
        DenialAnswer::PlaceNotFound
    );

    let again = NewMembership {
        tenant_id: a,
        requires_second_factor: false,
        role: None,
    };
    let person = site.alice.person_id;
    site.store
        .add_member(person, again, Utc::now())
        .await
        .unwrap();
    let held = site.held(a, site.left).await;
    assert_eq!(held.rows.membership, MembershipStatus::Active);
    assert!(held.rows.assignments.is_empty() && held.rows.personal.is_empty());
    let answer = site.refused(a, site.left).await;
    assert_eq!(answer, DenialAnswer::PermissionMissing);
}

#[tokio::test]
async fn the_tables_refuse_what_no_command_may_do() {
    let site = Site::start().await;
    let (a, b, id, role) = (site.a, site.b, site.alice.membership_id, site.role);
    let mut tx = site.store.db().tenant_read(a).await.unwrap();
    let owner: Uuid = sqlx::query_scalar("SELECT id FROM role WHERE is_owner")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let stranger = member(&site.store, b, "carol").await.membership_id;
    let give = |tenant: Uuid, whom: Uuid, what: Uuid, is_owner: bool, place: Uuid| {
        format!(
            "INSERT INTO role_assignment
                 (id, tenant_id, membership_id, role_id, is_owner, place_id)
             VALUES (uuidv7(), '{tenant}', '{whom}', '{what}', {is_owner}, '{place}')"
        )
    };
    for (sql, refusal, what) in [
        (
            give(a, id, owner, true, site.left),
            "23514",
            "an owner of a branch",
        ),
        (
            give(a, id, owner, false, a),
            "23503",
            "an owner called an ordinary role",
        ),
        (
            give(a, id, role, true, a),
            "23503",
            "an ordinary role called an owner",
        ),
        (
            give(a, stranger, role, false, a),
            "23503",
            "a member of another organization",
        ),
        (
            give(a, id, role, false, b),
            "23503",
            "a place of another organization",
        ),
        (
            give(b, stranger, role, false, b),
            "42501",
            "a row of another organization",
        ),
        (
            format!(
                "INSERT INTO role (id, tenant_id, name, is_owner) VALUES (uuidv7(), '{a}', 'Two', true)"
            ),
            "23505",
            "a second role of the owner",
        ),
        (
            format!("UPDATE role SET permissions = '{{{VIEW}}}' WHERE id = '{owner}'"),
            "23514",
            "a list of the owner",
        ),
        (
            format!("UPDATE role SET is_owner = true WHERE id = '{role}'"),
            "42501",
            "an ordinary role that becomes the owner",
        ),
        (
            format!("UPDATE role_assignment SET place_id = '{a}'"),
            "42501",
            "a role moved to another place",
        ),
        (
            format!("UPDATE role_assignment SET role_id = '{owner}'"),
            "42501",
            "another role in the same row",
        ),
        (
            "DELETE FROM role_assignment".to_owned(),
            "42501",
            "a row gone without a trace",
        ),
        (
            "UPDATE personal_permission SET effect = 'add'".to_owned(),
            "42501",
            "a deny that becomes an addition",
        ),
        (
            "SELECT code FROM permission_catalog".to_owned(),
            "42501",
            "the catalog",
        ),
    ] {
        assert_eq!(code(site.of_a(sql).await), refusal, "{what}");
    }
    site.of_a(give(a, id, owner, true, a)).await.unwrap();
}

/// The catalogs of neighbouring releases.
#[tokio::test]
async fn a_released_permission_keeps_its_meaning() {
    let site = Site::start().await;
    let with = |catalog| Target {
        catalog,
        ..site.target.clone()
    };
    let migrate = async |target: &Target| {
        crate::migrate(
            &site.database.options(super::support::MIGRATOR),
            &target.schema,
            &target.rule,
            &target.catalog,
            crate::DEFAULT_LOCK_WAIT,
        )
        .await
    };

    // Another meaning stops both the migration and the server.
    let wide = catalog(
        vec![
            spec(VIEW, Scope::Organization, &[]),
            spec(EDIT, Scope::Place, &[VIEW]),
        ],
        &[],
    );
    let alone = catalog(
        vec![spec(VIEW, Scope::Place, &[]), spec(EDIT, Scope::Place, &[])],
        &[],
    );
    for (catalog, named) in [(wide, VIEW), (alone, EDIT)] {
        let changed = with(catalog);
        for err in [
            migrate(&changed).await.unwrap_err(),
            site.database.connect(&changed).await.unwrap_err(),
        ] {
            let AuthError::InvalidConfig(text) = err else {
                panic!("{err}");
            };
            assert!(text.contains(named) && text.contains("new code"), "{text}");
        }
    }

    // A new permission waits for the migration, and may bring a released one along.
    let mut more = cases();
    more.push(spec("cases.close", Scope::Place, &[EDIT]));
    let next = with(catalog(more, &[]));
    let err = site.database.connect(&next).await.unwrap_err().to_string();
    assert!(
        err.contains("permission cases.close is not recorded"),
        "{err}"
    );
    assert!(
        migrate(&next)
            .await
            .unwrap()
            .unmentioned_permissions
            .is_empty()
    );
    site.database.connect(&next).await.unwrap();

    // The earlier release goes on next to it, and may come back.
    site.store.verify_readiness().await.unwrap();
    let back = migrate(&site.target).await.unwrap();
    assert_eq!(back.unmentioned_permissions, ["cases.close"]);
    site.database.connect(&site.target).await.unwrap();

    // A release that was never here has forgotten something.
    let forgets = with(catalog(vec![spec(VIEW, Scope::Place, &[])], &[]));
    let err = migrate(&forgets).await.unwrap_err().to_string();
    assert!(
        err.contains("cases.close, cases.edit") && err.contains("retired"),
        "{err}"
    );
    let retires = with(catalog(
        vec![spec(EDIT, Scope::Place, &[])],
        &[VIEW, "cases.close"],
    ));
    migrate(&retires).await.unwrap();
    let store = site.database.connect(&retires).await.unwrap();
    // A role with the retired permission works on, without it.
    let held = site.held(site.a, site.left).await;
    let question = |permission| Question {
        permission,
        place: site.left,
        confirmation: Confirmation::Absent,
    };
    let answer = held.check(&store.db().catalog(), question(EDIT));
    assert!(matches!(answer, Access::Allowed(_)));
    let Access::Denied(denial) = held.check(&store.db().catalog(), question(VIEW)) else {
        panic!("a retired permission gives nothing");
    };
    assert!(matches!(
        denial.for_journal(),
        DenialCause::UnknownPermission { .. }
    ));
}

/// Somebody who owns the organization only until a certain day does not count as the one who stays.
#[tokio::test]
async fn a_temporary_owner_does_not_let_the_last_one_go() {
    let site = Site::start().await;
    let bob = member(&site.store, site.a, "bob").await.membership_id;
    let deputy = format!(
        "INSERT INTO role_assignment
             (id, tenant_id, membership_id, role_id, is_owner, place_id, expires_at)
         SELECT uuidv7(), '{a}', '{alice}', id, true, '{a}', now() + interval '1 day'
         FROM role WHERE is_owner",
        a = site.a,
        alice = site.alice.membership_id
    );
    site.of_a(deputy).await.unwrap();
    for refused in [
        site.store
            .suspend_member(ByServer, site.a, bob, Utc::now())
            .await,
        site.store
            .end_member(ByServer, site.a, bob, Utc::now())
            .await,
    ] {
        assert!(
            matches!(refused, Err(AuthError::LastOwnerGuard)),
            "{refused:?}"
        );
    }
    let alice = site.alice.membership_id;
    site.store
        .end_member(ByServer, site.a, alice, Utc::now())
        .await
        .unwrap();
}

/// The right a change was allowed by stays until the change is written.
#[tokio::test]
async fn a_right_that_is_relied_on_is_not_taken_away_meanwhile() {
    let site = Site::start().await;
    let alice = site.alice.person_id;
    let ask = async |tx: &mut AuthTx<'_, Tenant>, permission: &str, place| {
        require(tx, alice, permission, place, Confirmation::Absent).await
    };
    let mut tx = site.store.db().tenant_write(site.a).await.unwrap();
    ask(&mut tx, EDIT, site.left).await.unwrap();

    let mut other = site.store.db().tenant_write(site.a).await.unwrap();
    let taken = other.change_rights().await;
    assert!(matches!(taken, Err(AuthError::Busy)), "{taken:?}");
    other.rollback().await.unwrap();
    tx.commit().await.unwrap();

    for (permission, place, code) in [
        ("auth.roles.edit", site.left, "permission_missing"),
        (EDIT, site.b, "not_found"),
        ("cases.unheard", site.left, "permission_missing"),
    ] {
        let mut tx = site.store.db().tenant_write(site.a).await.unwrap();
        let refused = ask(&mut tx, permission, place).await.unwrap_err();
        assert!(matches!(refused, AuthError::Denied(_)), "{refused:?}");
        assert_eq!(refused.code(), code);
        // Neither the permission nor the place comes back to whoever asked.
        let text = refused.to_string();
        assert!(!text.contains(permission) && !text.contains(&place.to_string()));
        tx.rollback().await.unwrap();
    }
    // The transactions are gone, and the refusals are in the audit log.
    site.store.settle_refusals().await;
    let mut tx = site.store.db().tenant_read(site.a).await.unwrap();
    let written: Vec<(String, String)> = sqlx::query_as(
        "SELECT permission, reason FROM audit_log
         WHERE actor_id = $1 AND result = 'refused' ORDER BY at",
    )
    .bind(alice)
    .fetch_all(tx.conn())
    .await
    .unwrap();
    let expected = [
        ("auth.roles.edit", "not_granted"),
        (EDIT, "unknown_place"),
        ("cases.unheard", "unknown_permission"),
    ];
    assert_eq!(
        written,
        expected.map(|(permission, reason)| (permission.to_owned(), reason.to_owned()))
    );
}

/// Retiring an intermediate permission must not lift an existing personal deny on it while active
/// permissions that used to imply it still exist.
#[tokio::test]
async fn retiring_an_implied_permission_keeps_its_personal_deny_active() {
    let first = Target {
        catalog: catalog(
            vec![
                spec("cases.a", Scope::Place, &[]),
                spec("cases.b", Scope::Place, &["cases.a"]),
                spec("cases.c", Scope::Place, &["cases.b"]),
            ],
            &[],
        ),
        ..Target::reader()
    };
    let database = Database::with(&first).await;
    let v1 = database.connect(&first).await.unwrap();
    let org = tenant(&v1).await;
    let owner = member(&v1, org, "owner").await;
    let ordinary = |name: &str| {
        let store = v1.clone();
        let name = name.to_owned();
        async move {
            store
                .create_member(
                    person(&name),
                    NewMembership {
                        tenant_id: org,
                        requires_second_factor: false,
                        role: None,
                    },
                    Utc::now(),
                )
                .await
                .unwrap()
        }
    };
    let alice = ordinary("alice").await;
    let head = ordinary("head").await;
    let left = Uuid::now_v7();
    v1.put_places(
        ByServer,
        org,
        vec![PlaceSpec {
            id: left,
            parent_id: org,
            kind: "branch".to_owned(),
            name: "Left".to_owned(),
        }],
        Utc::now(),
    )
    .await
    .unwrap();
    let owner_actor = Actor {
        person_id: owner.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let role_c = v1
        .create_role(
            org,
            owner_actor,
            "RoleC".to_owned(),
            vec!["cases.c".to_owned()],
        )
        .await
        .unwrap();
    v1.assign_role(
        org,
        owner_actor,
        NewAssignment {
            holder: RoleHolder::Member(alice.membership_id),
            role_id: role_c,
            place_id: left,
            expires_at: None,
        },
    )
    .await
    .unwrap();
    let deny_b = v1
        .set_personal(
            org,
            owner_actor,
            NewPersonal {
                membership_id: alice.membership_id,
                permission: "cases.b".to_owned(),
                effect: PersonalEffect::Deny,
                place_id: left,
                expires_at: None,
                reason: None,
            },
        )
        .await
        .unwrap();
    let head_role = v1
        .create_role(
            org,
            owner_actor,
            "HeadA".to_owned(),
            vec![auth::ROLES_ASSIGN.to_owned(), "cases.a".to_owned()],
        )
        .await
        .unwrap();
    v1.assign_role(
        org,
        owner_actor,
        NewAssignment {
            holder: RoleHolder::Member(head.membership_id),
            role_id: head_role,
            place_id: left,
            expires_at: None,
        },
    )
    .await
    .unwrap();

    let ask_c = |store: &PgAuthStore| {
        let store = store.clone();
        async move {
            let held = store
                .rights_of(org, alice.person_id, vec![left], Utc::now())
                .await
                .unwrap();
            held.check(
                &store.db().catalog(),
                Question {
                    permission: "cases.c",
                    place: left,
                    confirmation: Confirmation::Absent,
                },
            )
        }
    };
    let Access::Denied(denial_v1) = ask_c(&v1).await else {
        panic!("v1 must forbid cases.c via deny cases.b");
    };
    assert!(matches!(
        denial_v1.for_journal(),
        DenialCause::Forbidden { denied, .. } if denied == "cases.b"
    ));

    // Release 2 retires `cases.b` and keeps `cases.c implies cases.a`.
    let second = Target {
        catalog: catalog(
            vec![
                spec("cases.a", Scope::Place, &[]),
                spec("cases.c", Scope::Place, &["cases.a"]),
            ],
            &["cases.b"],
        ),
        ..Target::reader()
    };
    crate::migrate(
        &database.options(super::support::MIGRATOR),
        &second.schema,
        &second.rule,
        &second.catalog,
        crate::DEFAULT_LOCK_WAIT,
    )
    .await
    .unwrap();
    let v2 = database.connect(&second).await.unwrap();
    let Access::Denied(denial_v2) = ask_c(&v2).await else {
        panic!("v2 must STILL forbid cases.c via retired deny cases.b");
    };
    assert!(matches!(
        denial_v2.for_journal(),
        DenialCause::Forbidden { denied, .. } if denied == "cases.b"
    ));

    // Lifting the retired deny would restore `cases.c`, which `head` does not have.
    let head_actor = Actor {
        person_id: head.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let lifted = v2.lift_personal(org, head_actor, deny_b).await;
    assert!(
        matches!(
            lifted,
            Err(AuthError::Refused(Refusal::Exceeds { ref permissions, .. }))
                if permissions == &["cases.c"]
        ),
        "{lifted:?}"
    );
}

/// Before 0.2.0: tenant mode must not be able to update columns that only the migrator or
/// identity mode owns, or extend `expires_at` in place.
#[tokio::test]
async fn tenant_cannot_update_immutable_role_and_membership_columns() {
    let site = Site::start().await;
    site.of_a(format!(
        "INSERT INTO personal_permission
             (id, tenant_id, membership_id, permission, effect, place_id)
         VALUES (uuidv7(), '{}', '{}', '{VIEW}', 'deny', '{}')",
        site.a, site.alice.membership_id, site.left
    ))
    .await
    .unwrap();
    for (sql, what) in [
        (
            "UPDATE role SET template_version = 99",
            "role.template_version",
        ),
        (
            "UPDATE membership SET requires_second_factor = true",
            "membership.requires_second_factor",
        ),
        (
            "UPDATE role_assignment SET expires_at = NULL",
            "role_assignment.expires_at",
        ),
        (
            "UPDATE personal_permission SET expires_at = NULL",
            "personal_permission.expires_at",
        ),
    ] {
        assert_eq!(code(site.of_a(sql.to_owned()).await), "42501", "{what}");
    }
}
