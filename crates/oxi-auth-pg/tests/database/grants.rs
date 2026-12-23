//! Handing out roles through the store: nobody gives more than they have, and a refusal changes
//! nothing.

use chrono::{Duration, Utc};
use oxi_auth_core::SystemClock;
use oxi_auth_core::access_key::{Holder as KeyHolder, Warning};
use oxi_auth_core::people::{Member, NewMembership};
use oxi_auth_core::ports::{
    AccessKeyStore, Actor, ByServer, KeyActor, MembershipStore, NewAssignment, NewKeyRequest,
    NewPersonal, PeopleStore, PlaceStore, RoleActor, RoleChange, RoleHolder, RoleStore,
};
use oxi_auth_core::rights::{Access, Confirmation, DenialAnswer, PersonalEffect, Refusal, auth};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use super::rights::{EDIT, Site, VIEW};
use super::support::{member, person, run};

pub fn fresh(member: &Member) -> Actor {
    Actor {
        person_id: member.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
}

pub fn to(member: &Member, role_id: Uuid, place_id: Uuid) -> NewAssignment {
    NewAssignment {
        holder: RoleHolder::Member(member.membership_id),
        role_id,
        place_id,
        expires_at: None,
    }
}

fn personal(member: &Member, effect: PersonalEffect, code: &str, place_id: Uuid) -> NewPersonal {
    NewPersonal {
        membership_id: member.membership_id,
        permission: code.to_owned(),
        effect,
        place_id,
        expires_at: None,
        reason: Some("asked by the head".to_owned()),
    }
}

pub fn refusal<T: std::fmt::Debug>(result: AuthResult<T>) -> Refusal {
    match result {
        Err(AuthError::Refused(refusal)) => refusal,
        other => panic!("not refused: {other:?}"),
    }
}

pub fn denial<T: std::fmt::Debug>(result: AuthResult<T>) -> DenialAnswer {
    match result {
        Err(AuthError::Denied(denial)) => denial.for_caller(),
        other => panic!("not denied: {other:?}"),
    }
}

/// The owner Bob, the head Hana of the left branch, who may assign and edit there, and Dana, who has
/// nothing. Alice edits cases at both branches.
pub struct Office {
    pub site: Site,
    pub owner: Member,
    pub head: Member,
    pub dana: Member,
}

impl Office {
    pub async fn start() -> Self {
        let site = Site::start().await;
        let ordinary = async |name: &str| {
            let membership = NewMembership {
                tenant_id: site.a,
                requires_second_factor: false,
                role: None,
            };
            let member = site
                .store
                .create_member(person(name), membership, Utc::now());
            member.await.unwrap()
        };
        let owner = member(&site.store, site.a, "bob").await;
        let (head, dana) = (ordinary("hana").await, ordinary("dana").await);
        let office = Self {
            site,
            owner,
            head,
            dana,
        };
        let role = office.role("Head", &[auth::ROLES_ASSIGN, EDIT]).await;
        let left = office.site.left;
        office
            .assign(&office.owner, to(&office.head, role, left))
            .await
            .unwrap();
        office
    }

    /// A new role made by the owner.
    pub async fn role(&self, name: &str, permissions: &[&str]) -> Uuid {
        let permissions = permissions.iter().map(|code| (*code).to_owned()).collect();
        let owner = fresh(&self.owner).into();
        let role = self
            .site
            .store
            .create_role(self.site.a, owner, name.to_owned(), permissions);
        role.await.unwrap()
    }

    pub async fn assign(&self, by: &Member, what: NewAssignment) -> AuthResult<Uuid> {
        self.site
            .store
            .assign_role(self.site.a, fresh(by).into(), what)
            .await
    }

    pub async fn edit(
        &self,
        by: &Member,
        role: Uuid,
        add: &[&str],
        remove: &[&str],
    ) -> AuthResult<()> {
        let list = |codes: &[&str]| codes.iter().map(|code| (*code).to_owned()).collect();
        let change = RoleChange {
            name: None,
            add: list(add),
            remove: list(remove),
        };
        self.site
            .store
            .edit_role(self.site.a, fresh(by).into(), role, change)
            .await
    }

    /// How many rows the member has.
    pub async fn rows(&self, member: &Member) -> (usize, usize) {
        let held = self
            .site
            .store
            .rights_of(self.site.a, member.person_id, vec![], Utc::now())
            .await
            .unwrap();
        (held.rows.assignments.len(), held.rows.personal.len())
    }
}

#[tokio::test]
async fn nobody_gives_more_than_they_have() {
    let office = Office::start().await;
    let (site, head, dana) = (&office.site, &office.head, &office.dana);
    let reader = office.role("Reader", &[VIEW]).await;
    let editor = site.role;
    let journal = office.role("Journal", &[VIEW, "auth.journal.view"]).await;

    // Within her own rights and at her own branch.
    office
        .assign(head, to(dana, reader, site.left))
        .await
        .unwrap();
    office
        .assign(head, to(dana, editor, site.left))
        .await
        .unwrap();
    assert_eq!(office.rows(dana).await, (2, 0));
    let again = office.assign(head, to(dana, reader, site.left)).await;
    assert!(matches!(again, Err(AuthError::Conflict(_))), "{again:?}");

    // A role with something she does not have, and any role where she manages nothing.
    let more = refusal(office.assign(head, to(dana, journal, site.left)).await);
    let Refusal::Exceeds { permissions, .. } = more else {
        panic!("{more:?}");
    };
    assert_eq!(permissions, ["auth.journal.view"]);
    for place in [site.right, site.a] {
        let answer = denial(office.assign(head, to(dana, reader, place)).await);
        assert_eq!(answer, DenialAnswer::PermissionMissing);
    }
    let answer = denial(office.assign(head, to(dana, reader, site.b)).await);
    assert_eq!(answer, DenialAnswer::PlaceNotFound);

    // Neither to herself nor the role of the owner.
    let own = refusal(office.assign(head, to(head, reader, site.left)).await);
    assert_eq!(own, Refusal::OwnRights);
    let roles = site.store.roles_of(site.a).await.unwrap();
    let of_owner = roles.iter().find(|role| role.is_owner).unwrap().id;
    let owner_below = refusal(
        office
            .assign(&office.owner, to(dana, of_owner, site.left))
            .await,
    );
    assert_eq!(owner_below, Refusal::OwnerOnlyAtRoot);

    // The one permission, past the roles.
    let add = |code: &str, place| personal(dana, PersonalEffect::Add, code, place);
    let set = async |what| {
        site.store
            .set_personal(site.a, fresh(head).into(), what)
            .await
    };
    let more = refusal(set(add("auth.journal.view", site.left)).await);
    assert!(matches!(more, Refusal::Exceeds { .. }), "{more:?}");
    let unknown = refusal(set(add("cases.unheard", site.left)).await);
    assert!(matches!(unknown, Refusal::UnknownPermissions { .. }));
    assert_eq!(office.rows(dana).await, (2, 0), "a refusal writes nothing");
}

#[tokio::test]
async fn managing_needs_the_right_and_a_fresh_confirmation() {
    let office = Office::start().await;
    let (site, dana) = (&office.site, &office.dana);
    let what = to(dana, site.role, site.left);
    let answer = denial(office.assign(&site.alice, what.clone()).await);
    assert_eq!(answer, DenialAnswer::PermissionMissing);
    let stale = Actor {
        confirmation: Confirmation::Absent,
        ..fresh(&office.head)
    };
    let answer = denial(site.store.assign_role(site.a, stale.into(), what).await);
    assert_eq!(answer, DenialAnswer::ConfirmationRequired);
    // Whoever assigns roles at a branch does not change what a role means everywhere.
    let answer = denial(office.edit(&office.head, site.role, &[], &[EDIT]).await);
    assert_eq!(answer, DenialAnswer::PermissionMissing);
    assert_eq!(office.rows(dana).await, (0, 0));
}

#[tokio::test]
async fn strangers_and_foreign_roles_are_not_found() {
    let office = Office::start().await;
    let (site, dana) = (&office.site, &office.dana);
    let carol = member(&site.store, site.b, "carol").await;
    let foreign = site
        .store
        .create_role(
            site.b,
            fresh(&carol).into(),
            "Reader".to_owned(),
            vec![VIEW.to_owned()],
        )
        .await
        .unwrap();
    for what in [
        to(&carol, site.role, site.left),
        to(dana, foreign, site.left),
        to(dana, Uuid::now_v7(), site.left),
    ] {
        let missing = office.assign(&office.owner, what).await;
        assert!(
            matches!(missing, Err(AuthError::NotFound(_))),
            "{missing:?}"
        );
    }
    // Somebody who has left: the role would wake up with the next invitation.
    let left = dana.membership_id;
    site.store
        .end_member(ByServer, site.a, left, Utc::now())
        .await
        .unwrap();
    let gone = office
        .assign(&office.owner, to(dana, site.role, site.left))
        .await;
    assert!(matches!(gone, Err(AuthError::NotFound(_))), "{gone:?}");
}

#[tokio::test]
async fn what_is_given_is_taken_back() {
    let office = Office::start().await;
    let (site, head, dana) = (&office.site, &office.head, &office.dana);
    let store = &site.store;
    let term = NewAssignment {
        expires_at: Some(Utc::now() + Duration::hours(1)),
        ..to(dana, site.role, site.left)
    };
    let past = NewAssignment {
        expires_at: Some(Utc::now() - Duration::hours(1)),
        ..term.clone()
    };
    let refused = office.assign(head, past).await;
    assert!(matches!(refused, Err(AuthError::InvalidConfig(_))));
    let given = office.assign(head, term).await.unwrap();
    let may_edit = async || {
        let held = store.rights_of(site.a, dana.person_id, vec![site.left], Utc::now());
        let question = oxi_auth_core::rights::Question {
            permission: EDIT,
            place: site.left,
            confirmation: Confirmation::Absent,
        };
        let access = held.await.unwrap().check(&store.db().catalog(), question);
        matches!(access, Access::Allowed(_))
    };
    assert!(may_edit().await);

    // A deny closes it, and lifting the deny opens it again.
    let deny = personal(dana, PersonalEffect::Deny, VIEW, site.left);
    let deny = store
        .set_personal(site.a, fresh(head).into(), deny)
        .await
        .unwrap();
    assert!(!may_edit().await);
    let answer = denial(
        store
            .lift_personal(site.a, fresh(&site.alice).into(), deny)
            .await,
    );
    assert_eq!(answer, DenialAnswer::PermissionMissing);
    store
        .lift_personal(site.a, fresh(head).into(), deny)
        .await
        .unwrap();
    assert!(may_edit().await);

    let stranger = member(store, site.b, "carol").await;
    let foreign = store
        .revoke_assignment(site.b, fresh(&stranger).into(), given)
        .await;
    assert!(
        matches!(foreign, Err(AuthError::NotFound(_))),
        "{foreign:?}"
    );
    store
        .revoke_assignment(site.a, fresh(head).into(), given)
        .await
        .unwrap();
    assert!(!may_edit().await);
    let twice = store
        .revoke_assignment(site.a, fresh(head).into(), given)
        .await;
    assert!(matches!(twice, Err(AuthError::NotFound(_))), "{twice:?}");
}

/// Whoever may edit roles but does not have the added permission everywhere is compared with
/// everybody who has the role.
#[tokio::test]
async fn an_edited_role_gives_nobody_more_than_the_editor_has() {
    let office = Office::start().await;
    let (site, dana) = (&office.site, &office.dana);
    let editor_of_roles = office.role("Editor of roles", &[auth::ROLES_EDIT]).await;
    office
        .assign(&office.owner, to(&office.head, editor_of_roles, site.a))
        .await
        .unwrap();
    let reader = office.role("Reader", &[VIEW]).await;
    office
        .assign(&office.owner, to(dana, reader, site.left))
        .await
        .unwrap();

    // Dana wears it at the left branch, where Hana may edit cases herself.
    office
        .edit(&office.head, reader, &[EDIT], &[])
        .await
        .unwrap();
    office
        .edit(&office.head, reader, &[], &[EDIT])
        .await
        .unwrap();

    // An invitation to the right branch is a wearer too, before anybody accepts it.
    let invite = format!(
        "INSERT INTO invitation
             (id, tenant_id, place_id, email, role_id, token_hash, invited_by, expires_at)
         VALUES (uuidv7(), '{}', '{}', 'erik@example.org', '{reader}', 't', '{}',
                 now() + interval '1 day')",
        site.a, site.right, office.owner.membership_id
    );
    site.of_a(invite).await.unwrap();
    let more = refusal(office.edit(&office.head, reader, &[EDIT], &[]).await);
    assert!(matches!(more, Refusal::Exceeds { .. }), "{more:?}");
    let busy = site
        .store
        .retire_role(site.a, fresh(&office.owner).into(), reader)
        .await;
    assert!(matches!(busy, Err(AuthError::Conflict(_))), "{busy:?}");
    // The owner has everything everywhere.
    office
        .edit(&office.owner, reader, &[EDIT], &[])
        .await
        .unwrap();

    let own = refusal(
        office
            .edit(&office.head, editor_of_roles, &[VIEW], &[])
            .await,
    );
    assert!(matches!(own, Refusal::OwnRole { .. }), "{own:?}");
    let roles = site.store.roles_of(site.a).await.unwrap();
    let list = &roles
        .iter()
        .find(|role| role.id == reader)
        .unwrap()
        .permissions;
    assert_eq!(list, &[VIEW, EDIT]);
    let of_owner = roles.iter().find(|role| role.is_owner).unwrap().id;
    let no_list = refusal(office.edit(&office.owner, of_owner, &[VIEW], &[]).await);
    assert_eq!(no_list, Refusal::OwnerRoleHasNoList);

    let unused = office.role("Unused", &[VIEW]).await;
    site.store
        .retire_role(site.a, fresh(&office.owner).into(), unused)
        .await
        .unwrap();
    let closed = office
        .assign(&office.owner, to(dana, unused, site.left))
        .await;
    assert!(matches!(closed, Err(AuthError::NotFound(_))), "{closed:?}");
    office.role("Unused", &[VIEW]).await;
}

#[tokio::test]
async fn of_two_owners_who_demote_each_other_one_stays() {
    let office = Office::start().await;
    let store = &office.site.store;
    let a = office.site.a;
    let other = member(store, a, "olga").await;
    let row_of = async |member: &Member| {
        let held = store
            .rights_of(a, member.person_id, vec![], Utc::now())
            .await;
        held.unwrap().rows.assignments[0].id
    };
    let (first, second) = (row_of(&office.owner).await, row_of(&other).await);
    let (one, two) = tokio::join!(
        store.revoke_assignment(a, fresh(&office.owner).into(), second),
        store.revoke_assignment(a, fresh(&other).into(), first),
    );
    assert!(one.is_ok() != two.is_ok(), "{one:?} {two:?}");

    // Whoever is not an owner does not touch one, however much they may assign.
    let (left, lefts_row) = if one.is_ok() {
        (&office.owner, first)
    } else {
        (&other, second)
    };
    let everything = office_role(store, a, left).await;
    let hana = &office.head;
    store
        .assign_role(a, fresh(left).into(), to(hana, everything, a))
        .await
        .unwrap();
    let only = refusal(
        store
            .revoke_assignment(a, fresh(hana).into(), lefts_row)
            .await,
    );
    assert_eq!(only, Refusal::OnlyOwner);
}

/// A role that may assign everything the module knows.
async fn office_role(store: &crate::PgAuthStore, a: Uuid, owner: &Member) -> Uuid {
    let codes = vec![auth::ROLES_ASSIGN.to_owned(), auth::ROLES_EDIT.to_owned()];
    let role = store.create_role(a, fresh(owner).into(), "Everything".to_owned(), codes);
    role.await.unwrap()
}

/// A service is given a role like a person, and never the one of the owner.
#[tokio::test]
async fn a_service_wears_a_role() {
    let office = Office::start().await;
    let (site, store) = (&office.site, &office.site.store);
    site.of_a(format!(
        "INSERT INTO service_client (id, tenant_id, client_id, name)
         VALUES (uuidv7(), '{}', 'importer', 'Importer')",
        site.a
    ))
    .await
    .unwrap();
    let what = |role_id, place_id| NewAssignment {
        holder: RoleHolder::Service("importer".to_owned()),
        role_id,
        place_id,
        expires_at: None,
    };
    let given = office
        .assign(&office.head, what(site.role, site.left))
        .await
        .unwrap();
    let held = store.rights_of_service(site.a, "importer", vec![site.left], Utc::now());
    assert_eq!(held.await.unwrap().rows.assignments[0].id, given);
    let roles = store.roles_of(site.a).await.unwrap();
    let of_owner = roles.iter().find(|role| role.is_owner).unwrap().id;
    let owner = office.assign(&office.owner, what(of_owner, site.a)).await;
    assert!(
        matches!(owner, Err(AuthError::InvalidConfig(_))),
        "{owner:?}"
    );
    store
        .revoke_assignment(site.a, fresh(&office.head).into(), given)
        .await
        .unwrap();
    let held = store.rights_of_service(site.a, "importer", vec![], Utc::now());
    assert!(held.await.unwrap().rows.assignments.is_empty());
}

/// A role of everybody is changed by whoever has the added permission everywhere, without reading
/// the people. Others are told to ask an owner.
#[tokio::test]
async fn a_role_of_everybody_is_not_compared_person_by_person() {
    let office = Office::start().await;
    let site = &office.site;
    let editor_of_roles = office.role("Editor of roles", &[auth::ROLES_EDIT]).await;
    let what = to(&office.head, editor_of_roles, site.a);
    office.assign(&office.owner, what).await.unwrap();
    let common = office.role("Common", &[VIEW]).await;
    run(
        &site.database.superuser().await,
        format!(
            "SET search_path = auth_reader;
             WITH people AS (INSERT INTO person (id)
                             SELECT uuidv7() FROM generate_series(1, 1001) RETURNING id),
                  members AS (INSERT INTO membership (id, tenant_id, person_id)
                              SELECT uuidv7(), '{a}', id FROM people RETURNING id)
             SELECT count(*) FROM members;
             INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id)
             SELECT uuidv7(), '{a}', id, '{common}', '{a}' FROM membership
             WHERE tenant_id = '{a}' AND person_id NOT IN ('{owner}', '{head}');",
            a = site.a,
            owner = office.owner.person_id,
            head = office.head.person_id,
        ),
    )
    .await;
    let many = refusal(office.edit(&office.head, common, &[EDIT], &[]).await);
    assert_eq!(many, Refusal::TooManyWearers { limit: 1_000 });
    office
        .edit(&office.owner, common, &[EDIT], &[])
        .await
        .unwrap();
}

/// Renaming a role without changing its permission list still obeys the owner-role and own-role
/// guards.
#[tokio::test]
async fn renaming_a_role_still_obeys_owner_and_own_role_guards() {
    let office = Office::start().await;
    let (store, a) = (&office.site.store, office.site.a);
    let roles = store.roles_of(a).await.unwrap();
    let of_owner = roles.iter().find(|role| role.is_owner).unwrap().id;
    let rename = |name: &str| RoleChange {
        name: Some(name.to_owned()),
        add: Vec::new(),
        remove: Vec::new(),
    };
    let owner_renamed = refusal(
        store
            .edit_role(a, fresh(&office.owner).into(), of_owner, rename("Boss"))
            .await,
    );
    assert_eq!(owner_renamed, Refusal::OwnerRoleHasNoList);

    let editor_of_roles = office.role("Editor of roles", &[auth::ROLES_EDIT]).await;
    office
        .assign(&office.owner, to(&office.head, editor_of_roles, a))
        .await
        .unwrap();
    let own_renamed = refusal(
        store
            .edit_role(
                a,
                fresh(&office.head).into(),
                editor_of_roles,
                rename("Mine"),
            )
            .await,
    );
    assert_eq!(
        own_renamed,
        Refusal::OwnRole {
            role: editor_of_roles
        }
    );
}

/// Every role/personal command records its audit entry in the same transaction, every refusal from
/// `Desk::open` and `Desk::judge` lands in `audit_log` even after rollback, and the free-text
/// `personal_permission.reason` NEVER enters the audit log.
#[tokio::test]
async fn role_commands_and_refusals_write_audit_log_without_personal_reason() {
    let office = Office::start().await;
    let (site, head, dana) = (&office.site, &office.head, &office.dana);
    let (store, a) = (&site.store, site.a);

    let reader = office.role("Audited Reader", &[VIEW]).await;
    office
        .edit(&office.owner, reader, &[EDIT], &[])
        .await
        .unwrap();
    let given = office
        .assign(head, to(dana, reader, site.left))
        .await
        .unwrap();
    let secret_reason = "confidential disciplinary note for HR only";
    let deny = store
        .set_personal(
            a,
            fresh(head).into(),
            NewPersonal {
                membership_id: dana.membership_id,
                permission: VIEW.to_owned(),
                effect: PersonalEffect::Deny,
                place_id: site.left,
                expires_at: None,
                reason: Some(secret_reason.to_owned()),
            },
        )
        .await
        .unwrap();
    store
        .lift_personal(a, fresh(head).into(), deny)
        .await
        .unwrap();
    store
        .revoke_assignment(a, fresh(head).into(), given)
        .await
        .unwrap();
    store
        .retire_role(a, fresh(&office.owner).into(), reader)
        .await
        .unwrap();

    // Desk::open refusal (missing permission) and Desk::judge refusal (exceeds / own_rights).
    let journal = office.role("Journal", &["auth.journal.view"]).await;
    let _ = denial(
        office
            .assign(&site.alice, to(dana, reader, site.left))
            .await,
    );
    let _ = refusal(office.assign(head, to(dana, journal, site.left)).await);
    let _ = refusal(office.assign(head, to(head, site.role, site.left)).await);
    store.settle_refusals().await;

    type AuditRow = (
        String,
        String,
        Option<String>,
        Option<String>,
        serde_json::Value,
    );
    let mut tx = store.db().tenant_read(a).await.unwrap();
    let rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT action, result, permission, reason, details FROM audit_log ORDER BY at, id",
    )
    .fetch_all(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let has = |action: &str, result: &str, reason: Option<&str>| {
        rows.iter()
            .any(|(a, r, _, why, _)| a == action && r == result && why.as_deref() == reason)
    };
    for action in [
        "auth.role_created",
        "auth.role_edited",
        "auth.role_assigned",
        "auth.personal_permission_set",
        "auth.personal_permission_lifted",
        "auth.role_revoked",
        "auth.role_retired",
    ] {
        assert!(has(action, "done", None), "missing {action} in {rows:?}");
    }
    assert!(
        has("auth.access_denied", "refused", Some("not_granted")),
        "missing Desk::open refusal in {rows:?}"
    );
    assert!(
        has("auth.rights_change_refused", "refused", Some("exceeds")),
        "missing exceeds refusal in {rows:?}"
    );
    assert!(
        has("auth.rights_change_refused", "refused", Some("own_rights")),
        "missing own_rights refusal in {rows:?}"
    );

    // Neither `personal_permission.reason` nor role names may ever appear anywhere in `audit_log`.
    for row in &rows {
        let serialized = format!("{row:?}");
        assert!(
            !serialized.contains(secret_reason) && !serialized.contains("confidential"),
            "personal_permission.reason leaked into audit_log: {serialized}"
        );
        assert!(
            !serialized.contains("Audited Reader"),
            "free-text role name leaked into audit_log: {serialized}"
        );
    }
}

/// Operator manages roles, assignments, and personal permissions even through suspended places,
/// warns when removing the last permanent owner instead of refusing, and writes nothing to the
/// client's `audit_log`.
#[tokio::test]
async fn operator_manages_roles_through_suspended_places_and_warns_about_last_owner() {
    let office = Office::start().await;
    let (site, dana) = (&office.site, &office.dana);
    let (store, a) = (&site.store, site.a);
    let issued = store
        .issue_access_key(
            NewKeyRequest {
                holder: KeyHolder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &SystemClock,
        )
        .await
        .unwrap();
    let operator_key_id = issued.row.id;
    let oxi = RoleActor::Operator {
        key: operator_key_id,
    };

    // Suspend the entire organization root: human actors stop, Operator repairs.
    store
        .suspend_place(ByServer, a, a, Utc::now())
        .await
        .unwrap();
    store.settle_refusals().await;

    let audit_count = async || -> i64 {
        store.settle_refusals().await;
        let mut tx = store.db().tenant_read(a).await.unwrap();
        let count = sqlx::query_scalar("SELECT count(*) FROM audit_log")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        count
    };
    let before = audit_count().await;

    let role = store
        .create_role(a, oxi, "Repair".to_owned(), vec![VIEW.to_owned()])
        .await
        .unwrap();
    assert!(matches!(
        refusal(
            store
                .create_role(a, oxi, "Bad".to_owned(), vec!["cases.ghost".to_owned()])
                .await
        ),
        Refusal::UnknownPermissions { .. }
    ));

    store
        .edit_role(
            a,
            oxi,
            role,
            RoleChange {
                name: Some("Repair v2".to_owned()),
                add: vec![EDIT.to_owned()],
                remove: vec![],
            },
        )
        .await
        .unwrap();

    let roles = store.roles_of(a).await.unwrap();
    let owner_role = roles.iter().find(|r| r.is_owner).unwrap().id;
    assert_eq!(
        refusal(
            store
                .edit_role(
                    a,
                    oxi,
                    owner_role,
                    RoleChange {
                        name: Some("Broken".to_owned()),
                        ..RoleChange::default()
                    }
                )
                .await
        ),
        Refusal::OwnerRoleHasNoList
    );

    // Assign and revoke on a suspended branch; foreign place returns PlaceNotFound.
    assert_eq!(
        denial(store.assign_role(a, oxi, to(dana, role, site.b)).await),
        DenialAnswer::PlaceNotFound
    );
    assert_eq!(
        refusal(
            store
                .assign_role(a, oxi, to(dana, owner_role, site.left))
                .await
        ),
        Refusal::OwnerOnlyAtRoot
    );
    let given = store
        .assign_role(a, oxi, to(dana, role, site.left))
        .await
        .unwrap();
    let granted_by: Option<Uuid> = {
        let mut tx = store.db().tenant_read(a).await.unwrap();
        let who = sqlx::query_scalar("SELECT granted_by FROM role_assignment WHERE id = $1")
            .bind(given)
            .fetch_one(tx.conn())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        who
    };
    assert_eq!(granted_by, None);

    let deny = store
        .set_personal(
            a,
            oxi,
            personal(dana, PersonalEffect::Deny, VIEW, site.left),
        )
        .await
        .unwrap();
    store.lift_personal(a, oxi, deny).await.unwrap();

    assert_eq!(store.revoke_assignment(a, oxi, given).await.unwrap(), None);
    store.retire_role(a, oxi, role).await.unwrap();

    // Removing the last permanent owner succeeds for Operator and returns Warning::NoOwnerLeft.
    let owner_assignment = store
        .rights_of(a, office.owner.person_id, vec![a], Utc::now())
        .await
        .unwrap()
        .rows
        .owner_rows(Utc::now())
        .next()
        .unwrap()
        .id;
    let warning = store
        .revoke_assignment(a, oxi, owner_assignment)
        .await
        .unwrap();
    assert_eq!(warning, Some(Warning::NoOwnerLeft { organization: a }));

    // Operator restores two permanent owners; removing one of them produces no warning.
    let dana_owner = store
        .assign_role(a, oxi, to(dana, owner_role, a))
        .await
        .unwrap();
    let _ = store
        .assign_role(a, oxi, to(&office.owner, owner_role, a))
        .await
        .unwrap();
    assert_eq!(
        store.revoke_assignment(a, oxi, dana_owner).await.unwrap(),
        None
    );

    assert_eq!(
        audit_count().await,
        before,
        "Operator role work must write nothing to client audit_log"
    );

    // Revoking the Operator key makes RoleStore reject it inside Desk::open_at too.
    assert!(
        store
            .revoke_access_key(
                KeyHolder::Operator,
                operator_key_id,
                KeyActor::System,
                &SystemClock
            )
            .await
            .unwrap()
    );
    let after_revoke = store
        .create_role(a, oxi, "After Revoke".to_owned(), vec![VIEW.to_owned()])
        .await;
    assert!(
        matches!(after_revoke, Err(AuthError::KeyRefused)),
        "revoked Operator key must be rejected by RoleStore Desk::open_at, got {after_revoke:?}"
    );
}

#[tokio::test]
async fn a_disabled_service_has_no_rights() {
    let office = Office::start().await;
    let (site, store) = (&office.site, &office.site.store);
    site.of_a(format!(
        "INSERT INTO service_client (id, tenant_id, client_id, name, status)
         VALUES (uuidv7(), '{}', 'revoked-svc', 'Revoked', 'active')",
        site.a
    ))
    .await
    .unwrap();
    let asker_role = office.role("Asker", &[auth::RIGHTS_ASK]).await;
    let given = office
        .assign(
            &office.owner,
            NewAssignment {
                holder: RoleHolder::Service("revoked-svc".to_owned()),
                role_id: asker_role,
                place_id: site.a,
                expires_at: None,
            },
        )
        .await
        .unwrap();

    let question = oxi_auth_core::rights::Question {
        permission: auth::RIGHTS_ASK,
        place: site.a,
        confirmation: Confirmation::Absent,
    };
    let before = store
        .rights_of_service(site.a, "revoked-svc", vec![site.a], Utc::now())
        .await
        .unwrap();
    assert!(before.rows.is_active());
    assert!(matches!(
        before.check(&store.db().catalog(), question),
        Access::Allowed(_)
    ));

    // Disable the service: rights_of_service must treat it as inactive.
    site.of_a(format!(
        "UPDATE service_client SET status = 'disabled'
         WHERE tenant_id = '{}' AND client_id = 'revoked-svc'",
        site.a
    ))
    .await
    .unwrap();

    let after = store
        .rights_of_service(site.a, "revoked-svc", vec![site.a], Utc::now())
        .await
        .unwrap();
    assert!(
        !after.rows.is_active(),
        "disabled service must be treated as inactive"
    );
    assert!(matches!(
        after.check(&store.db().catalog(), question),
        Access::Denied(_)
    ));

    // Existing assignments on a disabled service can still be revoked cleanly.
    store
        .revoke_assignment(site.a, fresh(&office.owner).into(), given)
        .await
        .unwrap();
}

#[tokio::test]
async fn expired_assignments_and_personal_permissions_cannot_be_revoked() {
    let office = Office::start().await;
    let (site, head, dana) = (&office.site, &office.head, &office.dana);
    let store = &site.store;
    let soon = Some(Utc::now() + Duration::hours(1));

    let expired_assignment = office
        .assign(
            head,
            NewAssignment {
                expires_at: soon,
                ..to(dana, site.role, site.left)
            },
        )
        .await
        .unwrap();
    let expired_personal = store
        .set_personal(
            site.a,
            fresh(head).into(),
            NewPersonal {
                expires_at: soon,
                ..personal(dana, PersonalEffect::Add, VIEW, site.left)
            },
        )
        .await
        .unwrap();

    // Move both expiry timestamps into the past.
    run(
        &site.database.superuser().await,
        format!(
            "SET search_path = auth_reader;
             UPDATE role_assignment SET expires_at = NOW() - INTERVAL '1 minute'
             WHERE id = '{expired_assignment}';
             UPDATE personal_permission SET expires_at = NOW() - INTERVAL '1 minute'
             WHERE id = '{expired_personal}';"
        ),
    )
    .await;

    let read_version = async || -> i64 {
        let mut tx = store.db().tenant_read(site.a).await.unwrap();
        let version: i64 =
            sqlx::query_scalar("SELECT version FROM membership WHERE tenant_id = $1 AND id = $2")
                .bind(site.a)
                .bind(dana.membership_id)
                .fetch_one(tx.conn())
                .await
                .unwrap();
        tx.commit().await.unwrap();
        version
    };
    let count_revokes = async || -> i64 {
        let mut tx = store.db().tenant_read(site.a).await.unwrap();
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log
             WHERE action IN ('auth.role_revoked', 'auth.personal_permission_lifted')",
        )
        .fetch_one(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
        count
    };

    let version_before = read_version().await;
    let revokes_before = count_revokes().await;

    let assign_res = store
        .revoke_assignment(site.a, fresh(head).into(), expired_assignment)
        .await;
    assert!(
        matches!(assign_res, Err(AuthError::NotFound(_))),
        "revoking an expired assignment must return NotFound, got {assign_res:?}"
    );
    let personal_res = store
        .lift_personal(site.a, fresh(head).into(), expired_personal)
        .await;
    assert!(
        matches!(personal_res, Err(AuthError::NotFound(_))),
        "lifting an expired personal permission must return NotFound, got {personal_res:?}"
    );

    assert_eq!(
        read_version().await,
        version_before,
        "expired rows must not bump membership.version"
    );
    assert_eq!(
        count_revokes().await,
        revokes_before,
        "expired rows must not write empty revoke audit entries"
    );
}
