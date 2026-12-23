//! Members, invitations, and places changed by somebody who may not give everything.

use chrono::{Duration, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::contact::Email;
use oxi_auth_core::invitation::NewInvitation;
use oxi_auth_core::people::{Member, NewPerson};
use oxi_auth_core::ports::{
    ByServer, InvitationStore, ManagementStore, NewPersonal, PeopleStore, PlaceSpec, PlaceStore,
    RoleStore,
};
use oxi_auth_core::rights::{DenialAnswer, MembershipStatus, PersonalEffect, Refusal, auth};
use uuid::Uuid;

use super::grants::{Office, denial, fresh, refusal, to};
use super::rights::{EDIT, VIEW};

impl Office {
    /// Hana may also manage members everywhere and places at the whole organization.
    async fn with_manager() -> Self {
        let office = Self::start().await;
        let codes = [
            auth::MEMBERS_MANAGE,
            auth::PLACES_MANAGE,
            auth::MEMBERS_INVITE,
        ];
        let manager = office.role("Manager", &codes).await;
        let everywhere = to(&office.head, manager, office.site.a);
        office.assign(&office.owner, everywhere).await.unwrap();
        office
    }

    async fn status(&self, member: &Member) -> MembershipStatus {
        let (a, person) = (self.site.a, member.person_id);
        let held = self.site.store.rights_of(a, person, vec![], Utc::now());
        held.await.unwrap().rows.membership
    }

    async fn suspended_places(&self) -> i64 {
        let mut tx = self.site.store.db().tenant_read(self.site.a).await.unwrap();
        sqlx::query_scalar("SELECT count(*) FROM place WHERE status = 'suspended'")
            .fetch_one(tx.conn())
            .await
            .unwrap()
    }
}

/// Bringing somebody back gives them everything they had once more.
#[tokio::test]
async fn whoever_returns_a_member_could_give_all_their_roles() {
    let office = Office::with_manager().await;
    let (site, head, dana) = (&office.site, &office.head, &office.dana);
    let (store, a, id) = (&site.store, site.a, dana.membership_id);
    let journal = office.role("Journal", &["auth.journal.view"]).await;
    office
        .assign(&office.owner, to(dana, journal, site.left))
        .await
        .unwrap();

    store.suspend_member_by(a, fresh(head), id).await.unwrap();
    assert_eq!(office.status(dana).await, MembershipStatus::Suspended);
    let more = refusal(store.resume_member_by(a, fresh(head), id).await);
    assert!(matches!(more, Refusal::Exceeds { .. }), "{more:?}");
    assert_eq!(office.status(dana).await, MembershipStatus::Suspended);
    store
        .resume_member_by(a, fresh(&office.owner), id)
        .await
        .unwrap();
    assert_eq!(
        (office.status(dana).await, office.rows(dana).await),
        (MembershipStatus::Active, (1, 0))
    );

    // With a role Hana could give herself she does it too.
    store
        .suspend_member_by(a, fresh(&office.owner), site.alice.membership_id)
        .await
        .unwrap();
    let elsewhere = refusal(
        store
            .resume_member_by(a, fresh(head), site.alice.membership_id)
            .await,
    );
    assert!(
        matches!(elsewhere, Refusal::Exceeds { .. }),
        "Alice edits at the right branch as well"
    );
    store.end_member_by(a, fresh(head), id).await.unwrap();
    assert_eq!(
        (office.status(dana).await, office.rows(dana).await),
        (MembershipStatus::Ended, (0, 0))
    );
}

#[tokio::test]
async fn an_owner_is_stopped_by_an_owner_only() {
    let office = Office::with_manager().await;
    let (store, a) = (&office.site.store, office.site.a);
    let owner = office.owner.membership_id;
    for refused in [
        store.suspend_member_by(a, fresh(&office.head), owner).await,
        store.end_member_by(a, fresh(&office.head), owner).await,
    ] {
        assert_eq!(refusal(refused), Refusal::OnlyOwner);
    }
    let own = store.end_member_by(a, fresh(&office.owner), owner).await;
    assert_eq!(refusal(own), Refusal::OwnRights);
    let answer = store.suspend_member_by(a, fresh(&office.dana), owner).await;
    assert_eq!(denial(answer), DenialAnswer::PermissionMissing);
    assert_eq!(office.status(&office.owner).await, MembershipStatus::Active);
}

/// Dana sees the journal at the right branch. When the left one goes under it, she would see it there.
#[tokio::test]
async fn a_moved_place_brings_nobody_more_than_the_mover_has() {
    let office = Office::with_manager().await;
    let (site, head, dana) = (&office.site, &office.head, &office.dana);
    let (store, a) = (&site.store, site.a);
    let reader = office.role("Reader", &[VIEW]).await;
    office
        .assign(&office.owner, to(dana, reader, site.right))
        .await
        .unwrap();
    // Hana may view cases at the left branch, so this much may come there.
    store
        .move_place_by(a, fresh(head), site.left, site.right)
        .await
        .unwrap();
    store
        .move_place_by(a, fresh(head), site.left, a)
        .await
        .unwrap();

    let journal = office.role("Journal", &["auth.journal.view"]).await;
    office
        .assign(&office.owner, to(dana, journal, site.right))
        .await
        .unwrap();
    let more = refusal(
        store
            .move_place_by(a, fresh(head), site.left, site.right)
            .await,
    );
    assert!(matches!(more, Refusal::Exceeds { .. }), "{more:?}");
    store
        .move_place_by(a, fresh(&office.owner), site.left, site.right)
        .await
        .unwrap();

    let circle = refusal(
        store
            .move_place_by(a, fresh(&office.owner), site.right, site.left)
            .await,
    );
    assert_eq!(circle, Refusal::PlaceUnderItself);
    let root = refusal(
        store
            .move_place_by(a, fresh(&office.owner), a, site.left)
            .await,
    );
    assert_eq!(root, Refusal::RootDoesNotMove);
    let foreign = store
        .move_place_by(a, fresh(&office.owner), site.left, site.b)
        .await;
    assert_eq!(denial(foreign), DenialAnswer::PlaceNotFound);
}

/// At a closed place everything is refused, so opening it is decided one step above.
#[tokio::test]
async fn a_suspended_place_is_opened_from_above() {
    let office = Office::start().await;
    let (site, store, a) = (&office.site, &office.site.store, office.site.a);
    let keeper = office.role("Keeper", &[auth::PLACES_MANAGE]).await;
    office
        .assign(&office.owner, to(&office.dana, keeper, site.left))
        .await
        .unwrap();
    // At the top she only sees the members: a right there, and not the one that counts.
    let looks = office.role("Looks", &[auth::MEMBERS_VIEW]).await;
    office
        .assign(&office.owner, to(&office.dana, looks, a))
        .await
        .unwrap();
    store
        .suspend_place_by(a, fresh(&office.dana), site.left)
        .await
        .unwrap();
    let answer = store
        .resume_place_by(a, fresh(&office.dana), site.left)
        .await;
    assert_eq!(denial(answer), DenialAnswer::PermissionMissing);
    assert_eq!(office.suspended_places().await, 1);
    store
        .resume_place_by(a, fresh(&office.owner), site.left)
        .await
        .unwrap();
    assert_eq!(office.suspended_places().await, 0);
    for nowhere in [a, site.b, Uuid::now_v7()] {
        let answer = store
            .resume_place_by(a, fresh(&office.owner), nowhere)
            .await;
        assert!(
            matches!(refusal(answer), Refusal::PlaceNotFound { .. }),
            "{nowhere}"
        );
    }
}

/// The author has to be able to give the role twice: when the letter goes out and when it is
/// answered.
#[tokio::test]
async fn an_invitation_gives_only_what_its_author_still_can() {
    let office = Office::with_manager().await;
    let (site, head) = (&office.site, &office.head);
    let (store, a) = (&site.store, site.a);
    let letter = |role_id, place_id, token: &str| NewInvitation {
        id: Uuid::now_v7(),
        tenant_id: a,
        place_id,
        email: Email::parse(&format!("{token}@example.org")).unwrap(),
        locale: None,
        role_id,
        requires_second_factor: false,
        token_hash: token.to_owned(),
        invited_by: head.membership_id,
        expires_at: Utc::now() + Duration::days(1),
    };
    let send = async |letter| store.invite_by(fresh(head), letter).await;
    let journal = office.role("Journal", &["auth.journal.view"]).await;
    let more = refusal(send(letter(journal, site.left, "more")).await);
    assert!(matches!(more, Refusal::Exceeds { .. }), "{more:?}");
    let roles = store.roles_of(a).await.unwrap();
    let of_owner = roles.iter().find(|role| role.is_owner).unwrap().id;
    let mut by_owner = letter(of_owner, a, "owner");
    by_owner.invited_by = office.owner.membership_id;
    let owner = store.invite_by(fresh(&office.owner), by_owner).await;
    assert!(
        matches!(owner, Err(AuthError::InvalidConfig(_))),
        "{owner:?}"
    );

    for token in ["first", "second"] {
        send(letter(site.role, site.left, token)).await.unwrap();
    }
    let accept = async |token: &str| {
        let person = store
            .create_person(NewPerson::default(), Utc::now())
            .await
            .unwrap();
        let joined = store.accept_invitation(a, token, person.id, Utc::now());
        joined.await.unwrap()
    };
    let first = accept("first").await;
    assert_eq!(office.rows(&first).await, (1, 0));
    let mut tx = store.db().tenant_read(a).await.unwrap();
    let given: (Uuid, Uuid, Uuid) = sqlx::query_as(
        "SELECT role_id, place_id, granted_by FROM role_assignment WHERE membership_id = $1",
    )
    .bind(first.membership_id)
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert_eq!(given, (site.role, site.left, head.membership_id));
    tx.commit().await.unwrap();

    // Hana leaves before the second letter is answered. The person still comes in.
    store
        .end_member_by(a, fresh(&office.owner), head.membership_id)
        .await
        .unwrap();
    let second = accept("second").await;
    assert_eq!(office.rows(&second).await, (0, 0));
    let mut tx = store.db().tenant_read(a).await.unwrap();
    let refused: Vec<Option<String>> = sqlx::query_scalar(
        "SELECT role_refused FROM invitation WHERE accepted_at IS NOT NULL ORDER BY accepted_at",
    )
    .fetch_all(tx.conn())
    .await
    .unwrap();
    assert_eq!(refused, [None, Some("not_member".to_owned())]);
    let written: Vec<(Option<Uuid>, Option<String>)> = sqlx::query_as(
        "SELECT actor_id, reason FROM audit_log WHERE action = 'auth.invitation_role_refused'",
    )
    .fetch_all(tx.conn())
    .await
    .unwrap();
    assert_eq!(
        written,
        [(Some(second.person_id), Some("not_member".to_owned()))]
    );
}

/// An edit of a role that somebody has at the left branch, by somebody who may edit cases there.
#[tokio::test]
async fn a_member_brought_back_wears_the_role_as_it_is_now() {
    let office = Office::with_manager().await;
    let (site, store, a) = (&office.site, &office.site.store, office.site.a);
    let reader = office.role("Reader", &[VIEW]).await;
    let dana = &office.dana;
    office
        .assign(&office.owner, to(dana, reader, site.left))
        .await
        .unwrap();
    store
        .suspend_member_by(a, fresh(&office.head), dana.membership_id)
        .await
        .unwrap();
    // The role grows while she is away, beyond what Hana may give.
    office
        .edit(&office.owner, reader, &[EDIT, "auth.journal.view"], &[])
        .await
        .unwrap();
    let more = refusal(
        store
            .resume_member_by(a, fresh(&office.head), dana.membership_id)
            .await,
    );
    assert!(matches!(more, Refusal::Exceeds { .. }), "{more:?}");
}

/// Hana may edit cases at the left branch only. Somebody accepts an invitation to the right one with
/// a role at the very moment she adds that permission to it. Whichever comes first, the new member is
/// among those she is compared with.
#[tokio::test]
async fn a_role_does_not_grow_between_an_invitation_and_its_acceptance() {
    let office = Office::with_manager().await;
    let (site, store, a) = (&office.site, &office.site.store, office.site.a);
    let editor_of_roles = office.role("Editor of roles", &[auth::ROLES_EDIT]).await;
    let what = to(&office.head, editor_of_roles, a);
    office.assign(&office.owner, what).await.unwrap();
    for number in 0..25 {
        let role = office.role(&format!("Reader {number}"), &[VIEW]).await;
        let token = format!("race-{number}");
        let letter = NewInvitation {
            id: Uuid::now_v7(),
            tenant_id: a,
            place_id: site.right,
            email: Email::parse(&format!("{token}@example.org")).unwrap(),
            locale: None,
            role_id: role,
            requires_second_factor: false,
            token_hash: token.clone(),
            invited_by: office.owner.membership_id,
            expires_at: Utc::now() + Duration::days(1),
        };
        store.invite_by(fresh(&office.owner), letter).await.unwrap();
        let person = store.create_person(NewPerson::default(), Utc::now());
        let person = person.await.unwrap().id;
        let (joined, edited) = tokio::join!(
            store.accept_invitation(a, &token, person, Utc::now()),
            office.edit(&office.head, role, &[EDIT], &[]),
        );
        joined.unwrap();
        let more = refusal(edited);
        assert!(
            matches!(more, Refusal::Exceeds { .. }),
            "{number}: {more:?}"
        );
    }
}

/// Moving a place under a branch where the actor lacks (or is denied) a permission must not grant
/// that permission to someone who holds it at the new parent.
#[tokio::test]
async fn moving_a_place_requires_the_right_at_the_new_parent_too() {
    let office = Office::with_manager().await;
    let (site, head, dana) = (&office.site, &office.head, &office.dana);
    let (store, a) = (&site.store, site.a);
    let desk = Uuid::now_v7();
    store
        .put_places(
            ByServer,
            a,
            vec![PlaceSpec {
                id: desk,
                parent_id: site.left,
                kind: "desk".to_owned(),
                name: "Desk".to_owned(),
            }],
            Utc::now(),
        )
        .await
        .unwrap();
    // Dana edits cases at the right branch. Hana edits cases at the left branch (so at `desk`
    // before the move), but NOT at the right branch.
    office
        .assign(&office.owner, to(dana, site.role, site.right))
        .await
        .unwrap();
    let more = refusal(store.move_place_by(a, fresh(head), desk, site.right).await);
    assert!(matches!(more, Refusal::Exceeds { .. }), "{more:?}");

    // Even when Hana has EDIT at the root, a personal deny at the right branch closes it after the
    // move.
    office
        .assign(&office.owner, to(head, site.role, a))
        .await
        .unwrap();
    store
        .set_personal(
            a,
            fresh(&office.owner).into(),
            NewPersonal {
                membership_id: head.membership_id,
                permission: EDIT.to_owned(),
                effect: PersonalEffect::Deny,
                place_id: site.right,
                expires_at: None,
                reason: None,
            },
        )
        .await
        .unwrap();
    let denied = refusal(store.move_place_by(a, fresh(head), desk, site.right).await);
    assert!(matches!(denied, Refusal::Exceeds { .. }), "{denied:?}");
}

/// Returning a suspended membership while the person is blocked or leaving still requires the actor
/// to hold all of their roles.
#[tokio::test]
async fn returning_a_blocked_or_leaving_member_checks_their_roles() {
    let office = Office::with_manager().await;
    let (site, head, dana) = (&office.site, &office.head, &office.dana);
    let (store, a, id) = (&site.store, site.a, dana.membership_id);
    let journal = office.role("Journal", &["auth.journal.view"]).await;
    office
        .assign(&office.owner, to(dana, journal, site.left))
        .await
        .unwrap();
    store.suspend_member_by(a, fresh(head), id).await.unwrap();

    // Blocked person: Hana still lacks `auth.journal.view`.
    store
        .block_person(dana.person_id, Utc::now())
        .await
        .unwrap();
    let more = refusal(store.resume_member_by(a, fresh(head), id).await);
    assert!(matches!(more, Refusal::Exceeds { .. }), "{more:?}");

    // Leaving person: same refusal.
    let superuser = site.database.superuser().await;
    sqlx::query("UPDATE auth_reader.person SET status = 'leaving' WHERE id = $1")
        .bind(dana.person_id)
        .execute(&superuser)
        .await
        .unwrap();
    let more = refusal(store.resume_member_by(a, fresh(head), id).await);
    assert!(matches!(more, Refusal::Exceeds { .. }), "{more:?}");

    // Owner has everything and may still resume the membership.
    store
        .resume_member_by(a, fresh(&office.owner), id)
        .await
        .unwrap();
}

/// Management commands write their audit entries in the same transaction, and their refusals land
/// in `audit_log` without leaking invitation emails.
#[tokio::test]
async fn management_commands_and_refusals_write_audit_log() {
    let office = Office::with_manager().await;
    let (site, head, dana) = (&office.site, &office.head, &office.dana);
    let (store, a) = (&site.store, site.a);

    let secret_email = "private-invitee@example.org";
    let letter = NewInvitation {
        id: Uuid::now_v7(),
        tenant_id: a,
        place_id: site.left,
        email: Email::parse(secret_email).unwrap(),
        locale: None,
        role_id: site.role,
        requires_second_factor: false,
        token_hash: "audit-invite-hash".to_owned(),
        invited_by: head.membership_id,
        expires_at: Utc::now() + Duration::days(1),
    };
    store.invite_by(fresh(head), letter).await.unwrap();
    store
        .suspend_member_by(a, fresh(head), dana.membership_id)
        .await
        .unwrap();
    store
        .resume_member_by(a, fresh(head), dana.membership_id)
        .await
        .unwrap();
    store
        .end_member_by(a, fresh(head), dana.membership_id)
        .await
        .unwrap();
    store
        .move_place_by(a, fresh(&office.owner), site.left, site.right)
        .await
        .unwrap();
    store
        .suspend_place_by(a, fresh(&office.owner), site.left)
        .await
        .unwrap();
    store
        .resume_place_by(a, fresh(&office.owner), site.left)
        .await
        .unwrap();
    // Refusal in move_place_by (`root_does_not_move`).
    let _ = refusal(
        store
            .move_place_by(a, fresh(&office.owner), a, site.right)
            .await,
    );
    store.settle_refusals().await;

    let mut tx = store.db().tenant_read(a).await.unwrap();
    let rows: Vec<(String, String, Option<String>, serde_json::Value)> =
        sqlx::query_as("SELECT action, result, reason, details FROM audit_log ORDER BY at, id")
            .fetch_all(tx.conn())
            .await
            .unwrap();
    tx.commit().await.unwrap();

    for action in [
        "auth.invitation_created",
        "auth.member_suspended",
        "auth.member_resumed",
        "auth.member_ended",
        "auth.place_moved",
        "auth.place_suspended",
        "auth.place_resumed",
    ] {
        assert!(
            rows.iter().any(|(a, r, _, _)| a == action && r == "done"),
            "missing {action} in {rows:?}"
        );
    }
    assert!(
        rows.iter().any(|(a, r, why, _)| {
            a == "auth.rights_change_refused"
                && r == "refused"
                && why.as_deref() == Some("root_does_not_move")
        }),
        "missing move refusal in {rows:?}"
    );
    for row in &rows {
        assert!(
            !format!("{row:?}").contains(secret_email),
            "invitation email leaked into audit_log: {row:?}"
        );
    }
}
