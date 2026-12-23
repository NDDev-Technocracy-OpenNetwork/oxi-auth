//! Invitations: who gets in, what stays afterwards, and what the database allows by itself.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::contact::Email;
use oxi_auth_core::invitation::{NewInvitation, new_invitation_token};
use oxi_auth_core::people::{Member, NewPerson};
use oxi_auth_core::ports::{
    Actor, ByServer, CounterOnboarding, EventsNotNeeded, InvitationStore, MembershipStore,
    PlaceStore,
};
use oxi_auth_core::rights::Confirmation;
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use super::support::{
    Database, READER_APP, READER_APP_IDENTITY, Target, code, member, role, role_names, tenant,
};
use crate::db::{AuthTx, Identity};
use crate::store::{accept_invitation, create_person};
use crate::{AuthDb, PgAuthStore};

/// As people type it: the letter goes to exactly this address.
const TYPED: &str = "Dana.Reader@Example.org";

struct Workspace {
    store: PgAuthStore,
    id: Uuid,
    head: Member,
    coordinator: Uuid,
    now: DateTime<Utc>,
    _database: Database,
}

impl Workspace {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        // Enough for every command to wait at once with a connection of its own.
        let pools = database.separate(READER_APP, 10, READER_APP_IDENTITY, 4);
        let auth = AuthDb::connect(target.schema, target.rule, pools, target.catalog).await;
        let store = PgAuthStore::new(auth.unwrap());
        let id = tenant(&store).await;
        let head = member(&store, id, "head").await;
        let coordinator = role(&store, id, "coordinator").await;
        Self {
            store,
            id,
            head,
            coordinator,
            now: Utc::now(),
            _database: database,
        }
    }

    fn invitation(&self) -> (NewInvitation, String) {
        let (_, token_hash) = new_invitation_token();
        let invitation = NewInvitation {
            id: Uuid::now_v7(),
            tenant_id: self.id,
            place_id: self.id,
            email: Email::parse(TYPED).unwrap(),
            locale: Some("kk".to_owned()),
            role_id: self.coordinator,
            requires_second_factor: false,
            token_hash: token_hash.clone(),
            invited_by: self.head.membership_id,
            expires_at: self.now + Duration::days(7),
        };
        (invitation, token_hash)
    }

    async fn invited(&self) -> (Uuid, String) {
        let (invitation, token) = self.invitation();
        let id = invitation.id;
        self.store
            .invite(ByServer, invitation, self.now)
            .await
            .unwrap();
        (id, token)
    }

    /// Somebody new at this organization or at another one; `None` when there is nothing to accept.
    async fn joins(&self, at: Uuid, token: &str, now: DateTime<Utc>) -> Option<Member> {
        let mut tx = self.store.db().identity_write().await.unwrap();
        let joined = join(&mut tx, at, token, now).await;
        match tx.finish(joined).await {
            Ok(member) => Some(member),
            Err(AuthError::AccessDenied(_)) => None,
            Err(err) => panic!("{err:?}"),
        }
    }

    async fn accepts(&self, token: &str, now: DateTime<Utc>) -> bool {
        self.joins(self.id, token, now).await.is_some()
    }

    async fn addresses(&self) -> Vec<(Uuid, Option<String>, Option<String>)> {
        let mut tx = self.store.db().tenant_read(self.id).await.unwrap();
        sqlx::query_as("SELECT id, email, locale FROM invitation ORDER BY id")
            .fetch_all(tx.conn())
            .await
            .unwrap()
    }

    /// Answer of the database to a statement of the organization about its invitations.
    async fn refusal(&self, sql: &'static str) -> String {
        let mut tx = self.store.db().tenant_write(self.id).await.unwrap();
        code(sqlx::query(sql).execute(tx.conn()).await)
    }
}

/// The order of locks in `docs/architecture.md`: the queue of the organization, then the person.
async fn join(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    token: &str,
    now: DateTime<Utc>,
) -> AuthResult<Member> {
    tx.change_rights_of(&BTreeSet::from([tenant_id])).await?;
    let person = create_person(tx, NewPerson::default(), now).await?;
    accept_invitation(tx, tenant_id, token, person.id, now).await
}

#[tokio::test]
async fn an_accepted_invitation_gives_its_roles_once_and_forgets_the_address() {
    let acme = Workspace::start().await;
    let hall = Uuid::now_v7();
    let place = oxi_auth_core::ports::PlaceSpec {
        id: hall,
        parent_id: acme.id,
        kind: "hall".to_owned(),
        name: "Hall".to_owned(),
    };
    let store = &acme.store;
    store
        .put_places(ByServer, acme.id, vec![place], acme.now)
        .await
        .unwrap();
    let (mut invitation, token) = acme.invitation();
    invitation.place_id = hall;
    store
        .invite(ByServer, invitation.clone(), acme.now)
        .await
        .unwrap();

    let open = store.open_invitations(acme.id, acme.now).await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(
        (open[0].email.as_str(), open[0].locale.as_deref()),
        (TYPED, Some("kk"))
    );
    assert_eq!(
        (open[0].place_id, open[0].invited_by),
        (hall, acme.head.membership_id)
    );
    assert!(!format!("{:?}", open[0]).contains("Dana"));

    let member = acme.joins(acme.id, &token, acme.now).await;
    let member = member.expect("open");
    assert_eq!(role_names(store, &member).await, ["coordinator"]);
    assert_eq!(acme.addresses().await, [(invitation.id, None, None)]);
    assert!(
        store
            .open_invitations(acme.id, acme.now)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(!acme.accepts(&token, acme.now).await, "used twice");
}

#[tokio::test]
async fn a_person_of_another_organization_stays_the_same_person() {
    let acme = Workspace::start().await;
    let other = tenant(&acme.store).await;
    let reader = member(&acme.store, other, "reader").await;
    let (_, token) = acme.invited().await;
    let joined = acme
        .store
        .accept_invitation(acme.id, &token, reader.person_id, acme.now)
        .await
        .unwrap();
    assert_eq!(joined.person_id, reader.person_id);
    let there = acme
        .store
        .find_member(other, reader.person_id)
        .await
        .unwrap();
    assert_eq!(there, Some(reader));
}

#[tokio::test]
async fn nobody_gets_in_late_elsewhere_or_after_a_revocation() {
    let acme = Workspace::start().await;
    let other = tenant(&acme.store).await;
    let (first, token) = acme.invited().await;
    let elsewhere = acme.joins(other, &token, acme.now).await;
    assert_eq!(elsewhere, None);
    assert!(!acme.accepts("unknown", acme.now).await);
    assert!(
        !acme.accepts(&token, acme.now + Duration::days(7)).await,
        "the moment itself"
    );

    // The letter is sent again: only the new token works.
    let (_, again) = new_invitation_token();
    let later = acme.now + Duration::days(20);
    acme.store
        .renew_invitation(acme.id, first, again.clone(), later, acme.now)
        .await
        .unwrap();
    assert!(!acme.accepts(&token, acme.now).await);
    assert!(acme.accepts(&again, acme.now + Duration::days(19)).await);

    let (second, token) = acme.invited().await;
    acme.store
        .revoke_invitation(acme.id, second, acme.now)
        .await
        .unwrap();
    assert!(!acme.accepts(&token, acme.now).await);
    assert!(
        acme.addresses()
            .await
            .iter()
            .all(|row| row.1.is_none() && row.2.is_none())
    );
    for closed in [first, second, Uuid::now_v7()] {
        let revoked = acme
            .store
            .revoke_invitation(acme.id, closed, acme.now)
            .await;
        assert!(
            matches!(revoked, Err(AuthError::NotFound(_))),
            "{revoked:?}"
        );
        let renewed = acme
            .store
            .renew_invitation(acme.id, closed, "x".to_owned(), later, acme.now)
            .await;
        assert!(
            matches!(renewed, Err(AuthError::NotFound(_))),
            "{renewed:?}"
        );
    }
    let foreign = acme.store.revoke_invitation(other, second, acme.now).await;
    assert!(matches!(foreign, Err(AuthError::NotFound(_))));
}

#[tokio::test]
async fn an_impossible_invitation_is_refused() {
    let acme = Workspace::start().await;
    let other = tenant(&acme.store).await;
    let stranger = member(&acme.store, other, "stranger").await;
    let foreign_role = role(&acme.store, other, "coordinator").await;
    let refused = async |change: &dyn Fn(&mut NewInvitation)| {
        let (mut invitation, _) = acme.invitation();
        change(&mut invitation);
        acme.store
            .invite(ByServer, invitation, acme.now)
            .await
            .unwrap_err()
    };
    for missing in [
        refused(&|invitation| invitation.place_id = other).await,
        refused(&|invitation| invitation.place_id = Uuid::now_v7()).await,
        refused(&|invitation| invitation.role_id = foreign_role).await,
        refused(&|invitation| invitation.invited_by = stranger.membership_id).await,
    ] {
        assert!(matches!(missing, AuthError::NotFound(_)), "{missing:?}");
    }
    let wrong = refused(&|invitation| invitation.expires_at = acme.now).await;
    assert!(matches!(wrong, AuthError::InvalidConfig(_)), "{wrong:?}");
    assert!(acme.addresses().await.is_empty());
}

#[tokio::test]
async fn of_two_people_with_one_token_one_gets_in() {
    let acme = Workspace::start().await;
    for _ in 0..10 {
        let (_, token) = acme.invited().await;
        let (one, other) = tokio::join!(
            acme.accepts(&token, acme.now),
            acme.accepts(&token, acme.now)
        );
        assert!(one != other, "{one} {other}");
    }
}

/// The external account is written in the same transaction. When that fails, the invitation is
/// still there and nobody without a way to sign in is left behind.
#[tokio::test]
async fn an_undone_acceptance_leaves_the_invitation_open() {
    let acme = Workspace::start().await;
    let (_, token) = acme.invited().await;
    let mut tx = acme.store.db().identity_write().await.unwrap();
    let joined = join(&mut tx, acme.id, &token, acme.now).await;
    let person_id = joined.unwrap().person_id;
    tx.rollback().await.unwrap();
    let left = acme.store.find_member(acme.id, person_id).await.unwrap();
    assert_eq!(left, None);
    assert!(acme.accepts(&token, acme.now).await);
}

/// Whoever edits a role or the places relies on seeing every change made before.
#[tokio::test]
async fn invitations_and_places_wait_for_the_queue_of_the_organization() {
    let acme = Workspace::start().await;
    let (id, token) = acme.invited().await;
    let (another, _) = acme.invitation();
    let (store, own, now) = (&acme.store, acme.id, acme.now);
    let later = now + Duration::days(9);
    let mut holder = store.db().tenant_write(own).await.unwrap();
    holder.change_rights().await.unwrap();

    let who = acme.head.person_id;
    let answers = tokio::join!(
        store.invite(ByServer, another, now),
        store.renew_invitation(own, id, "x".to_owned(), later, now),
        store.revoke_invitation(own, id, now),
        store.put_places(ByServer, own, Vec::new(), now),
        store.move_place(ByServer, own, own, own, now),
        store.suspend_place(ByServer, own, own, now),
        store.resume_place(ByServer, own, own, now),
        async {
            store
                .accept_invitation(own, &token, who, now)
                .await
                .map(drop)
        },
    );
    let (invite, renew, revoke, put, go, suspend, resume, accept) = answers;
    for (what, answer) in [
        ("invite", invite),
        ("renew", renew),
        ("revoke", revoke),
        ("put", put),
        ("move", go),
        ("suspend", suspend),
        ("resume", resume),
        ("accept", accept),
    ] {
        assert!(matches!(answer, Err(AuthError::Busy)), "{what}: {answer:?}");
    }

    holder.commit().await.unwrap();
    assert!(acme.accepts(&token, now).await);
}

#[tokio::test]
async fn addresses_of_expired_invitations_are_erased() {
    let acme = Workspace::start().await;
    let (expired, _) = acme.invited().await;
    let (mut longer, _) = acme.invitation();
    longer.expires_at = acme.now + Duration::days(30);
    let open = longer.id;
    acme.store.invite(ByServer, longer, acme.now).await.unwrap();

    let forget = async |days| {
        let now = acme.now + Duration::days(days);
        acme.store.forget_expired_invitations(now).await.unwrap()
    };
    assert_eq!(forget(6).await, 0);
    // Nobody can accept it from this moment on, whether the address is erased yet or not.
    let end = acme.now + Duration::days(7);
    let listed = acme.store.open_invitations(acme.id, end).await;
    let listed: Vec<_> = listed.unwrap().iter().map(|one| one.id).collect();
    assert_eq!(listed, [open]);
    assert_eq!(forget(7).await, 1);
    assert_eq!(forget(7).await, 0);
    let kept = Some(TYPED.to_owned());
    assert_eq!(
        acme.addresses().await,
        [(expired, None, None), (open, kept, Some("kk".to_owned()))]
    );
}

#[tokio::test]
async fn run_in_background_forgets_addresses_of_expired_invitations() {
    let acme = Workspace::start().await;
    // More than one 500-row batch so the background task has to drain multiple batches.
    let expired_count: i64 = 505;
    let mut tx = acme.store.db().tenant_write(acme.id).await.unwrap();
    sqlx::query(
        r#"
        INSERT INTO invitation (id, tenant_id, place_id, email, locale, role_id, token_hash,
                                invited_by, created_at, expires_at)
        SELECT uuidv7(), $1, $1, $2, 'kk', $3, 'expired-token-' || n::text, $4,
               NOW() - INTERVAL '14 days', NOW() - INTERVAL '7 days'
        FROM generate_series(1, $5) AS n
        "#,
    )
    .bind(acme.id)
    .bind(TYPED)
    .bind(acme.coordinator)
    .bind(acme.head.membership_id)
    .bind(expired_count)
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let (mut still_open, _) = acme.invitation();
    still_open.expires_at = Utc::now() + Duration::days(30);
    let open_id = still_open.id;
    acme.store
        .invite(ByServer, still_open, Utc::now())
        .await
        .unwrap();

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let store = acme.store.clone();
    let background = tokio::spawn(async move {
        let stopped = async { drop(stopped.await) };
        store.run_in_background(&EventsNotNeeded, stopped).await;
    });

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let remaining: i64 = {
            let mut tx = acme.store.db().tenant_read(acme.id).await.unwrap();
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM invitation WHERE id <> $1 AND (email IS NOT NULL OR locale IS NOT NULL)",
            )
            .bind(open_id)
            .fetch_one(tx.conn())
            .await
            .unwrap()
        };
        if remaining == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{remaining} expired invitations still keep their address"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    stop.send(()).unwrap();
    background.await.unwrap();

    let open: (Option<String>, Option<String>) = {
        let mut tx = acme.store.db().tenant_read(acme.id).await.unwrap();
        sqlx::query_as("SELECT email, locale FROM invitation WHERE id = $1")
            .bind(open_id)
            .fetch_one(tx.conn())
            .await
            .unwrap()
    };
    assert_eq!(open, (Some(TYPED.to_owned()), Some("kk".to_owned())));
}

#[tokio::test]
async fn an_organization_neither_reads_tokens_nor_answers_for_the_invited() {
    let acme = Workspace::start().await;
    acme.invited().await;
    for sql in [
        "SELECT token_hash FROM invitation",
        "UPDATE invitation SET expires_at = expires_at WHERE token_hash = 'x'",
        "UPDATE invitation SET accepted_at = NOW()",
        "UPDATE invitation SET role_id = uuidv7()",
        "UPDATE invitation SET requires_second_factor = FALSE",
        "DELETE FROM invitation",
    ] {
        assert_eq!(acme.refusal(sql).await, "42501", "{sql}");
    }
    // A revoked invitation cannot keep the address, whatever the code forgets.
    let kept = acme
        .refusal("UPDATE invitation SET revoked_at = NOW()")
        .await;
    assert_eq!(kept, "23514");
}

#[tokio::test]
async fn requires_second_factor_persists_across_renew_and_applies_on_accept() {
    let acme = Workspace::start().await;
    let (mut invitation, _) = acme.invitation();
    invitation.requires_second_factor = true;
    let id = invitation.id;
    acme.store
        .invite(ByServer, invitation, acme.now)
        .await
        .unwrap();

    let listed = acme
        .store
        .open_invitations(acme.id, acme.now)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].requires_second_factor);

    let (_, renewed_hash) = new_invitation_token();
    let later = acme.now + Duration::days(14);
    acme.store
        .renew_invitation(acme.id, id, renewed_hash.clone(), later, acme.now)
        .await
        .unwrap();
    let listed = acme
        .store
        .open_invitations(acme.id, acme.now)
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].requires_second_factor);

    let member = acme.joins(acme.id, &renewed_hash, acme.now).await.unwrap();
    assert!(member.requires_second_factor);
}

/// & counter-draft acceptance and revocation take the organization queue lock
/// (`change_rights_of`) FIRST, before touching `one_time_values` or `membership`, so concurrent
/// `end_member_as` cannot race under `READ COMMITTED` or deadlock on lock order.
#[tokio::test]
async fn counter_draft_takes_organization_queue_lock_before_consuming_and_supports_revocation() {
    let acme = Workspace::start().await;
    let store = &acme.store;
    let own = acme.id;
    let now = acme.now;
    let actor = Actor {
        person_id: acme.head.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    };

    let (_, tok_register) = new_invitation_token();
    let id_register = Uuid::now_v7();
    store
        .onboard_by_actor(
            actor,
            CounterOnboarding {
                invitation_id: id_register,
                tenant_id: own,
                place_id: own,
                email: Email::parse("counter-reg@example.org").unwrap(),
                display_name: Some("Counter Reg".to_owned()),
                locale: Some("kk".to_owned()),
                role_id: None,
                requires_second_factor: false,
                token_hash: tok_register.clone(),
                expires_at: now + Duration::days(3),
            },
            now,
        )
        .await
        .unwrap();

    let (_, tok_member) = new_invitation_token();
    let id_member = Uuid::now_v7();
    store
        .onboard_by_actor(
            actor,
            CounterOnboarding {
                invitation_id: id_member,
                tenant_id: own,
                place_id: own,
                email: Email::parse("counter-member@example.org").unwrap(),
                display_name: None,
                locale: None,
                role_id: None,
                requires_second_factor: false,
                token_hash: tok_member.clone(),
                expires_at: now + Duration::days(3),
            },
            now,
        )
        .await
        .unwrap();

    // Hold the organization queue lock so any operation that enters the queue first must return
    // `AuthError::Busy` WITHOUT consuming or deleting the `counter_draft`.
    let mut holder = store.db().tenant_write(own).await.unwrap();
    holder.change_rights().await.unwrap();

    let (reg_busy, acc_busy, rev_busy) = tokio::join!(
        store.register_with_counter_draft(own, &tok_register, NewPerson::default(), now),
        store.accept_counter_draft_for_member(own, &tok_member, acme.head.person_id, now),
        store.revoke_invitation_by_actor(own, actor, id_member, now),
    );
    assert!(matches!(reg_busy, Err(AuthError::Busy)), "{reg_busy:?}");
    assert!(matches!(acc_busy, Err(AuthError::Busy)), "{acc_busy:?}");
    assert!(matches!(rev_busy, Err(AuthError::Busy)), "{rev_busy:?}");

    holder.commit().await.unwrap();

    // Both counter drafts remained intact while the queue was locked.
    let drafts = store.open_counter_drafts(own, now).await.unwrap();
    let draft_ids: BTreeSet<Uuid> = drafts.iter().map(|d| d.id).collect();
    assert!(draft_ids.contains(&id_register), "{drafts:?}");
    assert!(draft_ids.contains(&id_member), "{drafts:?}");

    // Revoking `id_member` removes it cleanly; registering with `tok_register` succeeds once.
    store
        .revoke_invitation_by_actor(own, actor, id_member, now)
        .await
        .unwrap();
    let after_revoke = store
        .accept_counter_draft_for_member(own, &tok_member, acme.head.person_id, now)
        .await;
    assert!(
        matches!(after_revoke, Err(AuthError::AccessDenied(_))),
        "{after_revoke:?}"
    );

    let joined = store
        .register_with_counter_draft(own, &tok_register, NewPerson::default(), now)
        .await
        .unwrap();
    assert_eq!(joined.tenant_id, own);
    assert!(
        store
            .open_counter_drafts(own, now)
            .await
            .unwrap()
            .is_empty()
    );
}
