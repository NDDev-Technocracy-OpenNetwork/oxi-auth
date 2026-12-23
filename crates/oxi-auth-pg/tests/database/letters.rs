//! Security letters: who is warned about what, and who sends a letter.

use std::collections::BTreeSet;

use chrono::{DateTime, TimeDelta, Utc};
use oxi_auth_core::external::{ExternalAccount, PersonHere};
use oxi_auth_core::letters::{
    DeviceName, LETTER_LEASE, LETTER_LIFETIME, Occasion, SecurityEvent, SecurityLetter,
};
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::ports::{ContactStore, CredentialStore, LetterStore};
use oxi_auth_core::recovery::{RemovalOutcome, RemovalProof};
use oxi_auth_core::{AuthError, SecretString};
use sqlx::Row;
use uuid::Uuid;

use super::support::{Database, PROJECT_APP, Target, email, member, run, tenant};
use crate::PgAuthStore;
use crate::store::{TAKE_LETTERS, finish_leaving_for_person, set_password};

struct World {
    store: PgAuthStore,
    organization: Uuid,
    alice: Uuid,
    now: DateTime<Utc>,
    database: Database,
}

impl World {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let organization = tenant(&store).await;
        Self {
            alice: member(&store, organization, "alice").await.person_id,
            // What the database keeps of a moment.
            now: DateTime::from_timestamp_micros(Utc::now().timestamp_micros()).unwrap(),
            database,
            store,
            organization,
        }
    }

    fn occasion(&self) -> Occasion {
        Occasion::at(self.now)
    }

    async fn prove(&self, name: &str) -> Uuid {
        let contact = email(name);
        let added = self.store.add_contact(self.alice, &contact, self.now).await;
        let id = added.unwrap().id;
        self.store
            .confirm_contact(self.alice, id, &self.occasion())
            .await
            .unwrap();
        id
    }

    async fn warn(&self, count: usize) {
        for _ in 0..count {
            self.store
                .warn_person(self.alice, SecurityEvent::NewDevice, &self.occasion())
                .await
                .unwrap();
        }
    }

    async fn take(&self, now: DateTime<Utc>) -> Vec<SecurityLetter> {
        self.store.take_letters(now, 50).await.unwrap()
    }

    /// `event: detail > recipients` for everything written up to `at`.
    async fn written_at(&self, at: DateTime<Utc>) -> Vec<String> {
        let letters = self.take(at).await;
        let mut lines = BTreeSet::new();
        for letter in &letters {
            let mut to: Vec<_> = letters
                .iter()
                .filter(|other| (other.event, &other.detail) == (letter.event, &letter.detail))
                .map(|other| other.recipient.key().split('@').next().unwrap())
                .collect();
            to.sort_unstable();
            let detail = letter.detail.as_deref().unwrap_or("-");
            lines.insert(format!(
                "{}: {detail} > {}",
                letter.event.as_str(),
                to.join(" ")
            ));
            self.store.finish_letter(letter.id).await.unwrap();
        }
        lines.into_iter().collect()
    }

    async fn written(&self) -> Vec<String> {
        self.written_at(self.now).await
    }
}

fn account(provider_kind: OAuthProviderKind) -> ExternalAccount {
    ExternalAccount {
        provider_kind,
        issuer: "https://issuer.example".to_owned(),
        subject: "1".to_owned(),
    }
}

/// Whoever takes over an account adds an address of their own and removes the one of the owner.
#[tokio::test]
async fn every_proved_address_is_warned_and_the_removed_one_too() {
    let world = World::start().await;
    let (store, alice) = (&world.store, world.alice);
    let typed = store.add_contact(alice, &email("typed"), world.now).await;
    let hers = store.contacts_of(alice).await.unwrap();
    let hers = hers.iter().find(|contact| contact.is_primary).unwrap().id;
    // Age the owner's email past the 7-day grace window so a thief's fresh address cannot remove
    // it immediately.
    {
        let mut tx = store.db().identity_write().await.unwrap();
        sqlx::query("UPDATE contact SET verified_at = $2 WHERE id = $1")
            .bind(hers)
            .bind(world.now - TimeDelta::days(10))
            .execute(tx.conn())
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let masked = |name: &str| email(name).masked();

    let thief = world.prove("thief").await;
    let added = format!("address_added: {} > alice", masked("thief"));
    assert_eq!(world.written().await, [added]);
    store
        .confirm_contact(alice, thief, &world.occasion())
        .await
        .unwrap();
    assert!(world.written().await.is_empty(), "it was proved before");

    store
        .set_password(alice, SecretString::new("hash"), false, &world.occasion())
        .await
        .unwrap();
    assert_eq!(world.written().await, ["password_changed: - > alice thief"]);

    let RemovalOutcome::Scheduled { leaves_at } = store
        .remove_contact(alice, hers, RemovalProof::default(), &world.occasion())
        .await
        .unwrap()
    else {
        panic!("fresh thief address must defer removal of owner's address");
    };
    let leaving_letters = world.take(world.now).await;
    assert_eq!(leaving_letters.len(), 2);
    assert!(
        leaving_letters
            .iter()
            .all(|l| l.event == SecurityEvent::AddressLeaving && l.until == Some(leaves_at))
    );
    for letter in leaving_letters {
        store.finish_letter(letter.id).await.unwrap();
    }

    assert_eq!(store.finish_leaving_entrances(leaves_at).await.unwrap(), 1);
    let removed = format!("address_removed: {} > alice thief", masked("alice"));
    assert_eq!(world.written_at(leaves_at).await, [removed]);

    store
        .remove_contact(
            alice,
            typed.unwrap().id,
            RemovalProof::default(),
            &Occasion::at(leaves_at),
        )
        .await
        .unwrap();
    assert!(
        world.written_at(leaves_at).await.is_empty(),
        "it opened nothing"
    );
}

#[tokio::test]
async fn external_accounts_are_named_by_their_brand_and_linking_again_is_no_news() {
    let world = World::start().await;
    let (store, alice) = (&world.store, world.alice);
    let who = PersonHere {
        person_id: alice,
        tenant_id: world.organization,
        session: None,
    };
    for (kind, name) in [
        (OAuthProviderKind::GitHub, "GitHub"),
        (OAuthProviderKind::GenericOidc, "-"),
    ] {
        let account = account(kind);
        for expected in [vec![format!("account_linked: {name} > alice")], vec![]] {
            store
                .link_external(who, &account, &world.occasion())
                .await
                .unwrap();
            assert_eq!(world.written().await, expected);
        }
        let outcome = store
            .unlink_external(
                who,
                &account.issuer,
                &account.subject,
                RemovalProof::default(),
                &world.occasion(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, RemovalOutcome::Removed);
        let gone = format!("account_unlinked: {name} > alice");
        assert_eq!(world.written().await, [gone]);
    }
}

#[tokio::test]
async fn an_undone_change_leaves_no_letter() {
    let world = World::start().await;
    let (alice, occasion) = (world.alice, world.occasion());
    let pool = world.database.pool(PROJECT_APP, 2).await;
    let shared = world
        .database
        .connect_shared(&Target::reader(), &pool)
        .await;
    for keep in [false, true] {
        let mut project = pool.begin().await.unwrap();
        shared
            .db()
            .in_identity(&mut project, async |module| {
                set_password(module, alice, &SecretString::new("hash"), false, &occasion).await
            })
            .await
            .unwrap();
        assert!(world.written().await.is_empty(), "before the end");
        if keep {
            project.commit().await.unwrap();
        } else {
            project.rollback().await.unwrap();
        }
        assert_eq!(world.written().await.len(), usize::from(keep));
    }
}

#[tokio::test]
async fn a_letter_remembers_where_it_happened() {
    let world = World::start().await;
    let device = DeviceName::from_user_agent("Firefox/145.0 (Linux)");
    let occasion = world
        .occasion()
        .of_place(world.organization, world.organization)
        .on_site("https://acme.example")
        .from_device(device.clone());
    world
        .store
        .warn_person(world.alice, SecurityEvent::NewDevice, &occasion)
        .await
        .unwrap();
    let letter = world.take(world.now).await.remove(0);
    assert_eq!(letter.place, [world.organization]);
    assert_eq!(letter.site.as_deref(), Some("https://acme.example"));
    assert_eq!(letter.device, Some(device));
    assert_eq!((letter.at, letter.failures), (world.now, 0));
}

/// The second copy asks while the first one is still in the middle.
#[tokio::test]
async fn two_copies_never_get_the_same_letter() {
    let world = World::start().await;
    world.warn(40).await;
    let mut first = world.store.db().identity_write().await.unwrap();
    let taken: Vec<Uuid> = sqlx::query(TAKE_LETTERS)
        .bind(world.now)
        .bind(10_i64)
        .bind(world.now + LETTER_LEASE)
        .fetch_all(first.conn())
        .await
        .unwrap()
        .iter()
        .map(|row| row.get("id"))
        .collect();
    let rest = world.take(world.now).await;
    first.commit().await.unwrap();
    assert!(rest.iter().all(|letter| !taken.contains(&letter.id)));
    assert_eq!((taken.len(), rest.len()), (10, 30), "none is lost");
}

#[tokio::test]
async fn a_letter_of_a_dead_copy_and_a_failed_one_come_back() {
    let world = World::start().await;
    world.warn(1).await;
    let now = world.now;
    let id = world.take(now).await[0].id;
    let almost = TimeDelta::milliseconds(1);
    assert!(world.take(now + LETTER_LEASE - almost).await.is_empty());
    assert_eq!(world.take(now + LETTER_LEASE).await[0].id, id);

    let later = now + TimeDelta::hours(1);
    world.store.put_off_letter(id, later).await.unwrap();
    assert!(world.take(later - almost).await.is_empty());
    let again = world.take(later).await.remove(0);
    assert_eq!((again.id, again.failures), (id, 1));

    world.store.finish_letter(id).await.unwrap();
    assert!(world.take(later + LETTER_LEASE).await.is_empty());
}

#[tokio::test]
async fn a_letter_a_day_old_is_dropped() {
    let world = World::start().await;
    world.warn(3).await;
    let end = world.now + LETTER_LIFETIME;
    assert_eq!(world.store.drop_old_letters(end).await.unwrap(), 0);
    let past = end + TimeDelta::milliseconds(1);
    assert_eq!(world.store.drop_old_letters(past).await.unwrap(), 3);
    assert!(world.take(past).await.is_empty());
}

#[tokio::test]
async fn an_organization_cannot_read_the_letters() {
    let world = World::start().await;
    world.warn(1).await;
    let mut tx = world
        .store
        .db()
        .tenant_read(world.organization)
        .await
        .unwrap();
    let read = sqlx::query("SELECT id FROM security_letter").fetch_all(tx.conn());
    let refused = read.await.map_err(crate::db::map_pg_err);
    assert!(matches!(refused, Err(AuthError::TenantIsolationViolation)));
}

#[tokio::test]
async fn corrupt_poison_rows_are_purged_while_healthy_and_future_version_rows_survive() {
    let world = World::start().await;
    let earlier = world.now - TimeDelta::minutes(10);
    let mut tx = world.store.db().identity_write().await.unwrap();
    // Insert a full batch (25 > limit 20) of corrupt rows ahead of healthy rows.
    for _ in 0..25 {
        sqlx::query(
            "INSERT INTO security_letter (id, person_id, address, event, at, next_try_at)
             VALUES ($1, $2, 'corrupt-no-at-sign', 'password_changed', $3, $3)",
        )
        .bind(Uuid::now_v7())
        .bind(world.alice)
        .bind(earlier)
        .execute(tx.conn())
        .await
        .unwrap();
    }
    // Also insert an unknown future-release event row, which must be skipped without deletion.
    let future_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO security_letter (id, person_id, address, event, at, next_try_at)
         VALUES ($1, $2, 'alice@example.com', 'future_release_event_v3', $3, $3)",
    )
    .bind(future_id)
    .bind(world.alice)
    .bind(world.now)
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();

    world.warn(3).await;

    let taken = world.store.take_letters(world.now, 20).await.unwrap();
    assert_eq!(
        taken.len(),
        3,
        "healthy letters behind poison batch must be returned"
    );

    // All 25 corrupt rows must be purged; the future-release event row must still exist.
    let mut check_tx = world.store.db().identity_write().await.unwrap();
    let corrupt_left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM security_letter WHERE address = 'corrupt-no-at-sign'",
    )
    .fetch_one(check_tx.conn())
    .await
    .unwrap();
    let future_left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM security_letter WHERE id = $1")
        .bind(future_id)
        .fetch_one(check_tx.conn())
        .await
        .unwrap();
    check_tx.commit().await.unwrap();
    assert_eq!(corrupt_left, 0);
    assert_eq!(future_left, 1);
}

/// `finish_leaving_for_person` must clear `leaves_at` ONLY on `AuthError::LastAuthMethodGuard`
/// and propagate any other database error (e.g. `TenantIsolationViolation` / `StoreUnavailable`)
/// without aborting into `25P02` or wiping `leaves_at`.
#[tokio::test]
async fn finish_leaving_cancels_only_on_last_auth_method_guard_and_propagates_db_errors() {
    let world = World::start().await;
    let (store, alice) = (&world.store, world.alice);
    let superuser = world.database.superuser().await;

    // 1. When a due contact is the last remaining way in, `LastAuthMethodGuard` clears `leaves_at`.
    let due = world.now;
    let alice_contact_id = store.contacts_of(alice).await.unwrap()[0].id;
    run(
        &superuser,
        format!(
            "UPDATE auth_reader.contact SET leaves_at = '{due}' WHERE id = '{alice_contact_id}'"
        ),
    )
    .await;
    assert_eq!(store.finish_leaving_entrances(due).await.unwrap(), 0);
    let after_guard = store.contacts_of(alice).await.unwrap();
    assert_eq!(after_guard.len(), 1);
    assert_eq!(
        after_guard[0].leaves_at, None,
        "LastAuthMethodGuard must cancel leaves_at on the last remaining contact"
    );

    // 2. Same for a due external_identity that is the only remaining way in.
    let who = PersonHere {
        person_id: alice,
        tenant_id: world.organization,
        session: None,
    };
    let ext = account(OAuthProviderKind::GitHub);
    store
        .link_external(who, &ext, &world.occasion())
        .await
        .unwrap();
    let other_due = due + TimeDelta::minutes(5);
    run(
        &superuser,
        format!(
            "UPDATE auth_reader.contact SET leaves_at = '{other_due}' WHERE id = '{alice_contact_id}';
             UPDATE auth_reader.external_identity SET leaves_at = '{due}' WHERE person_id = '{alice}';"
        ),
    )
    .await;
    assert_eq!(store.finish_leaving_entrances(due).await.unwrap(), 0);
    let ext_leaves_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT leaves_at FROM auth_reader.external_identity WHERE person_id = $1",
    )
    .bind(alice)
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(
        ext_leaves_at, None,
        "LastAuthMethodGuard must cancel leaves_at on the last remaining external identity"
    );

    // 3. When `keep_a_way_in` hits a real database error (not `LastAuthMethodGuard`),
    //    `finish_leaving_for_person` must propagate that exact error via `?` instead of swallowing
    //    it and hitting `25P02` on `UPDATE ... SET leaves_at = NULL`, and `leaves_at` must remain.
    run(
        &superuser,
        format!(
            "UPDATE auth_reader.contact SET leaves_at = '{due}' WHERE id = '{alice_contact_id}';
             REVOKE SELECT ON auth_reader.external_identity FROM auth_reader_identity;"
        ),
    )
    .await;

    let mut tx = store.db().identity_write().await.unwrap();
    let err = finish_leaving_for_person(&mut tx, alice, &Occasion::at(due))
        .await
        .unwrap_err();
    assert!(
        matches!(err, AuthError::TenantIsolationViolation),
        "expected exact DB error from keep_a_way_in (42501 -> TenantIsolationViolation), got: {err:?}"
    );
    tx.rollback().await.unwrap();

    // Batch runner also propagates the DB error without wiping `leaves_at` on the contact.
    assert!(matches!(
        store.finish_leaving_entrances(due).await,
        Err(AuthError::TenantIsolationViolation)
    ));
    let kept_leaves_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT leaves_at FROM auth_reader.contact WHERE id = $1")
            .bind(alice_contact_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(
        kept_leaves_at,
        Some(due),
        "non-LastAuthMethodGuard DB error must never clear leaves_at"
    );

    run(
        &superuser,
        "GRANT SELECT ON auth_reader.external_identity TO auth_reader_identity",
    )
    .await;
    superuser.close().await;
}
