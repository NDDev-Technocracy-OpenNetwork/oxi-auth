//! What the tables of people, contacts, places, and memberships allow by themselves, whatever the
//! code above them does.

use std::time::Duration;

use oxi_auth_core::AuthError;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::people::{Member, NewContact, NewMembership, NewPerson};
use oxi_auth_core::ports::{
    Actor, ByServer, CredentialStore, MembershipStore, PeopleStore, PlaceStore, RoleStore,
};
use oxi_auth_core::rights::{Confirmation, DenialAnswer};
use oxi_auth_core::{AuthResult, SecretString};
use uuid::Uuid;

use super::support::{Database, Target, code, email, member, person, role_names, tenant};
use crate::{PgAuthStore, Rights, TABLES};

/// Organizations A and B. Alice takes part in both, Bob only in A, Carol only in B.
struct World {
    store: PgAuthStore,
    a: Uuid,
    b: Uuid,
    alice: Member,
    bob: Member,
    carol: Member,
    _database: Database,
}

impl World {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let (a, b) = (tenant(&store).await, tenant(&store).await);
        let alice = member(&store, a, "alice").await;
        let in_b = NewMembership {
            tenant_id: b,
            requires_second_factor: false,
            role: None,
        };
        store
            .add_member(alice.person_id, in_b, chrono::Utc::now())
            .await
            .unwrap();
        Self {
            a,
            b,
            alice,
            bob: member(&store, a, "bob").await,
            carol: member(&store, b, "carol").await,
            store,
            _database: database,
        }
    }

    /// Answer of the database to a statement of organization A. `$1` is Carol, a stranger to it,
    /// `$2` is Bob, `$3` is organization B.
    async fn as_a(&self, sql: &'static str) -> Result<u64, sqlx::Error> {
        let mut tx = self.store.db().tenant_write(self.a).await.unwrap();
        sqlx::query(sql)
            .bind(self.carol.person_id)
            .bind(self.bob.person_id)
            .bind(self.b)
            .execute(tx.conn())
            .await
            .map(|done| done.rows_affected())
    }

    async fn as_identity(&self, sql: &'static str) -> Result<u64, sqlx::Error> {
        let mut tx = self.store.db().identity_write().await.unwrap();
        sqlx::query(sql)
            .bind(self.carol.person_id)
            .bind(self.bob.person_id)
            .bind(self.b)
            .execute(tx.conn())
            .await
            .map(|done| done.rows_affected())
    }

    /// The same, and it stays.
    async fn commit(&self, sql: &'static str) -> Result<u64, sqlx::Error> {
        let mut tx = self.store.db().identity_write().await.unwrap();
        let done = sqlx::query(sql)
            .bind(self.carol.person_id)
            .bind(self.bob.person_id)
            .bind(self.b)
            .execute(tx.conn())
            .await?;
        tx.commit().await.unwrap();
        Ok(done.rows_affected())
    }

    /// When somebody last decided about Carol, and about her membership.
    async fn decided_at(&self) -> [chrono::DateTime<chrono::Utc>; 2] {
        let mut tx = self.store.db().identity_read().await.unwrap();
        let (person, membership) = sqlx::query_as(
            "SELECT p.status_changed_at, m.status_changed_at
             FROM person p JOIN membership m ON m.person_id = p.id WHERE p.id = $1",
        )
        .bind(self.carol.person_id)
        .fetch_one(tx.conn())
        .await
        .unwrap();
        [person, membership]
    }
}

/// `$1`, `$2`, and `$3` have to appear in every statement, or PostgreSQL cannot tell their types.
macro_rules! sql {
    ($text:literal) => {
        concat!(
            "WITH given AS (SELECT $1::uuid AS carol, $2::uuid AS bob, $3::uuid AS b) ",
            $text
        )
    };
}

#[tokio::test]
async fn organization_cannot_write_a_stranger_into_its_people() {
    let world = World::start().await;
    for (sql, refusal) in [
        (
            sql!(
                "INSERT INTO membership (id, tenant_id, person_id)
                  SELECT uuidv7(), current_setting('app.tenant_id')::uuid, carol FROM given"
            ),
            "42501",
        ),
        (
            sql!("UPDATE membership SET person_id = carol FROM given WHERE person_id = bob"),
            "42501",
        ),
        (
            sql!("UPDATE membership SET tenant_id = b FROM given"),
            "42501",
        ),
        (
            sql!("UPDATE person SET display_name = 'x' FROM given"),
            "42501",
        ),
        (sql!("SELECT created_at FROM person, given"), "42501"),
        (sql!("SELECT merged_into FROM person, given"), "42501"),
        (sql!("UPDATE place SET id = uuidv7() FROM given"), "42501"),
        (
            sql!("UPDATE place SET created_at = now() FROM given"),
            "42501",
        ),
        (
            sql!("INSERT INTO tenant_access (tenant_id) SELECT uuidv7() FROM given"),
            "42501",
        ),
        (
            sql!(
                "INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name)
                  SELECT uuidv7(), b, b, ARRAY[b], 'branch', 'planted' FROM given"
            ),
            "42501",
        ),
    ] {
        assert_eq!(code(world.as_a(sql).await), refusal, "{sql}");
    }
}

/// Profiles, passwords, second factors, and external accounts are out of reach of an organization:
/// no command of its administrator can change them for somebody else.
#[tokio::test]
async fn closed_tables_answer_the_tenant_mode_with_a_refusal() {
    let world = World::start().await;
    let closed: Vec<&str> = TABLES
        .iter()
        .filter(|table| table.tenant == Rights::None)
        .map(|table| table.name)
        .collect();
    for expected in ["contact", "password_credential"] {
        assert!(closed.contains(&expected), "{closed:?}");
    }
    for table in closed {
        let mut tx = world.store.db().tenant_read(world.a).await.unwrap();
        let sql = format!("SELECT count(*) FROM {table}");
        let read = sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(tx.conn())
            .await;
        assert_eq!(code(read), "42501", "{table}");
    }
}

#[tokio::test]
async fn names_are_visible_while_the_membership_lasts() {
    let world = World::start().await;
    let seen = async || {
        let page = world.store.members_page(world.a, None, 10).await.unwrap();
        page.into_iter().map(|m| m.person_id).collect::<Vec<_>>()
    };
    assert_eq!(seen().await, [world.alice.person_id, world.bob.person_id]);
    world
        .store
        .end_member(
            ByServer,
            world.a,
            world.bob.membership_id,
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    assert_eq!(seen().await, [world.alice.person_id]);
    let bob = world.store.find_member(world.a, world.bob.person_id).await;
    assert!(bob.unwrap().is_none());
}

/// A change of rights keeps other changes waiting and lets everything else pass.
#[tokio::test]
async fn change_of_rights_does_not_stop_people_from_joining() {
    let world = World::start().await;
    let mut tx = world.store.db().tenant_write(world.a).await.unwrap();
    tx.change_rights().await.unwrap();
    let joined = tokio::time::timeout(
        Duration::from_secs(2),
        member(&world.store, world.a, "dana"),
    );
    joined.await.expect("a new member waits for the queue");
    let second = world
        .store
        .put_places(ByServer, world.a, Vec::new(), chrono::Utc::now());
    let waits = tokio::time::timeout(Duration::from_millis(300), second).await;
    assert!(waits.is_err(), "a change of places passes the queue");
    // Alice takes part in A and in B: blocking her changes the rights at both.
    let block = world
        .store
        .block_person(world.alice.person_id, chrono::Utc::now());
    let waits = tokio::time::timeout(Duration::from_millis(300), block).await;
    assert!(waits.is_err(), "a block passes the queue");
    tx.commit().await.unwrap();
}

/// Somebody types the address of another person. The owner of the address does not notice.
#[tokio::test]
async fn unproved_address_does_not_stand_in_the_way_of_its_owner() {
    let world = World::start().await;
    let hash = SecretString::from("not a real digest");
    let stranger = NewPerson {
        contacts: vec![NewContact::unverified(email("dana"))],
        password_hash: Some(hash.clone()),
        ..NewPerson::default()
    };
    let join = || NewMembership {
        tenant_id: world.a,
        requires_second_factor: false,
        role: None,
    };
    let now = chrono::Utc::now();
    world
        .store
        .create_member(stranger, join(), now)
        .await
        .unwrap();
    let who = async || {
        let found = world.store.find_for_password(world.a, &email("dana")).await;
        found.unwrap().map(|subject| subject.member.person_id)
    };
    assert_eq!(who().await, None, "an unproved address signs nobody in");

    let owner = NewPerson {
        password_hash: Some(hash),
        ..person("dana")
    };
    let owner = world.store.create_member(owner, join(), now).await.unwrap();
    assert_eq!(who().await, Some(owner.person_id));
    let late = world.store.create_person(person("dana"), now).await;
    assert!(matches!(late, Err(AuthError::ContactTaken)), "{late:?}");
}

#[tokio::test]
async fn two_people_who_prove_one_address_at_once_do_not_both_get_it() {
    let world = World::start().await;
    let add = |person_id: Uuid| {
        let db = world.store.db().clone();
        async move {
            let mut tx = db.identity_write().await?;
            let result = sqlx::query(
                "INSERT INTO contact (id, person_id, kind, entered, value_key, verified_at)
                 VALUES (uuidv7(), $1, 'email', 'e@x.example', 'e@x.example', now())",
            )
            .bind(person_id)
            .execute(tx.conn())
            .await
            .map_err(crate::db::map_pg_err);
            // Hold the row, so that the other one has to wait for the outcome.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let result: AuthResult<()> = result.map(|_| ());
            tx.finish(result).await
        }
    };
    let (first, second) = tokio::join!(add(world.alice.person_id), add(world.bob.person_id));
    assert!(first.is_ok() != second.is_ok(), "{first:?} {second:?}");
}

/// The tables of merging and erasure do not exist yet. What they need from a person
/// and a contact does.
#[tokio::test]
async fn merged_and_erased_people_fit_the_tables() {
    let world = World::start().await;
    // Bob typed the address of Carol once and never proved it.
    let typed = sql!(
        "INSERT INTO contact (id, person_id, kind, entered, value_key)
          SELECT uuidv7(), bob, 'email', entered, value_key
          FROM contact, given WHERE person_id = carol"
    );
    assert_eq!(world.commit(typed).await.unwrap(), 1);
    assert_eq!(code(world.as_identity(typed).await), "23505", "typed twice");
    let mut tx = world.store.db().identity_write().await.unwrap();
    for sql in [
        sql!("UPDATE membership SET person_id = bob FROM given WHERE person_id = carol"),
        sql!(
            "UPDATE contact SET person_id = bob, use = 'former', is_primary = false
              FROM given WHERE person_id = carol"
        ),
        sql!("UPDATE person SET status = 'merged', merged_into = bob FROM given WHERE id = carol"),
    ] {
        let done = sqlx::query(sql)
            .bind(world.carol.person_id)
            .bind(world.bob.person_id)
            .bind(world.b)
            .execute(tx.conn())
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1, "{sql}");
    }
    tx.commit().await.unwrap();
    let store = &world.store;
    let carol = store.find_person(world.carol.person_id).await.unwrap();
    assert_eq!(carol.unwrap().merged_into, Some(world.bob.person_id));
    // Her address is taken for good and signs nobody in.
    let hers = store.find_member_by_contact(world.b, &email("carol")).await;
    assert!(hers.unwrap().is_none());
    let taken = store
        .create_person(person("carol"), chrono::Utc::now())
        .await;
    assert!(matches!(taken, Err(AuthError::ContactTaken)), "{taken:?}");
    // Bob proves it now: the former row signs in again, a second proved one is impossible.
    let second =
        sql!("UPDATE contact SET verified_at = now() FROM given WHERE verified_at IS NULL");
    assert_eq!(code(world.as_identity(second).await), "23505");
    let again = sql!("UPDATE contact SET use = 'sign_in' FROM given WHERE use = 'former'");
    assert_eq!(world.commit(again).await.unwrap(), 1);
    let his = store.find_member_by_contact(world.b, &email("carol")).await;
    assert_eq!(his.unwrap().unwrap().person_id, world.bob.person_id);

    for (sql, refusal) in [
        (
            sql!("UPDATE person SET merged_into = NULL FROM given WHERE id = carol"),
            "23514",
        ),
        (
            sql!("UPDATE person SET merged_into = id FROM given WHERE id = carol"),
            "23514",
        ),
        (
            sql!(
                "UPDATE person SET status = 'erased', display_name = 'x' FROM given WHERE id = bob"
            ),
            "23514",
        ),
        (
            sql!("DELETE FROM person USING given WHERE id = bob"),
            "42501",
        ),
    ] {
        assert_eq!(code(world.as_identity(sql).await), refusal, "{sql}");
    }
    let erased = world
        .as_identity(sql!(
            "UPDATE person SET status = 'erased', display_name = NULL, name_confirmed_at = NULL,
                               locale = NULL
             FROM given WHERE id IN (bob, carol)"
        ))
        .await;
    assert_eq!(erased.unwrap(), 2);
}

/// A newer version stores contacts of a kind this one has never heard of.
#[tokio::test]
async fn contact_of_an_unknown_kind_is_passed_over() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let organization = tenant(&store).await;
    let alice = member(&store, organization, "alice").await;
    let superuser = database.superuser().await;
    sqlx::raw_sql("ALTER TABLE auth_reader.contact DROP CONSTRAINT contact_kind")
        .execute(&superuser)
        .await
        .unwrap();
    let mut tx = store.db().identity_write().await.unwrap();
    sqlx::query(
        "INSERT INTO contact (id, person_id, kind, entered, value_key, verified_at, is_primary)
         VALUES (uuidv7(), $1, 'card', '0042', '0042', now(), true)",
    )
    .bind(alice.person_id)
    .execute(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let name = store.account_name(alice.person_id).await.unwrap();
    assert_eq!(name.as_deref(), Some(email("alice").entered()));
    let found = store.find_for_password(organization, &email("alice")).await;
    assert_eq!(found.unwrap().unwrap().member.person_id, alice.person_id);
}

/// A blocked owner may be unblocked and is an owner again, so an organization whose owners are all
/// blocked keeps at least one of them. While somebody else works, a blocked one can be let go.
#[tokio::test]
async fn blocked_owners_are_still_owners() {
    let world = World::start().await;
    let (store, now) = (&world.store, chrono::Utc::now());
    let (alice, bob) = (world.alice.membership_id, world.bob.membership_id);
    let refused = |what: &str, result: AuthResult<()>| {
        assert!(
            matches!(result, Err(AuthError::LastOwnerGuard)),
            "{what}: {result:?}"
        );
    };

    // Bob cannot do anything, so Alice is the only one who works.
    store.block_person(world.bob.person_id, now).await.unwrap();
    let left = store.suspend_member(ByServer, world.a, alice, now).await;
    refused("the only working owner", left);

    store
        .block_person(world.alice.person_id, now)
        .await
        .unwrap();
    store
        .suspend_member(ByServer, world.a, alice, now)
        .await
        .unwrap();
    refused(
        "suspended",
        store.suspend_member(ByServer, world.a, bob, now).await,
    );
    refused(
        "shown out",
        store.end_member(ByServer, world.a, bob, now).await,
    );
    // Only an owner who works takes this role away, so a blocked one cannot give it up either.
    let mut tx = store.db().tenant_read(world.a).await.unwrap();
    let ownership: Uuid = sqlx::query_scalar(
        "SELECT id FROM role_assignment
         WHERE membership_id = $1 AND is_owner AND revoked_at IS NULL",
    )
    .bind(bob)
    .fetch_one(tx.conn())
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let himself = Actor {
        person_id: world.bob.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let demoted = store.revoke_assignment(world.a, himself, ownership).await;
    assert!(
        matches!(&demoted, Err(AuthError::Denied(why)) if why.for_caller() == DenialAnswer::AccountInactive),
        "{demoted:?}"
    );
    store
        .unblock_person(world.bob.person_id, now)
        .await
        .unwrap();
    let back = store.find_member(world.a, world.bob.person_id).await;
    let back = back.unwrap().unwrap();
    assert!(back.is_active());
    assert_eq!(role_names(store, &back).await, ["Owner"]);
    refused(
        "back at work",
        store.end_member(ByServer, world.a, bob, now).await,
    );
}

/// The one who asked to be erased cannot sign in from that moment, and an administrator does not
/// bring them back by lifting a block.
#[tokio::test]
async fn leaving_person_is_out_until_they_come_back() {
    let world = World::start().await;
    let leave = sql!("UPDATE person SET status = 'leaving' FROM given WHERE id = bob");
    assert_eq!(world.commit(leave).await.unwrap(), 1);
    let store = &world.store;
    let bob = store.find_member(world.a, world.bob.person_id).await;
    assert!(!bob.unwrap().unwrap().is_active());
    let lifted = store
        .unblock_person(world.bob.person_id, chrono::Utc::now())
        .await;
    assert!(matches!(lifted, Err(AuthError::NotFound(_))), "{lifted:?}");
    let merged = sql!("UPDATE person SET merged_into = carol FROM given WHERE id = bob");
    assert_eq!(code(world.as_identity(merged).await), "23514");
}

/// Nothing new appears at a record that was merged or erased, also when that happens at the same
/// moment: the hash of a password would outlive the erasure.
#[tokio::test]
async fn nothing_is_written_to_a_merged_or_erased_person() {
    let world = World::start().await;
    let (store, bob) = (&world.store, world.bob.person_id);
    let hash = || SecretString::from("not a real digest");
    let into_b = || NewMembership {
        tenant_id: world.b,
        requires_second_factor: false,
        role: None,
    };
    let now = chrono::Utc::now();
    let refused = |what: &str, result: AuthResult<()>| {
        assert!(
            matches!(result, Err(AuthError::NotFound(_))),
            "{what}: {result:?}"
        );
    };

    let mut merge = store.db().identity_write().await.unwrap();
    sqlx::query("UPDATE person SET status = 'merged', merged_into = $2 WHERE id = $1")
        .bind(bob)
        .bind(world.alice.person_id)
        .execute(merge.conn())
        .await
        .unwrap();
    let ends = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        merge.commit().await.unwrap();
    };
    let occasion = Occasion::at(now);
    let (password, membership, ()) = tokio::join!(
        store.set_password(bob, hash(), false, &occasion),
        store.add_member(bob, into_b(), now),
        ends,
    );
    refused("a password during a merge", password.map(|_| ()));
    refused("a membership during a merge", membership.map(|_| ()));

    let erase = sql!(
        "UPDATE person SET status = 'erased', merged_into = NULL, display_name = NULL,
                           name_confirmed_at = NULL, locale = NULL
          FROM given WHERE id = bob"
    );
    assert_eq!(world.commit(erase).await.unwrap(), 1);
    let password = store
        .set_password(bob, hash(), false, &Occasion::at(now))
        .await;
    refused("a password after an erasure", password.map(|_| ()));
    let membership = store.add_member(bob, into_b(), now).await;
    refused("a membership after an erasure", membership.map(|_| ()));
    let left = world
        .as_identity(sql!(
            "SELECT 1 FROM password_credential, given WHERE person_id = bob"
        ))
        .await;
    assert_eq!(left.unwrap(), 0, "a password hash stayed");
}

/// Undoing a merge must not lift a block somebody has put again since, so a command counts even
/// when the status was the same already.
#[tokio::test]
async fn every_command_about_a_status_leaves_its_time() {
    let world = World::start().await;
    let (store, b) = (&world.store, world.b);
    let (person, member) = (world.carol.person_id, world.carol.membership_id);
    // The last owner cannot be stopped.
    super::support::member(store, b, "owner").await;
    let start = chrono::DateTime::from_timestamp(4_000_000_000, 0).unwrap();
    let at = |step: i64| start + chrono::Duration::seconds(step);

    store.block_person(person, at(1)).await.unwrap();
    store.block_person(person, at(2)).await.unwrap();
    let before = world.decided_at().await;
    assert_eq!(before[0], at(2));
    store.sign_out_everywhere(person, at(3)).await.unwrap();
    assert_eq!(world.decided_at().await, before);
    store.unblock_person(person, at(4)).await.unwrap();
    assert_eq!(world.decided_at().await, [at(4), before[1]]);

    let mut step = 10;
    let mut decided = async |result: AuthResult<()>| {
        result.unwrap();
        assert_eq!(world.decided_at().await, [at(4), at(step)]);
        step += 1;
    };
    decided(store.suspend_member(ByServer, b, member, at(10)).await).await;
    decided(store.suspend_member(ByServer, b, member, at(11)).await).await;
    decided(store.resume_member(ByServer, b, member, at(12)).await).await;
    decided(store.end_member(ByServer, b, member, at(13)).await).await;
    let back = NewMembership {
        tenant_id: b,
        requires_second_factor: false,
        role: None,
    };
    decided(store.add_member(person, back, at(14)).await.map(|_| ())).await;
    store.sign_out_here(b, member, at(20)).await.unwrap();
    assert_eq!(world.decided_at().await, [at(4), at(14)]);
}
