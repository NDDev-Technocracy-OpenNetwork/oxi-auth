//! Everything that takes locks, at once: nobody waits in a circle and nobody waits for long.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::people::{NewMembership, StartingRole};
use oxi_auth_core::ports::{
    Actor, ByServer, CredentialStore, MembershipStore, NewAssignment, PeopleStore, PlaceSpec,
    PlaceStore, RoleHolder, RoleStore,
};
use oxi_auth_core::rights::Confirmation;
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use uuid::Uuid;

use super::support::{Database, READER_APP, READER_APP_IDENTITY, Target, member, tenant};
use crate::store::rights_of_membership;
use crate::{AuthDb, PgAuthStore};

const TASKS: u64 = 16;
const LASTS: Duration = Duration::from_secs(3);
/// A busy machine gets more time to make enough changes.
const AT_MOST: Duration = Duration::from_secs(30);
const ENOUGH: u32 = 100;

/// Three organizations with the same six people, all of them owners.
struct World {
    store: PgAuthStore,
    organizations: Vec<Uuid>,
    people: Vec<Uuid>,
    /// Organization and membership.
    memberships: Vec<(Uuid, Uuid)>,
    /// Two places of the first organization, and a third one that moves between them.
    places: [Uuid; 3],
}

impl World {
    async fn start(database: &Database) -> Self {
        let target = Target::reader();
        let pools = database.separate(READER_APP, 16, READER_APP_IDENTITY, 16);
        let db = AuthDb::connect(target.schema, target.rule, pools, target.catalog)
            .await
            .unwrap();
        let store = PgAuthStore::new(db);
        let mut organizations = Vec::new();
        for _ in 0..3 {
            organizations.push(tenant(&store).await);
        }
        let (mut people, mut memberships) = (Vec::new(), Vec::new());
        for number in 0..6 {
            let somebody = member(&store, organizations[0], &format!("p{number}")).await;
            memberships.push((organizations[0], somebody.membership_id));
            people.push(somebody.person_id);
            for organization in &organizations[1..] {
                let joined = store
                    .add_member(somebody.person_id, owner(*organization), Utc::now())
                    .await
                    .unwrap();
                memberships.push((*organization, joined.membership_id));
            }
        }
        let places = [Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7()];
        let root = organizations[0];
        let tree = vec![
            place(places[0], root),
            place(places[1], root),
            place(places[2], places[0]),
        ];
        store
            .put_places(ByServer, root, tree, Utc::now())
            .await
            .unwrap();
        Self {
            store,
            organizations,
            people,
            memberships,
            places,
        }
    }

    async fn toggle_owner(&self, tenant_id: Uuid, by: Uuid, whom: Uuid) -> AuthResult<()> {
        let (store, now) = (&self.store, Utc::now());
        let actor = Actor {
            person_id: by,
            confirmation: Confirmation::Fresh,
            session: None,
        }
        .into();
        let mut tx = store.db().tenant_read(tenant_id).await?;
        let held = rights_of_membership(&mut tx, tenant_id, whom, &[], now).await?;
        tx.commit().await?;
        if let Some(row) = held.rows.assignments.first() {
            return store
                .revoke_assignment(tenant_id, actor, row.id)
                .await
                .map(|_| ());
        }
        let roles = store.roles_of(tenant_id).await?;
        let role = roles.iter().find(|role| role.is_owner).unwrap();
        let assignment = NewAssignment {
            holder: RoleHolder::Member(whom),
            role_id: role.id,
            place_id: tenant_id,
            expires_at: None,
        };
        store
            .assign_role(tenant_id, actor, assignment)
            .await
            .map(|_| ())
    }

    /// One operation, chosen by a number.
    async fn step(&self, number: usize) -> AuthResult<()> {
        let (store, now) = (&self.store, Utc::now());
        let person = self.people[number / 16 % self.people.len()];
        let (organization, membership) = self.memberships[number / 128 % self.memberships.len()];
        match number % 14 {
            0 => store.block_person(person, now).await,
            1 | 2 => store.unblock_person(person, now).await,
            3 => {
                store
                    .suspend_member(ByServer, organization, membership, now)
                    .await
            }
            4 | 5 => {
                store
                    .resume_member(ByServer, organization, membership, now)
                    .await
            }
            6 => {
                store
                    .end_member(ByServer, organization, membership, now)
                    .await
            }
            7 | 8 => store
                .add_member(person, owner(organization), now)
                .await
                .map(|_| ()),
            // One owner gives the role to another member or takes it away.
            9 => self.toggle_owner(organization, person, membership).await,
            10 => store.sign_out_here(organization, membership, now).await,
            11 => store
                .set_password(person, SecretString::new("hash"), false, &Occasion::at(now))
                .await
                .map(|_| ()),
            12 => store.sign_out_everywhere(person, now).await.map(|_| ()),
            _ => {
                let moved = vec![place(self.places[2], self.places[number / 16 % 2])];
                store
                    .put_places(ByServer, self.organizations[0], moved, now)
                    .await
            }
        }
    }
}

fn owner(tenant_id: Uuid) -> NewMembership {
    NewMembership {
        tenant_id,
        requires_second_factor: false,
        role: Some(StartingRole::OwnerByServer),
    }
}

fn place(id: Uuid, parent_id: Uuid) -> PlaceSpec {
    PlaceSpec {
        id,
        parent_id,
        kind: "branch".to_owned(),
        name: "Branch".to_owned(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_at_once_neither_deadlock_nor_leave_an_organization_without_an_owner() {
    let database = Database::with(&Target::reader()).await;
    let world = Arc::new(World::start(&database).await);
    let refusals: Arc<Mutex<BTreeMap<String, u32>>> = Arc::default();
    let (started, made) = (Instant::now(), Arc::new(AtomicU32::new(0)));
    let mut tasks = tokio::task::JoinSet::new();
    for task in 1..=TASKS {
        let (world, refusals) = (Arc::clone(&world), Arc::clone(&refusals));
        let made = Arc::clone(&made);
        tasks.spawn(async move {
            // A linear congruential generator: the same choices in every run.
            let mut state = task;
            while started.elapsed() < LASTS
                || (made.load(Ordering::Relaxed) <= ENOUGH && started.elapsed() < AT_MOST)
            {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                match world.step(usize::try_from(state >> 40).unwrap()).await {
                    Ok(()) => {
                        made.fetch_add(1, Ordering::Relaxed);
                    }
                    // Ordinary answers: somebody else was faster, or a slow machine made one wait.
                    // A deadlock says `Busy` as well and is counted below.
                    Err(
                        AuthError::Conflict(_)
                        | AuthError::NotFound(_)
                        | AuthError::LastOwnerGuard
                        | AuthError::Denied(_)
                        | AuthError::Refused(_)
                        | AuthError::Busy,
                    ) => {}
                    Err(err) => {
                        *refusals
                            .lock()
                            .unwrap()
                            .entry(format!("{err:?}"))
                            .or_default() += 1;
                    }
                }
            }
        });
    }
    tasks.join_all().await;
    let done = made.load(Ordering::Relaxed);
    assert!(done > ENOUGH, "only {done} changes went through");
    assert_eq!(*refusals.lock().unwrap(), BTreeMap::new());

    // A connection reports what it has counted when it closes.
    world.store.close().await;
    let superuser = database.superuser().await;
    let deadlocks: i64 = sqlx::query_scalar(
        "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(deadlocks, 0);

    let abandoned: Vec<Uuid> = sqlx::query_scalar(
        "SELECT tenant_id FROM auth_reader.tenant_access a
         WHERE NOT EXISTS (SELECT FROM auth_reader.membership m
                           JOIN auth_reader.role_assignment r ON r.membership_id = m.id
                           WHERE m.tenant_id = a.tenant_id AND m.status = 'active'
                             AND r.is_owner AND r.revoked_at IS NULL)",
    )
    .fetch_all(&superuser)
    .await
    .unwrap();
    assert!(abandoned.is_empty(), "without an owner: {abandoned:?}");
}
