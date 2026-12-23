//! Rights read from the tables: random worlds against the oracle of the calculation.
//!
//! To repeat a failed world: `RIGHTS_SEED=<number> RIGHTS_WORLDS=1`.

use std::fmt::Write;

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::rights::{Access, Confirmation, HeldRights, Question, Rights};
use rand::SeedableRng;
use rand::rngs::StdRng;
use sqlx::{AssertSqlSafe, Postgres, Transaction};
use uuid::Uuid;

use super::support::{Database, PROJECT_APP, Target};
use crate::PgAuthStore;
use crate::store::{rights_of, rights_of_service};

#[path = "../../../oxi-auth-core/tests/rights/adapter.rs"]
pub mod adapter;
#[path = "../../../oxi-auth-core/tests/rights/generate.rs"]
pub mod generate;
#[path = "../../../oxi-auth-core/tests/rights/oracle.rs"]
pub mod oracle;
#[path = "../../../oxi-auth-core/tests/rights/oracle_changes.rs"]
pub mod oracle_changes;
#[path = "../../../oxi-auth-core/tests/rights/world.rs"]
pub mod world;

use adapter::{agree, now, told, uuid};
use oracle::Asked;
use world::{Id, State, Until, World};

const OWNER: Id = 50;

/// One number for one thing of one organization: the same role or service of the test world stands
/// in both.
fn inside(root: Id, id: Id) -> Uuid {
    uuid(root * 1_000 + id)
}

/// Leave out what the tables refuse, other tests prove that they do.
fn storable(mut world: World) -> World {
    for person in world.members.clone() {
        let first = world.members.iter().find(|m| m.person == person.person);
        let blocked = first.is_some_and(|m| m.blocked);
        for member in &mut world.members {
            if member.person == person.person {
                // A person is blocked everywhere at once, a service is only switched off.
                member.blocked = blocked && !member.service;
                if member.service && member.state == State::Ended {
                    member.state = State::Suspended;
                }
            }
        }
    }
    let service = |world: &World, person, spot| {
        let member = world.member(person, world.root_of(spot));
        member.is_some_and(|member| member.service)
    };
    let given = world.given.clone();
    world.given = given
        .into_iter()
        .filter(|row| {
            row.role != OWNER
                || (world.root_of(row.spot) == row.spot && !service(&world, row.person, row.spot))
        })
        .collect();
    let own = world.own.clone();
    world.own = own
        .into_iter()
        .filter(|row| !service(&world, row.person, row.spot))
        .collect();
    world
}

fn at(moment: DateTime<Utc>) -> String {
    format!("'{}'", moment.to_rfc3339())
}

/// `expires_at` and `revoked_at`.
fn term(until: Until) -> String {
    let end = until.end.map(|hours| at(now() + Duration::hours(hours)));
    let revoked = until.revoked.then(|| at(now() - Duration::hours(1)));
    let null = || "NULL".to_owned();
    format!(
        "{}, {}",
        end.unwrap_or_else(null),
        revoked.unwrap_or_else(null)
    )
}

fn codes(codes: &[String]) -> String {
    format!("'{{{}}}'", codes.join(","))
}

/// The world as rows. Services are written by their organizations, the rest by the identity mode.
fn rows(world: &World) -> (String, Vec<(Id, String)>) {
    let mut sql = String::new();
    let mut people: Vec<Id> = world.members.iter().map(|m| m.person).collect();
    people.sort_unstable();
    people.dedup();
    for person in people {
        let blocked = world
            .members
            .iter()
            .any(|m| m.person == person && m.blocked);
        let status = if blocked { "blocked" } else { "active" };
        writeln!(
            sql,
            "INSERT INTO person (id, status) VALUES ('{}', '{status}');",
            uuid(person)
        )
        .unwrap();
    }
    for spot in &world.spots {
        let (id, root) = (uuid(spot.id), uuid(world.root_of(spot.id)));
        let status = if spot.open { "active" } else { "suspended" };
        let (parent, path) = match spot.above {
            None => {
                writeln!(
                    sql,
                    "INSERT INTO tenant_access (tenant_id) VALUES ('{id}');"
                )
                .unwrap();
                ("NULL".to_owned(), "'{}'".to_owned())
            }
            Some(above) => (
                format!("'{}'", uuid(above)),
                format!("(SELECT path FROM place WHERE id = '{}')", uuid(above)),
            ),
        };
        writeln!(
            sql,
            "INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name, status)
             VALUES ('{id}', '{root}', {parent}, {path}, 'k', 'n', '{status}');"
        )
        .unwrap();
    }
    let mut services = Vec::new();
    for member in &world.members {
        let (id, root) = (inside(member.root, member.person), uuid(member.root));
        if member.service {
            services.push((
                member.root,
                format!(
                    "INSERT INTO service_client (id, tenant_id, client_id, name, status)
                     VALUES ('{id}', '{root}', '{id}', 's', '{}');",
                    if member.state == State::Active {
                        "active"
                    } else {
                        "disabled"
                    }
                ),
            ));
            continue;
        }
        let (status, ended) = match member.state {
            State::Active => ("active", "NULL".to_owned()),
            State::Suspended => ("suspended", "NULL".to_owned()),
            State::Ended => ("ended", at(now())),
        };
        writeln!(
            sql,
            "INSERT INTO membership (id, tenant_id, person_id, status, ended_at)
             VALUES ('{id}', '{root}', '{}', '{status}', {ended});",
            uuid(member.person)
        )
        .unwrap();
    }
    for root in [100, 200] {
        for role in &world.roles {
            writeln!(
                sql,
                "INSERT INTO role (id, tenant_id, name, is_owner, permissions)
                 VALUES ('{}', '{}', 'role {}', {}, {});",
                inside(root, role.id),
                uuid(root),
                role.id,
                role.owner,
                codes(&role.codes)
            )
            .unwrap();
        }
    }
    (sql, services)
}

fn assignments(world: &World) -> String {
    let mut sql = String::new();
    for row in &world.given {
        let root = world.root_of(row.spot);
        let service = world.member(row.person, root).is_some_and(|m| m.service);
        let holder = if service {
            "service_client_id"
        } else {
            "membership_id"
        };
        writeln!(
            sql,
            "INSERT INTO role_assignment
                 (id, tenant_id, {holder}, role_id, is_owner, place_id, expires_at, revoked_at)
             VALUES ('{}', '{}', '{}', '{}', {}, '{}', {});",
            uuid(row.id),
            uuid(root),
            inside(root, row.person),
            inside(root, row.role),
            row.role == OWNER,
            uuid(row.spot),
            term(row.until)
        )
        .unwrap();
    }
    for row in &world.own {
        let root = world.root_of(row.spot);
        writeln!(
            sql,
            "INSERT INTO personal_permission
                 (id, tenant_id, membership_id, permission, effect, place_id, expires_at, revoked_at)
             VALUES ('{}', '{}', '{}', '{}', '{}', '{}', {});",
            uuid(row.id),
            uuid(root),
            inside(root, row.person),
            row.code,
            if row.deny { "deny" } else { "add" },
            uuid(row.spot),
            term(row.until)
        )
        .unwrap();
    }
    sql
}

async fn store_world(store: &PgAuthStore, project: &mut Transaction<'_, Postgres>, world: &World) {
    let (first, services) = rows(world);
    let mut tx = store.db().identity_in(project).await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(first))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    for (root, sql) in services {
        let mut tx = store.db().tenant_in(project, uuid(root)).await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(sql))
            .execute(tx.conn())
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    let mut tx = store.db().identity_in(project).await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(assignments(world)))
        .execute(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// Ask through the tables, as a request of the organization does.
async fn ask(
    store: &PgAuthStore,
    project: &mut Transaction<'_, Postgres>,
    world: &World,
    asked: &Asked,
) -> Access {
    let root = uuid(asked.root);
    let service = world
        .member(asked.person, asked.root)
        .is_some_and(|member| member.service);
    let places = [uuid(asked.spot)];
    let mut tx = store.db().tenant_in(project, root).await.unwrap();
    let held: HeldRights = if service {
        let id = inside(asked.root, asked.person);
        rights_of_service(&mut tx, root, &id.to_string(), &places, now()).await
    } else {
        rights_of(&mut tx, root, uuid(asked.person), &places, now()).await
    }
    .unwrap();
    tx.commit().await.unwrap();
    let catalog = world.catalog();
    let question = Question {
        permission: &asked.code,
        place: uuid(asked.spot),
        confirmation: if asked.fresh {
            Confirmation::Fresh
        } else {
            Confirmation::Absent
        },
    };
    match asked.task.map(|task| world.delegation_row(task)) {
        Some(mut task) => {
            // A delegation names its person, and here a service has a number of its own.
            if task.person_id == uuid(asked.person) {
                task.person_id = held.rows.person_id;
            }
            Rights::of_agent(&catalog, &held.rows, &task, held.at).check(&held.places, question)
        }
        None => held.check(&catalog, question),
    }
}

fn setting(name: &str) -> Option<u64> {
    std::env::var(name).ok()?.parse().ok()
}

#[tokio::test]
async fn random_worlds_in_the_database_agree_with_the_oracle() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let pool = database.pool(PROJECT_APP, 1).await;
    let store = database.connect_shared(&target, &pool).await;
    let first = setting("RIGHTS_SEED").unwrap_or_else(|| u64::from(rand::random::<u32>()));
    let worlds = setting("RIGHTS_WORLDS").unwrap_or(250);
    let mut met = std::collections::BTreeMap::<&str, usize>::new();
    for seed in first..first + worlds {
        let mut rng = StdRng::seed_from_u64(seed);
        let world = storable(generate::world(&mut rng));
        let mut project = pool.begin().await.unwrap();
        store_world(&store, &mut project, &world).await;
        for _ in 0..6 {
            let asked = generate::question(&mut rng, &world);
            let access = ask(&store, &mut project, &world, &asked).await;
            let mut expected = world.answer(&asked);
            // The tenant mode cannot tell a foreign place from one that does not exist.
            if expected.kind == "other_organization" {
                expected.kind = "unknown_place";
            }
            assert!(
                agree(&access, &expected),
                "RIGHTS_SEED={seed} RIGHTS_WORLDS=1\n{asked:?}\nanswer {access:?}\noracle {expected:?}\n{world:?}"
            );
            *met.entry(told(&access).0).or_default() += 1;
        }
        // The next world uses the same numbers.
        project.rollback().await.unwrap();
    }
    println!("{worlds} worlds from {first}: {met:?}");
    if worlds >= 250 {
        for kind in [
            "owner",
            "granted",
            "forbidden",
            "not_granted",
            "not_member",
            "unknown_place",
            "person_inactive",
            "membership_inactive",
            "place_closed",
            "not_delegated",
        ] {
            assert!(met.contains_key(kind), "no {kind}: {met:?}");
        }
    }
}
