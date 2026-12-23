//! How much the frequent questions about rights read in a large organization.

use chrono::Utc;
use sqlx::postgres::PgArguments;
use sqlx::query::Query;
use sqlx::{AssertSqlSafe, Postgres, Row};

use super::rights::Site;
use super::support::{member, run};
use crate::store::memberships::PERMANENT_OWNERS;
use crate::store::roles::{OWNERS, RIGHTS_OF_PERSON};

/// Pages read by the query, with both kinds of plans PostgreSQL may choose.
async fn pages(
    site: &Site,
    sql: &str,
    bind: impl for<'q> Fn(Query<'q, Postgres, PgArguments>) -> Query<'q, Postgres, PgArguments>,
) -> i64 {
    let explain = format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {sql}");
    let mut most = 0;
    for mode in ["force_custom_plan", "force_generic_plan"] {
        let mut tx = site.store.db().tenant_read(site.a).await.unwrap();
        sqlx::query("SELECT set_config('plan_cache_mode', $1, true)")
            .bind(mode)
            .execute(tx.conn())
            .await
            .unwrap();
        let plan: serde_json::Value = bind(sqlx::query(AssertSqlSafe(explain.clone())))
            .fetch_one(tx.conn())
            .await
            .unwrap()
            .get(0);
        let of = |kind: &str| plan[0]["Plan"][kind].as_i64().unwrap();
        most = most.max(of("Shared Hit Blocks") + of("Shared Read Blocks"));
    }
    most
}

/// Five thousand places and as many people, everybody with a role. The planner once read every
/// place to answer about one, and every member to find the owners while others waited in the queue.
#[tokio::test]
async fn questions_about_rights_do_not_read_the_whole_organization() {
    let site = Site::start().await;
    let bob = member(&site.store, site.a, "bob").await.membership_id;
    run(
        &site.database.superuser().await,
        format!(
            "SET search_path = auth_reader;
             INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name)
             SELECT uuidv7(), '{a}', '{left}', ARRAY['{a}', '{left}']::uuid[], 'point', 'Point'
             FROM generate_series(1, 5000);
             INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id)
             SELECT uuidv7(), '{a}', '{alice}', '{role}', p.id FROM place p
             WHERE p.kind = 'point' LIMIT 10;
             INSERT INTO person (id) SELECT uuidv7() FROM generate_series(1, 5000);
             INSERT INTO membership (id, tenant_id, person_id)
             SELECT uuidv7(), '{a}', p.id FROM person p
             WHERE NOT EXISTS (SELECT FROM membership m WHERE m.person_id = p.id);
             INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id)
             SELECT uuidv7(), '{a}', m.id, '{role}', '{a}' FROM membership m
             WHERE m.tenant_id = '{a}' AND m.id NOT IN ('{alice}', '{bob}');
             ANALYZE;",
            a = site.a,
            left = site.left,
            alice = site.alice.membership_id,
            role = site.role,
        ),
    )
    .await;
    let (a, alice, right) = (site.a, site.alice.person_id, site.right);
    let rights = pages(&site, RIGHTS_OF_PERSON, |query| {
        query.bind(a).bind(alice).bind(vec![right]).bind(Utc::now())
    });
    let last_owner = pages(&site, PERMANENT_OWNERS, |query| query.bind(a).bind(bob));
    let owners = pages(&site, OWNERS, |query| query.bind(a).bind(Utc::now()));
    let read = (rights.await, last_owner.await, owners.await);
    println!("pages: rights, last owner, owners: {read:?}");
    assert!(read.0 < 150 && read.1 < 20 && read.2 < 10, "{read:?}");
}
