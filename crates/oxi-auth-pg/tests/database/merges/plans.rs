//! How much a merge reads among two hundred thousand people.

use chrono::Utc;
use sqlx::postgres::PgArguments;
use sqlx::query::Query;
use sqlx::{AssertSqlSafe, Postgres, Row};
use uuid::Uuid;

use super::site::Site;
use crate::store::merges::{
    HISTORY, MEMBERSHIPS_WITH_RIGHTS, NEXT_NUMBER, ORGANIZATIONS_OF, WAYS_IN,
};

/// Pages read by the query, with both kinds of plans PostgreSQL may choose.
async fn pages(
    site: &Site,
    sql: &str,
    bind: impl for<'q> Fn(Query<'q, Postgres, PgArguments>) -> Query<'q, Postgres, PgArguments>,
) -> i64 {
    let explain = format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {sql}");
    let mut most = 0;
    for mode in ["force_custom_plan", "force_generic_plan"] {
        let mut tx = site.store.db().identity_write().await.unwrap();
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

#[tokio::test]
async fn a_merge_reads_two_people_and_not_two_hundred_thousand() {
    let site = Site::start().await;
    let (kept, gone) = (site.person("kept").await, site.person("gone").await);
    let [here, there] = site.organizations;
    site.run(format!(
        "INSERT INTO person (id) SELECT uuidv7() FROM generate_series(1, 200000);
         INSERT INTO membership (id, tenant_id, person_id)
         SELECT uuidv7(), CASE WHEN random() < 0.5 THEN '{here}'::uuid ELSE '{there}'::uuid END, p.id
         FROM person p WHERE NOT EXISTS (SELECT FROM membership m WHERE m.person_id = p.id);
         INSERT INTO contact (id, person_id, kind, entered, value_key, verified_at)
         SELECT uuidv7(), p.id, 'phone', p.id::text, p.id::text, now() FROM person p;
         INSERT INTO external_identity (id, person_id, provider_kind, issuer, subject)
         SELECT uuidv7(), p.id, 'google', 'issuer', p.id::text FROM person p;
         INSERT INTO role (id, tenant_id, name, permissions)
         SELECT uuidv7(), t, 'Viewer', '{{cases.view}}' FROM unnest(ARRAY['{here}', '{there}']::uuid[]) t;
         INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id)
         SELECT uuidv7(), m.tenant_id, m.id, r.id, m.tenant_id
         FROM membership m JOIN role r ON r.tenant_id = m.tenant_id AND NOT r.is_owner;
         INSERT INTO person_merge (id, number, kept_id, gone_id, merged_at, undo_until, record)
         SELECT uuidv7(), row_number() OVER (), p.id, p.other, now(), now(), '{{}}'
         FROM (SELECT id, lead(id) OVER (ORDER BY id) AS other, row_number() OVER (ORDER BY id) AS n
               FROM person) p
         WHERE p.n % 10 = 0 AND p.other IS NOT NULL;
         ANALYZE;"
    ))
    .await;
    let people = [kept.person_id, gone.person_id];
    let nothing = Vec::<Uuid>::new;
    let rights = pages(&site, MEMBERSHIPS_WITH_RIGHTS, |query| {
        query.bind(people.to_vec()).bind(Utc::now()).bind(nothing())
    });
    let read = [
        ("rights", rights.await),
        (
            "history",
            pages(&site, HISTORY, |query| query.bind(people.to_vec())).await,
        ),
        (
            "organizations",
            pages(&site, ORGANIZATIONS_OF, |query| query.bind(people.to_vec())).await,
        ),
        ("number", pages(&site, NEXT_NUMBER, |query| query).await),
        (
            "ways in",
            pages(&site, WAYS_IN, |query| query.bind(people.to_vec())).await,
        ),
        (
            "contacts",
            pages(
                &site,
                "SELECT id FROM contact WHERE person_id = ANY ($1)",
                |query| query.bind(people.to_vec()),
            )
            .await,
        ),
        (
            "codes",
            pages(
                &site,
                "DELETE FROM one_time_codes WHERE person_id = $1",
                |query| query.bind(people[1]),
            )
            .await,
        ),
    ];
    println!("pages: {read:?}");
    for (what, pages) in read {
        assert!(pages < 100, "{what} reads {pages} pages");
    }
    // And the whole of it, with these 200 000 people around.
    let started = std::time::Instant::now();
    site.merge(kept.person_id, gone.person_id).await.unwrap();
    println!("plan and merge: {:?}", started.elapsed());
}
