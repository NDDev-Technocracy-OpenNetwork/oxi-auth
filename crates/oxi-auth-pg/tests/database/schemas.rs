//! Several schemas and the project itself in one database.

use std::borrow::Cow;

use oxi_auth_core::people::NewMembership;
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::{PgPool, SqlSafeStr};
use uuid::Uuid;

use super::support::{
    Database, MIGRATOR, PROJECT_APP, READER_APP, STAFF_APP, Target, code, organization, person,
    run, tenant,
};
use crate::PgAuthStore;
use crate::db::map_pg_err;
use crate::store::create_member;

fn project_migrations(count: i64) -> Migrator {
    let all = [
        "CREATE TABLE public.person (id int)",
        "CREATE TABLE public.site (id int)",
        "SELECT 1/0",
    ];
    let migrations = (1..)
        .zip(all)
        .take_while(|(version, _)| *version <= count)
        .map(|(version, sql)| {
            Migration::new(
                version,
                Cow::Borrowed("project"),
                MigrationType::Simple,
                sql.into_sql_str(),
                false,
            )
        })
        .collect();
    Migrator::with_migrations(migrations)
}

#[tokio::test]
async fn both_schemas_and_the_project_migrate_independently() {
    let database = Database::create().await;
    let superuser = database.superuser().await;
    run(
        &superuser,
        format!("GRANT CREATE ON SCHEMA public TO {MIGRATOR}"),
    )
    .await;
    let project = database.pool(MIGRATOR, 1).await;
    let (reader, staff) = (Target::reader(), Target::staff());

    project_migrations(1).run(&project).await.unwrap();
    let first = database.migrate(&reader).await;
    assert!(!first.applied.is_empty() && !first.database_is_newer);
    assert_eq!(database.migrate(&staff).await.applied, first.applied);
    project_migrations(2).run(&project).await.unwrap();
    // A failed migration of the project keeps its database-wide lock on the pooled connection.
    // The module does not wait for it.
    project_migrations(3).run(&project).await.unwrap_err();
    for target in [&reader, &staff] {
        assert!(database.migrate(target).await.applied.is_empty());
        database.connect(target).await.unwrap();
    }

    let journals: Vec<(String, i64)> = sqlx::query_as(
        "SELECT 'project', count(*) FROM public._sqlx_migrations
         UNION ALL SELECT 'reader', count(*) FROM auth_reader._oxi_auth_migrations
         UNION ALL SELECT 'staff', count(*) FROM auth_staff._oxi_auth_migrations",
    )
    .fetch_all(&superuser)
    .await
    .unwrap();
    let ours = i64::try_from(first.applied.len()).unwrap();
    assert_eq!(
        journals,
        [
            ("project".to_owned(), 2),
            ("reader".to_owned(), ours),
            ("staff".to_owned(), ours)
        ]
    );
    let public: Vec<String> = sqlx::query_scalar(
        "SELECT relname::text FROM pg_class
         WHERE relnamespace = 'public'::regnamespace AND relkind = 'r' ORDER BY 1",
    )
    .fetch_all(&superuser)
    .await
    .unwrap();
    assert_eq!(public, ["_sqlx_migrations", "person", "site"]);
}

#[tokio::test]
async fn role_of_readers_cannot_reach_staff() {
    let database = Database::create().await;
    let (reader, staff) = (Target::reader(), Target::staff());
    database.migrate(&reader).await;
    database.migrate(&staff).await;
    for (login, own, foreign) in [
        (READER_APP, "auth_reader", "auth_staff"),
        (STAFF_APP, "auth_staff", "auth_reader"),
    ] {
        let pool = database.pool(login, 1).await;
        for mode in ["tenant", "identity"] {
            let switch = format!("SET ROLE {foreign}_{mode}");
            assert_eq!(
                code(
                    sqlx::raw_sql(sqlx::AssertSqlSafe(switch))
                        .execute(&pool)
                        .await
                ),
                "42501"
            );
        }
        run(&pool, format!("SET ROLE {own}_tenant")).await;
        run(&pool, format!("SELECT id FROM {own}.place")).await;
        let read = format!("SELECT id FROM {foreign}.place");
        assert_eq!(
            code(
                sqlx::raw_sql(sqlx::AssertSqlSafe(read))
                    .execute(&pool)
                    .await
            ),
            "42501"
        );
    }
}

/// PostgreSQL and `sqlx` both keep prepared statements by their text, and the text is the same in
/// both schemas.
#[tokio::test]
async fn one_connection_serves_both_schemas_without_mixing_them() {
    let database = Database::create().await;
    let (reader, staff) = (Target::reader(), Target::staff());
    database.migrate(&reader).await;
    database.migrate(&staff).await;
    let pool = database.pool(PROJECT_APP, 1).await;
    let readers = database.connect_shared(&reader, &pool).await;
    let staff = database.connect_shared(&staff, &pool).await;

    let id = tenant(&readers).await;
    organization(&staff, id).await;
    // More than the five runs after which PostgreSQL may switch to a generic plan.
    for round in 0..8 {
        let name = format!("same{round}");
        let mut created = Vec::new();
        for store in [&readers, &staff] {
            created.push(add_and_find(store, &pool, id, &name).await);
        }
        assert_ne!(created[0], created[1]);
    }
}

/// Create a person and find it again, both on a connection of the project.
async fn add_and_find(store: &PgAuthStore, pool: &PgPool, id: Uuid, name: &str) -> Uuid {
    let mut tx = pool.begin().await.unwrap();
    let user = store
        .db()
        .in_identity(&mut tx, async |module| {
            let membership = NewMembership {
                tenant_id: id,
                requires_second_factor: false,
                role: None,
            };
            create_member(module, person(name), membership, chrono::Utc::now()).await
        })
        .await
        .unwrap();
    let found: Vec<Uuid> = store
        .db()
        .in_tenant(&mut tx, id, async |module| {
            sqlx::query_scalar("SELECT person_id FROM membership WHERE person_id = $1")
                .bind(user.person_id)
                .fetch_all(module.conn())
                .await
                .map_err(map_pg_err)
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(found, [user.person_id]);
    user.person_id
}

#[tokio::test]
async fn temporary_table_of_the_project_does_not_replace_ours() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let pool = database.pool(PROJECT_APP, 1).await;
    run(
        &pool,
        "CREATE TEMP TABLE person (LIKE pg_class); GRANT ALL ON person TO PUBLIC;
         CREATE TEMP TABLE tenant_access (tenant_id uuid);
         GRANT ALL ON tenant_access TO PUBLIC;",
    )
    .await;
    let store = database.connect_shared(&target, &pool).await;
    let id = tenant(&store).await;
    add_and_find(&store, &pool, id, "real").await;
    let shadow: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_temp.tenant_access")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(shadow, 0);
}

/// A project whose organization is a site, with a rule of its own on top.
#[tokio::test]
async fn project_brings_its_own_setting_and_condition() {
    let mut target = Target::reader();
    target.rule = target
        .rule
        .with_setting("app.site_id")
        .unwrap()
        .with_condition("(SELECT sites.session_allowed())")
        .unwrap();
    let database = Database::create().await;
    let superuser = database.superuser().await;
    run(
        &superuser,
        "CREATE SCHEMA sites;
         CREATE FUNCTION sites.session_allowed() RETURNS boolean LANGUAGE sql STABLE
         AS $$ SELECT current_setting('app.session', true) = 'open' $$;
         GRANT USAGE ON SCHEMA sites TO PUBLIC;",
    )
    .await;
    database.migrate(&target).await;
    let store = database.connect(&target).await.unwrap();
    let (a, b) = (tenant(&store).await, tenant(&store).await);

    let pool = database.pool(READER_APP, 1).await;
    let seen = async |setting: &str, value: &str, session: &str| -> Vec<String> {
        let mut tx = pool.begin().await.unwrap();
        sqlx::query(
            "SELECT set_config('role', 'auth_reader_tenant', true), set_config($1, $2, true),
                    set_config('app.session', $3, true)",
        )
        .bind(setting)
        .bind(value)
        .bind(session)
        .execute(&mut *tx)
        .await
        .unwrap();
        sqlx::query_scalar("SELECT id::text FROM auth_reader.place ORDER BY 1")
            .fetch_all(&mut *tx)
            .await
            .unwrap()
    };
    assert_eq!(
        seen("app.site_id", &a.to_string(), "open").await,
        [a.to_string()]
    );
    assert_eq!(
        seen("app.site_id", &b.to_string(), "open").await,
        [b.to_string()]
    );
    assert!(
        seen("app.site_id", &a.to_string(), "closed")
            .await
            .is_empty()
    );
    assert!(
        seen("app.tenant_id", &a.to_string(), "open")
            .await
            .is_empty()
    );

    // Once for the statement, not once for every row.
    let mut tx = pool.begin().await.unwrap();
    run_in(&mut tx, "SET LOCAL ROLE auth_reader_tenant").await;
    let plan: Vec<String> = sqlx::query_scalar("EXPLAIN SELECT id FROM auth_reader.place")
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    let plan = plan.join("\n");
    assert!(
        plan.contains("InitPlan") && !plan.contains("SubPlan"),
        "{plan}"
    );
}

async fn run_in(tx: &mut sqlx::PgTransaction<'_>, sql: &'static str) {
    sqlx::raw_sql(sql).execute(&mut **tx).await.unwrap();
}

#[tokio::test]
async fn condition_that_is_not_one_plain_subquery_is_refused_before_anything_changes() {
    let database = Database::create().await;
    for bad in [
        "(SELECT false) OR (SELECT true)",
        "(SELECT tenant_id IS NOT NULL)",
        "(SELECT 1)",
        "(SELECT true); DROP SCHEMA public; SELECT (1)",
        "(SELECT missing.function())",
    ] {
        let mut target = Target::reader();
        target.rule = target.rule.with_condition(bad).unwrap();
        let err = crate::migrate(
            &database.options(MIGRATOR),
            &target.schema,
            &target.rule,
            &target.catalog,
            crate::DEFAULT_LOCK_WAIT,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("row condition"), "{bad}: {err}");
    }
    let schemas: i64 =
        sqlx::query_scalar("SELECT count(*) FROM pg_namespace WHERE nspname = 'auth_reader'")
            .fetch_one(&database.superuser().await)
            .await
            .unwrap();
    assert_eq!(schemas, 0);
}

#[tokio::test]
async fn two_schemas_migrate_in_parallel_and_tenant_cannot_reach_identity_or_other_schema() {
    use crate::schema::{Rights, TABLES};

    let database = Database::create().await;
    let (reader, staff) = (Target::reader(), Target::staff());
    let owner = database.options(MIGRATOR);

    let (reader_report, staff_report) = tokio::try_join!(
        crate::migrate(
            &owner,
            &reader.schema,
            &reader.rule,
            &reader.catalog,
            crate::DEFAULT_LOCK_WAIT,
        ),
        crate::migrate(
            &owner,
            &staff.schema,
            &staff.rule,
            &staff.catalog,
            crate::DEFAULT_LOCK_WAIT,
        ),
    )
    .unwrap();
    assert!(!reader_report.applied.is_empty());
    assert_eq!(reader_report.applied, staff_report.applied);

    // Full verify_roles, verify_login, inspect_access, inspect_functions, and inspect_catalog.
    let reader_store = database.connect(&reader).await.unwrap();
    let staff_store = database.connect(&staff).await.unwrap();
    reader_store.db().verify().await.unwrap();
    staff_store.db().verify().await.unwrap();

    // auth_reader_tenant must get 42501 on every table & function of auth_staff, on every
    // Rights::None (identity-only) table of auth_reader, and on every hidden column of auth_reader.
    let pool = database.pool(READER_APP, 1).await;
    let mut tx = pool.begin().await.unwrap();
    run_in(&mut tx, "SET LOCAL ROLE auth_reader_tenant").await;
    for table in TABLES {
        let sql = format!("SELECT 1 FROM auth_staff.{} LIMIT 1", table.name);
        assert_eq!(
            code(
                sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                    .execute(&mut *tx)
                    .await
            ),
            "42501",
            "auth_reader_tenant must not read auth_staff.{}",
            table.name
        );
        tx.rollback().await.unwrap();
        tx = pool.begin().await.unwrap();
        run_in(&mut tx, "SET LOCAL ROLE auth_reader_tenant").await;

        if table.tenant == Rights::None {
            let sql = format!("SELECT 1 FROM auth_reader.{} LIMIT 1", table.name);
            assert_eq!(
                code(
                    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                        .execute(&mut *tx)
                        .await
                ),
                "42501",
                "auth_reader_tenant must not read own identity-only table auth_reader.{}",
                table.name
            );
            tx.rollback().await.unwrap();
            tx = pool.begin().await.unwrap();
            run_in(&mut tx, "SET LOCAL ROLE auth_reader_tenant").await;
        }

        if let Some(cols) = table.columns {
            for hidden in cols.hidden {
                let sql = format!("SELECT {hidden} FROM auth_reader.{} LIMIT 1", table.name);
                assert_eq!(
                    code(
                        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                            .execute(&mut *tx)
                            .await
                    ),
                    "42501",
                    "auth_reader_tenant must not read hidden column auth_reader.{}.{hidden}",
                    table.name
                );
                tx.rollback().await.unwrap();
                tx = pool.begin().await.unwrap();
                run_in(&mut tx, "SET LOCAL ROLE auth_reader_tenant").await;
            }
        }
    }

    for call in [
        "SELECT person_id FROM auth_staff.hold_people(ARRAY[]::uuid[])",
        "SELECT created FROM auth_staff.audit_rotate()",
        "SELECT created FROM auth_reader.audit_rotate()",
        "SELECT auth_reader.rollback_imported_people('00000000-0000-0000-0000-000000000001'::uuid, ARRAY[]::uuid[])",
        "SELECT auth_staff.rollback_imported_people('00000000-0000-0000-0000-000000000001'::uuid, ARRAY[]::uuid[])",
    ] {
        assert_eq!(
            code(sqlx::raw_sql(call).execute(&mut *tx).await),
            "42501",
            "auth_reader_tenant must not call {call}"
        );
        tx.rollback().await.unwrap();
        tx = pool.begin().await.unwrap();
        run_in(&mut tx, "SET LOCAL ROLE auth_reader_tenant").await;
    }
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn second_schema_cannot_reuse_roles_of_first_schema_during_migration() {
    let database = Database::create().await;
    let reader = Target::reader();
    let owner = database.options(MIGRATOR);
    crate::migrate(
        &owner,
        &reader.schema,
        &reader.rule,
        &reader.catalog,
        crate::DEFAULT_LOCK_WAIT,
    )
    .await
    .unwrap();

    let mut colliding = Target::staff();
    colliding.rule = reader.rule.clone();
    let err = crate::migrate(
        &owner,
        &colliding.schema,
        &colliding.rule,
        &colliding.catalog,
        crate::DEFAULT_LOCK_WAIT,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("another schema"),
        "expected shared-role refusal, got: {err}"
    );
}
