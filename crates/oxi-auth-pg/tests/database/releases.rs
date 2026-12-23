//! Neighbouring releases on one database, and migrations that fail.

use std::borrow::Cow;
use std::time::{Duration, Instant};

use oxi_auth_core::AuthResult;
use oxi_auth_core::ports::MembershipStore;
use sqlx::PgPool;
use sqlx::SqlSafeStr;
use sqlx::migrate::{Migration, MigrationType};

use super::support::{Database, MIGRATOR, Target, member, run, tenant};
use crate::migrate::{Release, migrate_release};
use crate::{DEFAULT_LOCK_WAIT, FUNCTIONS, Function, MigrationReport, Rights, TABLES, Table};

/// A release after this one: more migrations, more tables.
pub struct Next {
    pub migrations: Vec<Migration>,
    pub tables: Vec<Table>,
    pub functions: Vec<Function>,
}

impl Next {
    pub fn with(extra: &[(i64, &'static str)]) -> Self {
        let mut migrations = Release::current().migrations.to_vec();
        migrations.extend(extra.iter().map(|(version, sql)| {
            Migration::new(
                *version,
                Cow::Borrowed("next"),
                MigrationType::Simple,
                sql.into_sql_str(),
                false,
            )
        }));
        Self {
            migrations,
            tables: TABLES.to_vec(),
            functions: FUNCTIONS.to_vec(),
        }
    }

    pub fn release(&self) -> Release<'_> {
        Release {
            migrations: &self.migrations,
            tables: &self.tables,
            functions: &self.functions,
        }
    }

    pub async fn migrate(
        &self,
        database: &Database,
        target: &Target,
        lock_wait: Duration,
    ) -> AuthResult<MigrationReport> {
        migrate_release(
            &database.options(MIGRATOR),
            &target.schema,
            &target.rule,
            &target.catalog,
            lock_wait,
            self.release(),
        )
        .await
    }
}

pub const LATER: i64 = 20_990_101_000_000;
/// Written before the last migration of this release, merged after it.
const EARLIER: i64 = 20_261_222_105_959;

/// Rights and row rules of the whole schema as text.
pub async fn access(superuser: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        r#"
        SELECT concat_ws(' ', c.relname, c.relacl::text, c.relrowsecurity, c.relforcerowsecurity,
            (SELECT string_agg(a.attname || a.attacl::text, ', ' ORDER BY a.attnum)
             FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attacl IS NOT NULL),
            (SELECT string_agg(concat_ws(' ', p.polname, p.polroles::text, p.polcmd,
                        pg_get_expr(p.polqual, p.polrelid), obj_description(p.oid, 'pg_policy')),
                        ', ' ORDER BY p.polname)
             FROM pg_policy p WHERE p.polrelid = c.oid))
        FROM pg_class c
        WHERE c.relnamespace = 'auth_reader'::regnamespace AND c.relkind IN ('r', 'p')
        ORDER BY c.relname
        "#,
    )
    .fetch_all(superuser)
    .await
    .unwrap()
}

#[tokio::test]
async fn going_back_to_this_release_and_forward_again_keeps_the_newer_rights() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let superuser = database.superuser().await;
    let mut next = Next::with(&[
        (
            LATER,
            "CREATE TABLE next_room (id uuid PRIMARY KEY, tenant_id uuid NOT NULL)",
        ),
        (EARLIER, "ALTER TABLE place ADD COLUMN nickname text"),
    ]);
    let mut room = next.tables[2];
    (room.name, room.tenant, room.identity) = ("next_room", Rights::Edit, Rights::Read);
    next.tables.push(room);
    // The newer release also widens a right on a table both know.
    for table in &mut next.tables {
        if table.name == "place" {
            table.identity = Rights::Edit;
        }
    }

    let report = next
        .migrate(&database, &target, DEFAULT_LOCK_WAIT)
        .await
        .unwrap();
    assert_eq!(report.applied, [EARLIER, LATER]);
    let newer = access(&superuser).await;
    assert!(newer.iter().any(|line| line.starts_with("next_room ")));

    // Back: this release starts, works, and its migration command changes nothing.
    let store = database.connect(&target).await.unwrap();
    let id = tenant(&store).await;
    member(&store, id, "alice").await;
    let report = database.migrate(&target).await;
    assert!(
        report.database_is_newer && report.applied.is_empty(),
        "{report:?}"
    );
    assert_eq!(access(&superuser).await, newer);

    // Forward again: nothing to apply and nothing to repair.
    let report = next
        .migrate(&database, &target, DEFAULT_LOCK_WAIT)
        .await
        .unwrap();
    assert!(
        !report.database_is_newer && report.applied.is_empty(),
        "{report:?}"
    );
    assert_eq!(access(&superuser).await, newer);

    // A newer database is no excuse for an unprotected table.
    for (damage, object) in [
        ("ALTER TABLE place NO FORCE ROW LEVEL SECURITY", "place"),
        (
            "GRANT DELETE ON audit_log TO auth_reader_tenant",
            "audit_log",
        ),
        (
            "GRANT SELECT ON signing_keys TO auth_reader_tenant",
            "signing_keys",
        ),
        ("DROP TABLE totp_pending", "totp_pending"),
    ] {
        run(
            &superuser,
            format!("SET search_path = auth_reader; {damage}"),
        )
        .await;
        let err = database.connect(&target).await.unwrap_err().to_string();
        assert!(err.contains(&format!("{object}: ")), "{damage}: {err}");
    }
}

#[tokio::test]
async fn table_missing_from_the_registry_stops_the_migration() {
    let target = Target::reader();
    let database = Database::create().await;
    let next = Next::with(&[(LATER, "CREATE TABLE forgotten (tenant_id uuid NOT NULL)")]);
    let err = next
        .migrate(&database, &target, DEFAULT_LOCK_WAIT)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("forgotten: the table is not in the registry"),
        "{err}"
    );
}

/// Under FORCE an ordinary owner sees no rows: the change would succeed and touch nothing.
#[tokio::test]
async fn data_change_that_would_silently_touch_nothing_is_an_error() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let id = tenant(&store).await;
    let alice = member(&store, id, "alice").await;

    let next = Next::with(&[(LATER, "UPDATE membership SET requires_second_factor = true")]);
    let err = next
        .migrate(&database, &target, DEFAULT_LOCK_WAIT)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("row-level security"), "{err}");

    let next = Next::with(&[(
        LATER,
        "ALTER TABLE membership NO FORCE ROW LEVEL SECURITY;
         UPDATE membership SET requires_second_factor = true;
         ALTER TABLE membership FORCE ROW LEVEL SECURITY;",
    )]);
    next.migrate(&database, &target, DEFAULT_LOCK_WAIT)
        .await
        .unwrap();
    let alice = store.find_member(id, alice.person_id).await.unwrap();
    assert!(alice.unwrap().requires_second_factor);
}

#[tokio::test]
async fn second_server_does_not_wait_forever_next_to_a_failed_migration() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let superuser = database.superuser().await;
    let next = Next::with(&[(
        LATER,
        "SET LOCAL lock_timeout = '2s'; ALTER TABLE place ADD COLUMN nickname text",
    )]);
    let mut busy = superuser.begin().await.unwrap();
    sqlx::raw_sql("LOCK TABLE auth_reader.place IN ACCESS SHARE MODE")
        .execute(&mut *busy)
        .await
        .unwrap();

    let first = next.migrate(&database, &target, DEFAULT_LOCK_WAIT);
    let second = async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        let started = Instant::now();
        let result = next
            .migrate(&database, &target, Duration::from_millis(300))
            .await;
        (result, started.elapsed())
    };
    let (first, (second, waited)) = tokio::join!(first, second);
    assert!(first.unwrap_err().to_string().contains("lock timeout"));
    let second = second.unwrap_err().to_string();
    assert!(
        second.contains("another server has been migrating"),
        "{second}"
    );
    assert!(waited < Duration::from_secs(2), "{waited:?}");

    busy.rollback().await.unwrap();
    let started = Instant::now();
    let report = next
        .migrate(&database, &target, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(report.applied, [LATER]);
    assert!(started.elapsed() < Duration::from_secs(5));
    let locks: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'
         AND database = (SELECT oid FROM pg_database WHERE datname = current_database())",
    )
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(locks, 0);
}

/// Servers of one release that start together: one migrates, the others wait and find it done.
#[tokio::test]
async fn servers_that_start_together_migrate_once() {
    let target = Target::reader();
    let database = Database::create().await;
    let reports = tokio::join!(
        database.migrate(&target),
        database.migrate(&target),
        database.migrate(&target)
    );
    let applied: Vec<usize> = [reports.0, reports.1, reports.2]
        .iter()
        .map(|report| report.applied.len())
        .collect();
    let all = Release::current().migrations.len();
    assert_eq!(applied.iter().sum::<usize>(), all, "{applied:?}");
    assert!(applied.contains(&all), "{applied:?}");
}
