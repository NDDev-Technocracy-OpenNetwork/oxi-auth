//! Partitions, tables of the release, functions of the migrator, and rows that are added and then
//! changed in named columns only. On small tables of their own.

use sqlx::PgPool;
use uuid::Uuid;

use super::releases::{LATER, Next};
use super::support::{Database, MIGRATOR, Target, code, run};
use crate::{AuthDb, DEFAULT_LOCK_WAIT, Function, Rights, Table};

const PARTS_SQL: &str = "
    CREATE TABLE t_grant (
        id uuid PRIMARY KEY, tenant_id uuid NOT NULL, holder text NOT NULL, revoked boolean
    );
    CREATE TABLE t_log (
        id uuid NOT NULL, tenant_id uuid NOT NULL, year integer NOT NULL, PRIMARY KEY (year, id)
    ) PARTITION BY LIST (year);
    CREATE TABLE t_log_2026 PARTITION OF t_log FOR VALUES IN (2026);
    CREATE TABLE t_catalog (code text PRIMARY KEY);
    INSERT INTO t_catalog VALUES ('cases.view');
    CREATE TABLE t_mark (note text NOT NULL);
    CREATE FUNCTION t_prepare() RETURNS void
    LANGUAGE sql SECURITY DEFINER SET search_path FROM CURRENT
    AS $$ INSERT INTO t_mark VALUES ('called') $$;
    REVOKE EXECUTE ON FUNCTION t_prepare() FROM PUBLIC;";

fn release() -> Next {
    let mut release = Next::with(&[(LATER, PARTS_SQL)]);
    release.tables.extend([
        Table::new("t_grant", Rights::AppendChange(&["revoked"]), Rights::Read),
        Table::ledger("t_log"),
        Table::of_release("t_catalog", Rights::Read),
        Table::of_release("t_mark", Rights::Read),
    ]);
    release.functions.push(Function {
        name: "t_prepare",
        tenant: false,
        identity: true,
    });
    release
}

struct Site {
    target: Target,
    db: AuthDb,
    superuser: PgPool,
    tenant: Uuid,
    database: Database,
}

impl Site {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::create().await;
        release()
            .migrate(&database, &target, DEFAULT_LOCK_WAIT)
            .await
            .unwrap();
        let db = database.connect(&target).await.unwrap().db().clone();
        db.verify_release(release().release()).await.unwrap();
        Self {
            superuser: database.superuser().await,
            database,
            target,
            db,
            tenant: Uuid::now_v7(),
        }
    }

    /// Damage the schema and return what the start says about it.
    async fn after(&self, damage: &str) -> String {
        run(
            &self.superuser,
            format!("SET search_path = auth_reader, pg_temp; {damage}"),
        )
        .await;
        let started = self.db.verify_release(release().release()).await;
        started.expect_err(damage).to_string()
    }

    async fn repaired(&self) -> bool {
        let again = release()
            .migrate(&self.database, &self.target, DEFAULT_LOCK_WAIT)
            .await;
        again.is_ok() && self.db.verify_release(release().release()).await.is_ok()
    }

    async fn in_tenant(&self, sql: &'static str) -> Result<u64, sqlx::Error> {
        let mut tx = self.db.tenant_write(self.tenant).await.unwrap();
        let done = sqlx::raw_sql(sql).execute(tx.conn()).await?;
        tx.commit().await.unwrap();
        Ok(done.rows_affected())
    }

    async fn in_identity(&self, sql: &'static str) -> Result<u64, sqlx::Error> {
        let mut tx = self.db.identity_write().await.unwrap();
        let done = sqlx::raw_sql(sql).execute(tx.conn()).await?;
        tx.commit().await.unwrap();
        Ok(done.rows_affected())
    }

    async fn count(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql)
            .fetch_one(&self.superuser)
            .await
            .unwrap()
    }
}

const ADD_GRANT: &str = "INSERT INTO t_grant (id, tenant_id, holder)
    VALUES (uuidv7(), NULLIF(current_setting('app.tenant_id'), '')::uuid, 'one')";
const ADD_ENTRY: &str = "INSERT INTO t_log
    VALUES (uuidv7(), NULLIF(current_setting('app.tenant_id'), '')::uuid, 2026)";

#[tokio::test]
async fn a_row_is_added_and_then_changed_only_where_it_may() {
    let site = Site::start().await;
    assert_eq!(site.in_tenant(ADD_GRANT).await.unwrap(), 1);
    let revoke = "UPDATE t_grant SET revoked = true";
    assert_eq!(site.in_tenant(revoke).await.unwrap(), 1);
    for sql in [
        "UPDATE t_grant SET holder = 'two'",
        "UPDATE t_grant SET revoked = true, id = uuidv7()",
        "DELETE FROM t_grant",
        "TRUNCATE t_grant",
    ] {
        assert_eq!(code(site.in_tenant(sql).await), "42501", "{sql}");
    }
    for damage in [
        "GRANT UPDATE ON t_grant TO auth_reader_tenant",
        "GRANT UPDATE (holder) ON t_grant TO auth_reader_tenant",
        "REVOKE UPDATE (revoked) ON t_grant FROM auth_reader_tenant",
        "REVOKE INSERT ON t_grant FROM auth_reader_tenant",
    ] {
        let err = site.after(damage).await;
        assert!(err.contains("t_grant: "), "{damage}: {err}");
        assert!(site.repaired().await, "{damage}");
    }
}

#[tokio::test]
async fn a_partition_is_reached_only_through_its_table() {
    let site = Site::start().await;
    assert_eq!(site.in_tenant(ADD_ENTRY).await.unwrap(), 1);
    // A month that appears while the server works needs no line in the registry.
    run(
        &site.superuser,
        format!(
            "SET search_path = auth_reader;
             CREATE TABLE t_log_2027 PARTITION OF t_log FOR VALUES IN (2027);
             ALTER TABLE t_log_2027 OWNER TO {MIGRATOR};"
        ),
    )
    .await;
    site.db.verify_release(release().release()).await.unwrap();
    for sql in [
        "SELECT FROM t_log_2026",
        "INSERT INTO t_log_2026 VALUES (uuidv7(), uuidv7(), 2026)",
        "SELECT FROM t_log_2027",
    ] {
        assert_eq!(code(site.in_tenant(sql).await), "42501", "{sql}");
        assert_eq!(code(site.in_identity(sql).await), "42501", "{sql}");
    }

    for (damage, role) in [
        (
            "GRANT SELECT ON t_log_2026 TO auth_reader_tenant",
            "auth_reader_tenant",
        ),
        (
            "GRANT SELECT (id) ON t_log_2027 TO auth_reader_identity",
            "auth_reader_identity",
        ),
        ("GRANT DELETE ON t_log_2026 TO PUBLIC", "auth_reader_tenant"),
    ] {
        let err = site.after(damage).await;
        assert!(
            err.contains("t_log_202") && err.contains(role) && err.contains("only through t_log"),
            "{damage}: {err}"
        );
        assert!(site.repaired().await, "{damage}");
    }

    // A newer release may add months, but it may not open them either.
    let mut next = release();
    next.migrations
        .extend(Next::with(&[(LATER + 1, "SELECT 1")]).migrations.pop());
    next.migrate(&site.database, &site.target, DEFAULT_LOCK_WAIT)
        .await
        .unwrap();
    site.db.verify_release(release().release()).await.unwrap();
    let err = site
        .after("GRANT SELECT ON t_log_2026 TO auth_reader_tenant")
        .await;
    assert!(err.contains("t_log_2026: "), "{err}");
}

#[tokio::test]
async fn a_partition_of_an_unknown_table_stops_the_start() {
    let site = Site::start().await;
    let err = site
        .after(
            "CREATE TABLE other (tenant_id uuid) PARTITION BY LIST (tenant_id);
             CREATE TABLE other_rest PARTITION OF other DEFAULT;",
        )
        .await;
    for name in ["other", "other_rest"] {
        let line = format!("{name}: the table is not in the registry");
        assert!(err.contains(&line), "{err}");
    }
}

#[tokio::test]
async fn data_of_the_release_is_written_by_the_migrator_and_closed_to_the_organization() {
    let site = Site::start().await;
    // The row came with the migration, so the owner could write it.
    let read = "SELECT FROM t_catalog WHERE code = 'cases.view'";
    assert_eq!(site.in_identity(read).await.unwrap(), 1);
    assert_eq!(code(site.in_tenant(read).await), "42501");
    let write = "INSERT INTO t_catalog VALUES ('x')";
    assert_eq!(code(site.in_identity(write).await), "42501");
    for damage in [
        "ALTER TABLE t_catalog ENABLE ROW LEVEL SECURITY",
        "GRANT SELECT ON t_catalog TO auth_reader_tenant",
        "GRANT INSERT ON t_catalog TO auth_reader_identity",
    ] {
        let err = site.after(damage).await;
        assert!(err.contains("t_catalog: "), "{damage}: {err}");
        assert!(site.repaired().await, "{damage}");
    }
}

#[tokio::test]
async fn a_function_of_the_migrator_is_not_misled_by_a_temporary_table() {
    let site = Site::start().await;
    assert_eq!(code(site.in_tenant("SELECT t_prepare()").await), "42501");
    let mut tx = site.db.identity_write().await.unwrap();
    sqlx::raw_sql(
        "CREATE TEMP TABLE t_mark (note text); GRANT ALL ON pg_temp.t_mark TO PUBLIC;
         SELECT t_prepare();",
    )
    .execute(tx.conn())
    .await
    .unwrap();
    let misled: i64 = sqlx::query_scalar("SELECT count(*) FROM pg_temp.t_mark")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let ours = "SELECT count(*) FROM auth_reader.t_mark";
    assert_eq!((misled, site.count(ours).await), (0, 1));
}

#[tokio::test]
async fn calls_and_the_path_of_a_function_follow_the_registry() {
    let site = Site::start().await;
    for (damage, problem, repairable) in [
        (
            "GRANT EXECUTE ON FUNCTION t_prepare() TO PUBLIC",
            "t_prepare: everybody may call it",
            true,
        ),
        (
            "GRANT EXECUTE ON FUNCTION t_prepare() TO auth_reader_tenant",
            "t_prepare: role 'auth_reader_tenant' must not have EXECUTE",
            true,
        ),
        (
            "REVOKE EXECUTE ON FUNCTION t_prepare() FROM auth_reader_identity",
            "t_prepare: role 'auth_reader_identity' lacks EXECUTE",
            true,
        ),
        (
            "ALTER FUNCTION t_prepare() SET search_path = auth_reader",
            "t_prepare: its search path must be",
            false,
        ),
        (
            "ALTER FUNCTION t_prepare() SET search_path = pg_temp, auth_reader",
            "t_prepare: its search path must be",
            false,
        ),
        (
            "ALTER FUNCTION t_prepare() RESET search_path",
            "t_prepare: its search path must be",
            false,
        ),
        (
            "ALTER FUNCTION t_prepare() SET search_path = auth_reader, pg_temp;
             CREATE FUNCTION stranger() RETURNS void LANGUAGE sql SECURITY DEFINER
             SET search_path = auth_reader, pg_temp AS ''",
            "stranger: the function works with the rights of the migrator",
            false,
        ),
        (
            "DROP FUNCTION stranger; DROP FUNCTION t_prepare",
            "t_prepare: the function is missing",
            false,
        ),
    ] {
        let err = site.after(damage).await;
        assert!(err.contains(problem), "{damage}: {err}");
        assert_eq!(site.repaired().await, repairable, "{damage}");
    }
}
