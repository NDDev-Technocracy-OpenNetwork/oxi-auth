//! Migrations of the module: its own schema, its own journal, its own lock.

use std::time::{Duration, Instant};

use oxi_auth_core::rights::PermissionCatalog;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::migrate::{Migration, Migrator};
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, Connection, PgConnection};

use crate::catalog::{check_catalog, record_catalog};
use crate::db::map_pg_err;
use crate::functions::repair_functions;
use crate::rls::{IsolationRule, SchemaName, quoted};
use crate::schema::{FUNCTIONS, Function, MIGRATION_JOURNAL, Rows, Scope, TABLES, Table};
use crate::verify::{Finding, inspect_access, policy_mark, read_journal, refuse, verify_roles};

static MIGRATIONS: Migrator = sqlx::migrate!("./migrations");

/// Waiting for another server that is migrating the same schema.
pub const DEFAULT_LOCK_WAIT: Duration = Duration::from_secs(30);

/// Migrations and tables that belong together.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Release<'a> {
    pub migrations: &'a [Migration],
    pub tables: &'a [Table],
    pub functions: &'a [Function],
}

impl Release<'static> {
    pub fn current() -> Self {
        Self {
            migrations: MIGRATIONS.iter().as_slice(),
            tables: TABLES,
            functions: FUNCTIONS,
        }
    }
}

/// What [`migrate`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Versions applied by this call, oldest first.
    pub applied: Vec<i64>,
    /// A newer release has already migrated the schema. Its rights and row rules were left alone.
    pub database_is_newer: bool,
    /// Permissions of the database that this catalog does not mention. They belong to a newer
    /// release, or this one has forgotten to name them as retired.
    pub unmentioned_permissions: Vec<String>,
}

/// Bring the schema of the module up to date, then its rights, row rules, and permissions.
///
/// A catalog that gives a released permission another meaning is refused before anything changes.
///
/// A project calls it from its own migrator, before or after its own migrations: the two journals
/// and locks have nothing in common. `options` is the login that owns the schema; a project with a
/// pool passes `&pool.connect_options()`. An ordinary login that may create a schema is enough.
///
/// A project that rolls back to its previous release runs its own migrator again, and that one
/// meets migrations it does not know. The module accepts them; `sqlx::migrate!` stops unless the
/// project calls `set_ignore_missing(true)` on its migrator.
///
/// The work runs on a separate connection that is closed at the end, also after a failure: in
/// `sqlx` 0.9.1 a failed migration leaves its lock on the connection.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use oxi_auth_core::rights::PermissionCatalog;
/// # use oxi_auth_pg::{AuthDb, AuthPools, DEFAULT_LOCK_WAIT, IsolationRule, SchemaName};
/// # async fn start(migrator: sqlx::PgPool, app: sqlx::PgPool) -> oxi_auth_core::AuthResult<()> {
/// let schema = SchemaName::new("auth_reader")?;
/// let rule = IsolationRule::new("auth_reader_tenant", "auth_reader_identity")?
///     .with_setting("app.organization_id")?;
/// // The permissions of the project; those of the module are added to them.
/// let catalog = PermissionCatalog::of_project(vec![], vec![])?;
/// let options = migrator.connect_options();
/// oxi_auth_pg::migrate(&options, &schema, &rule, &catalog, DEFAULT_LOCK_WAIT).await?;
///
/// let pools = AuthPools::shared_login(&app.connect_options(), 8);
/// let auth = AuthDb::connect(schema, rule, pools, Arc::new(catalog)).await?;
/// # Ok(())
/// # }
/// ```
pub async fn migrate(
    options: &PgConnectOptions,
    schema: &SchemaName,
    rule: &IsolationRule,
    catalog: &PermissionCatalog,
    lock_wait: Duration,
) -> AuthResult<MigrationReport> {
    migrate_release(
        options,
        schema,
        rule,
        catalog,
        lock_wait,
        Release::current(),
    )
    .await
}

/// Keep entries of the audit log for this many months, or for good. The next rotation drops what is
/// older, by whole months. Only the owner of the schema can change it: a working role that could
/// shorten the term could also hide what it did.
pub async fn keep_audit_months(
    options: &PgConnectOptions,
    schema: &SchemaName,
    months: Option<u32>,
) -> AuthResult<()> {
    let mut conn = PgConnection::connect_with(options)
        .await
        .map_err(map_pg_err)?;
    let sql = format!(
        "UPDATE {} SET keep_months = $1 WHERE keep_months IS DISTINCT FROM $1",
        schema.table("audit_policy")
    );
    let kept = sqlx::query(AssertSqlSafe(sql))
        .bind(months.map(i64::from))
        .execute(&mut conn)
        .await
        .map_err(
            |err| match err.as_database_error().and_then(|err| err.code()) {
                Some(code) if code == "23514" => AuthError::InvalidConfig(
                    "the audit log is kept from 1 to 1200 months, or for good".to_owned(),
                ),
                _ => map_pg_err(err),
            },
        );
    let closed = conn.close().await.map_err(map_pg_err);
    kept?;
    closed
}

pub(crate) async fn migrate_release(
    options: &PgConnectOptions,
    schema: &SchemaName,
    rule: &IsolationRule,
    catalog: &PermissionCatalog,
    lock_wait: Duration,
    release: Release<'_>,
) -> AuthResult<MigrationReport> {
    let mut conn = PgConnection::connect_with(options)
        .await
        .map_err(map_pg_err)?;
    let outcome = run(&mut conn, schema, rule, catalog, lock_wait, release).await;
    let closed = conn.close().await.map_err(map_pg_err);
    let report = outcome?;
    closed?;
    Ok(report)
}

async fn run(
    conn: &mut PgConnection,
    schema: &SchemaName,
    rule: &IsolationRule,
    catalog: &PermissionCatalog,
    lock_wait: Duration,
    release: Release<'_>,
) -> AuthResult<MigrationReport> {
    verify_roles(conn, schema, rule).await?;
    // `row_security = off` turns a silent mistake into an error: under FORCE an ordinary owner
    // sees no rows, so a data change in a migration would touch nothing and still succeed.
    sqlx::query(
        r#"
        SELECT set_config('search_path', $1, false),
               set_config('row_security', 'off', false),
               set_config('lock_timeout', $2, false)
        "#,
    )
    .bind(schema.search_path())
    .bind(format!("{}ms", lock_wait.as_millis().max(1)))
    .execute(&mut *conn)
    .await
    .map_err(map_pg_err)?;
    if let Some(condition) = rule.condition() {
        verify_condition(conn, condition).await?;
    }
    lock(conn, schema, lock_wait).await?;
    let unmentioned_permissions = check_catalog(conn, schema, catalog).await?;

    let before = applied_versions(conn, schema).await?;
    let mut migrator = Migrator::with_migrations(release.migrations.to_vec());
    // The lock above is ours alone. The one of `sqlx` covers the whole database, and a failed
    // migration of the project would keep it.
    migrator.set_locking(false);
    // Going back to an older release has to work on a database a newer one has migrated.
    migrator.set_ignore_missing(true);
    migrator.dangerous_set_table_name(schema.table(MIGRATION_JOURNAL));
    if before.is_none() && !schema_exists(conn, schema).await? {
        migrator.create_schema(quoted(schema.as_str()));
    }
    // `Migrator::run` does the same, but its future cannot be sent to another thread.
    migrator
        .run_direct(None, &mut *conn, false)
        .await
        .map_err(|err| {
            AuthError::StoreUnavailable(format!(
                "migration of schema '{}' failed: {err}",
                schema.as_str()
            ))
        })?;
    let before = before.unwrap_or_default();
    let applied = applied_versions(conn, schema)
        .await?
        .unwrap_or_default()
        .into_iter()
        .filter(|version| !before.contains(version))
        .collect();

    let journal = read_journal(conn, schema, release).await?;
    refuse(schema, &journal.findings)?;
    let newer = journal.database_is_newer;
    let findings = inspect_access(conn, schema, rule, release, newer).await?;
    // Repairing takes heavy locks, so a schema that is already right is not touched.
    if !newer && !findings.is_empty() {
        repair_access(conn, schema, rule, release, &findings).await?;
        let left = inspect_access(conn, schema, rule, release, newer).await?;
        refuse(schema, &left)?;
    } else {
        refuse(schema, &findings)?;
    }
    // Re-check after granting USAGE so two schemas migrating in parallel cannot silently share a
    // database role.
    verify_roles(conn, schema, rule).await?;
    record_catalog(conn, schema, catalog).await?;
    Ok(MigrationReport {
        applied,
        database_is_newer: newer,
        unmentioned_permissions,
    })
}

/// PostgreSQL itself confirms that the condition is a single boolean subquery that does not look
/// at the row: nothing else can stand in `FROM`, and there is no row here to refer to.
async fn verify_condition(conn: &mut PgConnection, condition: &str) -> AuthResult<()> {
    sqlx::query(AssertSqlSafe(format!(
        "EXPLAIN SELECT FROM {condition} AS rule (allowed) WHERE allowed"
    )))
    .execute(conn)
    .await
    .map_err(|err| {
        AuthError::InvalidConfig(format!(
            "the row condition is not one boolean subquery independent of the row: {err}"
        ))
    })?;
    Ok(())
}

/// Held until the connection closes.
///
/// Uses non-blocking `pg_try_advisory_lock` polling instead of a blocking `pg_advisory_lock`
/// statement so waiting migrators do not hold an open virtualXid/snapshot while the lock holder
/// executes `-- no-transaction` migrations (`CREATE INDEX CONCURRENTLY`), which would otherwise
/// deadlock (`40P01`).
async fn lock(conn: &mut PgConnection, schema: &SchemaName, wait: Duration) -> AuthResult<()> {
    let key = format!("oxi-auth.migrate.{}", schema.as_str());
    let deadline = Instant::now() + wait;
    let poll = Duration::from_millis(25);
    loop {
        let acquired: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1, 0))")
                .bind(&key)
                .fetch_one(&mut *conn)
                .await
                .map_err(map_pg_err)?;
        if acquired {
            return Ok(());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(AuthError::StoreUnavailable(format!(
                "another server has been migrating schema '{}' for more than {wait:?}",
                schema.as_str()
            )));
        }
        tokio::time::sleep(poll.min(remaining)).await;
    }
}

async fn schema_exists(conn: &mut PgConnection, schema: &SchemaName) -> AuthResult<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT FROM pg_catalog.pg_namespace WHERE nspname = $1)")
        .bind(schema.as_str())
        .fetch_one(conn)
        .await
        .map_err(map_pg_err)
}

/// `None` when the journal does not exist yet.
async fn applied_versions(
    conn: &mut PgConnection,
    schema: &SchemaName,
) -> AuthResult<Option<Vec<i64>>> {
    let journal = schema.table(MIGRATION_JOURNAL);
    let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(&journal)
        .fetch_one(&mut *conn)
        .await
        .map_err(map_pg_err)?;
    if !exists {
        return Ok(None);
    }
    sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT version FROM {journal} ORDER BY version"
    )))
    .fetch_all(conn)
    .await
    .map(Some)
    .map_err(map_pg_err)
}

/// Rebuild rights and row rules of every table with a finding, all in one transaction.
async fn repair_access(
    conn: &mut PgConnection,
    schema: &SchemaName,
    rule: &IsolationRule,
    release: Release<'_>,
    findings: &[Finding],
) -> AuthResult<()> {
    let roles = format!(
        "{}, {}",
        quoted(rule.tenant_role()),
        quoted(rule.identity_role())
    );
    let schema_name = quoted(schema.as_str());
    let mut tx = conn.begin().await.map_err(map_pg_err)?;
    run_all(
        &mut tx,
        vec![
            "SET LOCAL lock_timeout = '2s'".to_owned(),
            format!("REVOKE ALL ON SCHEMA {schema_name} FROM PUBLIC, {roles}"),
            format!("GRANT USAGE ON SCHEMA {schema_name} TO {roles}"),
        ],
    )
    .await?;
    let wrong = |name: &str| findings.iter().any(|finding| finding.object == name);
    for table in release.tables.iter().chain([&Table::JOURNAL]) {
        if wrong(table.name) {
            repair_table(&mut tx, schema, rule, table).await?;
        }
    }
    for part in partitions(&mut tx, schema, release.tables).await? {
        if wrong(&part) {
            let name = schema.table(&part);
            run_all(
                &mut tx,
                vec![format!("REVOKE ALL ON {name} FROM PUBLIC, {roles}")],
            )
            .await?;
        }
    }
    let calls = repair_functions(&mut tx, schema, rule, release.functions).await?;
    run_all(&mut tx, calls).await?;
    tx.commit().await.map_err(map_pg_err)
}

/// Partitions of the tables in the registry.
async fn partitions(
    conn: &mut PgConnection,
    schema: &SchemaName,
    tables: &[Table],
) -> AuthResult<Vec<String>> {
    let names: Vec<&str> = tables.iter().map(|table| table.name).collect();
    sqlx::query_scalar(
        r#"
        SELECT c.relname::text
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_catalog.pg_class r ON r.oid = pg_partition_root(c.oid)
        WHERE n.nspname = $1 AND c.relispartition AND r.relname = ANY($2)
        "#,
    )
    .bind(schema.as_str())
    .bind(names)
    .fetch_all(conn)
    .await
    .map_err(map_pg_err)
}

async fn repair_table(
    conn: &mut PgConnection,
    schema: &SchemaName,
    rule: &IsolationRule,
    table: &Table,
) -> AuthResult<()> {
    let name = schema.table(table.name);
    let mut statements = vec![format!(
        "REVOKE ALL ON {name} FROM PUBLIC, {}, {}",
        quoted(rule.tenant_role()),
        quoted(rule.identity_role())
    )];
    for (role, rights, columns) in [
        (rule.tenant_role(), table.tenant, table.columns),
        (rule.identity_role(), table.identity, None),
    ] {
        for (privilege, scope) in rights.scopes(columns) {
            let columns = match scope {
                Scope::Closed => continue,
                Scope::Table => String::new(),
                Scope::Columns(names) => {
                    let names: Vec<String> = names.iter().map(|name| quoted(name)).collect();
                    format!(" ({})", names.join(", "))
                }
            };
            statements.push(format!(
                "GRANT {privilege}{columns} ON {name} TO {}",
                quoted(role)
            ));
        }
    }
    run_all(conn, statements).await?;
    if table.rows == Rows::Release {
        return run_all(
            conn,
            vec![
                format!("ALTER TABLE {name} DISABLE ROW LEVEL SECURITY"),
                format!("ALTER TABLE {name} NO FORCE ROW LEVEL SECURITY"),
            ],
        )
        .await;
    }

    let old: Vec<String> = sqlx::query_scalar(
        "SELECT polname::text FROM pg_catalog.pg_policy WHERE polrelid = $1::text::regclass",
    )
    .bind(&name)
    .fetch_all(&mut *conn)
    .await
    .map_err(map_pg_err)?;
    let mut statements = vec![
        format!("ALTER TABLE {name} ENABLE ROW LEVEL SECURITY"),
        format!("ALTER TABLE {name} FORCE ROW LEVEL SECURITY"),
    ];
    for policy in old {
        statements.push(format!("DROP POLICY {} ON {name}", quoted(&policy)));
    }
    run_all(conn, statements).await?;
    let owner: String = sqlx::query_scalar(
        "SELECT pg_get_userbyid(relowner)::text FROM pg_catalog.pg_class WHERE oid = $1::text::regclass",
    )
    .bind(&name)
    .fetch_one(&mut *conn)
    .await
    .map_err(map_pg_err)?;
    for policy in rule.policies(table, &owner) {
        run_all(
            conn,
            vec![format!(
                "CREATE POLICY {} ON {name} TO {} USING ({})",
                policy.name,
                quoted(&policy.role),
                policy.using
            )],
        )
        .await?;
        let digest: String = sqlx::query_scalar(
            r#"
            SELECT encode(sha256(convert_to(pg_get_expr(polqual, polrelid), 'UTF8')), 'hex')
            FROM pg_catalog.pg_policy
            WHERE polrelid = $1::text::regclass AND polname = $2
            "#,
        )
        .bind(&name)
        .bind(policy.name)
        .fetch_one(&mut *conn)
        .await
        .map_err(map_pg_err)?;
        let mark = policy_mark(&digest, &policy.using).replace('\'', "''");
        run_all(
            conn,
            vec![format!(
                "COMMENT ON POLICY {} ON {name} IS '{mark}'",
                policy.name
            )],
        )
        .await?;
    }
    Ok(())
}

async fn run_all(conn: &mut PgConnection, statements: Vec<String>) -> AuthResult<()> {
    for sql in statements {
        sqlx::raw_sql(AssertSqlSafe(sql))
            .execute(&mut *conn)
            .await
            .map_err(|err| AuthError::StoreUnavailable(format!("cannot set rights: {err}")))?;
    }
    Ok(())
}
