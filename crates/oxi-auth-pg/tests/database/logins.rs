//! What a login of the application may be, and what it can do without switching its role.

use super::audit::log::{LogCapture, listen};
use super::support::{
    Database, MIGRATOR, PROJECT_APP, READER_APP, READER_APP_IDENTITY, Target, catalog, code, run,
};
use crate::pools::connection_room;
use crate::{AuthDb, AuthPools, DEFAULT_LOCK_WAIT, IsolationRule, migrate};

#[tokio::test]
async fn login_without_a_role_sees_nothing() {
    let database = Database::with(&Target::reader()).await;
    for login in [READER_APP, READER_APP_IDENTITY, PROJECT_APP] {
        let pool = database.pool(login, 1).await;
        for sql in [
            "SELECT id FROM auth_reader.person",
            "SELECT version FROM auth_reader._oxi_auth_migrations",
            "INSERT INTO auth_reader.tenant_access (tenant_id) VALUES (uuidv7())",
        ] {
            assert_eq!(
                code(sqlx::raw_sql(sql).execute(&pool).await),
                "42501",
                "{login}: {sql}"
            );
        }
    }
}

/// SQL injected into a tenant transaction tries to switch to the identity role.
#[tokio::test]
async fn only_the_shared_login_can_leave_the_tenant_mode() {
    let database = Database::with(&Target::reader()).await;
    for (login, expected) in [(READER_APP, false), (PROJECT_APP, true)] {
        let pool = database.pool(login, 1).await;
        let mut tx = pool.begin().await.unwrap();
        sqlx::raw_sql("SET LOCAL ROLE auth_reader_tenant")
            .execute(&mut *tx)
            .await
            .unwrap();
        let switch = sqlx::raw_sql("SET LOCAL ROLE auth_reader_identity")
            .execute(&mut *tx)
            .await;
        assert_eq!(switch.is_ok(), expected, "{login}");
    }
}

#[tokio::test]
async fn unsafe_logins_are_refused() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let superuser = database.superuser().await;
    let grant = "WITH INHERIT FALSE, SET TRUE, ADMIN FALSE";
    for (login, attributes, grants, reason) in [
        ("bad_super", "SUPERUSER", String::new(), "SUPERUSER"),
        (
            "bad_bypass",
            "BYPASSRLS",
            format!("GRANT auth_reader_tenant TO bad_bypass {grant}"),
            "BYPASSRLS",
        ),
        (
            "bad_createrole",
            "CREATEROLE",
            format!("GRANT auth_reader_tenant TO bad_createrole {grant}"),
            "CREATEROLE",
        ),
        (
            "bad_member",
            "",
            format!("GRANT auth_reader_tenant, bad_bypass TO bad_member {grant}"),
            "member of a SUPERUSER",
        ),
        (
            "bad_owner",
            "",
            format!("GRANT auth_reader_tenant, {MIGRATOR} TO bad_owner {grant}"),
            "owns the schema",
        ),
        (
            "bad_inherit",
            "",
            "GRANT auth_reader_tenant TO bad_inherit WITH INHERIT TRUE, SET TRUE".to_owned(),
            "INHERIT FALSE",
        ),
        (
            "bad_admin",
            "",
            "GRANT auth_reader_tenant TO bad_admin WITH INHERIT FALSE, SET TRUE, ADMIN TRUE"
                .to_owned(),
            "ADMIN FALSE",
        ),
        ("bad_stranger", "", String::new(), "cannot switch"),
        (
            "bad_both",
            "",
            format!("GRANT auth_reader_tenant, auth_reader_identity TO bad_both {grant}"),
            "separate login",
        ),
    ] {
        run(
            &superuser,
            format!("CREATE ROLE {login} LOGIN {attributes} PASSWORD 'test_password'; {grants}"),
        )
        .await;
        let err = AuthDb::connect(
            target.schema.clone(),
            target.rule.clone(),
            database.separate(login, 1, READER_APP_IDENTITY, 1),
            target.catalog.clone(),
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(
            err.contains(login) && err.contains(reason),
            "{login}: {err}"
        );
    }
}

#[tokio::test]
async fn unsafe_roles_stop_the_migration() {
    let database = Database::with(&Target::reader()).await;
    let superuser = database.superuser().await;
    run(
        &superuser,
        format!(
            "CREATE ROLE rt_good NOLOGIN; CREATE ROLE rt_login LOGIN; CREATE ROLE rt_bypass BYPASSRLS;
             CREATE ROLE rt_member NOLOGIN; GRANT rt_good TO rt_member;
             CREATE ROLE rt_owner NOLOGIN; GRANT {MIGRATOR} TO rt_owner;"
        ),
    )
    .await;
    let schema = Target::staff().schema;
    for (tenant_role, reason) in [
        ("rt_missing", "does not exist"),
        ("rt_login", "log in"),
        ("rt_bypass", "BYPASSRLS"),
        ("rt_member", "other role"),
        ("auth_reader_tenant", "another schema"),
    ] {
        let rule = IsolationRule::new(tenant_role, "rt_good").unwrap();
        let err = migrate(
            &database.options(MIGRATOR),
            &schema,
            &rule,
            &catalog(),
            DEFAULT_LOCK_WAIT,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains(tenant_role) && err.contains(reason), "{err}");
    }
    let rule = IsolationRule::new("rt_owner", "rt_good").unwrap();
    let schema = Target::reader().schema;
    let err = migrate(
        &database.options(MIGRATOR),
        &schema,
        &rule,
        &catalog(),
        DEFAULT_LOCK_WAIT,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("owns"), "{err}");
}

#[tokio::test]
async fn smallest_connection_limit_counts() {
    let database = Database::with(&Target::reader()).await;
    let superuser = database.superuser().await;
    let room = async |login: &str| {
        let pool = database.pool(login, 1).await;
        let mut conn = pool.acquire().await.unwrap();
        connection_room(&mut conn).await.unwrap()
    };
    // `max_connections` of the test server is 400, 3 of them are kept for superusers.
    assert_eq!(room(READER_APP).await.limit, 397);
    run(
        &superuser,
        "CREATE ROLE limited LOGIN PASSWORD 'test_password' CONNECTION LIMIT 7",
    )
    .await;
    let limited = room("limited").await;
    assert_eq!(limited.limit, 7);
    assert!(limited.fits_two_copies(3) && !limited.fits_two_copies(4));
}

#[tokio::test]
async fn connect_warns_about_small_pool_and_short_database_connections() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let superuser = database.superuser().await;

    // Small pool (< 10) inside a spacious database warns about pool size only.
    let log = LogCapture::default();
    let listening = listen(&log);
    let small = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        AuthPools::shared_login(&database.options(PROJECT_APP), 4),
        target.catalog.clone(),
    )
    .await
    .unwrap();
    drop(listening);
    small.close().await;
    let lines = log.lines().join("\n");
    assert!(
        lines.contains("database pool has at most 4 connections"),
        "expected database_pool_small warning: {lines}"
    );
    assert!(
        !lines.contains("two copies of this server"),
        "unexpected database_connections_short warning: {lines}"
    );

    // Pool of 10 inside a spacious database emits neither warning.
    let log = LogCapture::default();
    let listening = listen(&log);
    let roomy = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        AuthPools::shared_login(&database.options(PROJECT_APP), 10),
        target.catalog.clone(),
    )
    .await
    .unwrap();
    drop(listening);
    roomy.close().await;
    let lines = log.lines().join("\n");
    assert!(
        !lines.contains("database pool has at most"),
        "unexpected database_pool_small warning: {lines}"
    );
    assert!(
        !lines.contains("two copies of this server"),
        "unexpected database_connections_short warning: {lines}"
    );

    // Login whose CONNECTION LIMIT cannot fit two copies of the pool warns about both.
    run(
        &superuser,
        "CREATE ROLE tight_login LOGIN PASSWORD 'test_password' CONNECTION LIMIT 7;
         GRANT auth_reader_tenant, auth_reader_identity TO tight_login
             WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;",
    )
    .await;
    let log = LogCapture::default();
    let listening = listen(&log);
    let tight = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        AuthPools::shared_login(&database.options("tight_login"), 4),
        target.catalog.clone(),
    )
    .await
    .unwrap();
    drop(listening);
    tight.close().await;
    let lines = log.lines().join("\n");
    assert!(
        lines.contains("database pool has at most 4 connections"),
        "expected database_pool_small warning: {lines}"
    );
    assert!(
        lines.contains("two copies of this server may open 12 connections, the database allows 7"),
        "expected database_connections_short warning: {lines}"
    );
    superuser.close().await;
}
