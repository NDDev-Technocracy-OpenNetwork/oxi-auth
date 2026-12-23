//! Migrations that break the neighbouring release are caught, harmless ones are not.

use std::time::Duration;

use oxi_auth_compat::{Breaking, breaking, marks, read};
use oxi_auth_core::rights::PermissionCatalog;
use oxi_auth_pg::{IsolationRule, SchemaName, migrate};
use sqlx::{AssertSqlSafe, Connection, PgConnection};
use uuid::Uuid;

#[path = "../../../crates/oxi-auth-axum/tests/support/containers.rs"]
mod containers;

use containers::{SUPERUSER, connect_when_ready, postgres_dsn, spawn_watchdog, start_postgres};

const ROLES: [&str; 2] = ["auth_tenant", "auth_identity"];

/// Migration and the object the refusal names.
const BREAKING: &[(&str, &str)] = &[
    ("ALTER TABLE person DROP COLUMN locale", "person.locale"),
    (
        "ALTER TABLE person RENAME COLUMN display_name TO name",
        "person.display_name",
    ),
    (
        "ALTER TABLE contact ALTER COLUMN entered TYPE varchar(80)",
        "contact.entered",
    ),
    (
        "ALTER TABLE passkey ALTER COLUMN label TYPE varchar(80)",
        "passkey.label",
    ),
    (
        "ALTER TABLE person ALTER COLUMN locale SET NOT NULL",
        "person.locale",
    ),
    (
        "ALTER TABLE contact ALTER COLUMN entered DROP NOT NULL",
        "contact.entered",
    ),
    (
        "ALTER TABLE membership ALTER COLUMN version DROP DEFAULT",
        "membership.version",
    ),
    (
        "ALTER TABLE membership ADD COLUMN title text NOT NULL",
        "membership.title",
    ),
    (
        "ALTER TABLE contact ADD CONSTRAINT short CHECK (length(entered) < 80)",
        "contact.short",
    ),
    (
        "ALTER TABLE person ADD CONSTRAINT one UNIQUE (display_name)",
        "person.one",
    ),
    (
        "CREATE UNIQUE INDEX one ON person (display_name)",
        "person.one",
    ),
    (
        "ALTER TABLE place DROP CONSTRAINT place_of_tenant CASCADE",
        "place.place_of_tenant",
    ),
    ("DROP INDEX audit_of_tenant", "audit_log.audit_of_tenant"),
    (
        "ALTER TABLE tenant_access ADD CONSTRAINT owner FOREIGN KEY (tenant_id) REFERENCES person (id) NOT VALID",
        "tenant_access.owner",
    ),
    ("DROP TABLE erasure_person", "erasure_person"),
    (
        "ALTER TABLE erasure_person RENAME TO tombstones",
        "erasure_person",
    ),
    (
        "ALTER TABLE erasure_person SET SCHEMA public",
        "erasure_person",
    ),
    (
        "ALTER TABLE membership DISABLE ROW LEVEL SECURITY",
        "membership",
    ),
    (
        "DROP POLICY tenant_isolation ON membership",
        "membership.tenant_isolation",
    ),
    (
        "ALTER POLICY tenant_isolation ON membership USING (true)",
        "membership.tenant_isolation",
    ),
    (
        "CREATE POLICY narrower ON membership AS RESTRICTIVE TO auth_tenant USING (status = 'active')",
        "membership.narrower",
    ),
    (
        "REVOKE INSERT ON membership FROM auth_identity",
        "membership",
    ),
    (
        "REVOKE UPDATE ON membership FROM auth_identity",
        "membership.status",
    ),
    (
        "REVOKE SELECT ON membership FROM auth_tenant; GRANT SELECT (id, tenant_id) ON membership TO auth_tenant",
        "membership.version",
    ),
    (
        "DROP FUNCTION oxi_auth_forbid_append_only_mutation() CASCADE",
        "oxi_auth_forbid_append_only_mutation()",
    ),
    (
        "CREATE TRIGGER stop BEFORE DELETE ON membership FOR EACH ROW \
         EXECUTE FUNCTION oxi_auth_forbid_append_only_mutation()",
        "membership.stop",
    ),
    ("DELETE FROM tenant_access", "tenant_access"),
    ("TRUNCATE tenant_access CASCADE", "tenant_access"),
    (
        "DO $$ BEGIN EXECUTE 'ALTER TABLE person DROP COLUMN locale'; END $$",
        "person.locale",
    ),
];

const HARMLESS: &[&str] = &[
    "ALTER TABLE person ADD COLUMN nickname text",
    "ALTER TABLE person ADD COLUMN visits bigint NOT NULL DEFAULT 0",
    "CREATE INDEX people_by_name ON person (display_name)",
    "GRANT DELETE ON membership TO auth_identity",
    "CREATE TABLE room (id uuid PRIMARY KEY, tenant_id uuid NOT NULL REFERENCES tenant_access (tenant_id))",
    "UPDATE tenant_access SET allow_self_signup = true",
];

async fn database() -> (std::process::Child, PgConnection) {
    let name = format!("oxi-auth-test-pg19-contract-{}", Uuid::now_v7().simple());
    let watchdog = spawn_watchdog(&[&name]);
    let port = start_postgres(&name, 20);
    let superuser = connect_when_ready(port).await;
    let rule = IsolationRule::new(ROLES[0], ROLES[1]).unwrap();
    for sql in [
        "CREATE ROLE migrator LOGIN PASSWORD 'test_password'".to_owned(),
        "GRANT CREATE ON DATABASE postgres TO migrator".to_owned(),
        "CREATE ROLE app LOGIN; CREATE ROLE app_identity LOGIN".to_owned(),
        rule.role_statements("app", "app_identity"),
    ] {
        sqlx::raw_sql(AssertSqlSafe(sql))
            .execute(&superuser)
            .await
            .unwrap();
    }
    migrate(
        &postgres_dsn(port, "migrator", "postgres").parse().unwrap(),
        &SchemaName::new("auth").unwrap(),
        &rule,
        &PermissionCatalog::module_only().unwrap(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let mut conn = PgConnection::connect(&postgres_dsn(port, SUPERUSER, "postgres"))
        .await
        .unwrap();
    sqlx::raw_sql(
        "SET search_path = auth; INSERT INTO tenant_access (tenant_id) VALUES (uuidv7())",
    )
    .execute(&mut conn)
    .await
    .unwrap();
    (watchdog, conn)
}

/// Run a migration, compare, and undo it.
async fn attempt(conn: &mut PgConnection, sql: &str) -> Vec<Breaking> {
    let before = read(conn, "auth", &ROLES).await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
        .execute(&mut *tx)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
    let after = read(&mut tx, "auth", &ROLES).await.unwrap();
    tx.rollback().await.unwrap();
    breaking(&before, &after, &marks(sql))
}

#[tokio::test]
async fn breaking_migrations_are_caught_and_harmless_ones_pass() {
    let (mut watchdog, mut conn) = database().await;
    for (sql, object) in BREAKING {
        let found = attempt(&mut conn, sql).await;
        assert!(
            found.iter().any(|breaking| breaking.object == *object),
            "{sql}: {found:?}"
        );
    }
    for sql in HARMLESS {
        assert_eq!(attempt(&mut conn, sql).await, [], "{sql}");
    }

    // A mark allows exactly what it names, and has to name something.
    let marked = |object: &str| {
        format!(
            "-- oxi-auth:expand-contract {object}\nALTER TABLE membership DROP COLUMN requires_second_factor, DROP COLUMN version"
        )
    };
    assert_eq!(attempt(&mut conn, &marked("membership")).await, []);
    let found = attempt(&mut conn, &marked("membership.requires_second_factor")).await;
    assert!(
        !found.is_empty()
            && found
                .iter()
                .all(|breaking| breaking.object == "membership.version"),
        "{found:?}"
    );
    let found = attempt(
        &mut conn,
        "-- oxi-auth:expand-contract person.gone\nALTER TABLE person ADD COLUMN nickname text",
    )
    .await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].reason.contains("covers nothing"), "{found:?}");

    drop(watchdog.stdin.take());
    watchdog.wait().unwrap();
}
