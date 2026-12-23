//! A new installation, made only with the commands of the server.

use std::process::{Command, Output};

use sqlx::AssertSqlSafe;
use uuid::Uuid;

#[path = "../../../crates/oxi-auth-axum/tests/support/containers.rs"]
mod containers;

use containers::{connect_when_ready, postgres_dsn, spawn_watchdog, start_postgres};

const BREACH_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/oxi-auth-providers/testdata/breached-test.bin"
);

fn server(arguments: &[&str], environment: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"))
        .args(arguments)
        .env_clear()
        .envs(environment.iter().copied())
        .output()
        .unwrap()
}

fn stdout(output: &Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[tokio::test]
async fn new_installation_needs_only_the_printed_sql_and_migrate() {
    let name = format!("oxi-auth-test-pg19-migrate-{}", Uuid::now_v7().simple());
    let mut watchdog = spawn_watchdog(&[&name]);
    let port = start_postgres(&name, 40);
    let superuser = connect_when_ready(port).await;
    for login in ["migrator", "app", "app_identity"] {
        sqlx::raw_sql(AssertSqlSafe(format!(
            "CREATE ROLE {login} LOGIN PASSWORD 'test_password'"
        )))
        .execute(&superuser)
        .await
        .unwrap();
    }
    sqlx::raw_sql("GRANT CREATE ON DATABASE postgres TO migrator")
        .execute(&superuser)
        .await
        .unwrap();
    let dsn = |login| postgres_dsn(port, login, "postgres");
    let (migrator, app, identity) = (dsn("migrator"), dsn("app"), dsn("app_identity"));
    let migrate_environment = [("OXI_AUTH_MIGRATOR_DATABASE_URL", migrator.as_str())];
    let migrate = || server(&["--schema", "auth_staff", "migrate"], &migrate_environment);

    // Without the roles the refusal says how to get them.
    let refused = migrate();
    assert!(!refused.status.success());
    let message = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(message.contains("--print-roles"), "{message}");
    assert!(!message.contains("test_password"), "{message}");

    let roles = stdout(&server(
        &[
            "--schema",
            "auth_staff",
            "migrate",
            "--print-roles",
            "--tenant-login",
            "app",
            "--identity-login",
            "app_identity",
        ],
        &[],
    ));
    sqlx::raw_sql(AssertSqlSafe(roles))
        .execute(&superuser)
        .await
        .unwrap();

    let password_file = std::env::temp_dir().join(format!("{name}.password"));
    std::fs::write(&password_file, "copper lantern quiet river").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&password_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let bootstrap = || {
        server(
            &[
                "--schema",
                "auth_staff",
                "bootstrap",
                "--tenant-name",
                "Acme",
                "--admin-identifier",
                "owner@example.org",
                "--admin-password-file",
                password_file.to_str().unwrap(),
            ],
            &[
                ("OXI_AUTH_BREACH_FILE", BREACH_FILE),
                ("OXI_AUTH_DATABASE_URL", app.as_str()),
                ("OXI_AUTH_IDENTITY_DATABASE_URL", identity.as_str()),
            ],
        )
    };
    let too_early = bootstrap();
    let message = String::from_utf8_lossy(&too_early.stderr).into_owned();
    assert!(
        !too_early.status.success() && message.contains("oxi-auth-server migrate"),
        "{message}"
    );

    let first: serde_json::Value = serde_json::from_str(&stdout(&migrate())).unwrap();
    assert!(!first["applied"].as_array().unwrap().is_empty(), "{first}");
    let second: serde_json::Value = serde_json::from_str(&stdout(&migrate())).unwrap();
    assert_eq!(second["applied"], serde_json::json!([]), "{second}");

    let created = stdout(&bootstrap());
    std::fs::remove_file(&password_file).unwrap();
    assert!(created.contains("\"bootstrapped\":true"), "{created}");
    let people: Vec<String> = sqlx::query_scalar("SELECT value_key FROM auth_staff.contact")
        .fetch_all(&superuser)
        .await
        .unwrap();
    assert_eq!(people, ["owner@example.org"]);

    // The closed pipe tells the watchdog to remove the container.
    drop(watchdog.stdin.take());
    watchdog.wait().unwrap();
}
