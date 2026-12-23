//! Containers of a test binary: how they start and how they disappear.
//!
//! Included with `#[path]` by the tests of other crates.

use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

/// Second line of defence: a container stops by itself even if nobody is left to remove it.
const CONTAINER_LIFETIME_SECS: &str = "900";
/// Each test database takes about 11 MB and is dropped on `Drop`, so tmpfs only holds active
/// concurrent tests at once. This is a cap, not a reservation.
const PG_TMPFS: &str = "/var/lib/postgresql:rw,noexec,nosuid,size=2560m";
/// The tmpfs above counts towards this limit.
const PG_MEMORY: &str = "4g";

/// Superuser of a test server. Only the tests use it: the module never works as one.
pub const SUPERUSER: &str = "postgres";

/// Start PostgreSQL 19 in memory and return its port. It still needs [`connect_when_ready`].
pub fn start_postgres(name: &str, max_connections: u32) -> u16 {
    run_container(
        name,
        "5432",
        &[
            "--memory",
            PG_MEMORY,
            "--tmpfs",
            PG_TMPFS,
            "-e",
            "POSTGRES_PASSWORD=test_password",
        ],
        "postgres:19-alpine",
        &[
            "postgres",
            "-c",
            &format!("max_connections={max_connections}"),
            // The log of changes shares memory with active test databases. By default it may take a
            // gigabyte.
            "-c",
            "max_wal_size=128MB",
            "-c",
            "min_wal_size=32MB",
        ],
    );
    resolve_docker_port(name, "5432/tcp")
}

/// Every login of a test server has the same password.
pub fn postgres_dsn(port: u16, login: &str, database: &str) -> String {
    format!("postgres://{login}:test_password@127.0.0.1:{port}/{database}")
}

/// Superuser connection to a server that may still be starting.
pub async fn connect_when_ready(port: u16) -> PgPool {
    for _ in 0..120 {
        if let Ok(pool) = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(2))
            .connect(&postgres_dsn(port, SUPERUSER, "postgres"))
            .await
        {
            return pool;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("postgres:19-alpine did not become ready");
}

/// Waits for the end of its input, then removes the containers. a remote test runner sends SIGTERM to
/// everything a finished command leaves behind and kills it 30 seconds later. The shell ignores
/// that signal, but the docker client handles it anyway and stops halfway, so the removal is
/// repeated until it succeeds.
const WATCHDOG_SCRIPT: &str = r#"
trap '' TERM
cat >/dev/null
for _ in 1 2 3 4 5; do
    docker rm -f "$@" && exit
    sleep 1
done
"#;

/// Statics are never dropped, so a separate process removes the containers: it waits until the
/// test process is gone and its end of the pipe closes. It runs in its own process group to
/// survive a kill of the whole test group, and keeps no inherited output open.
pub fn spawn_watchdog(containers: &[&str]) -> Child {
    Command::new("sh")
        .args(["-c", WATCHDOG_SCRIPT, "watchdog"])
        .args(containers)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .expect("spawn container watchdog")
}

pub fn run_container(name: &str, port: &str, options: &[&str], image: &str, command: &[&str]) {
    let publish = format!("127.0.0.1::{port}");
    let out = Command::new("docker")
        .args(["run", "-d", "--rm", "--name", name, "-p", &publish])
        .args(["--entrypoint", "timeout"])
        .args(options)
        .args([image, "-s", "INT", CONTAINER_LIFETIME_SECS])
        .arg("docker-entrypoint.sh")
        .args(command)
        .output()
        .expect("docker run");
    assert!(
        out.status.success(),
        "failed starting {image}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn resolve_docker_port(container: &str, container_port: &str) -> u16 {
    let out = Command::new("docker")
        .args(["port", container, container_port])
        .output()
        .expect("docker port");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let first_line = stdout.lines().next().expect("docker port output");
    first_line
        .rsplit(':')
        .next()
        .expect("host port")
        .trim()
        .parse()
        .expect("valid port u16")
}
