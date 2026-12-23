//! An ephemeral PostgreSQL 19 for the integration tests.

use std::process::Command;
use std::time::{Duration, Instant};

use sqlx::{Connection as _, PgConnection};
use uuid::Uuid;

pub const BOOTSTRAP_USER: &str = "rls_bootstrap";
pub const BOOTSTRAP_PASS: &str = "ephemeral_pg19_pass";
const DB_NAME: &str = "oxi_auth_rls_test";

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub struct EphemeralPg19 {
    container_id: String,
    port: u16,
}

impl EphemeralPg19 {
    pub fn start() -> TestResult<Self> {
        let name = format!("oxi-auth-rls-pg19-{}", Uuid::now_v7().simple());
        let out = Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "--name",
                &name,
                "--label",
                "oxi-auth-test=oxi-auth-rls-test",
                "--tmpfs",
                "/var/lib/postgresql/data:rw,size=256m",
                "-e",
                "PGDATA=/var/lib/postgresql/data",
                "-e",
                &format!("POSTGRES_USER={BOOTSTRAP_USER}"),
                "-e",
                &format!("POSTGRES_PASSWORD={BOOTSTRAP_PASS}"),
                "-e",
                &format!("POSTGRES_DB={DB_NAME}"),
                "-p",
                "127.0.0.1:0:5432",
                "postgres:19-alpine",
            ])
            .output()?;
        if !out.status.success() {
            return Err(format!(
                "docker run failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
            .into());
        }
        let container_id = String::from_utf8_lossy(&out.stdout).trim().to_owned();

        let port_out = Command::new("docker")
            .args(["port", &container_id, "5432/tcp"])
            .output()?;
        if !port_out.status.success() {
            let _ = Command::new("docker")
                .args(["rm", "-f", &container_id])
                .output();
            return Err(format!(
                "docker port failed: {}",
                String::from_utf8_lossy(&port_out.stderr)
            )
            .into());
        }
        let mapping = String::from_utf8_lossy(&port_out.stdout);
        let first_line = mapping
            .lines()
            .next()
            .ok_or("missing docker port mapping line")?
            .trim();
        let port: u16 = first_line
            .rsplit(':')
            .next()
            .ok_or("missing port suffix")?
            .parse()?;

        Ok(Self { container_id, port })
    }

    pub fn dsn(&self, user: &str, password: &str) -> String {
        format!(
            "postgres://{user}:{password}@127.0.0.1:{}/{DB_NAME}",
            self.port
        )
    }

    pub async fn wait_ready(&self) -> TestResult<PgConnection> {
        let dsn = self.dsn(BOOTSTRAP_USER, BOOTSTRAP_PASS);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            match PgConnection::connect(&dsn).await {
                Ok(mut conn) => {
                    if sqlx::query_scalar::<_, i32>("SELECT 1")
                        .fetch_one(&mut conn)
                        .await
                        .is_ok()
                    {
                        return Ok(conn);
                    }
                }
                Err(_) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                }
                Err(err) => {
                    return Err(format!(
                        "postgres:19-alpine did not become ready within 30s: {err}"
                    )
                    .into());
                }
            }
        }
    }
}

impl Drop for EphemeralPg19 {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container_id])
            .output();
    }
}
