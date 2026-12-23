//! End-to-end live binary lifecycle test of `oxi-auth-server` CLI subcommands on real
//! PostgreSQL 19:
//! - `migrate --print-roles`, `migrate`, and repeated idempotent `migrate`;
//! - `bootstrap` (initial organization + owner, repeat refusal, real HTTP sign-in);
//! - `check-contacts` on clean DB and corrupted contact lookup keys;
//! - simultaneous rotation of signing (`access_jwt`, `id_jwt`) and sealing/refresh keys via atomic
//!   keyfile replacement + `SIGHUP` on a live process with zero dropped requests, followed by
//!   `rewrap-secrets` and removal of the old sealing key;
//! - `revoke-key` and immediate rejection of revoked signing-key tokens on the running server;
//! - strict zero-leak verification across stdout, stderr, and server logs for DB password, owner
//!   password, pseudonym salt, signing key seeds, sealing keys, and refresh keys.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use oxi_auth_core::keys::{Ed25519KeyPair, KEY_SYNC_INTERVAL_SECS, KeyDomain};
use oxi_auth_core::totp::{TotpAlgorithm, TotpConfig, TotpEngine, TotpSecret};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool};
use uuid::Uuid;

#[path = "../../../crates/oxi-auth-axum/tests/support/containers.rs"]
mod containers;

use containers::{connect_when_ready, spawn_watchdog, start_postgres};

const BREACH_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/oxi-auth-providers/testdata/breached-test.bin"
);
const DB_SECRET: &str = "CliLifecycleDbSecret2026!";
const OWNER_EMAIL: &str = "owner@cli-lifecycle.example";
const OWNER_PASSWORD: &str = "crimson-harbor-quiet-lantern-2026!";
const PSEUDONYM_SALT: &str = "cli-lifecycle-pseudonym-salt-secret-2026";
const PATIENCE: Duration = Duration::from_secs(3 * KEY_SYNC_INTERVAL_SECS.unsigned_abs());

fn access_key(number: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(format!("k{number}"), KeyDomain::AccessJwt, [number; 32]).unwrap()
}

fn id_key(number: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(
        format!("id-{number}"),
        KeyDomain::IdJwt,
        [100u8.wrapping_add(number); 32],
    )
    .unwrap()
}

fn key_hex(byte: u8) -> String {
    hex::encode([byte; 32])
}

fn write_secret_file(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn kid_of(token: &str) -> String {
    let header = token.split('.').next().expect("JWT header");
    let decoded = URL_SAFE_NO_PAD.decode(header).unwrap();
    let header: Value = serde_json::from_slice(&decoded).unwrap();
    header["kid"].as_str().unwrap().to_owned()
}

fn totp_engine() -> TotpEngine {
    TotpEngine::new(TotpConfig::new("oxi-auth", TotpAlgorithm::Sha1).unwrap())
}

/// Avoid crossing a 30-second TOTP step boundary mid-test so `(now - 30s)`, `now`, and `(now + 30s)`
/// all stay inside the server's `[-1, +1]` skew window without step replay.
async fn align_totp_window() -> chrono::DateTime<Utc> {
    let rem = Utc::now().timestamp().rem_euclid(30);
    if rem >= 12 {
        tokio::time::sleep(Duration::from_secs(u64::try_from(31 - rem).unwrap())).await;
    }
    Utc::now()
}

struct KeyLayout<'a> {
    active_access: u8,
    retired_access: &'a [u8],
    active_id: u8,
    retired_id: &'a [u8],
    active_sealing: u8,
    overlap_sealing: &'a [u8],
    active_refresh: u8,
    overlap_refresh: &'a [u8],
}

/// Ephemeral PostgreSQL 19 container and scratch directory for CLI lifecycle testing.
/// `watchdog` stays LAST so the container is removed only after all pools and servers stop.
struct CliSite {
    dir: PathBuf,
    http: reqwest::Client,
    migrator_dsn: String,
    tenant_dsn: String,
    identity_dsn: String,
    forbidden_secrets: Vec<String>,
    superuser: PgPool,
    watchdog: Child,
}

impl CliSite {
    async fn start() -> Self {
        oxi_auth_axum::telemetry::install_aws_lc_provider().unwrap();
        let id = Uuid::now_v7().simple().to_string();
        let container = format!("oxi-auth-test-pg19-cli-{id}");
        let watchdog = spawn_watchdog(&[&container]);
        let port = start_postgres(&container, 60);
        let superuser = connect_when_ready(port).await;

        for login in ["migrator", "app", "app_identity"] {
            sqlx::raw_sql(AssertSqlSafe(format!(
                "CREATE ROLE {login} LOGIN PASSWORD '{DB_SECRET}'"
            )))
            .execute(&superuser)
            .await
            .unwrap();
        }
        sqlx::raw_sql("GRANT CREATE ON DATABASE postgres TO migrator")
            .execute(&superuser)
            .await
            .unwrap();

        let dsn = |login: &str| {
            format!("postgres://{login}:{DB_SECRET}@127.0.0.1:{port}/postgres?sslmode=disable")
        };
        let dir = std::env::temp_dir().join(format!("oxi-auth-cli-lifecycle-{id}"));
        std::fs::create_dir(&dir).unwrap();
        write_secret_file(&dir.join("salt"), PSEUDONYM_SALT);

        let forbidden_secrets = vec![
            DB_SECRET.to_owned(),
            OWNER_PASSWORD.to_owned(),
            PSEUDONYM_SALT.to_owned(),
            // Access signing seeds (k1, k2)
            key_hex(1),
            key_hex(2),
            // ID signing seeds (id-1, id-2)
            key_hex(101),
            key_hex(102),
            // Sealing keys (seal-1, seal-2)
            key_hex(201),
            key_hex(202),
            // Refresh keys (refresh-1, refresh-2)
            key_hex(211),
            key_hex(212),
        ];

        Self {
            dir,
            http: reqwest::Client::new(),
            migrator_dsn: dsn("migrator"),
            tenant_dsn: dsn("app"),
            identity_dsn: dsn("app_identity"),
            forbidden_secrets,
            superuser,
            watchdog,
        }
    }

    fn assert_no_secret_leak(&self, context: &str, text: &str) {
        for secret in &self.forbidden_secrets {
            assert!(
                !text.contains(secret.as_str()),
                "secret leaked in {context} (matched len={}): {text}",
                secret.len()
            );
        }
    }

    fn run_cli(&self, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
        let output = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"))
            .args(args)
            .env_clear()
            .env("OXI_AUTH_SCHEMA", "auth")
            .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
            .env("OXI_AUTH_ISSUER", "https://auth.example.test")
            .env("OXI_AUTH_AUDIENCE", "oxi-api")
            .envs(extra_env.iter().copied())
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        self.assert_no_secret_leak(&format!("stdout of {args:?}"), &stdout);
        self.assert_no_secret_leak(&format!("stderr of {args:?}"), &stderr);
        output
    }

    /// Write the combined keyring file atomically (write temp + rename) like SOPS/tmpfs renders.
    fn write_keyring_atomic(&self, file: &str, layout: &KeyLayout<'_>) {
        let retired_acc: Vec<Value> = layout
            .retired_access
            .iter()
            .map(|n| {
                json!({
                    "kid": format!("k{n}"),
                    "public_x_hex": hex::encode(access_key(*n).verifying_key().as_bytes())
                })
            })
            .collect();
        let retired_ids: Vec<Value> = layout
            .retired_id
            .iter()
            .map(|n| {
                json!({
                    "kid": format!("id-{n}"),
                    "public_x_hex": hex::encode(id_key(*n).verifying_key().as_bytes())
                })
            })
            .collect();
        let overlap_seal: Vec<Value> = layout
            .overlap_sealing
            .iter()
            .map(|n| {
                json!({
                    "key_id": format!("seal-{n}"),
                    "key_hex": key_hex(200u8.wrapping_add(*n))
                })
            })
            .collect();
        let overlap_ref: Vec<Value> = layout
            .overlap_refresh
            .iter()
            .map(|n| {
                json!({
                    "key_id": format!("refresh-{n}"),
                    "key_hex": key_hex(210u8.wrapping_add(*n))
                })
            })
            .collect();
        let content = json!({
            "access_jwt": {
                "active_kid": format!("k{}", layout.active_access),
                "active_seed_hex": key_hex(layout.active_access),
                "retired_public_keys": retired_acc
            },
            "id_jwt": {
                "active_kid": format!("id-{}", layout.active_id),
                "active_seed_hex": key_hex(100u8.wrapping_add(layout.active_id)),
                "retired_public_keys": retired_ids
            },
            "refresh_keys": {
                "active_key_id": format!("refresh-{}", layout.active_refresh),
                "active_key_hex": key_hex(210u8.wrapping_add(layout.active_refresh)),
                "overlap_keys": overlap_ref
            },
            "sealing_keys": {
                "active_key_id": format!("seal-{}", layout.active_sealing),
                "active_key_hex": key_hex(200u8.wrapping_add(layout.active_sealing)),
                "overlap_keys": overlap_seal
            }
        });
        let target = self.dir.join(file);
        let staging = self.dir.join(format!("{file}.tmp"));
        write_secret_file(&staging, &content.to_string());
        std::fs::rename(&staging, &target).unwrap();
    }

    async fn stage_key_long_ago(&self, domain: KeyDomain, key: &Ed25519KeyPair) {
        let mut conn = PgConnection::connect(&self.identity_dsn).await.unwrap();
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("SELECT set_config('role', 'auth_identity', true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(
            r#"
            INSERT INTO auth.signing_keys (
                kid, domain, public_x_b64, state, set_generation, created_at
            )
            VALUES ($1, $2, $3, 'staged', 1, $4)
            ON CONFLICT (kid) DO NOTHING
            "#,
        )
        .bind(key.kid())
        .bind(domain.as_str())
        .bind(key.public_key_base64url())
        .bind(Utc::now() - chrono::Duration::hours(1))
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        conn.close().await.unwrap();
    }

    async fn serve(&self, keyring_file: &str) -> RunningServer {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|s| s.local_addr())
            .unwrap()
            .port();
        let log = self.dir.join(format!("server-{port}.log"));
        let process = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"))
            .env_clear()
            .env("OXI_AUTH_SCHEMA", "auth")
            .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
            .env("OXI_AUTH_ISSUER", "https://auth.example.test")
            .env("OXI_AUTH_AUDIENCE", "oxi-api")
            .env("OXI_AUTH_BREACH_FILE", BREACH_FILE)
            .env("OXI_AUTH_DATABASE_URL", &self.tenant_dsn)
            .env("OXI_AUTH_IDENTITY_DATABASE_URL", &self.identity_dsn)
            .args(["--bind", &format!("127.0.0.1:{port}")])
            .args(["--rp-origin", "http://localhost:8085"])
            .arg("--keyring-file")
            .arg(self.dir.join(keyring_file))
            .arg("--pseudonym-salt-file")
            .arg(self.dir.join("salt"))
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let mut server = RunningServer {
            process,
            url: format!("http://127.0.0.1:{port}"),
            log,
            http: self.http.clone(),
        };
        let started = Instant::now();
        while server.get("/readyz", None).await.is_none() {
            let exited = server.process.try_wait().unwrap();
            assert!(
                exited.is_none() && started.elapsed() < Duration::from_secs(60),
                "server did not become ready: {exited:?} {}",
                server.journal()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        server
    }

    async fn shutdown(mut self) {
        self.superuser.close().await;
        drop(self.watchdog.stdin.take());
        let _ = self.watchdog.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Drop for CliSite {
    fn drop(&mut self) {
        drop(self.watchdog.stdin.take());
        let _ = self.watchdog.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct RunningServer {
    process: Child,
    url: String,
    log: PathBuf,
    http: reqwest::Client,
}

impl RunningServer {
    async fn get(&self, path: &str, token: Option<&str>) -> Option<(StatusCode, Value)> {
        let mut req = self.http.get(format!("{}{path}", self.url));
        if let Some(token) = token {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        let resp = req.send().await.ok()?;
        let status = resp.status();
        let body = serde_json::from_slice(&resp.bytes().await.ok()?).unwrap_or(Value::Null);
        Some((status, body))
    }

    async fn post(&self, path: &str, token: Option<&str>, body: Value) -> (StatusCode, Value) {
        let mut req = self
            .http
            .post(format!("{}{path}", self.url))
            .header("content-type", "application/json")
            .body(body.to_string());
        if let Some(token) = token {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        let resp = req.send().await.unwrap();
        let status = resp.status();
        let body = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap_or(Value::Null);
        (status, body)
    }

    async fn publishes_at(&self, path: &str, kid: &str) -> bool {
        let Some((StatusCode::OK, jwks)) = self.get(path, None).await else {
            return false;
        };
        jwks["keys"]
            .as_array()
            .is_some_and(|keys| keys.iter().any(|k| k["kid"] == kid))
    }

    fn journal(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    fn signal(&self, sig: &str) {
        let pid = self.process.id().to_string();
        let status = Command::new("kill")
            .args(["-s", sig, &pid])
            .status()
            .unwrap();
        assert!(status.success(), "kill -{sig} {pid} failed");
    }

    fn stop_gracefully(mut self) -> String {
        self.signal("TERM");
        let status = self.process.wait().unwrap();
        assert!(
            status.success(),
            "server did not exit cleanly on SIGTERM: {status:?}\n{}",
            self.journal()
        );
        self.journal()
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

macro_rules! eventually {
    ($what:literal, $check:expr) => {{
        let started = Instant::now();
        while !$check {
            assert!(
                started.elapsed() < PATIENCE,
                "timed out waiting for {}",
                $what
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }};
}

#[tokio::test]
async fn live_cli_subcommands_sighup_rotation_and_zero_secret_leaks() {
    let site = CliSite::start().await;

    // 1. `migrate --print-roles` + `migrate` + idempotent repeated `migrate`.
    let roles_out = site.run_cli(
        &[
            "migrate",
            "--print-roles",
            "--tenant-login",
            "app",
            "--identity-login",
            "app_identity",
        ],
        &[],
    );
    assert!(
        roles_out.status.success(),
        "{}",
        String::from_utf8_lossy(&roles_out.stderr)
    );
    let roles_sql = String::from_utf8(roles_out.stdout).unwrap();
    sqlx::raw_sql(AssertSqlSafe(roles_sql))
        .execute(&site.superuser)
        .await
        .unwrap();

    let migrate_env = [("OXI_AUTH_MIGRATOR_DATABASE_URL", site.migrator_dsn.as_str())];
    let first_mig = site.run_cli(&["migrate"], &migrate_env);
    assert!(
        first_mig.status.success(),
        "{}",
        String::from_utf8_lossy(&first_mig.stderr)
    );
    let first_mig_json: Value = serde_json::from_slice(&first_mig.stdout).unwrap();
    assert!(
        !first_mig_json["applied"].as_array().unwrap().is_empty(),
        "{first_mig_json}"
    );

    let second_mig = site.run_cli(&["migrate"], &migrate_env);
    assert!(
        second_mig.status.success(),
        "{}",
        String::from_utf8_lossy(&second_mig.stderr)
    );
    let second_mig_json: Value = serde_json::from_slice(&second_mig.stdout).unwrap();
    assert_eq!(second_mig_json["applied"], json!([]), "{second_mig_json}");

    // 2. `bootstrap` (first organization + owner, repeat refusal, real HTTP sign-in).
    let pw_file = site.dir.join("owner.pw");
    write_secret_file(&pw_file, OWNER_PASSWORD);
    let tenant_id = Uuid::now_v7();
    let tenant_str = tenant_id.to_string();
    let app_env = [
        ("OXI_AUTH_BREACH_FILE", BREACH_FILE),
        ("OXI_AUTH_DATABASE_URL", site.tenant_dsn.as_str()),
        ("OXI_AUTH_IDENTITY_DATABASE_URL", site.identity_dsn.as_str()),
    ];
    let bootstrap_args = [
        "bootstrap",
        "--tenant-id",
        tenant_str.as_str(),
        "--tenant-name",
        "Lifecycle Org",
        "--admin-identifier",
        OWNER_EMAIL,
        "--admin-password-file",
        pw_file.to_str().unwrap(),
        "--require-mfa",
        "false",
    ];
    let boot_1 = site.run_cli(&bootstrap_args, &app_env);
    assert!(
        boot_1.status.success(),
        "{}",
        String::from_utf8_lossy(&boot_1.stderr)
    );
    let boot_1_json: Value = serde_json::from_slice(&boot_1.stdout).unwrap();
    assert_eq!(boot_1_json["bootstrapped"], true);
    assert_eq!(boot_1_json["tenant_id"], tenant_str);
    assert_eq!(boot_1_json["requires_second_factor"], false);

    // Repeating `bootstrap` for the same tenant must fail cleanly without leaking secrets.
    let boot_2 = site.run_cli(&bootstrap_args, &app_env);
    assert!(
        !boot_2.status.success(),
        "duplicate bootstrap must be refused"
    );
    std::fs::remove_file(&pw_file).unwrap();

    // 3. `check-contacts` on clean DB and corrupted/outdated contact key state.
    let clean_contacts = site.run_cli(&["check-contacts"], &app_env);
    assert!(
        clean_contacts.status.success(),
        "{}",
        String::from_utf8_lossy(&clean_contacts.stderr)
    );
    let clean_json: Value = serde_json::from_slice(&clean_contacts.stdout).unwrap();
    assert_eq!(clean_json, json!({ "checked": 1, "wrong": [] }));

    let mut conn = PgConnection::connect(&site.identity_dsn).await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('role', 'auth_identity', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let broken_id: Uuid =
        sqlx::query_scalar("UPDATE auth.contact SET value_key = upper(value_key) RETURNING id")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();

    let broken_contacts = site.run_cli(&["check-contacts"], &app_env);
    assert!(
        !broken_contacts.status.success(),
        "check-contacts must exit non-zero on corrupted lookup keys"
    );
    let broken_json: Value = serde_json::from_slice(&broken_contacts.stdout).unwrap();
    assert_eq!(
        broken_json,
        json!({
            "checked": 1,
            "wrong": [{ "contact_id": broken_id, "reason": "contact_stored_key_outdated" }]
        })
    );
    let broken_stderr = String::from_utf8_lossy(&broken_contacts.stderr);
    assert!(
        broken_stderr.contains("wrong lookup keys: 1") && !broken_stderr.contains('@'),
        "{broken_stderr}"
    );

    // Restore clean contact lookup key before starting live sign-in tests.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('role', 'auth_identity', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE auth.contact SET value_key = lower(value_key) WHERE id = $1")
        .bind(broken_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    conn.close().await.unwrap();

    let restored_contacts = site.run_cli(&["check-contacts"], &app_env);
    assert!(restored_contacts.status.success());

    // 4. Start live `oxi-auth-server` with k1/id-1/seal-1/refresh-1 and sign in as bootstrapped owner.
    site.write_keyring_atomic(
        "keys.json",
        &KeyLayout {
            active_access: 1,
            retired_access: &[],
            active_id: 1,
            retired_id: &[],
            active_sealing: 1,
            overlap_sealing: &[],
            active_refresh: 1,
            overlap_refresh: &[],
        },
    );
    let server = site.serve("keys.json").await;
    assert_eq!(server.get("/readyz", None).await.unwrap().0, StatusCode::OK);

    let (st, login_1) = server
        .post(
            "/v1/auth/login",
            None,
            json!({
                "tenant_id": tenant_id,
                "identifier": OWNER_EMAIL,
                "password": OWNER_PASSWORD,
                "issue_id_token": true,
            }),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "bootstrapped owner sign-in failed: {login_1}"
    );
    let token_k1 = login_1["access_token"].as_str().unwrap().to_owned();
    let id_token_1 = login_1["id_token_jwt"].as_str().unwrap().to_owned();
    assert_eq!(kid_of(&token_k1), "k1");
    assert_eq!(kid_of(&id_token_1), "id-1");
    assert_eq!(
        server.get("/v1/auth/me", Some(&token_k1)).await.unwrap().0,
        StatusCode::OK
    );

    // Enroll TOTP under `seal-1` so we prove sealing-key rotation works live end-to-end.
    let base_now = align_totp_window().await;
    let (st, enrolled) = server
        .post("/v1/auth/totp/enroll", Some(&token_k1), json!({}))
        .await;
    assert_eq!(st, StatusCode::OK, "totp enroll failed: {enrolled}");
    let enrollment_id = enrolled["enrollment_id"].as_str().unwrap();
    let totp_secret = TotpSecret::from_base32(enrolled["secret_base32"].as_str().unwrap()).unwrap();
    let enroll_code = totp_engine()
        .generate_code(&totp_secret, base_now - chrono::Duration::seconds(30))
        .unwrap();
    let (st, confirmed) = server
        .post(
            "/v1/auth/totp/confirm",
            Some(&token_k1),
            json!({ "enrollment_id": enrollment_id, "code": enroll_code }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "totp confirm failed: {confirmed}");

    // 5. Simultaneous rotation of signing keys (k1 -> k2, id-1 -> id-2) AND sealing/refresh keys
    //    (seal-1 -> seal-2, refresh-1 -> refresh-2) via atomic rename + SIGHUP under live traffic.
    site.stage_key_long_ago(KeyDomain::AccessJwt, &access_key(2))
        .await;
    site.stage_key_long_ago(KeyDomain::IdJwt, &id_key(2)).await;

    let stop_traffic = Arc::new(AtomicBool::new(false));
    let ok_requests = Arc::new(AtomicUsize::new(0));
    let failed_requests = Arc::new(AtomicUsize::new(0));
    let traffic_task = {
        let stop = Arc::clone(&stop_traffic);
        let ok = Arc::clone(&ok_requests);
        let fail = Arc::clone(&failed_requests);
        let http = site.http.clone();
        let url = server.url.clone();
        let bearer = format!("Bearer {token_k1}");
        tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let me = http
                    .get(format!("{url}/v1/auth/me"))
                    .header("authorization", &bearer)
                    .send()
                    .await;
                let ready = http.get(format!("{url}/readyz")).send().await;
                let both_ok = matches!(me, Ok(r) if r.status() == StatusCode::OK)
                    && matches!(ready, Ok(r) if r.status() == StatusCode::OK);
                if both_ok {
                    ok.fetch_add(1, Ordering::Relaxed);
                } else {
                    fail.fetch_add(1, Ordering::Relaxed);
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
    };

    // Wait for baseline traffic before triggering simultaneous SIGHUP rotation.
    eventually!(
        "baseline traffic before SIGHUP",
        ok_requests.load(Ordering::Relaxed) >= 5
    );
    site.write_keyring_atomic(
        "keys.json",
        &KeyLayout {
            active_access: 2,
            retired_access: &[1],
            active_id: 2,
            retired_id: &[1],
            active_sealing: 2,
            overlap_sealing: &[1],
            active_refresh: 2,
            overlap_refresh: &[1],
        },
    );
    server.signal("HUP");

    eventually!(
        "SIGHUP reloads both signing and sealing/refresh keys",
        server.journal().contains("key_file_reloaded")
            && server.publishes_at("/.well-known/jwks.json", "k2").await
            && server
                .publishes_at("/.well-known/id-token-jwks.json", "id-2")
                .await
    );
    let after_hup = ok_requests.load(Ordering::Relaxed);
    eventually!(
        "traffic continues cleanly after SIGHUP",
        ok_requests.load(Ordering::Relaxed) >= after_hup + 5
    );
    stop_traffic.store(true, Ordering::Relaxed);
    traffic_task.await.unwrap();
    assert_eq!(
        failed_requests.load(Ordering::Relaxed),
        0,
        "zero dropped/failed requests permitted across SIGHUP key rotation"
    );

    // Sign in with password + TOTP: server now signs with k2/id-2 while still reading seal-1 TOTP.
    let (st, mfa_step) = server
        .post(
            "/v1/auth/login",
            None,
            json!({
                "tenant_id": tenant_id,
                "identifier": OWNER_EMAIL,
                "password": OWNER_PASSWORD,
                "issue_id_token": true,
            }),
        )
        .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{mfa_step}");
    let step_code = totp_engine().generate_code(&totp_secret, base_now).unwrap();
    let (st, login_2) = server
        .post(
            "/v1/auth/mfa/complete",
            None,
            json!({
                "mfa_challenge_id": mfa_step["mfa_challenge_id"],
                "code": step_code,
            }),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "TOTP login after SIGHUP failed: {login_2}"
    );
    let token_k2 = login_2["access_token"].as_str().unwrap().to_owned();
    assert_eq!(kid_of(&token_k2), "k2");
    assert_eq!(
        server.get("/v1/auth/me", Some(&token_k1)).await.unwrap().0,
        StatusCode::OK,
        "retired k1 must still verify before revocation"
    );
    assert_eq!(
        server.get("/v1/auth/me", Some(&token_k2)).await.unwrap().0,
        StatusCode::OK
    );

    // Rewrap stored TOTP secret from seal-1 -> seal-2, then remove seal-1 via second SIGHUP.
    let keys_path = site.dir.join("keys.json");
    let rewrap_out = site.run_cli(
        &[
            "rewrap-secrets",
            "--keyring-file",
            keys_path.to_str().unwrap(),
        ],
        &app_env,
    );
    assert!(
        rewrap_out.status.success(),
        "{}",
        String::from_utf8_lossy(&rewrap_out.stderr)
    );
    let rewrap_json: Value = serde_json::from_slice(&rewrap_out.stdout).unwrap();
    assert_eq!(rewrap_json["completed"], true);
    assert_eq!(rewrap_json["other_keys_remaining"], 0);
    assert_eq!(rewrap_json["remaining_by_key"], json!({ "seal-2": 1 }));

    site.write_keyring_atomic(
        "keys.json",
        &KeyLayout {
            active_access: 2,
            retired_access: &[1],
            active_id: 2,
            retired_id: &[1],
            active_sealing: 2,
            overlap_sealing: &[],
            active_refresh: 2,
            overlap_refresh: &[1],
        },
    );
    server.signal("HUP");
    eventually!(
        "second SIGHUP drops seal-1 cleanly",
        server.journal().matches("key_file_reloaded").count() >= 2
    );
    let check_sealing = site.run_cli(
        &[
            "rewrap-secrets",
            "--keyring-file",
            keys_path.to_str().unwrap(),
            "--check",
        ],
        &app_env,
    );
    assert!(
        check_sealing.status.success(),
        "{}",
        String::from_utf8_lossy(&check_sealing.stderr)
    );

    // Verify live TOTP sign-in works with ONLY `seal-2` in memory.
    let (st, mfa_step_2) = server
        .post(
            "/v1/auth/login",
            None,
            json!({
                "tenant_id": tenant_id,
                "identifier": OWNER_EMAIL,
                "password": OWNER_PASSWORD,
            }),
        )
        .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{mfa_step_2}");
    let next_code = totp_engine()
        .generate_code(&totp_secret, base_now + chrono::Duration::seconds(30))
        .unwrap();
    let (st, login_3) = server
        .post(
            "/v1/auth/mfa/complete",
            None,
            json!({
                "mfa_challenge_id": mfa_step_2["mfa_challenge_id"],
                "code": next_code,
            }),
        )
        .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "TOTP sign-in under seal-2 only failed: {login_3}"
    );

    // 6. `revoke-key --kid k1` -> running server immediately rejects k1 tokens while keeping k2.
    let revoke_out = site.run_cli(&["revoke-key", "--kid", "k1"], &app_env);
    assert!(
        revoke_out.status.success(),
        "{}",
        String::from_utf8_lossy(&revoke_out.stderr)
    );
    let revoke_json: Value = serde_json::from_slice(&revoke_out.stdout).unwrap();
    assert_eq!(revoke_json["revoked"], true);
    assert_eq!(revoke_json["kid"], "k1");
    assert_eq!(revoke_json["domain"], "access_jwt");
    assert_eq!(revoke_json["previous_state"], "retired");

    eventually!(
        "running server rejects revoked k1 token and drops k1 from JWKS",
        matches!(
            server.get("/v1/auth/me", Some(&token_k1)).await,
            Some((StatusCode::UNAUTHORIZED, ref body)) if body["error"] == "invalid_token"
        ) && !server.publishes_at("/.well-known/jwks.json", "k1").await
    );
    assert_eq!(
        server.get("/v1/auth/me", Some(&token_k2)).await.unwrap().0,
        StatusCode::OK,
        "active k2 token must stay valid after k1 revocation"
    );

    // 7. Graceful SIGTERM shutdown + strict zero-leak audit of the entire server log.
    let server_log = server.stop_gracefully();
    site.assert_no_secret_leak("live oxi-auth-server stderr log", &server_log);
    assert!(
        !server_log.contains(OWNER_EMAIL),
        "PII email leaked into server telemetry log: {server_log}"
    );

    site.shutdown().await;
}
