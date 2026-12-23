//! Operational integration tests of the live `oxi-auth-server` binary on real PostgreSQL 19
//! and real RustFS TLS S3 storage:
//! - Graceful `SIGTERM` shutdown draining an in-flight request before exiting with status 0.
//! - Fail-closed startup on invalid config/secrets without leaking DB passwords, signing keys, or
//!   sealing keys in stdout/stderr.
//! - `/healthz` (200) and `/readyz` (200 -> 503 on erasure journal `ReplayStop` -> 200 after CLI
//!   `clear-recovery-stop`, `acknowledge-journal-damage`, and `recover`) with zero secret/PII
//!   leakage in CLI stdout/stderr.

#[path = "../../../crates/oxi-auth-axum/tests/support/infra.rs"]
mod infra;

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use oxi_auth_core::SecretString;
use oxi_auth_core::contact::{Contact, DefaultCountry, Email};
use oxi_auth_core::erasure::ReplayStop;
use oxi_auth_core::password::{PasswordEnrollmentContext, PasswordGate};
use oxi_auth_core::people::{NewContact, NewMembership, NewName, NewPerson, StartingRole};
use oxi_auth_core::ports::{
    AsyncPasswordHasher, DynBreachChecker, ErasureStore, NewOrganization, PeopleStore, PlaceStore,
};
use oxi_auth_core::rights::PersonStatus;
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_pg::PgAuthStore;
use oxi_auth_providers::{BreachedPasswordFile, TokioPasswordHasher};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use reqwest::StatusCode;
use serde_json::{Value, json};
use uuid::Uuid;

use infra::{SharedInfra, TestDatabase};

const BREACH_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/oxi-auth-providers/testdata/breached-test.bin"
);
const RUSTFS_IMAGE: &str =
    "rustfs/rustfs@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c";
const RUSTFS_ADMIN_USER: &str = "ops-journal-admin";
const RUSTFS_ADMIN_SECRET: &str = "OpsJournalS3SecretSentinel_7e6d5c4b3a2918";
const JOURNAL_HMAC_SENTINEL: &str = "OpsJournalHmacKeySentinel_0123456789abcdef0123456789";

const ALICE_EMAIL: &str = "alice.ops@example.test";
const ALICE_PASSWORD: &str = "alice-ops-secure-passphrase-2026!";
const BOB_EMAIL: &str = "bob.ops.pii@example.test";
const BOB_PASSWORD: &str = "bob-ops-secure-passphrase-2026!";
const BOB_NAME: &str = "Bob Operations Private Name";
const BOB_PHONE: &str = "+12025550102";

const ACCESS_SEED_SENTINEL: &str =
    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const ACCESS_SEED_2_SENTINEL: &str =
    "2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a";
const ID_SEED_SENTINEL: &str = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
const ID_SEED_2_SENTINEL: &str = "2233445566778899aabbccddeeff00112233445566778899aabbccddeeff0011";
const SEALING_KEY_SENTINEL: &str =
    "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef";
const REFRESH_KEY_SENTINEL: &str =
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const SALT_SENTINEL: &str = "OpsPseudonymSaltSentinel_9f8e7d6c";

/// Live test site. `database` MUST stay the last field so connection pools drop before the
/// temporary database is removed.
fn write_secret_file(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

struct OpsSite {
    dir: PathBuf,
    tenant: Uuid,
    store: PgAuthStore,
    http: reqwest::Client,
    database: TestDatabase,
}

impl Drop for OpsSite {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl OpsSite {
    async fn start() -> Self {
        oxi_auth_axum::telemetry::install_aws_lc_provider().unwrap();
        let infra = SharedInfra::get().await;
        let database = infra.create_database().await;
        let store = database.connect(4, 4).await;
        let tenant = Uuid::now_v7();
        let dir = std::env::temp_dir().join(format!("oxi-auth-ops-{}", tenant.simple()));
        std::fs::create_dir(&dir).unwrap();

        let keys = json!({
            "access_jwt": { "active_kid": "ops-access-1", "active_seed_hex": ACCESS_SEED_SENTINEL },
            "id_jwt": { "active_kid": "ops-id-1", "active_seed_hex": ID_SEED_SENTINEL },
            "sealing_keys": { "active_key_id": "ops-seal-1", "active_key_hex": SEALING_KEY_SENTINEL },
            "refresh_keys": { "active_key_id": "ops-refresh-1", "active_key_hex": REFRESH_KEY_SENTINEL }
        });
        write_secret_file(&dir.join("keys.json"), &keys.to_string());
        write_secret_file(&dir.join("salt"), SALT_SENTINEL);

        store
            .create_organization(
                NewOrganization {
                    tenant_id: tenant,
                    kind: "organization".to_owned(),
                    name: "Ops".to_owned(),
                    allow_self_signup: false,
                },
                Utc::now(),
            )
            .await
            .unwrap();

        let site = Self {
            dir,
            tenant,
            store,
            http: reqwest::Client::new(),
            database,
        };
        site.add_member(
            ALICE_EMAIL,
            ALICE_PASSWORD,
            None,
            None,
            Some(StartingRole::OwnerByServer),
        )
        .await;
        site
    }

    async fn add_member(
        &self,
        email: &str,
        password: &str,
        display_name: Option<&str>,
        phone: Option<&str>,
        role: Option<StartingRole>,
    ) -> Uuid {
        let breached = BreachedPasswordFile::open(Path::new(BREACH_FILE)).unwrap();
        let admitted = PasswordGate::new(
            Arc::from(DynBreachChecker::new_box(breached)),
            WeakPasswordList::builtin(),
        )
        .admit(
            &SecretString::new(password),
            &PasswordEnrollmentContext {
                mfa_enforced: false,
                contextual_terms: vec![email],
            },
        )
        .await
        .unwrap();
        let hash = TokioPasswordHasher::default_owasp()
            .hash_new_password(admitted)
            .await
            .unwrap();
        let now = Utc::now();
        let mut contacts = vec![NewContact::imported(
            Email::parse(email).unwrap().into(),
            now,
        )];
        if let Some(raw_phone) = phone {
            let parsed =
                Contact::parse(raw_phone, "KZ".parse::<DefaultCountry>().unwrap()).unwrap();
            contacts.push(NewContact::imported(parsed, now).secondary());
        }
        let person = NewPerson {
            display_name: display_name.map(|text| NewName {
                text: text.to_owned(),
                confirmed: true,
            }),
            contacts,
            password_hash: Some(SecretString::new(hash)),
            ..NewPerson::default()
        };
        self.store
            .create_member(
                person,
                NewMembership {
                    tenant_id: self.tenant,
                    requires_second_factor: false,
                    role,
                },
                now,
            )
            .await
            .unwrap()
            .person_id
    }

    fn base_command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"));
        command
            .env_clear()
            .env("OXI_AUTH_SCHEMA", "auth")
            .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
            .env("OXI_AUTH_ISSUER", "https://auth.example.test")
            .env("OXI_AUTH_AUDIENCE", "oxi-api")
            .env("OXI_AUTH_BREACH_FILE", BREACH_FILE)
            .args(["--database-url", &self.database.tenant_dsn])
            .args(["--identity-database-url", &self.database.identity_dsn]);
        command
    }

    async fn serve(&self, extra_args: &[&str]) -> LiveServer {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|socket| socket.local_addr())
            .unwrap()
            .port();
        let log = self.dir.join(format!("server-{port}.log"));
        let process = self
            .base_command()
            .args(["--bind", &format!("127.0.0.1:{port}")])
            .args(["--rp-origin", "http://localhost:8085"])
            .arg("--keyring-file")
            .arg(self.dir.join("keys.json"))
            .arg("--pseudonym-salt-file")
            .arg(self.dir.join("salt"))
            .args(extra_args)
            .stdout(Stdio::null())
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let mut server = LiveServer {
            process,
            url: format!("http://127.0.0.1:{port}"),
            log,
            http: self.http.clone(),
        };
        let started = Instant::now();
        loop {
            if let Ok(resp) = server
                .http
                .get(format!("{}/readyz", server.url))
                .send()
                .await
                && resp.status().is_success()
            {
                return server;
            }
            let exited = server.process.try_wait().unwrap();
            assert!(
                exited.is_none() && started.elapsed() < Duration::from_secs(60),
                "server did not become ready: {exited:?}\n{}",
                server.logs()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

struct LiveServer {
    process: Child,
    url: String,
    log: PathBuf,
    http: reqwest::Client,
}

impl LiveServer {
    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let resp = self
            .http
            .get(format!("{}{path}", self.url))
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap_or(Value::Null);
        (status, body)
    }

    async fn sign_in(&self, tenant: Uuid, identifier: &str, password: &str) -> (String, Uuid) {
        let resp = self
            .http
            .post(format!("{}/v1/auth/login", self.url))
            .header("content-type", "application/json")
            .body(
                json!({
                    "tenant_id": tenant,
                    "identifier": identifier,
                    "password": password,
                    "client": "app",
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(status, StatusCode::OK, "login failed: {body}");
        (
            format!("Bearer {}", body["access_token"].as_str().unwrap()),
            Uuid::parse_str(body["session_id"].as_str().unwrap()).unwrap(),
        )
    }

    fn send_sigterm(&self) {
        let pid = self.process.id().to_string();
        let status = Command::new("kill")
            .args(["-s", "TERM", &pid])
            .status()
            .unwrap();
        assert!(status.success(), "kill -TERM {pid} failed");
    }

    fn send_sighup(&self) {
        let pid = self.process.id().to_string();
        let status = Command::new("kill")
            .args(["-s", "HUP", &pid])
            .status()
            .unwrap();
        assert!(status.success(), "kill -HUP {pid} failed");
    }

    fn logs(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Real RustFS S3 container over TLS reachable on its non-loopback Docker bridge IP so
/// `S3Journal::open` passes strict address separation checks against PostgreSQL on `127.0.0.1`.
struct RustFsTls {
    name: String,
    endpoint: String,
    ca_file: PathBuf,
    bucket: String,
    prefix: String,
    container: Child,
}

impl Drop for RustFsTls {
    fn drop(&mut self) {
        drop(self.container.stdin.take());
        let _ = self.container.wait();
    }
}

impl RustFsTls {
    async fn start(dir: &Path) -> Self {
        let id = Uuid::now_v7().simple().to_string();
        let name = format!("oxi-auth-test-ops-rustfs-{id}");
        let script = "mkdir -p /tmp/tls && while [ ! -f /tmp/tls/ready ]; do sleep 0.05; done \
                      && { /entrypoint.sh rustfs /data >/tmp/log 2>&1 & exec cat >/dev/null; }";
        let container = Command::new("docker")
            .args(["run", "--rm", "-i", "--name", &name, "--log-driver", "none"])
            .args(["--memory", "768m", "--tmpfs", "/data:size=256m,mode=1777"])
            .args(["-e", "RUSTFS_TLS_PATH=/tmp/tls"])
            .arg(format!("-eRUSTFS_ACCESS_KEY={RUSTFS_ADMIN_USER}"))
            .arg(format!("-eRUSTFS_SECRET_KEY={RUSTFS_ADMIN_SECRET}"))
            .args(["--entrypoint", "sh", RUSTFS_IMAGE, "-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();

        let ip: std::net::IpAddr = (0..200)
            .find_map(|_| {
                std::thread::sleep(Duration::from_millis(50));
                let out = Command::new("docker")
                    .args([
                        "inspect",
                        "-f",
                        "{{range .NetworkSettings.Networks}}{{.IPAddress}}\n{{end}}",
                        &name,
                    ])
                    .output()
                    .ok()?;
                String::from_utf8(out.stdout)
                    .ok()?
                    .lines()
                    .map(str::trim)
                    .find_map(|line| line.parse::<std::net::IpAddr>().ok())
            })
            .expect("RustFS container bridge IP");
        let ip_str = ip.to_string();
        let endpoint = match ip {
            std::net::IpAddr::V4(_) => format!("https://{ip_str}:9000"),
            std::net::IpAddr::V6(_) => format!("https://[{ip_str}]:9000"),
        };

        // Issue a fresh CA and leaf certificate with SANs covering the container bridge IP and
        // `localhost` so both host `S3Journal` and in-container `curl` trust it cleanly.
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = CertificateParams::new(vec![ip_str, "localhost".to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &Issuer::new(ca_params, ca_key))
            .unwrap();

        let ca_file = dir.join("rustfs-ca.pem");
        std::fs::write(&ca_file, &ca_pem).unwrap();

        // Deliver cert + key into the running container and signal RustFS to boot.
        let mut inject = Command::new("docker")
            .args([
                "exec",
                "-i",
                &name,
                "sh",
                "-c",
                "mkdir -p /tmp/tls && cat >/tmp/tls/rustfs_cert.pem",
            ])
            .stdin(Stdio::piped())
            .status_or_spawn();
        inject
            .stdin
            .as_mut()
            .unwrap()
            .write_all(leaf_cert.pem().as_bytes())
            .unwrap();
        drop(inject.stdin.take());
        assert!(inject.wait().unwrap().success());

        let mut inject_key = Command::new("docker")
            .args([
                "exec",
                "-i",
                &name,
                "sh",
                "-c",
                "cat >/tmp/tls/rustfs_key.pem && touch /tmp/tls/ready",
            ])
            .stdin(Stdio::piped())
            .status_or_spawn();
        inject_key
            .stdin
            .as_mut()
            .unwrap()
            .write_all(leaf_key.serialize_pem().as_bytes())
            .unwrap();
        drop(inject_key.stdin.take());
        assert!(inject_key.wait().unwrap().success());

        let rustfs = Self {
            name,
            endpoint,
            ca_file,
            bucket: format!("ops-journal-{id}"),
            prefix: "ops/".to_owned(),
            container,
        };

        // Wait until RustFS answers S3 requests over HTTPS, then create a versioned bucket.
        let started = Instant::now();
        loop {
            let out = rustfs.s3_curl("PUT", &format!("/{}", rustfs.bucket), "");
            if out.status.success() {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(60),
                "RustFS did not become ready: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let versioning = rustfs.s3_curl(
            "PUT",
            &format!("/{}/?versioning", rustfs.bucket),
            r#"<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>"#,
        );
        assert!(
            versioning.status.success(),
            "enabling bucket versioning failed: {}",
            String::from_utf8_lossy(&versioning.stderr)
        );

        rustfs
    }

    fn s3_curl(&self, method: &str, path: &str, body: &str) -> Output {
        let mut cmd = Command::new("docker");
        cmd.args(["exec", &self.name, "curl", "-sSk", "--fail-with-body"])
            .args(["--aws-sigv4", "aws:amz:us-east-1:s3"])
            .args([
                "--user",
                &format!("{RUSTFS_ADMIN_USER}:{RUSTFS_ADMIN_SECRET}"),
            ])
            .args(["-X", method]);
        if !body.is_empty() {
            cmd.args(["--data-binary", body]);
        }
        cmd.arg(format!("https://localhost:9000{path}"))
            .output()
            .unwrap()
    }

    fn tamper_place(&self, place: &str, rogue_body: &str) {
        let path = format!("/{}/{}{place}", self.bucket, self.prefix);
        let out = self.s3_curl("PUT", &path, rogue_body);
        assert!(
            out.status.success(),
            "tamper PUT {path} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn write_config_file(&self, path: &Path) {
        let cfg = json!({
            "endpoint": self.endpoint,
            "region": "us-east-1",
            "bucket": self.bucket,
            "prefix": self.prefix,
            "access_key_id": RUSTFS_ADMIN_USER,
            "secret_access_key": RUSTFS_ADMIN_SECRET,
            "trusted_ca_file": self.ca_file,
            "sites": {
                "database": "west-1",
                "journal": "east-1"
            },
            "lock": {
                "mode": "without"
            },
            "keys": {
                "current": "j-ops-1",
                "all": {
                    "j-ops-1": JOURNAL_HMAC_SENTINEL
                }
            }
        });
        write_secret_file(path, &cfg.to_string());
    }
}

trait SpawnExt {
    fn status_or_spawn(&mut self) -> Child;
}

impl SpawnExt for Command {
    fn status_or_spawn(&mut self) -> Child {
        self.stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap()
    }
}

fn assert_no_leaks(output: &Output, label: &str, forbidden: &[&str]) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for secret in forbidden {
        assert!(
            !stdout.contains(secret) && !stderr.contains(secret),
            "{label} leaked forbidden value `{secret}`:\nSTDOUT: {stdout}\nSTDERR: {stderr}"
        );
    }
}

#[tokio::test]
async fn sigterm_drains_in_flight_request_and_exits_cleanly() {
    let site = OpsSite::start().await;
    let mut server = site.serve(&[]).await;
    let (bearer, session_id) = server
        .sign_in(site.tenant, ALICE_EMAIL, ALICE_PASSWORD)
        .await;

    // Hold a PostgreSQL row lock on Alice's session so `POST /v1/auth/logout` is guaranteed to be
    // mid-flight inside the server handler when `SIGTERM` arrives (well below the 2s `lock_timeout`).
    let hold_pool = sqlx::PgPool::connect(&site.database.identity_dsn)
        .await
        .unwrap();
    let mut hold_tx = hold_pool.begin().await.unwrap();
    sqlx::raw_sql("SET LOCAL ROLE auth_identity; SET LOCAL search_path = auth, pg_temp")
        .execute(&mut *hold_tx)
        .await
        .unwrap();
    sqlx::query("SELECT 1 FROM session WHERE id = $1 FOR UPDATE")
        .bind(session_id)
        .fetch_one(&mut *hold_tx)
        .await
        .unwrap();

    let logout_url = format!("{}/v1/auth/logout", server.url);
    let client = site.http.clone();
    let logout_bearer = bearer.clone();
    let in_flight = tokio::spawn(async move {
        let resp = client
            .post(logout_url)
            .header("authorization", logout_bearer)
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        (status, body)
    });

    // Confirm the request reached the handler and is genuinely blocked on our row lock.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !in_flight.is_finished(),
        "logout request finished before SIGTERM; row lock did not hold it"
    );

    // Deliver SIGTERM while the request is in flight: the server must keep running until it finishes.
    server.send_sigterm();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        server.process.try_wait().unwrap().is_none(),
        "server exited prematurely while an in-flight request was still running"
    );

    // Release the lock: the in-flight logout must finish with 200 OK and the process must exit 0.
    hold_tx.commit().await.unwrap();
    hold_pool.close().await;
    let (status, body) = in_flight.await.unwrap();
    assert_eq!(status, StatusCode::OK, "in-flight logout failed: {body}");
    assert_eq!(body["revoked"], true, "{body}");

    let exit_status = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Some(code) = server.process.try_wait().unwrap() {
                return code;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("server did not exit within 15s after draining in-flight request");
    assert!(
        exit_status.success(),
        "server did not exit cleanly on SIGTERM: {exit_status:?}\n{}",
        server.logs()
    );
    assert!(
        server.logs().contains("server_stopping"),
        "expected server_stopping lifecycle event:\n{}",
        server.logs()
    );
}

#[tokio::test]
async fn invalid_config_and_secrets_fail_closed_without_leaking_secrets() {
    let site = OpsSite::start().await;
    let db_pass_sentinel = "DbPassSentinel_9f8e7d6c5b4a";
    let bad_sealing_sentinel = "NOT_HEX_deadbeefcafebabe0123456789abcdef";
    let forbidden = [
        db_pass_sentinel,
        ACCESS_SEED_SENTINEL,
        ID_SEED_SENTINEL,
        SEALING_KEY_SENTINEL,
        REFRESH_KEY_SENTINEL,
        bad_sealing_sentinel,
        SALT_SENTINEL,
        RUSTFS_ADMIN_SECRET,
        JOURNAL_HMAC_SENTINEL,
    ];

    // 1. Bad DB password against the real PostgreSQL port.
    let bad_tenant_dsn = site
        .database
        .tenant_dsn
        .replace("test_password", db_pass_sentinel);
    let bad_identity_dsn = site
        .database
        .identity_dsn
        .replace("test_password", db_pass_sentinel);
    let out_bad_db = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"))
        .env_clear()
        .env("OXI_AUTH_SCHEMA", "auth")
        .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
        .env("OXI_AUTH_ISSUER", "https://auth.example.test")
        .env("OXI_AUTH_AUDIENCE", "oxi-api")
        .env("OXI_AUTH_BREACH_FILE", BREACH_FILE)
        .args(["--database-url", &bad_tenant_dsn])
        .args(["--identity-database-url", &bad_identity_dsn])
        .arg("--keyring-file")
        .arg(site.dir.join("keys.json"))
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .output()
        .unwrap();
    assert!(
        !out_bad_db.status.success(),
        "bad DB password must fail closed"
    );
    assert_no_leaks(&out_bad_db, "bad DB password", &forbidden);

    // 2. Malformed keyring with invalid hex in sealing_keys alongside real signing seeds.
    let bad_keys_path = site.dir.join("bad-sealing-keys.json");
    let bad_keys = json!({
        "access_jwt": { "active_kid": "k1", "active_seed_hex": ACCESS_SEED_SENTINEL },
        "id_jwt": { "active_kid": "i1", "active_seed_hex": ID_SEED_SENTINEL },
        "sealing_keys": { "active_key_id": "s1", "active_key_hex": bad_sealing_sentinel },
        "refresh_keys": { "active_key_id": "r1", "active_key_hex": REFRESH_KEY_SENTINEL }
    });
    write_secret_file(&bad_keys_path, &bad_keys.to_string());
    let out_bad_keys = site
        .base_command()
        .arg("--keyring-file")
        .arg(&bad_keys_path)
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .output()
        .unwrap();
    assert!(
        !out_bad_keys.status.success(),
        "invalid sealing key hex must fail closed"
    );
    assert_no_leaks(&out_bad_keys, "invalid sealing key hex", &forbidden);

    // 3. Syntax-broken keyring containing raw signing & sealing keys.
    let broken_json_path = site.dir.join("broken-keys.json");
    write_secret_file(
        &broken_json_path,
        &format!(
            r#"{{ "access_jwt": {{ "active_seed_hex": "{ACCESS_SEED_SENTINEL}" }}, "sealing": "{SEALING_KEY_SENTINEL}""#
        ),
    );
    let out_broken_json = site
        .base_command()
        .arg("--keyring-file")
        .arg(&broken_json_path)
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .output()
        .unwrap();
    assert!(
        !out_broken_json.status.success(),
        "syntax-broken keyring must fail closed"
    );
    assert_no_leaks(&out_broken_json, "syntax-broken keyring", &forbidden);

    // 4. Missing breach file must fail closed without leaking DB password.
    let out_no_breach = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"))
        .env_clear()
        .env("OXI_AUTH_SCHEMA", "auth")
        .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
        .env("OXI_AUTH_ISSUER", "https://auth.example.test")
        .env("OXI_AUTH_AUDIENCE", "oxi-api")
        .args(["--database-url", &bad_tenant_dsn])
        .args(["--identity-database-url", &bad_identity_dsn])
        .arg("--keyring-file")
        .arg(site.dir.join("keys.json"))
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .output()
        .unwrap();
    assert!(
        !out_no_breach.status.success(),
        "missing breach file must fail closed"
    );
    assert_no_leaks(&out_no_breach, "missing breach file", &forbidden);

    // 5. Invalid erasure journal configuration (same site + plain HTTP) must fail closed without
    //    leaking S3 secret access key, journal HMAC signing key, DB password, or keyring secrets.
    let bad_journal_path = site.dir.join("bad-journal.json");
    let bad_journal = json!({
        "endpoint": "http://journal.invalid:9000",
        "region": "us-east-1",
        "bucket": "bad-bucket",
        "prefix": "ops/",
        "access_key_id": RUSTFS_ADMIN_USER,
        "secret_access_key": RUSTFS_ADMIN_SECRET,
        "sites": { "database": "west-1", "journal": "west-1" },
        "lock": { "mode": "without" },
        "keys": {
            "current": "j1",
            "all": { "j1": JOURNAL_HMAC_SENTINEL }
        }
    });
    write_secret_file(&bad_journal_path, &bad_journal.to_string());
    let base_mark_str = site
        .store
        .readiness_state()
        .await
        .unwrap()
        .base_mark
        .to_string();
    let out_bad_journal = site
        .base_command()
        .arg("--keyring-file")
        .arg(site.dir.join("keys.json"))
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .arg("--erasure-journal-file")
        .arg(&bad_journal_path)
        .args(["--erasure-base-mark", &base_mark_str])
        .output()
        .unwrap();
    assert!(
        !out_bad_journal.status.success(),
        "invalid erasure journal config must fail closed"
    );
    assert_no_leaks(&out_bad_journal, "invalid erasure journal", &forbidden);
}

#[tokio::test]
async fn healthz_and_readyz_recover_from_journal_replay_stop_via_cli_without_leaking_secrets() {
    let site = OpsSite::start().await;
    let rustfs = RustFsTls::start(&site.dir).await;
    let journal_cfg_path = site.dir.join("erasure-journal.json");
    rustfs.write_config_file(&journal_cfg_path);

    let bob_person_id = site
        .add_member(
            BOB_EMAIL,
            BOB_PASSWORD,
            Some(BOB_NAME),
            Some(BOB_PHONE),
            None,
        )
        .await;

    let journal_cfg_str = journal_cfg_path.to_str().unwrap();
    let base_mark_str = site
        .store
        .readiness_state()
        .await
        .unwrap()
        .base_mark
        .to_string();

    // 0. Starting with `--erasure-journal-file` and WITHOUT explicit `--erasure-base-mark`
    //    MUST fail closed immediately without leaking secrets.
    let missing_mark_out = site
        .base_command()
        .args(["--rp-origin", "http://localhost:8085"])
        .arg("--keyring-file")
        .arg(site.dir.join("keys.json"))
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .args(["--erasure-journal-file", journal_cfg_str])
        .output()
        .unwrap();
    assert!(
        !missing_mark_out.status.success(),
        "server must fail closed when --erasure-journal-file is set without --erasure-base-mark"
    );
    let missing_mark_stderr = String::from_utf8_lossy(&missing_mark_out.stderr);
    assert!(
        missing_mark_stderr.contains("OXI_AUTH_ERASURE_BASE_MARK"),
        "expected missing base-mark message:\n{missing_mark_stderr}"
    );
    assert_no_leaks(
        &missing_mark_out,
        "missing erasure base mark",
        &[
            "test_password",
            ACCESS_SEED_SENTINEL,
            ID_SEED_SENTINEL,
            SEALING_KEY_SENTINEL,
            REFRESH_KEY_SENTINEL,
            SALT_SENTINEL,
            RUSTFS_ADMIN_SECRET,
            JOURNAL_HMAC_SENTINEL,
        ],
    );

    let server = site
        .serve(&[
            "--erasure-journal-file",
            journal_cfg_str,
            "--erasure-base-mark",
            &base_mark_str,
        ])
        .await;

    // 1. Healthy & ready initially.
    let (st, health) = server.get("/healthz").await;
    assert_eq!(st, StatusCode::OK, "{health}");
    assert_eq!(health["status"], "ok");
    let (st, ready) = server.get("/readyz").await;
    assert_eq!(st, StatusCode::OK, "{ready}");
    assert_eq!(ready["checks"]["erasure"], "ok");

    // 2. Request immediate erasure for Bob and wait for the live server's background erasure worker
    //    to seal, append to the real RustFS TLS S3 journal, and finish erasing Bob.
    let (bob_bearer, _) = server.sign_in(site.tenant, BOB_EMAIL, BOB_PASSWORD).await;
    let ask_resp = site
        .http
        .post(format!("{}/v1/auth/privacy/erasure", server.url))
        .header("authorization", &bob_bearer)
        .header("content-type", "application/json")
        .body(json!({ "grace_secs": 0 }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(ask_resp.status(), StatusCode::ACCEPTED);
    let ask_body: Value = serde_json::from_slice(&ask_resp.bytes().await.unwrap()).unwrap();
    let erasure_id = Uuid::parse_str(ask_body["erasure_id"].as_str().unwrap()).unwrap();

    let wait_erased = Instant::now();
    loop {
        let (st, body) = server
            .get(&format!("/v1/auth/privacy/erasure/{erasure_id}"))
            .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        if body["stage"] == "erased" {
            break;
        }
        assert!(
            wait_erased.elapsed() < Duration::from_secs(30),
            "background erasure worker did not finish in 30s: {body}\n{}",
            server.logs()
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(
        site.store
            .find_person(bob_person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Erased
    );

    let forbidden = [
        "test_password",
        ACCESS_SEED_SENTINEL,
        ACCESS_SEED_2_SENTINEL,
        ID_SEED_SENTINEL,
        ID_SEED_2_SENTINEL,
        SEALING_KEY_SENTINEL,
        REFRESH_KEY_SENTINEL,
        SALT_SENTINEL,
        RUSTFS_ADMIN_SECRET,
        JOURNAL_HMAC_SENTINEL,
        ALICE_EMAIL,
        ALICE_PASSWORD,
        BOB_EMAIL,
        BOB_PASSWORD,
        BOB_NAME,
        BOB_PHONE,
    ];

    // 3. Tamper with Bob's sealed line object in RustFS (adding an extra version while keeping the
    //    original signed first version) and start post-restore `recover`: it MUST fail closed with
    //    `ReplayStop::Unreadable` and flip `/readyz` to 503 while `/healthz` stays 200!
    let damaged_place = format!("lines/{erasure_id}");
    rustfs.tamper_place(&damaged_place, r#"{"tampered":true}"#);

    let copy_made_at = (Utc::now() - chrono::Duration::minutes(5)).to_rfc3339();
    let recover_stopped = site
        .base_command()
        .args([
            "--erasure-journal-file",
            journal_cfg_str,
            "recover",
            "--copy-made-at",
            &copy_made_at,
        ])
        .output()
        .unwrap();
    assert!(
        !recover_stopped.status.success(),
        "recover must fail closed on damaged journal object"
    );
    assert_no_leaks(&recover_stopped, "recover (stopped)", &forbidden);

    let state_stopped = site.store.readiness_state().await.unwrap();
    let recovery_id = state_stopped
        .recovery
        .as_ref()
        .expect("open recovery must exist")
        .id;
    assert!(
        matches!(
            &state_stopped.stop,
            Some(ReplayStop::Unreadable { place, .. }) if place == &damaged_place
        ),
        "expected ReplayStop::Unreadable at {damaged_place}, got {:?}",
        state_stopped.stop
    );

    let (st, health) = server.get("/healthz").await;
    assert_eq!(st, StatusCode::OK, "healthz must stay 200: {health}");
    let (st, ready_503) = server.get("/readyz").await;
    assert_eq!(
        st,
        StatusCode::SERVICE_UNAVAILABLE,
        "readyz must be 503 during ReplayStop: {ready_503}"
    );
    assert_eq!(
        ready_503["checks"]["erasure"], "stopped: unreadable_line",
        "{ready_503}"
    );

    // 4. Operator attempts `clear-recovery-stop` on `ReplayStop::Unreadable`: MUST be refused
    //    fail-closed without leaking secrets/PII (unreadable/damaged journal objects require an
    //    explicit signed `acknowledge-journal-damage` record in S3), and `/readyz` stays 503.
    let refused_clear = site
        .base_command()
        .args([
            "clear-recovery-stop",
            "--recovery-id",
            &recovery_id.to_string(),
            "--note",
            "inc-ops-2026-12-22-attempt-clear-unreadable",
        ])
        .output()
        .unwrap();
    assert!(
        !refused_clear.status.success(),
        "clear-recovery-stop must refuse ReplayStop::Unreadable"
    );
    assert_no_leaks(&refused_clear, "clear-recovery-stop (refused)", &forbidden);
    let refused_stderr = String::from_utf8_lossy(&refused_clear.stderr);
    assert!(
        refused_stderr.contains("acknowledge-journal-damage"),
        "expected refusal to direct operator to acknowledge-journal-damage:\n{refused_stderr}"
    );

    let (st, still_503) = server.get("/readyz").await;
    assert_eq!(
        st,
        StatusCode::SERVICE_UNAVAILABLE,
        "readyz must remain 503 after refused clear-recovery-stop: {still_503}"
    );
    assert_eq!(
        still_503["checks"]["erasure"], "stopped: unreadable_line",
        "{still_503}"
    );

    // 5. Operator explicitly acknowledges the observed journal damage via CLI
    //    `acknowledge-journal-damage`: clears the matching `ReplayStop::Unreadable` and preserves
    //    the original signed first version. `/readyz` stays 503 until `recover` completes.
    let acked = site
        .base_command()
        .args([
            "--erasure-journal-file",
            journal_cfg_str,
            "acknowledge-journal-damage",
            "--place",
            &damaged_place,
            "--note",
            "inc-ops-2026-12-22-verified-first-version",
        ])
        .output()
        .unwrap();
    assert!(
        acked.status.success(),
        "acknowledge-journal-damage failed: {}",
        String::from_utf8_lossy(&acked.stderr)
    );
    assert_no_leaks(&acked, "acknowledge-journal-damage", &forbidden);
    let ack_json: Value = serde_json::from_str(
        String::from_utf8(acked.stdout)
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ack_json["acknowledged"], true, "{ack_json}");
    assert_eq!(ack_json["place"], damaged_place, "{ack_json}");
    assert_eq!(
        ack_json["disposition"], "first_version_preserved",
        "{ack_json}"
    );
    assert_eq!(ack_json["recovery_stop_cleared"], true, "{ack_json}");

    let (st, still_503_after_ack) = server.get("/readyz").await;
    assert_eq!(
        st,
        StatusCode::SERVICE_UNAVAILABLE,
        "readyz must remain 503 until recover finishes: {still_503_after_ack}"
    );

    // 6. Operator runs `recover` to finish replaying the journal -> exits 0, zero leaks, and
    //    the live server's `/readyz` immediately returns 200 OK again!
    let recovered = site
        .base_command()
        .args(["--erasure-journal-file", journal_cfg_str, "recover"])
        .output()
        .unwrap();
    assert!(
        recovered.status.success(),
        "recover after acknowledge failed: {}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert_no_leaks(&recovered, "recover (finished)", &forbidden);
    let rec_json: Value = serde_json::from_str(
        String::from_utf8(recovered.stdout)
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rec_json["recovered"], true, "{rec_json}");
    assert_eq!(rec_json["recovery_id"], recovery_id.to_string());

    // 7. `recover` revoked all pre-restore signing keys (`replace_signing_keys_for_recovery`), so
    //    the operator deploys fresh access and ID signing keys atomically (mode 0600) and sends
    //    `SIGHUP` before reopening traffic (docs/operations.md section 3.4 step 5).
    let next_keys = json!({
        "access_jwt": { "active_kid": "ops-access-2", "active_seed_hex": ACCESS_SEED_2_SENTINEL },
        "id_jwt": { "active_kid": "ops-id-2", "active_seed_hex": ID_SEED_2_SENTINEL },
        "sealing_keys": { "active_key_id": "ops-seal-1", "active_key_hex": SEALING_KEY_SENTINEL },
        "refresh_keys": { "active_key_id": "ops-refresh-1", "active_key_hex": REFRESH_KEY_SENTINEL }
    });
    let next_path = site.dir.join("keys.json.next");
    write_secret_file(&next_path, &next_keys.to_string());
    std::fs::rename(&next_path, site.dir.join("keys.json")).unwrap();
    server.send_sighup();

    let reload_started = Instant::now();
    let ready_200 = loop {
        let (jwks_st, access_jwks) = server.get("/.well-known/jwks.json").await;
        let (id_st, id_jwks) = server.get("/.well-known/id-token-jwks.json").await;
        let (st, ready) = server.get("/readyz").await;
        let has_new_access = jwks_st == StatusCode::OK
            && access_jwks["keys"]
                .as_array()
                .is_some_and(|keys| keys.iter().any(|k| k["kid"] == "ops-access-2"));
        let has_new_id = id_st == StatusCode::OK
            && id_jwks["keys"]
                .as_array()
                .is_some_and(|keys| keys.iter().any(|k| k["kid"] == "ops-id-2"));
        if has_new_access && has_new_id && st == StatusCode::OK {
            break ready;
        }
        assert!(
            reload_started.elapsed() < Duration::from_secs(15),
            "server did not reload replacement signing keys and return 200 readyz within 15s: \
             readyz=({st}) {ready}, access_jwks={access_jwks}, id_jwks={id_jwks}\n{}",
            server.logs()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };

    let (st, health_final) = server.get("/healthz").await;
    assert_eq!(st, StatusCode::OK, "{health_final}");
    assert_eq!(ready_200["checks"]["erasure"], "ok", "{ready_200}");
    assert_eq!(
        ready_200["checks"]["active_ed25519_signer"], "ok",
        "{ready_200}"
    );
    assert_eq!(
        ready_200["checks"]["id_token_ed25519_signer"], "ok",
        "{ready_200}"
    );

    // Confirm server stderr logs also contain zero secrets and zero PII.
    let logs = server.logs();
    for secret in &forbidden {
        assert!(
            !logs.contains(secret),
            "server logs leaked forbidden value `{secret}`:\n{logs}"
        );
    }
}
