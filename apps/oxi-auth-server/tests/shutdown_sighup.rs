//! End-to-end live-binary tests of graceful SIGTERM shutdown, rapid SIGHUP key-rotation bursts
//! under concurrent load, and fail-closed handling of corrupted/empty/truncated/partial keyfiles.

#[path = "../../../crates/oxi-auth-axum/tests/support/infra.rs"]
mod infra;

use std::collections::BTreeSet;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use oxi_auth_core::SecretString;
use oxi_auth_core::SystemClock;
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::contact::Email;
use oxi_auth_core::keys::{Ed25519KeyPair, KeyDomain, KeyState, SigningAlgorithm, SigningKeyPair};
use oxi_auth_core::password::{PasswordEnrollmentContext, PasswordGate};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson, StartingRole};
use oxi_auth_core::ports::{
    AccessKeyStore, AsyncPasswordHasher, DynBreachChecker, KeyActor, KeyMetadataStore,
    NewKeyRequest, NewOrganization, NewService, PeopleStore, PlaceStore, ServiceStore,
    SigningKeyMetadata,
};
use oxi_auth_core::totp::{TotpAlgorithm, TotpConfig, TotpEngine, TotpSecret};
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_pg::PgAuthStore;
use oxi_auth_providers::{BreachedPasswordFile, TokioPasswordHasher};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;

use infra::{SharedInfra, TestDatabase};

const BREACH_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/oxi-auth-providers/testdata/breached-test.bin"
);
const ISSUER: &str = "https://auth.shutdown-sighup.test";
const AUDIENCE: &str = "https://api.shutdown-sighup.test";
const ALICE_EMAIL: &str = "alice@shutdown-sighup.test";
const ALICE_PASSWORD: &str = "harbor-velvet-lantern-river-2026!";
const PSEUDONYM_SALT: &str = "shutdown-sighup-pseudonym-salt-secret";
const SENTINEL_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDeadBeefSentinel\n-----END PRIVATE KEY-----\n";
const SENTINEL_HEX_SECRET: &str =
    "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef";
const SENTINEL_BAD_TEXT: &str = "not-hex-SUPER_SECRET_SEED_SENTINEL_99887766";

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

fn kid_of(token: &str) -> String {
    let header = token.split('.').next().expect("JWT header");
    let decoded = URL_SAFE_NO_PAD.decode(header).unwrap();
    let header: Value = serde_json::from_slice(&decoded).unwrap();
    header["kid"].as_str().unwrap().to_owned()
}

fn alg_of(token: &str) -> String {
    let header = token.split('.').next().expect("JWT header");
    let decoded = URL_SAFE_NO_PAD.decode(header).unwrap();
    let header: Value = serde_json::from_slice(&decoded).unwrap();
    header["alg"].as_str().unwrap().to_owned()
}

fn totp_engine() -> TotpEngine {
    TotpEngine::new(TotpConfig::new("oxi-auth", TotpAlgorithm::Sha1).unwrap())
}

async fn align_totp_window() -> chrono::DateTime<Utc> {
    let rem = Utc::now().timestamp().rem_euclid(30);
    if rem >= 14 {
        tokio::time::sleep(Duration::from_secs(u64::try_from(31 - rem).unwrap())).await;
    }
    Utc::now()
}

struct KeyLayout<'a> {
    active_access: u8,
    staged_access: &'a [u8],
    retired_access: &'a [u8],
    active_id: u8,
    retired_id: &'a [u8],
    active_sealing: u8,
    overlap_sealing: &'a [u8],
    active_refresh: u8,
    overlap_refresh: &'a [u8],
}

struct LiveServer {
    process: Child,
    port: u16,
    url: String,
    log: PathBuf,
    http: reqwest::Client,
}

impl LiveServer {
    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .args([&format!("-{name}"), &self.process.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success(), "kill -{name} failed");
    }

    fn journal(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    async fn wait_exit_within(&mut self, limit: Duration) -> ExitStatus {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "server did not exit within {limit:?}; log:\n{}",
                self.journal()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn jwks_kids(&self, path: &str) -> BTreeSet<String> {
        let resp = self
            .http
            .get(format!("{}{path}", self.url))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_owned())
            .collect()
    }

    async fn ready_status(&self) -> StatusCode {
        self.http
            .get(format!("{}/readyz", self.url))
            .send()
            .await
            .unwrap()
            .status()
    }
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        if self.process.try_wait().ok().flatten().is_none() {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }
}

/// Ephemeral PostgreSQL 19 + Valkey installation for a single live-binary test.
/// `database` MUST stay last so pools close before the test DB is dropped.
struct SoakSite {
    dir: PathBuf,
    valkey_url: String,
    valkey_prefix: String,
    tenant: Uuid,
    alice_person: Uuid,
    service_client_secret: String,
    store: PgAuthStore,
    http: reqwest::Client,
    database: TestDatabase,
}

impl Drop for SoakSite {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl SoakSite {
    async fn start() -> Self {
        oxi_auth_axum::telemetry::install_aws_lc_provider().unwrap();
        let infra = SharedInfra::get().await;
        let database = infra.create_database().await;
        let store = database.connect(4, 4).await;
        let tenant = Uuid::now_v7();
        let id = tenant.simple();
        let dir = std::env::temp_dir().join(format!("oxi-auth-shutdown-sighup-{id}"));
        std::fs::create_dir(&dir).unwrap();
        let salt_path = dir.join("salt");
        std::fs::write(&salt_path, PSEUDONYM_SALT).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&salt_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }

        let now = Utc::now();
        store
            .create_organization(
                NewOrganization {
                    tenant_id: tenant,
                    kind: "organization".to_owned(),
                    name: "Soak Org".to_owned(),
                    allow_self_signup: false,
                },
                now,
            )
            .await
            .unwrap();

        let breached = BreachedPasswordFile::open(Path::new(BREACH_FILE)).unwrap();
        let admitted = PasswordGate::new(
            Arc::from(DynBreachChecker::new_box(breached)),
            WeakPasswordList::builtin(),
        )
        .admit(
            &SecretString::new(ALICE_PASSWORD),
            &PasswordEnrollmentContext {
                mfa_enforced: false,
                contextual_terms: vec![ALICE_EMAIL],
            },
        )
        .await
        .unwrap();
        let hash = TokioPasswordHasher::default_owasp()
            .hash_new_password(admitted)
            .await
            .unwrap();
        let alice = store
            .create_member(
                NewPerson {
                    contacts: vec![NewContact::imported(
                        Email::parse(ALICE_EMAIL).unwrap().into(),
                        now,
                    )],
                    password_hash: Some(SecretString::new(hash)),
                    ..NewPerson::default()
                },
                NewMembership {
                    tenant_id: tenant,
                    requires_second_factor: false,
                    role: Some(StartingRole::OwnerByServer),
                },
                now,
            )
            .await
            .unwrap();

        let service_id = Uuid::now_v7();
        store
            .add_service(
                tenant,
                KeyActor::System,
                NewService {
                    id: service_id,
                    client_id: "soak-svc".to_owned(),
                    name: "Soak Service".to_owned(),
                    audiences: BTreeSet::from([AUDIENCE.to_owned()]),
                },
                &SystemClock,
            )
            .await
            .unwrap();
        let svc_key = store
            .issue_access_key(
                NewKeyRequest {
                    holder: Holder::Service {
                        organization: tenant,
                        service: service_id,
                    },
                    expires_at: None,
                    by: KeyActor::System,
                },
                &SystemClock,
            )
            .await
            .unwrap();

        Self {
            dir,
            valkey_url: infra.valkey_url(0),
            valkey_prefix: format!("sh_{id}"),
            tenant,
            alice_person: alice.person_id,
            service_client_secret: svc_key.key.text.expose_secret().to_owned(),
            store,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
            database,
        }
    }

    fn write_bytes_atomic(&self, name: &str, bytes: &[u8]) {
        let tmp = self
            .dir
            .join(format!("{name}.tmp.{}", Uuid::now_v7().simple()));
        std::fs::write(&tmp, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::rename(&tmp, self.dir.join(name)).unwrap();
    }

    fn write_keyring_atomic(&self, name: &str, layout: &KeyLayout<'_>) {
        let staged_acc: Vec<Value> = layout
            .staged_access
            .iter()
            .map(|n| {
                json!({
                    "kid": format!("k{n}"),
                    "public_x_hex": hex::encode(access_key(*n).verifying_key().as_bytes())
                })
            })
            .collect();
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
        let doc = json!({
            "access_jwt": {
                "active_kid": format!("k{}", layout.active_access),
                "active_seed_hex": key_hex(layout.active_access),
                "staged_public_keys": staged_acc,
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
        self.write_bytes_atomic(name, doc.to_string().as_bytes());
    }

    async fn publish_access_long_ago(&self, number: u8) {
        self.store
            .upsert_key_metadata(SigningKeyMetadata {
                kid: format!("k{number}"),
                domain: KeyDomain::AccessJwt,
                public_x_b64: access_key(number).public_key_base64url(),
                state: KeyState::Staged,
                set_generation: 1,
                created_at: Utc::now() - chrono::Duration::hours(1),
                promoted_at: None,
                retired_at: None,
                revoked_at: None,
            })
            .await
            .unwrap();
    }

    async fn publish_id_long_ago(&self, number: u8) {
        self.store
            .upsert_key_metadata(SigningKeyMetadata {
                kid: format!("id-{number}"),
                domain: KeyDomain::IdJwt,
                public_x_b64: id_key(number).public_key_base64url(),
                state: KeyState::Staged,
                set_generation: 1,
                created_at: Utc::now() - chrono::Duration::hours(1),
                promoted_at: None,
                retired_at: None,
                revoked_at: None,
            })
            .await
            .unwrap();
    }

    async fn publish_key_long_ago(&self, key: &SigningKeyPair) {
        self.store
            .upsert_key_metadata(SigningKeyMetadata {
                kid: key.kid().to_owned(),
                domain: key.domain(),
                public_x_b64: key.public_key_base64url(),
                state: KeyState::Staged,
                set_generation: 1,
                created_at: Utc::now() - chrono::Duration::hours(1),
                promoted_at: None,
                retired_at: None,
                revoked_at: None,
            })
            .await
            .unwrap();
    }

    fn command(&self) -> Command {
        self.command_for(ISSUER, AUDIENCE)
    }

    fn command_for(&self, issuer: &str, audience: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"));
        command
            .env("OXI_AUTH_SCHEMA", "auth")
            .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
            .env("OXI_AUTH_ISSUER", "https://auth.example.test")
            .env("OXI_AUTH_AUDIENCE", "oxi-api")
            .env("OXI_AUTH_RESIDENCY", "none")
            .env("OXI_AUTH_BREACH_FILE", BREACH_FILE)
            .args(["--database-url", &self.database.tenant_dsn])
            .args(["--identity-database-url", &self.database.identity_dsn])
            .args(["--issuer", issuer, "--audience", audience]);
        command
    }

    async fn serve(&self, keys_file: &str) -> LiveServer {
        self.serve_with_args(keys_file, &[]).await
    }

    async fn serve_with_args(&self, keys_file: &str, extra_args: &[&str]) -> LiveServer {
        self.serve_for(ISSUER, AUDIENCE, keys_file, extra_args)
            .await
    }

    async fn serve_for(
        &self,
        issuer: &str,
        audience: &str,
        keys_file: &str,
        extra_args: &[&str],
    ) -> LiveServer {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|s| s.local_addr())
            .unwrap()
            .port();
        let log = self.dir.join(format!("server-{port}.log"));
        let process = self
            .command_for(issuer, audience)
            .args(["--bind", &format!("127.0.0.1:{port}")])
            .args(["--valkey-url", &self.valkey_url])
            .args(["--valkey-prefix", &self.valkey_prefix])
            .args(["--rp-origin", "http://localhost:8085"])
            .arg("--keyring-file")
            .arg(self.dir.join(keys_file))
            .arg("--pseudonym-salt-file")
            .arg(self.dir.join("salt"))
            .args(extra_args)
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let mut server = LiveServer {
            process,
            port,
            url: format!("http://127.0.0.1:{port}"),
            log,
            http: self.http.clone(),
        };
        let started = Instant::now();
        while !self
            .http
            .get(format!("{}/readyz", server.url))
            .send()
            .await
            .is_ok_and(|r| r.status() == StatusCode::OK)
        {
            let exited = server.process.try_wait().unwrap();
            assert!(
                exited.is_none() && started.elapsed() < Duration::from_secs(60),
                "server did not become ready: exited={exited:?}, log:\n{}",
                server.journal()
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        server
    }

    async fn sign_in_alice(&self, url: &str) -> (String, String) {
        let resp = self
            .http
            .post(format!("{url}/v1/auth/login"))
            .header("content-type", "application/json")
            .body(
                json!({
                    "tenant_id": self.tenant,
                    "identifier": ALICE_EMAIL,
                    "password": ALICE_PASSWORD,
                    "issue_id_token": true
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        (
            body["access_token"].as_str().unwrap().to_owned(),
            body["id_token_jwt"].as_str().unwrap().to_owned(),
        )
    }

    async fn issue_service_token(&self, url: &str) -> Result<String, (StatusCode, String)> {
        let resp = self
            .http
            .post(format!("{url}/v1/auth/oauth/token"))
            .header(
                "authorization",
                format!("Bearer {}", self.service_client_secret),
            )
            .header("content-type", "application/json")
            .body(json!({ "audience": AUDIENCE }).to_string())
            .send()
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let status = resp.status();
        let bytes = resp.bytes().await.unwrap();
        if status != StatusCode::OK {
            return Err((status, String::from_utf8_lossy(&bytes).into_owned()));
        }
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        Ok(body["access_token"].as_str().unwrap().to_owned())
    }

    async fn enroll_alice_totp(&self, url: &str, at: chrono::DateTime<Utc>) -> TotpSecret {
        let (token, _) = self.sign_in_alice(url).await;
        let resp = self
            .http
            .post(format!("{url}/v1/auth/totp/enroll"))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let enrolled: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        let enrollment_id = enrolled["enrollment_id"].as_str().unwrap().to_owned();
        let secret = TotpSecret::from_base32(enrolled["secret_base32"].as_str().unwrap()).unwrap();
        let code = totp_engine().generate_code(&secret, at).unwrap();
        let confirm = self
            .http
            .post(format!("{url}/v1/auth/totp/confirm"))
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(json!({ "enrollment_id": enrollment_id, "code": code }).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(confirm.status(), StatusCode::OK);
        secret
    }

    async fn sign_in_alice_with_totp(
        &self,
        url: &str,
        secret: &TotpSecret,
        at: chrono::DateTime<Utc>,
    ) -> String {
        let login = self
            .http
            .post(format!("{url}/v1/auth/login"))
            .header("content-type", "application/json")
            .body(
                json!({
                    "tenant_id": self.tenant,
                    "identifier": ALICE_EMAIL,
                    "password": ALICE_PASSWORD
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(login.status(), StatusCode::ACCEPTED);
        let challenge: Value = serde_json::from_slice(&login.bytes().await.unwrap()).unwrap();
        let challenge_id = challenge["mfa_challenge_id"].as_str().unwrap();
        let code = totp_engine().generate_code(secret, at).unwrap();
        let complete = self
            .http
            .post(format!("{url}/v1/auth/mfa/complete"))
            .header("content-type", "application/json")
            .body(json!({ "mfa_challenge_id": challenge_id, "code": code }).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(complete.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(&complete.bytes().await.unwrap()).unwrap();
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn count_event_couriers(&self) -> i64 {
        let mut conn = PgConnection::connect(&self.database.identity_dsn)
            .await
            .unwrap();
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("SELECT set_config('role', 'auth_identity', true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.event_courier")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        count
    }

    async fn insert_expired_security_letter(&self) {
        let mut conn = PgConnection::connect(&self.database.identity_dsn)
            .await
            .unwrap();
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("SELECT set_config('role', 'auth_identity', true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let old = Utc::now() - chrono::Duration::days(3);
        sqlx::query(
            "INSERT INTO auth.security_letter
                 (id, person_id, tenant_id, address, event, at, next_try_at)
             VALUES (uuidv7(), $1, $2, $3, 'new_device', $4, $4)",
        )
        .bind(self.alice_person)
        .bind(self.tenant)
        .bind(ALICE_EMAIL)
        .bind(old)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    async fn count_security_letters(&self) -> i64 {
        let mut conn = PgConnection::connect(&self.database.identity_dsn)
            .await
            .unwrap();
        let mut tx = conn.begin().await.unwrap();
        sqlx::query("SELECT set_config('role', 'auth_identity', true)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth.security_letter")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        count
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn graceful_sigterm_drains_in_flight_requests_stops_background_and_exits_fast() {
    let site = SoakSite::start().await;
    site.write_keyring_atomic(
        "keys.json",
        &KeyLayout {
            active_access: 1,
            staged_access: &[],
            retired_access: &[],
            active_id: 1,
            retired_id: &[],
            active_sealing: 1,
            overlap_sealing: &[],
            active_refresh: 1,
            overlap_refresh: &[],
        },
    );
    // Queue an already-expired security letter before startup so `LetterCourier` runs cleanup.
    site.insert_expired_security_letter().await;

    let mut server = site.serve("keys.json").await;

    // Wait briefly until both background loops have proved live activity:
    // - `PgAuthStore::run_in_background` holds the `event_courier` lease,
    // - `LetterCourier` dropped the expired security letter.
    let wait_deadline = Instant::now() + Duration::from_secs(6);
    while site.count_event_couriers().await != 1 || site.count_security_letters().await != 0 {
        assert!(
            Instant::now() < wait_deadline,
            "background tasks did not activate: couriers={}, letters={}",
            site.count_event_couriers().await,
            site.count_security_letters().await
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Open a genuine in-flight HTTP/1.1 request over raw TCP and stream only half of its body
    // before sending SIGTERM, plus launch 4 concurrent real Argon2id login requests.
    let login_payload = json!({
        "tenant_id": site.tenant,
        "identifier": ALICE_EMAIL,
        "password": ALICE_PASSWORD
    })
    .to_string();
    let split_at = login_payload.len() / 2;
    let (head_body, tail_body) = login_payload.split_at(split_at);
    let raw_head = format!(
        "POST /v1/auth/login HTTP/1.1\r\n\
         Host: 127.0.0.1:{}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {head_body}",
        server.port,
        login_payload.len()
    );
    let mut slow_stream = TcpStream::connect(("127.0.0.1", server.port))
        .await
        .unwrap();
    slow_stream.write_all(raw_head.as_bytes()).await.unwrap();
    slow_stream.flush().await.unwrap();

    let mut concurrent_logins = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let http = site.http.clone();
        let url = server.url.clone();
        let body = login_payload.clone();
        concurrent_logins.spawn(async move {
            let resp = http
                .post(format!("{url}/v1/auth/login"))
                .header("content-type", "application/json")
                .body(body)
                .send()
                .await
                .expect("in-flight concurrent login must not be cut off");
            let status = resp.status();
            let raw = resp.bytes().await.unwrap();
            (status, raw)
        });
    }

    // Give the server a brief moment so hyper/axum has accepted the slow connection and started
    // reading the body, then send SIGTERM.
    tokio::time::sleep(Duration::from_millis(60)).await;
    let sigterm_at = Instant::now();
    server.signal("TERM");

    // Hold the slow in-flight request open for 200ms after SIGTERM: server must keep draining it,
    // not exit prematurely or drop the socket.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        server.process.try_wait().unwrap().is_none(),
        "server exited while slow in-flight HTTP request was still open"
    );

    // Finish streaming the slow in-flight request body and verify it completes with 200 OK!
    slow_stream.write_all(tail_body.as_bytes()).await.unwrap();
    slow_stream.flush().await.unwrap();
    let mut response_bytes = Vec::new();
    slow_stream.read_to_end(&mut response_bytes).await.unwrap();
    let response_text = String::from_utf8(response_bytes).unwrap();
    assert!(
        response_text.starts_with("HTTP/1.1 200 OK\r\n"),
        "in-flight slow request must finish with 200 OK, got:\n{response_text}"
    );
    let (_, json_body) = response_text.split_once("\r\n\r\n").unwrap();
    let parsed: Value = serde_json::from_str(json_body).unwrap();
    assert_eq!(kid_of(parsed["access_token"].as_str().unwrap()), "k1");

    // All 4 concurrent Argon2id login requests must also finish with 200 OK.
    while let Some(res) = concurrent_logins.join_next().await {
        let (status, raw) = res.unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "concurrent in-flight login failed: {}",
            String::from_utf8_lossy(&raw)
        );
    }

    // Now every in-flight request is done: process must exit cleanly with code 0 within 3s of SIGTERM.
    let status = server.wait_exit_within(Duration::from_secs(3)).await;
    let shutdown_elapsed = sigterm_at.elapsed();
    assert!(
        status.success() && status.code() == Some(0),
        "expected exit code 0 after SIGTERM, got {status:?}; log:\n{}",
        server.journal()
    );
    assert!(
        shutdown_elapsed < Duration::from_secs(3),
        "graceful shutdown took too long: {shutdown_elapsed:?}"
    );

    // `PgAuthStore::run_in_background` must have released its `event_courier` lease on shutdown.
    assert_eq!(
        site.count_event_couriers().await,
        0,
        "event_courier lease was not released during graceful shutdown"
    );
    assert!(
        server.journal().contains("server_stopping"),
        "expected server_stopping event in log:\n{}",
        server.journal()
    );
    eprintln!("graceful_sigterm OK: exit=0, elapsed={shutdown_elapsed:?}, event_couriers=0");
    site.store.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn ten_rapid_sighups_under_load_rotate_keys_with_zero_500s_and_preserve_overlap() {
    let site = SoakSite::start().await;
    // Pre-stage access k2/k3 and id-2/id-3 long ago so promotions activate immediately on SIGHUP.
    site.publish_access_long_ago(2).await;
    site.publish_access_long_ago(3).await;
    site.publish_id_long_ago(2).await;
    site.publish_id_long_ago(3).await;

    site.write_keyring_atomic(
        "keys.json",
        &KeyLayout {
            active_access: 1,
            staged_access: &[],
            retired_access: &[],
            active_id: 1,
            retired_id: &[],
            active_sealing: 1,
            overlap_sealing: &[],
            active_refresh: 1,
            overlap_refresh: &[],
        },
    );
    let mut server = site.serve("keys.json").await;

    // Enroll Alice's TOTP sealed under `seal-1`, and acquire pre-storm tokens signed under `k1`.
    let base_window = align_totp_window().await;
    let totp_secret = site
        .enroll_alice_totp(&server.url, base_window - chrono::Duration::seconds(30))
        .await;
    let pre_storm_totp_token = site
        .sign_in_alice_with_totp(&server.url, &totp_secret, base_window)
        .await;
    assert_eq!(kid_of(&pre_storm_totp_token), "k1");

    // Verify pre-storm token authenticates cleanly before starting the storm.
    let pre_check = site
        .http
        .get(format!("{}/v1/auth/me", server.url))
        .header("authorization", format!("Bearer {pre_storm_totp_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(pre_check.status(), StatusCode::OK);

    // Launch 4 concurrent load workers across the entire 10-SIGHUP burst:
    //  1) Continuous service token issuance (`POST /v1/auth/oauth/token`)
    //  2) Continuous JWKS + OIDC JWKS + `/readyz` reads
    //  3) Continuous validation of pre-storm `k1` access token (`GET /v1/auth/sessions`)
    //  4) Continuous TOTP enrollment sealing (`POST /v1/auth/totp/enroll` under live SealingKeyRing)
    let stop_load = Arc::new(AtomicBool::new(false));
    let count_5xx = Arc::new(AtomicUsize::new(0));
    let issued_ok = Arc::new(AtomicUsize::new(0));
    let jwks_ok = Arc::new(AtomicUsize::new(0));
    let old_token_ok = Arc::new(AtomicUsize::new(0));
    let totp_seal_ok = Arc::new(AtomicUsize::new(0));
    let mut workers = tokio::task::JoinSet::new();

    // Worker 1: issue tokens continuously
    {
        let stop = Arc::clone(&stop_load);
        let c5xx = Arc::clone(&count_5xx);
        let ok = Arc::clone(&issued_ok);
        let http = site.http.clone();
        let url = server.url.clone();
        let client_secret = site.service_client_secret.clone();
        workers.spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let resp = http
                    .post(format!("{url}/v1/auth/oauth/token"))
                    .header("authorization", format!("Bearer {client_secret}"))
                    .header("content-type", "application/json")
                    .body(json!({ "audience": AUDIENCE }).to_string())
                    .send()
                    .await
                    .expect("token issuance HTTP error during SIGHUP storm");
                let status = resp.status();
                if status.is_server_error() {
                    c5xx.fetch_add(1, Ordering::Relaxed);
                }
                assert_eq!(status, StatusCode::OK, "unexpected token issuance status");
                let body: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
                let kid = kid_of(body["access_token"].as_str().unwrap());
                assert!(
                    matches!(kid.as_str(), "k1" | "k2" | "k3"),
                    "unexpected kid during rotation: {kid}"
                );
                ok.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    // Worker 2: hammer JWKS + ID-token JWKS continuously, and probe `/readyz` every 10th iteration
    {
        let stop = Arc::clone(&stop_load);
        let c5xx = Arc::clone(&count_5xx);
        let ok = Arc::clone(&jwks_ok);
        let http = site.http.clone();
        let url = server.url.clone();
        workers.spawn(async move {
            let mut round = 0_usize;
            while !stop.load(Ordering::Relaxed) {
                round += 1;
                let paths: &[&str] = if round.is_multiple_of(10) {
                    &[
                        "/.well-known/jwks.json",
                        "/.well-known/id-token-jwks.json",
                        "/readyz",
                    ]
                } else {
                    &["/.well-known/jwks.json", "/.well-known/id-token-jwks.json"]
                };
                for path in paths {
                    let resp = http
                        .get(format!("{url}{path}"))
                        .send()
                        .await
                        .expect("JWKS/readyz HTTP error during SIGHUP storm");
                    let status = resp.status();
                    if status.is_server_error() {
                        c5xx.fetch_add(1, Ordering::Relaxed);
                    }
                    assert_eq!(status, StatusCode::OK, "unexpected status for {path}");
                    let bytes = resp.bytes().await.unwrap();
                    if path.contains("jwks") {
                        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
                        let kids: Vec<&str> = parsed["keys"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|k| k["kid"].as_str().unwrap())
                            .collect();
                        if path.ends_with("/jwks.json") {
                            assert!(
                                kids.contains(&"k1"),
                                "overlap key k1 disappeared from JWKS during SIGHUP storm: {kids:?}"
                            );
                        }
                    }
                    ok.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
    }

    // Worker 3: validate pre-storm `k1` token continuously
    {
        let stop = Arc::clone(&stop_load);
        let c5xx = Arc::clone(&count_5xx);
        let ok = Arc::clone(&old_token_ok);
        let http = site.http.clone();
        let url = server.url.clone();
        let tok = pre_storm_totp_token.clone();
        workers.spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let resp = http
                    .get(format!("{url}/v1/auth/me"))
                    .header("authorization", format!("Bearer {tok}"))
                    .send()
                    .await
                    .expect("old-token validation HTTP error during SIGHUP storm");
                let status = resp.status();
                if status.is_server_error() {
                    c5xx.fetch_add(1, Ordering::Relaxed);
                }
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "pre-storm k1 token must stay valid throughout SIGHUP storm"
                );
                ok.fetch_add(1, Ordering::Relaxed);
            }
        });
    }

    // Worker 4: continuously seal fresh pending TOTP enrollments under the live rotating SealingKeyRing
    {
        let stop = Arc::clone(&stop_load);
        let c5xx = Arc::clone(&count_5xx);
        let ok = Arc::clone(&totp_seal_ok);
        let http = site.http.clone();
        let url = server.url.clone();
        let tok = pre_storm_totp_token.clone();
        workers.spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let resp = http
                    .post(format!("{url}/v1/auth/totp/enroll"))
                    .header("authorization", format!("Bearer {tok}"))
                    .header("content-type", "application/json")
                    .body("{}")
                    .send()
                    .await
                    .expect("TOTP enroll HTTP error during SIGHUP storm");
                let status = resp.status();
                if status.is_server_error() {
                    c5xx.fetch_add(1, Ordering::Relaxed);
                }
                assert!(
                    status == StatusCode::OK || status == StatusCode::TOO_MANY_REQUESTS,
                    "TOTP enrollment must succeed (or 429 rate-limit) without 500 during sealing key rotation, got {status}"
                );
                if status == StatusCode::OK {
                    ok.fetch_add(1, Ordering::Relaxed);
                }
                tokio::time::sleep(Duration::from_millis(45)).await;
            }
        });
    }

    // Fire 10 rapid SIGHUPs back-to-back across key rotations while all 4 workers are hammering!
    let layouts = [
        // 1..=3: rotate to k2 / id-2 / seal-2 / refresh-2
        KeyLayout {
            active_access: 2,
            staged_access: &[],
            retired_access: &[1],
            active_id: 2,
            retired_id: &[1],
            active_sealing: 2,
            overlap_sealing: &[1],
            active_refresh: 2,
            overlap_refresh: &[1],
        },
        // 4..=6: idempotent repeats & staging k3
        KeyLayout {
            active_access: 2,
            staged_access: &[3],
            retired_access: &[1],
            active_id: 2,
            retired_id: &[1],
            active_sealing: 2,
            overlap_sealing: &[1],
            active_refresh: 2,
            overlap_refresh: &[1],
        },
        // 7..=10: rotate to k3 / id-3 / seal-3 / refresh-3
        KeyLayout {
            active_access: 3,
            staged_access: &[],
            retired_access: &[1, 2],
            active_id: 3,
            retired_id: &[1, 2],
            active_sealing: 3,
            overlap_sealing: &[1, 2],
            active_refresh: 3,
            overlap_refresh: &[1, 2],
        },
    ];
    for i in 0..10_usize {
        let layout = match i {
            0..=2 => &layouts[0],
            3..=5 => &layouts[1],
            _ => &layouts[2],
        };
        site.write_keyring_atomic("keys.json", layout);
        server.signal("HUP");
        tokio::time::sleep(Duration::from_millis(75)).await;
    }

    // Wait until the final active signing key (`k3`) is adopted and all load workers have
    // exercised enough requests (prevents premature stop on loaded CI runners).
    let adopt_deadline = Instant::now() + Duration::from_secs(15);
    let mut adopted_k3 = false;
    loop {
        if !adopted_k3 {
            let tok = site.issue_service_token(&server.url).await.unwrap();
            if kid_of(&tok) == "k3" {
                adopted_k3 = true;
            }
        }
        let enough_traffic = issued_ok.load(Ordering::Relaxed) >= 5
            && jwks_ok.load(Ordering::Relaxed) >= 20
            && old_token_ok.load(Ordering::Relaxed) >= 10
            && totp_seal_ok.load(Ordering::Relaxed) >= 2;
        if adopted_k3 && enough_traffic {
            break;
        }
        assert!(
            Instant::now() < adopt_deadline,
            "server did not adopt k3 ({adopted_k3}) or finish load floor (issued={}, jwks={}, old={}, totp={}) after 10 rapid SIGHUPs; log:\n{}",
            issued_ok.load(Ordering::Relaxed),
            jwks_ok.load(Ordering::Relaxed),
            old_token_ok.load(Ordering::Relaxed),
            totp_seal_ok.load(Ordering::Relaxed),
            server.journal()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    stop_load.store(true, Ordering::Relaxed);
    while let Some(res) = workers.join_next().await {
        res.expect("load worker panicked during 10 rapid SIGHUPs");
    }

    assert_eq!(
        count_5xx.load(Ordering::Relaxed),
        0,
        "observed 5xx responses during 10 rapid SIGHUPs"
    );
    assert!(
        issued_ok.load(Ordering::Relaxed) >= 5,
        "too few issued tokens: {}",
        issued_ok.load(Ordering::Relaxed)
    );
    assert!(
        jwks_ok.load(Ordering::Relaxed) >= 20,
        "too few JWKS reads: {}",
        jwks_ok.load(Ordering::Relaxed)
    );
    assert!(
        old_token_ok.load(Ordering::Relaxed) >= 10,
        "too few old-token validations: {}",
        old_token_ok.load(Ordering::Relaxed)
    );
    assert!(
        totp_seal_ok.load(Ordering::Relaxed) >= 2,
        "too few TOTP sealing calls: {}",
        totp_seal_ok.load(Ordering::Relaxed)
    );

    // Verify final JWKS sets contain both new and retired overlap keys, and pre-storm `k1` still works.
    let access_kids = server.jwks_kids("/.well-known/jwks.json").await;
    let id_kids = server.jwks_kids("/.well-known/id-token-jwks.json").await;
    assert!(
        access_kids.contains("k1") && access_kids.contains("k2") && access_kids.contains("k3"),
        "expected k1/k2/k3 in JWKS, got {access_kids:?}"
    );
    assert!(
        id_kids.contains("id-1") && id_kids.contains("id-2") && id_kids.contains("id-3"),
        "expected id-1/id-2/id-3 in OIDC JWKS, got {id_kids:?}"
    );
    let post_old_check = site
        .http
        .get(format!("{}/v1/auth/me", server.url))
        .header("authorization", format!("Bearer {pre_storm_totp_token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(post_old_check.status(), StatusCode::OK);

    // Run `rewrap-secrets` to re-encrypt TOTP secrets under `seal-3`, verify `--check` succeeds,
    // and verify Alice's TOTP sign-in still succeeds on the live server!
    let rewrap = site
        .command()
        .arg("rewrap-secrets")
        .arg("--keyring-file")
        .arg(site.dir.join("keys.json"))
        .output()
        .unwrap();
    assert!(
        rewrap.status.success(),
        "rewrap-secrets failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rewrap.stdout),
        String::from_utf8_lossy(&rewrap.stderr)
    );
    let check = site
        .command()
        .args(["rewrap-secrets", "--check"])
        .arg("--keyring-file")
        .arg(site.dir.join("keys.json"))
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "rewrap-secrets --check failed: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let post_totp_token = site
        .sign_in_alice_with_totp(
            &server.url,
            &totp_secret,
            base_window + chrono::Duration::seconds(30),
        )
        .await;
    assert_eq!(kid_of(&post_totp_token), "k3");

    // Cleanly stop server via SIGTERM and verify zero secrets in logs.
    server.signal("TERM");
    let status = server.wait_exit_within(Duration::from_secs(3)).await;
    assert!(status.success(), "server did not exit cleanly: {status:?}");
    let log = server.journal();
    for secret in [
        key_hex(1),
        key_hex(2),
        key_hex(3),
        key_hex(201),
        key_hex(202),
        key_hex(203),
        key_hex(211),
        key_hex(212),
        key_hex(213),
        ALICE_PASSWORD.to_owned(),
        PSEUDONYM_SALT.to_owned(),
    ] {
        assert!(!log.contains(&secret), "secret leaked in server log");
    }

    eprintln!(
        "ten_rapid_sighups OK: issued={}, jwks={}, old_token={}, totp_seal={}, 5xx=0",
        issued_ok.load(Ordering::Relaxed),
        jwks_ok.load(Ordering::Relaxed),
        old_token_ok.load(Ordering::Relaxed),
        totp_seal_ok.load(Ordering::Relaxed),
    );
    site.store.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corrupt_empty_truncated_and_partial_keyfiles_on_sighup_keep_active_keys_and_leak_zero_secrets()
 {
    let site = SoakSite::start().await;

    let valid_v1 = KeyLayout {
        active_access: 1,
        staged_access: &[],
        retired_access: &[],
        active_id: 1,
        retired_id: &[],
        active_sealing: 1,
        overlap_sealing: &[],
        active_refresh: 1,
        overlap_refresh: &[],
    };
    site.write_keyring_atomic("keys.json", &valid_v1);
    let mut server = site.serve("keys.json").await;

    let (alice_token_k1, _) = site.sign_in_alice(&server.url).await;
    assert_eq!(kid_of(&alice_token_k1), "k1");
    assert_eq!(
        server.jwks_kids("/.well-known/jwks.json").await,
        BTreeSet::from(["k1".to_owned()])
    );
    assert_eq!(
        server.jwks_kids("/.well-known/id-token-jwks.json").await,
        BTreeSet::from(["id-1".to_owned()])
    );

    let k99_pub = hex::encode(access_key(99).verifying_key().as_bytes());
    let k88_pub = hex::encode(access_key(88).verifying_key().as_bytes());

    let truncated = format!(
        r#"{{"access_jwt":{{"active_kid":"k1","active_seed_hex":"{}"#,
        &SENTINEL_HEX_SECRET[..48]
    );
    let mut binary_garbage = vec![0xff_u8, 0xfe, 0x00, 0x80];
    binary_garbage.extend_from_slice(SENTINEL_HEX_SECRET.as_bytes());

    // Case 5 (half-applied reload trap): valid `access_jwt` staging `k99`, corrupt `id_jwt`.
    let partial_bad_id = json!({
        "access_jwt": {
            "active_kid": "k1",
            "active_seed_hex": key_hex(1),
            "staged_public_keys": [{ "kid": "k99", "public_x_hex": k99_pub }]
        },
        "id_jwt": {
            "active_kid": "id-1",
            "active_seed_hex": SENTINEL_BAD_TEXT
        },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_hex(211) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_hex(201) }
    })
    .to_string();

    // Case 6 (cross-domain kid collision trap): `id_jwt` reuses `access_jwt` kid `k1`.
    let cross_domain_collision = json!({
        "access_jwt": {
            "active_kid": "k1",
            "active_seed_hex": key_hex(1)
        },
        "id_jwt": {
            "active_kid": "k1",
            "active_seed_hex": key_hex(101)
        },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_hex(211) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_hex(201) }
    })
    .to_string();

    // Case 7 (partial single-bundle failure trap): stages `k88`, then fails on same-kid mismatch for `k1`.
    let partial_same_kid_mismatch = json!({
        "access_jwt": {
            "active_kid": "k1",
            "active_seed_hex": SENTINEL_HEX_SECRET,
            "staged_public_keys": [{ "kid": "k88", "public_x_hex": k88_pub }]
        },
        "id_jwt": {
            "active_kid": "id-1",
            "active_seed_hex": key_hex(101)
        },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_hex(211) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_hex(201) }
    })
    .to_string();

    let bad_cases: [(&str, Vec<u8>, &str); 7] = [
        ("empty", Vec::new(), "key_file_syntax_error"),
        (
            "truncated_mid_seed",
            truncated.into_bytes(),
            "key_file_syntax_error",
        ),
        (
            "raw_pem",
            SENTINEL_PEM.as_bytes().to_vec(),
            "key_file_syntax_error",
        ),
        ("invalid_utf8_binary", binary_garbage, "key_file_unreadable"),
        (
            "half_applied_bad_id_jwt",
            partial_bad_id.into_bytes(),
            "key_file_wrong_value",
        ),
        (
            "cross_domain_kid_collision",
            cross_domain_collision.into_bytes(),
            "key_file_wrong_value",
        ),
        (
            "partial_staged_then_mismatch",
            partial_same_kid_mismatch.into_bytes(),
            "key_file_key_refused",
        ),
    ];

    for (label, payload, expected_event) in &bad_cases {
        let before_len = server.journal().len();
        site.write_bytes_atomic("keys.json", payload);
        server.signal("HUP");

        // Wait for the structured rejection event to be written to stderr.
        let deadline = Instant::now() + Duration::from_secs(5);
        let new_log = loop {
            let full = server.journal();
            let tail = &full[before_len.min(full.len())..];
            if tail.contains("rejected invalid keyring reload") {
                break tail.to_owned();
            }
            assert!(
                server.process.try_wait().unwrap().is_none(),
                "server crashed on bad keyfile `{label}`:\n{full}"
            );
            assert!(
                Instant::now() < deadline,
                "expected structured reload error for `{label}` (event={expected_event}), tail:\n{tail}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };

        assert!(
            new_log.contains(expected_event),
            "case `{label}` expected event `{expected_event}` in structured log, got:\n{new_log}"
        );
        for forbidden in [
            SENTINEL_PEM,
            "BEGIN PRIVATE KEY",
            "DeadBeefSentinel",
            SENTINEL_HEX_SECRET,
            &SENTINEL_HEX_SECRET[..32],
            SENTINEL_BAD_TEXT,
            &key_hex(1),
            &key_hex(101),
            &key_hex(201),
            &key_hex(211),
        ] {
            assert!(
                !new_log.contains(forbidden),
                "case `{label}` leaked key material ({forbidden}) into log:\n{new_log}"
            );
        }

        // Server stays ready, retains exact previous active keys (ZERO half-applied k99/k88 or
        // cross-domain k1 leaks!), validates existing k1 token, and signs new tokens with k1.
        assert_eq!(server.ready_status().await, StatusCode::OK);
        assert_eq!(
            server.jwks_kids("/.well-known/jwks.json").await,
            BTreeSet::from(["k1".to_owned()]),
            "case `{label}` mutated access JWKS despite rejected reload"
        );
        assert_eq!(
            server.jwks_kids("/.well-known/id-token-jwks.json").await,
            BTreeSet::from(["id-1".to_owned()]),
            "case `{label}` mutated OIDC JWKS despite rejected reload"
        );
        let check_old = site
            .http
            .get(format!("{}/v1/auth/me", server.url))
            .header("authorization", format!("Bearer {alice_token_k1}"))
            .send()
            .await
            .unwrap();
        assert_eq!(check_old.status(), StatusCode::OK, "case `{label}`");
        let fresh = site.issue_service_token(&server.url).await.unwrap();
        assert_eq!(kid_of(&fresh), "k1", "case `{label}`");
    }

    // Finally restore a valid rotated keyring (k2 with retired k1) and verify SIGHUP still works!
    site.publish_access_long_ago(2).await;
    site.write_keyring_atomic(
        "keys.json",
        &KeyLayout {
            active_access: 2,
            staged_access: &[],
            retired_access: &[1],
            active_id: 1,
            retired_id: &[],
            active_sealing: 1,
            overlap_sealing: &[],
            active_refresh: 1,
            overlap_refresh: &[],
        },
    );
    server.signal("HUP");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let tok = site.issue_service_token(&server.url).await.unwrap();
        if kid_of(&tok) == "k2" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "server did not recover to valid k2 keyfile after rejected reloads"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    server.signal("TERM");
    let status = server.wait_exit_within(Duration::from_secs(3)).await;
    assert!(status.success(), "server did not exit cleanly: {status:?}");
    eprintln!(
        "corrupt_keyfiles OK: 7 bad-keyfile cases rejected cleanly + recovery to k2 verified"
    );
    site.store.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sighup_hot_rotates_between_eddsa_mldsa44_and_mldsa65_with_mixed_rfc9964_jwks() {
    let site = SoakSite::start().await;

    let acc_ed1 = SigningKeyPair::from_seed(
        "acc-ed-1",
        KeyDomain::AccessJwt,
        SigningAlgorithm::EdDsa,
        [11u8; 32],
    )
    .unwrap();
    let acc_44 = SigningKeyPair::from_seed(
        "acc-mldsa44",
        KeyDomain::AccessJwt,
        SigningAlgorithm::MlDsa44,
        [22u8; 32],
    )
    .unwrap();
    let acc_65 = SigningKeyPair::from_seed(
        "acc-mldsa65",
        KeyDomain::AccessJwt,
        SigningAlgorithm::MlDsa65,
        [33u8; 32],
    )
    .unwrap();
    let acc_ed2 = SigningKeyPair::from_seed(
        "acc-ed-2",
        KeyDomain::AccessJwt,
        SigningAlgorithm::EdDsa,
        [44u8; 32],
    )
    .unwrap();
    let id_ed1 = SigningKeyPair::from_seed(
        "id-ed-1",
        KeyDomain::IdJwt,
        SigningAlgorithm::EdDsa,
        [111u8; 32],
    )
    .unwrap();
    let id_44 = SigningKeyPair::from_seed(
        "id-mldsa44",
        KeyDomain::IdJwt,
        SigningAlgorithm::MlDsa44,
        [122u8; 32],
    )
    .unwrap();

    // Pre-publish upcoming keys long ago so SIGHUP promotions activate without waiting 310s.
    site.publish_key_long_ago(&acc_44).await;
    site.publish_key_long_ago(&acc_65).await;
    site.publish_key_long_ago(&acc_ed2).await;
    site.publish_key_long_ago(&id_44).await;

    let pub_entry = |k: &SigningKeyPair| {
        json!({
            "kid": k.kid(),
            "alg": k.algorithm().as_jws_alg(),
            "public_x_hex": hex::encode(k.public_signing_key().as_bytes()),
        })
    };

    // Phase 1: Start on EdDSA (omitting `"alg"` to verify default backwards compatibility).
    let phase1 = json!({
        "access_jwt": {
            "active_kid": acc_ed1.kid(),
            "active_seed_hex": key_hex(11),
            "staged_public_keys": [pub_entry(&acc_44)],
            "retired_public_keys": []
        },
        "id_jwt": {
            "active_kid": id_ed1.kid(),
            "active_seed_hex": key_hex(111),
            "staged_public_keys": [pub_entry(&id_44)],
            "retired_public_keys": []
        },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_hex(211) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_hex(201) }
    });
    site.write_bytes_atomic("keys.json", phase1.to_string().as_bytes());
    let mut server = site.serve("keys.json").await;

    let (tok_ed1, id_tok_ed1) = site.sign_in_alice(&server.url).await;
    assert_eq!(kid_of(&tok_ed1), "acc-ed-1");
    assert_eq!(alg_of(&tok_ed1), "EdDSA");
    assert_eq!(kid_of(&id_tok_ed1), "id-ed-1");
    assert_eq!(alg_of(&id_tok_ed1), "EdDSA");

    // Phase 2: SIGHUP hot-rotate EdDSA -> ML-DSA-44.
    let phase2 = json!({
        "access_jwt": {
            "alg": "ML-DSA-44",
            "active_kid": acc_44.kid(),
            "active_seed_hex": key_hex(22),
            "staged_public_keys": [pub_entry(&acc_65)],
            "retired_public_keys": [pub_entry(&acc_ed1)]
        },
        "id_jwt": {
            "alg": "ML-DSA-44",
            "active_kid": id_44.kid(),
            "active_seed_hex": key_hex(122),
            "staged_public_keys": [],
            "retired_public_keys": [pub_entry(&id_ed1)]
        },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_hex(211) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_hex(201) }
    });
    site.write_bytes_atomic("keys.json", phase2.to_string().as_bytes());
    server.signal("HUP");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let svc = site.issue_service_token(&server.url).await.unwrap();
        if kid_of(&svc) == "acc-mldsa44" {
            assert_eq!(alg_of(&svc), "ML-DSA-44");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "did not rotate to ML-DSA-44; log:\n{}",
            server.journal()
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }

    let (tok_44, id_tok_44) = site.sign_in_alice(&server.url).await;
    assert_eq!(kid_of(&tok_44), "acc-mldsa44");
    assert_eq!(alg_of(&tok_44), "ML-DSA-44");
    assert_eq!(kid_of(&id_tok_44), "id-mldsa44");
    assert_eq!(alg_of(&id_tok_44), "ML-DSA-44");

    // Verify mixed RFC 8037 OKP + RFC 9964 AKP JWKS publication.
    let jwks_resp = site
        .http
        .get(format!("{}/.well-known/jwks.json", server.url))
        .send()
        .await
        .unwrap();
    assert_eq!(jwks_resp.status(), StatusCode::OK);
    let jwks: Value = serde_json::from_slice(&jwks_resp.bytes().await.unwrap()).unwrap();
    let keys = jwks["keys"].as_array().unwrap();
    let find_key = |kid: &str| {
        keys.iter()
            .find(|k| k["kid"].as_str() == Some(kid))
            .unwrap_or_else(|| panic!("missing kid {kid} in JWKS: {jwks}"))
    };
    assert_eq!(find_key("acc-ed-1")["kty"], "OKP");
    assert_eq!(find_key("acc-ed-1")["crv"], "Ed25519");
    assert_eq!(find_key("acc-mldsa44")["kty"], "AKP");
    assert_eq!(find_key("acc-mldsa44")["alg"], "ML-DSA-44");
    assert_eq!(find_key("acc-mldsa44")["use"], "sig");
    assert_eq!(find_key("acc-mldsa44")["key_ops"], json!(["verify"]));
    assert!(find_key("acc-mldsa44")["pub"].is_string());
    assert_eq!(find_key("acc-mldsa65")["kty"], "AKP");
    assert_eq!(find_key("acc-mldsa65")["alg"], "ML-DSA-65");

    // Phase 3: SIGHUP hot-rotate ML-DSA-44 -> ML-DSA-65 (header-only server, no cookie flag).
    let phase3 = json!({
        "access_jwt": {
            "alg": "ML-DSA-65",
            "active_kid": acc_65.kid(),
            "active_seed_hex": key_hex(33),
            "staged_public_keys": [pub_entry(&acc_ed2)],
            "retired_public_keys": [pub_entry(&acc_ed1), pub_entry(&acc_44)]
        },
        "id_jwt": {
            "alg": "ML-DSA-44",
            "active_kid": id_44.kid(),
            "active_seed_hex": key_hex(122),
            "staged_public_keys": [],
            "retired_public_keys": [pub_entry(&id_ed1)]
        },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_hex(211) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_hex(201) }
    });
    site.write_bytes_atomic("keys.json", phase3.to_string().as_bytes());
    server.signal("HUP");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let svc = site.issue_service_token(&server.url).await.unwrap();
        if kid_of(&svc) == "acc-mldsa65" {
            assert_eq!(alg_of(&svc), "ML-DSA-65");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "did not rotate to ML-DSA-65; log:\n{}",
            server.journal()
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let (tok_65, _) = site.sign_in_alice(&server.url).await;
    assert_eq!(kid_of(&tok_65), "acc-mldsa65");
    assert_eq!(alg_of(&tok_65), "ML-DSA-65");

    // Phase 4: SIGHUP hot-rotate ML-DSA-65 -> EdDSA (`acc-ed-2`), preserving all prior tokens.
    let phase4 = json!({
        "access_jwt": {
            "alg": "EdDSA",
            "active_kid": acc_ed2.kid(),
            "active_seed_hex": key_hex(44),
            "staged_public_keys": [],
            "retired_public_keys": [pub_entry(&acc_ed1), pub_entry(&acc_44), pub_entry(&acc_65)]
        },
        "id_jwt": {
            "alg": "ML-DSA-44",
            "active_kid": id_44.kid(),
            "active_seed_hex": key_hex(122),
            "staged_public_keys": [],
            "retired_public_keys": [pub_entry(&id_ed1)]
        },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_hex(211) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_hex(201) }
    });
    site.write_bytes_atomic("keys.json", phase4.to_string().as_bytes());
    server.signal("HUP");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let svc = site.issue_service_token(&server.url).await.unwrap();
        if kid_of(&svc) == "acc-ed-2" {
            assert_eq!(alg_of(&svc), "EdDSA");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "did not rotate back to EdDSA; log:\n{}",
            server.journal()
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let (tok_ed2, _) = site.sign_in_alice(&server.url).await;
    assert_eq!(kid_of(&tok_ed2), "acc-ed-2");
    assert_eq!(alg_of(&tok_ed2), "EdDSA");

    // All 4 tokens (EdDSA, ML-DSA-44, ML-DSA-65, and rotated EdDSA) validate simultaneously!
    for (label, token) in [
        ("EdDSA-1", &tok_ed1),
        ("ML-DSA-44", &tok_44),
        ("ML-DSA-65", &tok_65),
        ("EdDSA-2", &tok_ed2),
    ] {
        let resp = site
            .http
            .get(format!("{}/v1/auth/me", server.url))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "token {label} must remain valid across cross-algorithm SIGHUP rotations"
        );
    }

    server.signal("TERM");
    let status = server.wait_exit_within(Duration::from_secs(3)).await;
    assert!(status.success(), "server did not exit cleanly: {status:?}");
    let log = server.journal();
    for secret in [
        key_hex(11),
        key_hex(22),
        key_hex(33),
        key_hex(44),
        key_hex(111),
        key_hex(122),
    ] {
        assert!(!log.contains(&secret), "seed leaked in server log");
    }
    site.store.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mldsa65_refused_on_startup_and_sighup_when_access_token_cookie_is_enabled() {
    let site = SoakSite::start().await;

    let acc_44 = SigningKeyPair::from_seed(
        "cookie-mldsa44",
        KeyDomain::AccessJwt,
        SigningAlgorithm::MlDsa44,
        [51u8; 32],
    )
    .unwrap();
    let acc_65 = SigningKeyPair::from_seed(
        "cookie-mldsa65",
        KeyDomain::AccessJwt,
        SigningAlgorithm::MlDsa65,
        [52u8; 32],
    )
    .unwrap();

    // 1. Fail-closed startup refusal when ML-DSA-65 is active with `--access-token-cookie`.
    let mldsa65_keys = json!({
        "access_jwt": {
            "alg": "ML-DSA-65",
            "active_kid": acc_65.kid(),
            "active_seed_hex": key_hex(52)
        },
        "id_jwt": { "active_kid": "id-1", "active_seed_hex": key_hex(101) },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_hex(211) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_hex(201) }
    });
    site.write_bytes_atomic("keys-65.json", mldsa65_keys.to_string().as_bytes());
    let refused = site
        .command_for("https://auth.example.test", "oxi-api")
        .args(["--bind", "127.0.0.1:0"])
        .args(["--valkey-url", &site.valkey_url])
        .args(["--valkey-prefix", &site.valkey_prefix])
        .args(["--rp-origin", "http://localhost:8085"])
        .args(["--access-token-cookie", "__Host-oxi_access"])
        .arg("--keyring-file")
        .arg(site.dir.join("keys-65.json"))
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .output()
        .unwrap();
    assert!(
        !refused.status.success(),
        "ML-DSA-65 with --access-token-cookie must fail closed on startup"
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("ML-DSA-65") && stderr.contains("4096"),
        "expected clear ML-DSA-65 4096-byte budget error, got:\n{stderr}"
    );
    assert!(
        !stderr.contains(&key_hex(52)),
        "startup refusal must never leak seed hex"
    );

    // 2. Startup succeeds with ML-DSA-44 + compact defaults + `--access-token-cookie`, and emitted
    //    cookie <= 4096 B.
    let mldsa44_keys = json!({
        "access_jwt": {
            "alg": "ML-DSA-44",
            "active_kid": acc_44.kid(),
            "active_seed_hex": key_hex(51)
        },
        "id_jwt": { "active_kid": "id-1", "active_seed_hex": key_hex(101) },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_hex(211) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_hex(201) }
    });
    site.write_bytes_atomic("keys.json", mldsa44_keys.to_string().as_bytes());
    let mut server = site
        .serve_for(
            "https://auth.example.test",
            "oxi-api",
            "keys.json",
            &["--access-token-cookie", "__Host-oxi_access"],
        )
        .await;

    let login_resp = site
        .http
        .post(format!("{}/v1/auth/login", server.url))
        .header("content-type", "application/json")
        .body(
            json!({
                "tenant_id": site.tenant,
                "identifier": ALICE_EMAIL,
                "password": ALICE_PASSWORD
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let access_cookie = login_resp
        .headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|raw| raw.starts_with("__Host-oxi_access="))
        .expect("browser login must emit __Host-oxi_access Set-Cookie")
        .to_owned();
    assert!(
        access_cookie.len() <= oxi_auth_core::jwt::MAX_BROWSER_COOKIE_BYTES,
        "ML-DSA-44 browser access cookie {} B exceeded 4096 B budget",
        access_cookie.len()
    );
    assert!(access_cookie.contains("HttpOnly"), "{access_cookie}");
    assert!(access_cookie.contains("Secure"), "{access_cookie}");
    assert!(access_cookie.contains("SameSite=Lax"), "{access_cookie}");
    assert!(access_cookie.contains("Path=/"), "{access_cookie}");

    // 2b. Cookie-only `GET /v1/auth/me` (NO Authorization header!) works with ML-DSA-44 cookie!
    let cookie_pair = access_cookie.split(';').next().unwrap();
    let me_cookie_resp = site
        .http
        .get(format!("{}/v1/auth/me", server.url))
        .header("cookie", cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(
        me_cookie_resp.status(),
        StatusCode::OK,
        "ML-DSA-44 access-token cookie must authenticate GET /v1/auth/me without Authorization header"
    );

    // 2c. Oversized issuer/audience with ML-DSA-44 + `--access-token-cookie` MUST fail closed on
    //     startup (rather than starting and returning 500 `invalid_cookie` on multi-factor login)!
    let refused_44_issuer = site
        .command_for(ISSUER, AUDIENCE)
        .args(["--bind", "127.0.0.1:0"])
        .args(["--valkey-url", &site.valkey_url])
        .args(["--valkey-prefix", &site.valkey_prefix])
        .args(["--rp-origin", "http://localhost:8085"])
        .args(["--access-token-cookie", "__Host-oxi_access"])
        .arg("--keyring-file")
        .arg(site.dir.join("keys.json"))
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .output()
        .unwrap();
    assert!(
        !refused_44_issuer.status.success(),
        "ML-DSA-44 with oversized issuer/audience and --access-token-cookie must fail closed on startup"
    );
    let stderr_44 = String::from_utf8_lossy(&refused_44_issuer.stderr);
    assert!(
        stderr_44.contains("ML-DSA-44") && stderr_44.contains("4096"),
        "expected ML-DSA-44 4096-byte budget startup error, got:\n{stderr_44}"
    );

    // 3. SIGHUP reload attempting to switch to ML-DSA-65 while cookie transport is enabled is refused.
    site.publish_key_long_ago(&acc_65).await;
    let before_len = server.journal().len();
    let bad_reload = json!({
        "access_jwt": {
            "alg": "ML-DSA-65",
            "active_kid": acc_65.kid(),
            "active_seed_hex": key_hex(52),
            "retired_public_keys": [{
                "kid": acc_44.kid(),
                "alg": "ML-DSA-44",
                "public_x_hex": hex::encode(acc_44.public_signing_key().as_bytes())
            }]
        },
        "id_jwt": { "active_kid": "id-1", "active_seed_hex": key_hex(101) },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_hex(211) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_hex(201) }
    });
    site.write_bytes_atomic("keys.json", bad_reload.to_string().as_bytes());
    server.signal("HUP");

    let deadline = Instant::now() + Duration::from_secs(5);
    let tail = loop {
        let full = server.journal();
        let tail = &full[before_len.min(full.len())..];
        if tail.lines().any(|line| {
            serde_json::from_str::<serde_json::Value>(line).is_ok_and(|entry| {
                entry["event"] == "key_file_wrong_value"
                    && entry["level"] == "ERROR"
                    && entry["fields"]["error_category"] == "config"
                    && entry["message"].as_str().is_some_and(|message| {
                        message == "[REDACTED]"
                            || message.starts_with("rejected invalid keyring reload")
                    })
            })
        }) {
            break tail.to_owned();
        }
        assert!(
            server.process.try_wait().unwrap().is_none(),
            "server crashed on SIGHUP to ML-DSA-65"
        );
        assert!(
            Instant::now() < deadline,
            "expected rejected SIGHUP for ML-DSA-65 with cookie enabled, log:\n{tail}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(tail.contains("key_file_wrong_value"), "{tail}");
    assert!(!tail.contains(&key_hex(52)), "SIGHUP log leaked seed hex");

    // 3b. SIGHUP reload attempting to rotate to ML-DSA-44 with an oversized 64-char `kid` is ALSO
    //     refused fail-closed under the unified 4096-byte cookie budget!
    let oversized_kid = format!("mldsa44-{}", "k".repeat(56));
    let before_len = server.journal().len();
    let bad_kid_reload = json!({
        "access_jwt": {
            "alg": "ML-DSA-44",
            "active_kid": oversized_kid,
            "active_seed_hex": key_hex(53),
            "retired_public_keys": [{
                "kid": acc_44.kid(),
                "alg": "ML-DSA-44",
                "public_x_hex": hex::encode(acc_44.public_signing_key().as_bytes())
            }]
        },
        "id_jwt": { "active_kid": "id-1", "active_seed_hex": key_hex(101) },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_hex(211) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_hex(201) }
    });
    site.write_bytes_atomic("keys.json", bad_kid_reload.to_string().as_bytes());
    server.signal("HUP");

    let deadline = Instant::now() + Duration::from_secs(5);
    let tail = loop {
        let full = server.journal();
        let tail = &full[before_len.min(full.len())..];
        if tail.lines().any(|line| {
            serde_json::from_str::<serde_json::Value>(line).is_ok_and(|entry| {
                entry["event"] == "key_file_wrong_value"
                    && entry["level"] == "ERROR"
                    && entry["fields"]["error_category"] == "config"
                    && entry["message"].as_str().is_some_and(|message| {
                        message == "[REDACTED]"
                            || message.starts_with("rejected invalid keyring reload")
                    })
            })
        }) {
            break tail.to_owned();
        }
        assert!(
            server.process.try_wait().unwrap().is_none(),
            "server crashed on SIGHUP to oversized ML-DSA-44 kid"
        );
        assert!(
            Instant::now() < deadline,
            "expected rejected SIGHUP for oversized ML-DSA-44 kid, log:\n{tail}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(tail.contains("key_file_wrong_value"), "{tail}");
    assert!(!tail.contains(&key_hex(53)), "SIGHUP log leaked seed hex");

    // Server still issues ML-DSA-44 tokens without interruption.
    let (still_44, _) = site.sign_in_alice(&server.url).await;
    assert_eq!(kid_of(&still_44), "cookie-mldsa44");
    assert_eq!(alg_of(&still_44), "ML-DSA-44");

    server.signal("TERM");
    let status = server.wait_exit_within(Duration::from_secs(3)).await;
    assert!(status.success(), "server did not exit cleanly: {status:?}");
    site.store.close().await;
}
