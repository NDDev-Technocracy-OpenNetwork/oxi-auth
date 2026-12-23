//! Server processes, key files, and requests.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use oxi_auth_core::SecretString;
use oxi_auth_core::contact::Email;
use oxi_auth_core::keys::{Ed25519KeyPair, KEY_SYNC_INTERVAL_SECS, KeyDomain, KeyState};
use oxi_auth_core::password::{PasswordEnrollmentContext, PasswordGate};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson, StartingRole};
use oxi_auth_core::ports::{
    AsyncPasswordHasher, DynBreachChecker, KeyMetadataStore, NewOrganization, PeopleStore,
    PlaceStore, SigningKeyMetadata,
};
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_pg::PgAuthStore;
use oxi_auth_providers::{BreachedPasswordFile, TokioPasswordHasher};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use uuid::Uuid;

use crate::infra::{SharedInfra, TestDatabase};

pub const IDENTIFIER: &str = "alice@example.test";
pub const PASSWORD: &str = "alice-super-secure-nist-passphrase-2026!";
/// The tiny list for tests.
const BREACH_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/oxi-auth-providers/testdata/breached-test.bin"
);
/// Longest acceptable wait for something a running copy does by itself.
pub const PATIENCE: Duration = Duration::from_secs(3 * KEY_SYNC_INTERVAL_SECS.unsigned_abs());

pub fn key(number: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(format!("k{number}"), KeyDomain::AccessJwt, [number; 32]).unwrap()
}

pub fn write_secret_file(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// One installation: a database, a tenant with Alice, and a directory for the key files.
pub struct Installation {
    pub valkey_url: String,
    pub valkey_prefix: String,
    pub store: PgAuthStore,
    pub tenant: Uuid,
    pub dir: PathBuf,
    pub http: reqwest::Client,
    pub database: TestDatabase,
}

impl Installation {
    pub async fn new() -> Self {
        oxi_auth_axum::telemetry::install_aws_lc_provider().unwrap();
        let infra = SharedInfra::get().await;
        let database = infra.create_database().await;
        let store = database.connect(4, 4).await;
        let tenant = Uuid::now_v7();
        let id = tenant.simple();
        let dir = std::env::temp_dir().join(format!("oxi-auth-keys-{id}"));
        std::fs::create_dir(&dir).unwrap();
        write_secret_file(&dir.join("salt"), "pseudonym-salt-for-tests");
        let organization = NewOrganization {
            tenant_id: tenant,
            kind: "organization".to_owned(),
            name: "Keys".to_owned(),
            allow_self_signup: false,
        };
        store
            .create_organization(organization, Utc::now())
            .await
            .unwrap();
        Self {
            valkey_url: infra.valkey_url(0),
            valkey_prefix: format!("t_{id}"),
            database,
            store,
            tenant,
            dir,
            http: reqwest::Client::new(),
        }
    }

    pub async fn with_alice() -> Self {
        let this = Self::new().await;
        let breached = BreachedPasswordFile::open(Path::new(BREACH_FILE)).unwrap();
        let admitted = PasswordGate::new(
            Arc::from(DynBreachChecker::new_box(breached)),
            WeakPasswordList::builtin(),
        )
        .admit(
            &SecretString::new(PASSWORD),
            &PasswordEnrollmentContext {
                mfa_enforced: false,
                contextual_terms: vec![IDENTIFIER],
            },
        )
        .await
        .unwrap();
        let hash = TokioPasswordHasher::default_owasp()
            .hash_new_password(admitted)
            .await
            .unwrap();
        let person = NewPerson {
            contacts: vec![NewContact::imported(
                Email::parse(IDENTIFIER).unwrap().into(),
                Utc::now(),
            )],
            password_hash: Some(SecretString::new(hash)),
            ..NewPerson::default()
        };
        let membership = NewMembership {
            tenant_id: this.tenant,
            requires_second_factor: false,
            role: Some(StartingRole::OwnerByServer),
        };
        this.store
            .create_member(person, membership, Utc::now())
            .await
            .unwrap();
        this
    }

    pub fn write_keys(&self, file: &str, active: u8, retired: &[u8]) {
        self.write_keys_with_sealing(file, active, retired, 1, &[]);
    }

    pub fn write_keys_with_sealing(
        &self,
        file: &str,
        active_signing: u8,
        retired_signing: &[u8],
        active_sealing: u8,
        overlap_sealing: &[u8],
    ) {
        let retired: Vec<Value> = retired_signing
            .iter()
            .map(|number| {
                let public = hex::encode(key(*number).verifying_key().as_bytes());
                json!({ "kid": format!("k{number}"), "public_x_hex": public })
            })
            .collect();
        let overlap: Vec<Value> = overlap_sealing
            .iter()
            .map(|number| {
                json!({
                    "key_id": format!("seal-{number}"),
                    "key_hex": hex::encode([200u8.wrapping_add(*number); 32])
                })
            })
            .collect();
        let content = json!({
            "access_jwt": {
                "active_kid": format!("k{active_signing}"),
                "active_seed_hex": hex::encode([active_signing; 32]),
                "retired_public_keys": retired
            },
            "id_jwt": { "active_kid": "id-1", "active_seed_hex": hex::encode([200; 32]) },
            "refresh_keys": {
                "active_key_id": "refresh-1",
                "active_key_hex": hex::encode([202; 32])
            },
            "sealing_keys": {
                "active_key_id": format!("seal-{active_sealing}"),
                "active_key_hex": hex::encode([200u8.wrapping_add(active_sealing); 32]),
                "overlap_keys": overlap
            }
        });
        write_secret_file(&self.dir.join(file), &content.to_string());
    }

    /// Publish a key long enough ago that it may start signing at once.
    pub async fn publish_long_ago(&self, number: u8) {
        self.store
            .upsert_key_metadata(SigningKeyMetadata {
                kid: format!("k{number}"),
                domain: KeyDomain::AccessJwt,
                public_x_b64: key(number).public_key_base64url(),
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

    pub fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"));
        command
            .env("OXI_AUTH_SCHEMA", "auth")
            .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
            .env("OXI_AUTH_ISSUER", "https://auth.example.test")
            .env("OXI_AUTH_AUDIENCE", "oxi-api")
            .env("OXI_AUTH_RESIDENCY", "none")
            .env("OXI_AUTH_BREACH_FILE", BREACH_FILE)
            .args(["--database-url", &self.database.tenant_dsn])
            .args(["--identity-database-url", &self.database.identity_dsn]);
        command
    }

    pub fn revoke(&self, args: &[&str]) -> Output {
        self.command()
            .arg("revoke-key")
            .args(args)
            .output()
            .unwrap()
    }

    pub fn rewrap(&self, keys: &str, args: &[&str]) -> Output {
        self.command()
            .arg("rewrap-secrets")
            .arg("--keyring-file")
            .arg(self.dir.join(keys))
            .args(args)
            .output()
            .unwrap()
    }

    /// Start a server process and wait until it answers.
    pub async fn serve(&self, keys: &str) -> Server {
        self.serve_with(keys, &[]).await
    }

    pub async fn serve_with(&self, keys: &str, options: &[&str]) -> Server {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|socket| socket.local_addr())
            .unwrap()
            .port();
        let log = self.dir.join(format!("{port}.log"));
        let process = self
            .command()
            .args(["--bind", &format!("127.0.0.1:{port}")])
            .args(["--valkey-url", &self.valkey_url])
            .args(["--valkey-prefix", &self.valkey_prefix])
            .args(["--rp-origin", "http://localhost:8085"])
            .arg("--keyring-file")
            .arg(self.dir.join(keys))
            .arg("--pseudonym-salt-file")
            .arg(self.dir.join("salt"))
            .args(options)
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let mut server = Server {
            process,
            url: format!("http://127.0.0.1:{port}"),
            log,
            http: self.http.clone(),
        };
        let started = Instant::now();
        while server.get("/healthz", None).await.is_none() {
            let exited = server.process.try_wait().unwrap();
            assert!(
                exited.is_none() && started.elapsed() < Duration::from_secs(60),
                "server did not start: {exited:?} {}",
                server.journal()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        server
    }

    pub async fn sign_in(&self, server: &Server) -> String {
        let body = json!({
            "tenant_id": self.tenant, "identifier": IDENTIFIER, "password": PASSWORD
        });
        let response = self
            .http
            .post(format!("{}/v1/auth/login", server.url))
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(&response.bytes().await.unwrap()).unwrap();
        body["access_token"].as_str().unwrap().to_owned()
    }

    pub async fn state_of(&self, kid: &str) -> Option<KeyState> {
        let rows = self
            .store
            .list_key_metadata(KeyDomain::AccessJwt)
            .await
            .unwrap();
        rows.iter().find(|row| row.kid == kid).map(|row| row.state)
    }
}

/// Port in front of the database that can be closed, so a server loses its database for real.
pub struct Gate {
    port: u16,
    database_port: u16,
    open: Option<JoinHandle<()>>,
}

impl Gate {
    /// Servers started afterwards reach the database only through the gate.
    pub async fn before(site: &mut Installation) -> Self {
        let address = site.database.tenant_dsn.split(['@', '/']).nth(3).unwrap();
        let database_port = address.rsplit(':').next().unwrap().parse().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        for dsn in [
            &mut site.database.tenant_dsn,
            &mut site.database.identity_dsn,
        ] {
            *dsn = dsn.replace(&format!(":{database_port}/"), &format!(":{port}/"));
        }
        let open = Some(tokio::spawn(forward(listener, database_port)));
        Self {
            port,
            database_port,
            open,
        }
    }

    pub async fn close(&mut self) {
        let open = self.open.take().unwrap();
        open.abort();
        let _ = open.await;
    }

    pub async fn open(&mut self) {
        let listener = TcpListener::bind(("127.0.0.1", self.port)).await.unwrap();
        self.open = Some(tokio::spawn(forward(listener, self.database_port)));
    }
}

/// Ends all its connections when it is aborted.
async fn forward(listener: TcpListener, port: u16) {
    let mut connections = JoinSet::new();
    while let Ok((mut client, _)) = listener.accept().await {
        connections.spawn(async move {
            if let Ok(mut database) = TcpStream::connect(("127.0.0.1", port)).await {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut database).await;
            }
        });
    }
}

impl Drop for Installation {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub struct Server {
    pub process: Child,
    pub url: String,
    pub log: PathBuf,
    pub http: reqwest::Client,
}

impl Server {
    pub async fn get(&self, path: &str, token: Option<&str>) -> Option<(StatusCode, Value)> {
        let mut request = self.http.get(format!("{}{path}", self.url));
        if let Some(token) = token {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let response = request.send().await.ok()?;
        let status = response.status();
        let body = serde_json::from_slice(&response.bytes().await.ok()?).unwrap_or(Value::Null);
        Some((status, body))
    }

    pub async fn accepts(&self, token: &str) -> bool {
        let (status, body) = self.get("/v1/auth/me", Some(token)).await.unwrap();
        assert!(
            status == StatusCode::OK || body["error"] == "invalid_token",
            "{status} {body}"
        );
        status == StatusCode::OK
    }

    pub async fn publishes(&self, kid: &str) -> bool {
        let (_, jwks) = self.get("/.well-known/jwks.json", None).await.unwrap();
        let keys = jwks["keys"].as_array().unwrap();
        keys.iter().any(|key| key["kid"] == kid)
    }

    pub async fn readiness(&self) -> (StatusCode, String) {
        let (status, body) = self.get("/readyz", None).await.unwrap();
        let signer = &body["checks"]["active_ed25519_signer"];
        (status, signer.as_str().unwrap().to_owned())
    }

    pub fn journal(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    pub fn signal(&self, name: &str) {
        let pid = self.process.id().to_string();
        let sent = Command::new("kill").args(["-s", name, &pid]).status();
        assert!(sent.unwrap().success());
    }

    pub fn stop(mut self) {
        self.signal("TERM");
        assert!(self.process.wait().unwrap().success());
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

pub fn kid_of(token: &str) -> String {
    let header = token.split('.').next().unwrap();
    let decoded = URL_SAFE_NO_PAD.decode(header).unwrap();
    let header: Value = serde_json::from_slice(&decoded).unwrap();
    header["kid"].as_str().unwrap().to_owned()
}

/// Repeat `$check` until it holds.
macro_rules! eventually {
    ($what:literal, $check:expr) => {{
        let started = std::time::Instant::now();
        while !$check {
            assert!(
                started.elapsed() < $crate::support::PATIENCE,
                "not in time: {}",
                $what
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }};
}

pub(crate) use eventually;
