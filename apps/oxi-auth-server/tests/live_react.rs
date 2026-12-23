//! Live end-to-end verification of `packages/oxi-auth-react` against the real compiled
//! `oxi-auth-server` binary on real PostgreSQL 19 and Valkey 9 (zero auth mocks).

#[path = "../../../crates/oxi-auth-axum/tests/support/infra.rs"]
mod infra;

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use oxi_auth_core::ports::PlaceStore;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use uuid::Uuid;

use infra::{SharedInfra, TestDatabase};

const REPOSITORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const ISSUER: &str = "https://auth.example.test";
const AUDIENCE: &str = "https://api.example.test";
const PASSWORD: &str = "copper lantern quiet river";

#[derive(Clone, Default)]
struct MailCapture(Arc<Mutex<Vec<Value>>>);

async fn capture_email(State(store): State<MailCapture>, Json(body): Json<Value>) -> Json<Value> {
    store.0.lock().unwrap().push(body);
    Json(json!({ "id": Uuid::now_v7().to_string() }))
}

async fn list_emails(State(store): State<MailCapture>) -> Json<Vec<Value>> {
    Json(store.0.lock().unwrap().clone())
}

async fn start_mail_capture() -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = Router::new()
        .route("/emails", post(capture_email))
        .route("/_test/emails", get(list_emails))
        .with_state(MailCapture::default());
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://127.0.0.1:{port}"), handle)
}

struct Site {
    http: reqwest::Client,
    valkey_url: String,
    valkey_prefix: String,
    mail_url: String,
    mail_task: JoinHandle<()>,
    dir: PathBuf,
    /// Kept last: drops the ephemeral database only after the server stops.
    database: TestDatabase,
}

impl Drop for Site {
    fn drop(&mut self) {
        self.mail_task.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Site {
    async fn new() -> Self {
        oxi_auth_axum::telemetry::install_aws_lc_provider().unwrap();
        let infra = SharedInfra::get().await;
        let (mail_url, mail_task) = start_mail_capture().await;
        let dir =
            std::env::temp_dir().join(format!("oxi-auth-live-react-{}", Uuid::now_v7().simple()));
        std::fs::create_dir(&dir).unwrap();

        let seed = |byte: u8| hex::encode([byte; 32]);
        let keys = json!({
            "access_jwt": { "active_kid": "access-1", "active_seed_hex": seed(1) },
            "id_jwt": { "active_kid": "id-1", "active_seed_hex": seed(2) },
            "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": seed(3) },
            "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": seed(4) }
        });
        let templates_dir = Path::new(REPOSITORY)
            .join("crates/oxi-auth-providers/tests/mail/templates")
            .canonicalize()
            .unwrap();
        let providers = json!({
            "mail": {
                "languages": ["en", "ru", "kk"],
                "templates_dir": templates_dir,
                "code_in_subject": false,
                "servers": [
                    {
                        "name": "local",
                        "resend": {
                            "endpoint": format!("{mail_url}/emails"),
                            "api_key": "re_test_live_react_key"
                        }
                    }
                ],
                "sender": {
                    "server": "local",
                    "name": "Oxi Auth Live React",
                    "address": "auth@example.test"
                }
            }
        });
        let sign_in_rules = json!({ "email_code_counts": false });
        for (name, content) in [
            ("keys", keys.to_string()),
            ("salt", "pseudonym-salt-for-live-react-tests".to_owned()),
            ("password", PASSWORD.to_owned()),
            ("providers.json", providers.to_string()),
            ("sign_in_rules.json", sign_in_rules.to_string()),
        ] {
            let p = dir.join(name);
            std::fs::write(&p, content).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        let valkey_prefix = format!("live_react_{}", Uuid::now_v7().simple());
        Self {
            http: reqwest::Client::new(),
            valkey_url: infra.valkey_url(0),
            valkey_prefix,
            mail_url,
            mail_task,
            dir,
            database: infra.create_database().await,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"));
        let breached = "crates/oxi-auth-providers/testdata/breached-test.bin";
        command
            .env("OXI_AUTH_SCHEMA", "auth")
            .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
            .env("OXI_AUTH_ISSUER", "https://auth.example.test")
            .env("OXI_AUTH_AUDIENCE", "oxi-api")
            .env("OXI_AUTH_BREACH_FILE", Path::new(REPOSITORY).join(breached))
            .args(["--residency", "none"])
            .args(["--database-url", &self.database.tenant_dsn])
            .args(["--identity-database-url", &self.database.identity_dsn])
            .args(["--issuer", ISSUER, "--audience", AUDIENCE])
            .args([
                "--rp-id",
                "localhost",
                "--rp-origin",
                "http://localhost:8085",
            ])
            .args(["--valkey-url", &self.valkey_url])
            .args(["--valkey-prefix", &self.valkey_prefix])
            .arg("--keyring-file")
            .arg(self.dir.join("keys"))
            .arg("--pseudonym-salt-file")
            .arg(self.dir.join("salt"))
            .arg("--providers-config-file")
            .arg(self.dir.join("providers.json"))
            .arg("--sign-in-rules-file")
            .arg(self.dir.join("sign_in_rules.json"));
        command
    }

    fn bootstrap(&self, slug: &str, second_factor: bool) -> Uuid {
        let output = self
            .command()
            .args(["bootstrap", "--tenant-name", slug])
            .args(["--require-mfa", &second_factor.to_string()])
            .args(["--admin-identifier", &login(slug), "--admin-password-file"])
            .arg(self.dir.join("password"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let created: Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
        created["tenant_id"].as_str().unwrap().parse().unwrap()
    }

    async fn serve(&self) -> (Server, String, u16) {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|socket| socket.local_addr())
            .unwrap()
            .port();
        let url = format!("http://127.0.0.1:{port}");
        let log = self.dir.join("server.log");
        let process = self
            .command()
            .args(["--bind", &format!("127.0.0.1:{port}")])
            .args(["--public-base-url", &url])
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let mut server = Server(process);
        let started = Instant::now();
        while !self
            .http
            .get(format!("{url}/readyz"))
            .send()
            .await
            .is_ok_and(|answer| answer.status().is_success())
        {
            assert!(
                server.0.try_wait().unwrap().is_none()
                    && started.elapsed() < Duration::from_secs(60),
                "the server is not ready: {}",
                std::fs::read_to_string(&log).unwrap_or_default()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        (server, url, port)
    }
}

fn login(slug: &str) -> String {
    format!("owner@{slug}.example.test")
}

fn bun_binary() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        let candidate = PathBuf::from(home).join(".bun/bin/bun");
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from("bun")
}

#[tokio::test]
async fn react_package_works_end_to_end_against_live_auth_server() {
    let site = Site::new().await;
    let open_tenant = site.bootstrap("open", false);
    let strict_tenant = site.bootstrap("strict", true);

    let store = site.database.connect(1, 1).await;
    assert!(store.organization_exists(open_tenant).await.unwrap());
    assert!(store.organization_exists(strict_tenant).await.unwrap());
    store.close().await;

    let (_server, base_url, port) = site.serve().await;

    let config_path = site.dir.join("live-react-config.json");
    let config = json!({
        "baseUrl": base_url,
        "origin": format!("http://127.0.0.1:{port}"),
        "host": format!("127.0.0.1:{port}"),
        "mailCaptureUrl": format!("{}/_test/emails", site.mail_url),
        "openTenantId": open_tenant.to_string(),
        "openEmail": login("open"),
        "strictTenantId": strict_tenant.to_string(),
        "strictEmail": login("strict"),
        "password": PASSWORD,
    });
    std::fs::write(&config_path, config.to_string()).unwrap();

    let react_dir = Path::new(REPOSITORY).join("packages/oxi-auth-react");
    let config_arg = config_path.clone();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(bun_binary())
            .current_dir(&react_dir)
            .args(["run", "tests/live_server.ts"])
            .arg(&config_arg)
            .output()
            .unwrap()
    })
    .await
    .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        let server_log = std::fs::read_to_string(site.dir.join("server.log")).unwrap_or_default();
        panic!(
            "live_server.ts failed ({})\n--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n--- server.log ---\n{server_log}",
            output.status
        );
    }
    assert!(
        stdout.contains("LIVE_REACT_E2E_OK"),
        "unexpected live_server.ts output:\n{stdout}\n{stderr}"
    );
}
