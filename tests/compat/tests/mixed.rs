//! Two releases of the real server take turns on one database.
//!
//! `run.sh` builds them and passes a directory with `old/` and `new/`, each holding the server,
//! its breached-password list, and its migrations. The test knows a release only by its commands,
//! its environment variables, and its HTTP answers.

use std::collections::{BTreeSet, VecDeque};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, SubsecRound, Utc};
use oxi_auth_compat::{Contract, breaking, marks, read};
use oxi_auth_core::code::Code;
use oxi_auth_core::contact::Email;
use oxi_auth_core::erasure::{
    Eraser, ErasureJournal, JournalEntry, JournalError, JournalLine, JournalPage, Receipt,
};
use oxi_auth_core::invitation::new_invitation_token;
use oxi_auth_core::older_session::EXCHANGED_METHOD;
use oxi_auth_core::password::{PasswordEnrollmentContext, PasswordGate, PasswordHasher};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson, PersonNow};
use oxi_auth_core::ports::{
    BreachChecker, BreachListKind, BreachLookup, DynBreachChecker, ErasureStore, PeopleStore,
};
use oxi_auth_core::refresh::RefreshRow;
use oxi_auth_core::rights::{
    ConfirmationRule, Performer, PermissionCatalog, PermissionSpec, Scope,
};
use oxi_auth_core::secret::{SealingKey, SealingKeyRing, SecretString};
use oxi_auth_core::totp::{TotpAlgorithm, TotpConfig, TotpEngine, TotpSecret};
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_core::{AuthResult, OsEntropy};
use oxi_auth_pg::store::{
    ErasureWorkerConfig, hold_person_here, module_erasure_steps, process_erasure_tick,
};
use oxi_auth_pg::{AuthDb, AuthPools, IsolationRule, PgAuthStore, SchemaName};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, PgPool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

#[path = "../../../crates/oxi-auth-axum/tests/support/containers.rs"]
mod containers;
#[path = "mixed/merges.rs"]
mod merges;
#[path = "mixed/rooms.rs"]
mod rooms;

use containers::{
    connect_when_ready, postgres_dsn, resolve_docker_port, run_container, spawn_watchdog,
    start_postgres,
};

const PASSWORD: &str = "copper lantern quiet river";
const RECOVERED_PASSWORD: &str = "silver cedar autumn bridge";
const OAUTH_REDIRECT_URI: &str = "http://localhost:8085/cb";
const ROLES: [&str; 2] = ["auth_tenant", "auth_identity"];
const MAIL_TEMPLATES_DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/oxi-auth-providers/tests/mail/templates"
);
/// Matches the explicitly configured issuer and single-site origin of `oxi-auth-server`.
const SITE_ORIGIN: &str = "https://auth.example.test";

struct NoBreaches;

impl BreachChecker for NoBreaches {
    async fn lookup(&self, _password: &SecretString) -> AuthResult<BreachLookup> {
        Ok(BreachLookup::NotListed)
    }

    fn list_kind(&self) -> BreachListKind {
        BreachListKind::Test
    }
}

/// Minimal loopback fake serving both Resend mail capture and a GitHub-style OAuth IdP so both
/// releases can run full mail, recovery, security-letter, and external-identity flows with zero
/// external egress.
#[derive(Clone)]
struct FakeEdge {
    base_url: String,
    mails: Arc<Mutex<Vec<Value>>>,
}

impl FakeEdge {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mails: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let store = Arc::clone(&mails);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let store = Arc::clone(&store);
                tokio::spawn(async move {
                    let _ = handle_fake_http(stream, store).await;
                });
            }
        });
        Self {
            base_url: format!("http://127.0.0.1:{port}"),
            mails,
        }
    }

    async fn wait_for_mail(&self, recipient: &str, text_snippet: &str, timeout: Duration) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(found) = {
                let guard = self.mails.lock().unwrap();
                guard
                    .iter()
                    .rev()
                    .find(|mail| {
                        mail["to"]
                            .as_array()
                            .is_some_and(|to| to.iter().any(|addr| addr == recipient))
                            && mail["text"]
                                .as_str()
                                .is_some_and(|text| text.contains(text_snippet))
                    })
                    .cloned()
            } {
                return found;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for email to {recipient:?} containing {text_snippet:?}; captured={:?}",
                *self.mails.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn wait_for_code(&self, recipient: &str, text_snippet: &str) -> String {
        let mail = self
            .wait_for_mail(recipient, text_snippet, Duration::from_secs(10))
            .await;
        let text = mail["text"].as_str().unwrap();
        text.lines()
            .map(str::trim)
            .find(|line| (6..=10).contains(&line.len()) && line.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or_else(|| panic!("no numeric code in email text: {text:?}"))
            .to_owned()
    }
}

async fn handle_fake_http(mut stream: TcpStream, mails: Arc<Mutex<Vec<Value>>>) -> Result<(), ()> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream.read(&mut chunk).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 1024 * 1024 {
            return Err(());
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next().ok_or(())?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().ok_or(())?;
    let path = parts.next().ok_or(())?;
    let path = path.split('?').next().unwrap_or(path);

    let mut content_length = 0usize;
    let mut auth_header = String::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            } else if name.eq_ignore_ascii_case("authorization") {
                auth_header = value.trim().to_owned();
            }
        }
    }

    while buf.len() < header_end + content_length {
        let n = stream.read(&mut chunk).await.map_err(|_| ())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = &buf[header_end..buf.len().min(header_end + content_length)];

    let (status, resp_body) = match (method, path) {
        ("POST", "/resend/emails") => {
            let parsed: Value = serde_json::from_slice(body).map_err(|_| ())?;
            mails.lock().unwrap().push(parsed);
            ("200 OK", json!({ "id": "mail-ok" }).to_string())
        }
        ("POST", "/oauth/token") => {
            let form = String::from_utf8_lossy(body);
            let code = form
                .split('&')
                .filter_map(|pair| pair.split_once('='))
                .find(|(k, _)| *k == "code")
                .map_or("gh-1", |(_, v)| v);
            (
                "200 OK",
                json!({
                    "access_token": code,
                    "token_type": "bearer",
                    "scope": "read:user"
                })
                .to_string(),
            )
        }
        ("GET", "/oauth/user") => {
            let token = auth_header
                .strip_prefix("Bearer ")
                .or_else(|| auth_header.strip_prefix("bearer "))
                .unwrap_or("gh-1");
            let numeric_id: u64 = token
                .strip_prefix("gh-")
                .and_then(|s| s.parse().ok())
                .unwrap_or(1);
            (
                "200 OK",
                json!({
                    "id": numeric_id,
                    "login": format!("gh-{numeric_id}"),
                    "email": Value::Null
                })
                .to_string(),
            )
        }
        ("GET", "/oauth/user/emails") => ("200 OK", "[]".to_owned()),
        _ => (
            "404 Not Found",
            json!({ "error": "not_found", "path": path }).to_string(),
        ),
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{resp_body}",
        resp_body.len()
    );
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(|_| ())?;
    let _ = stream.shutdown().await;
    Ok(())
}

/// One release: its files and the environment every command of it gets.
struct Release {
    name: &'static str,
    dir: PathBuf,
    environment: Vec<(&'static str, String)>,
}

impl Release {
    fn command(&self) -> Command {
        let mut command = Command::new(self.dir.join("oxi-auth-server"));
        // Settings only a newer release knows are ignored by the older one, unlike arguments.
        command
            .env_clear()
            .env("OXI_AUTH_BREACH_FILE", self.dir.join("breached.bin"))
            .envs(self.environment.iter().map(|(key, value)| (key, value)));
        command
    }

    fn run(&self, arguments: &[&str]) -> Value {
        let output = self.command().args(arguments).output().unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success(),
            "{} {arguments:?}: {}",
            self.name,
            String::from_utf8_lossy(&output.stderr)
        );
        // The answer is the last line; warnings may come before it.
        serde_json::from_str(stdout.lines().last().unwrap()).unwrap()
    }

    fn run_with_stdin(&self, arguments: &[&str], input: &str) -> Value {
        let mut child = self
            .command()
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(input.as_bytes()).unwrap();
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(
            output.status.success(),
            "{} {arguments:?}: {}",
            self.name,
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_str(stdout.lines().last().unwrap()).unwrap()
    }

    fn migrations(&self) -> BTreeSet<String> {
        std::fs::read_dir(self.dir.join("migrations"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// Start a server and wait until it can sign tokens.
    async fn serve(&self) -> Server {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|socket| socket.local_addr())
            .unwrap()
            .port();
        let log = self.dir.join(format!("{port}.log"));
        let process = self
            .command()
            .env("OXI_AUTH_BIND", format!("127.0.0.1:{port}"))
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let mut server = Server {
            name: self.name,
            process,
            url: format!("http://127.0.0.1:{port}"),
            log,
            http: reqwest::Client::new(),
        };
        let started = Instant::now();
        loop {
            let ready = server.http.get(format!("{}/readyz", server.url)).send();
            if ready.await.is_ok_and(|answer| answer.status().is_success()) {
                return server;
            }
            assert!(
                server.process.try_wait().unwrap().is_none()
                    && started.elapsed() < Duration::from_secs(60),
                "the {} server is not ready: {}",
                self.name,
                server.journal()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

struct Server {
    name: &'static str,
    process: Child,
    url: String,
    log: PathBuf,
    http: reqwest::Client,
}

impl Server {
    fn journal(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .arg(format!("-{name}"))
            .arg(self.process.id().to_string())
            .status()
            .unwrap();
        assert!(
            status.success(),
            "failed sending SIG{name} to {}",
            self.name
        );
    }

    async fn reload_keys(&self) {
        let before = self.journal().matches("key_file_reloaded").count();
        self.signal("HUP");
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if self.journal().matches("key_file_reloaded").count() > before {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "{} did not reload key file after SIGHUP:\n{}",
            self.name,
            self.journal()
        );
    }

    /// Graceful SIGTERM shutdown so background writers (such as the refusal brake summary) flush.
    fn stop(mut self) {
        if self.process.try_wait().unwrap().is_none() {
            self.signal("TERM");
            let deadline = Instant::now() + Duration::from_secs(15);
            while Instant::now() < deadline {
                if self.process.try_wait().unwrap().is_some() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if self.process.try_wait().ok().flatten().is_none() {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }
}

/// A caller with a live session.
struct Session {
    access: String,
    /// `name=value` of the refresh cookie. A service has none.
    cookie: String,
}

/// Email of the owner of this tenant. An address belongs to one person of the whole installation.
fn owner_of(tenant: &str) -> String {
    format!("owner-{tenant}@example.org")
}

/// Email of the non-owner member used to exercise erasure across neighbouring releases.
fn member_of(tenant: &str) -> String {
    format!("member-{tenant}@example.org")
}

/// Minimal in-process journal used by the compat suite to drive erasure steps to `Stage::Erased`
/// after a neighbouring release seals a request.
#[derive(Clone, Default)]
struct CompatJournal {
    entries: Arc<Mutex<VecDeque<JournalEntry>>>,
}

impl ErasureJournal for CompatJournal {
    async fn append(&self, line: &JournalLine) -> Result<Receipt, JournalError> {
        let mut guard = self.entries.lock().unwrap();
        guard.push_back(JournalEntry::Line(line.clone()));
        Ok(Receipt {
            erasure: line.erasure(),
            line: line.digest().unwrap(),
            stored_at: Utc::now().trunc_subsecs(6),
        })
    }

    async fn read(&self, cursor: Option<&str>) -> Result<JournalPage, JournalError> {
        let guard = self.entries.lock().unwrap();
        let from: usize = cursor.map_or(0, |s| s.parse().unwrap());
        let entries = guard.iter().skip(from).take(16).cloned().collect();
        let next = (from + 16 < guard.len()).then(|| (from + 16).to_string());
        Ok(JournalPage {
            entries,
            next,
            complete_since: None,
        })
    }
}

impl Server {
    async fn send_raw(
        &self,
        method: Method,
        path: &str,
        headers: &[(&'static str, &str)],
        body: Option<String>,
    ) -> (StatusCode, Option<String>, String, Vec<u8>) {
        let mut request = self.http.request(method, format!("{}{path}", self.url));
        if let Some(body) = body {
            request = request.header(CONTENT_TYPE, "application/json").body(body);
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let answer = request.send().await.unwrap();
        let status = answer.status();
        let content_type = answer
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let cookie = answer.headers().get(SET_COOKIE).map(|cookie| {
            let cookie = cookie.to_str().unwrap();
            cookie.split(';').next().unwrap().to_owned()
        });
        let bytes = answer.bytes().await.unwrap().to_vec();
        (status, cookie, content_type, bytes)
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&'static str, &str)],
        body: Value,
    ) -> (StatusCode, Value, Option<String>) {
        let payload = if body.is_null() {
            None
        } else {
            Some(body.to_string())
        };
        let (status, cookie, _, bytes) = self.send_raw(method, path, headers, payload).await;
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            cookie,
        )
    }

    async fn sign_in_with(&self, tenant: &str, identifier: &str, password: &str) -> Session {
        let body = json!({ "tenant_id": tenant, "identifier": identifier, "password": password });
        let (status, body, cookie) = self.send(Method::POST, "/v1/auth/login", &[], body).await;
        assert_eq!(status, StatusCode::OK, "{} sign-in: {body}", self.name);
        Session {
            access: format!("Bearer {}", body["access_token"].as_str().unwrap()),
            cookie: cookie.unwrap(),
        }
    }

    async fn sign_in_as(&self, tenant: &str, identifier: &str) -> Session {
        self.sign_in_with(tenant, identifier, PASSWORD).await
    }

    async fn sign_in(&self, tenant: &str) -> Session {
        self.sign_in_with(tenant, &owner_of(tenant), PASSWORD).await
    }

    async fn refresh_app(&self, refresh_token: &str) -> (String, String) {
        let (status, body, _) = self
            .send(
                Method::POST,
                "/v1/auth/refresh",
                &[],
                json!({ "refresh_token": refresh_token }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{} app refresh: {body}", self.name);
        (
            format!("Bearer {}", body["access_token"].as_str().unwrap()),
            body["refresh_token"].as_str().unwrap().to_owned(),
        )
    }

    async fn me(&self, access: &str) -> Value {
        let headers = [(AUTHORIZATION.as_str(), access)];
        let (status, body, _) = self
            .send(Method::GET, "/v1/auth/me", &headers, Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK, "{} /me: {status} {body}", self.name);
        body
    }

    async fn try_refresh(&self, session: &Session) -> Result<Session, StatusCode> {
        let headers = [(COOKIE.as_str(), session.cookie.as_str())];
        let (status, body, cookie) = self
            .send(Method::POST, "/v1/auth/refresh", &headers, json!({}))
            .await;
        if status != StatusCode::OK {
            return Err(status);
        }
        Ok(Session {
            access: format!("Bearer {}", body["access_token"].as_str().unwrap()),
            cookie: cookie.unwrap(),
        })
    }

    async fn refresh(&self, session: &Session) -> Session {
        let refreshed = self.try_refresh(session).await;
        refreshed.unwrap_or_else(|status| panic!("{} refresh: {status}", self.name))
    }

    async fn accepts(&self, session: &Session) -> bool {
        let headers = [(AUTHORIZATION.as_str(), session.access.as_str())];
        let (status, body, _) = self
            .send(Method::GET, "/v1/auth/me", &headers, Value::Null)
            .await;
        assert!(
            status == StatusCode::OK || status == StatusCode::UNAUTHORIZED,
            "{} /me: {status} {body}",
            self.name
        );
        status == StatusCode::OK
    }

    /// Whoever comes with this key, without a cookie: a key is not refreshed.
    fn with_key(key: &str) -> Session {
        Session {
            access: format!("Bearer {key}"),
            cookie: String::new(),
        }
    }

    /// Access token of a service for its key.
    async fn service_token(&self, service: &Session) -> Result<Session, StatusCode> {
        let headers = [(AUTHORIZATION.as_str(), service.access.as_str())];
        let (status, body, _) = self
            .send(Method::POST, "/v1/auth/oauth/token", &headers, json!({}))
            .await;
        if status != StatusCode::OK {
            return Err(status);
        }
        Ok(Self::with_key(body["access_token"].as_str().unwrap()))
    }
}

/// Avoid confirming TOTP on the last second of a 30s window so `(now - 30s)` stays within `[-1, +1]`.
async fn safe_past_totp_moment() -> chrono::DateTime<Utc> {
    if Utc::now().timestamp().rem_euclid(30) >= 28 {
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    Utc::now() - chrono::Duration::seconds(30)
}

/// Everything both releases store together, begun by one and continued by the other.
/// Returns `(tenant_id, expected_brake_counted)` for graceful-shutdown refusal summary verification.
async fn exchange(
    site: &Site,
    first: &Release,
    second: &Release,
    a: &Server,
    b: &Server,
) -> (Uuid, i64) {
    let case = format!("{} then {}", a.name, b.name);
    let exchange_start = Utc::now() - chrono::Duration::seconds(2);
    let tenant = site.new_tenant(first);
    let tenant_id = Uuid::parse_str(&tenant).unwrap();
    let (owner_person_id, owner_membership_id): (Uuid, Uuid) =
        sqlx::query_as("SELECT person_id, id FROM auth.membership WHERE tenant_id = $1 LIMIT 1")
            .bind(tenant_id)
            .fetch_one(&site.superuser)
            .await
            .unwrap();

    // -------------------------------------------------------------------------
    // Core sessions, refresh rotation, theft detection, logout, service tokens.
    // -------------------------------------------------------------------------
    let on_a = a.sign_in(&tenant).await;
    assert!(b.accepts(&on_a).await, "{case}: foreign session");
    let on_b = b.refresh(&on_a).await;
    assert!(a.accepts(&on_b).await, "{case}: refreshed session");
    let again = a.refresh(&on_b).await;
    assert!(b.accepts(&again).await, "{case}: session refreshed twice");

    assert_eq!(
        b.try_refresh(&on_a).await.err(),
        Some(StatusCode::UNAUTHORIZED),
        "{case}: used token"
    );
    assert!(
        !a.accepts(&again).await && !b.accepts(&again).await,
        "{case}: theft"
    );

    let session = b.sign_in(&tenant).await;
    assert!(a.accepts(&session).await, "{case}: second session");
    let headers = [(AUTHORIZATION.as_str(), session.access.as_str())];
    let (status, body, _) = a
        .send(Method::POST, "/v1/auth/logout", &headers, json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: sign-out {body}");
    assert!(!b.accepts(&session).await, "{case}: signed out elsewhere");
    assert!(
        b.try_refresh(&session).await.is_err(),
        "{case}: signed out elsewhere"
    );

    // A service added on one gets its key on the other. Both know the key and each other's token,
    // and refuse both once one of them has revoked the key.
    let owner = a.sign_in(&tenant).await;
    let by_owner = async |server: &Server, method: Method, path: &str, body: Value| {
        let headers = [(AUTHORIZATION.as_str(), owner.access.as_str())];
        let (status, answer, _) = server.send(method, path, &headers, body).await;
        assert!(status.is_success(), "{case}: {path} {status} {answer}");
        answer
    };
    let path = format!("/v1/auth/services/{}", Uuid::now_v7());
    let service = json!({ "client_id": "billing", "name": "Billing" });
    by_owner(a, Method::PUT, &path, service).await;
    let issued = by_owner(b, Method::POST, &format!("{path}/keys"), json!({})).await;
    let service = Server::with_key(issued["key"].as_str().unwrap());
    let token = a.service_token(&service).await.unwrap();
    for caller in [&service, &token] {
        assert!(
            a.accepts(caller).await && b.accepts(caller).await,
            "{case}: key or token of a service"
        );
    }
    let key = format!("{path}/keys/{}", issued["id"].as_str().unwrap());
    by_owner(a, Method::DELETE, &key, json!({})).await;
    for caller in [&service, &token] {
        assert!(
            !a.accepts(caller).await && !b.accepts(caller).await,
            "{case}: revoked key of a service"
        );
    }
    assert_eq!(
        b.service_token(&service).await.err(),
        Some(StatusCode::UNAUTHORIZED),
        "{case}: revoked key of a service"
    );

    // -------------------------------------------------------------------------
    // 1) contacts (add / confirm / primary), recovery, security letters.
    // -------------------------------------------------------------------------
    let session = a.sign_in(&tenant).await;
    let auth_header = [(AUTHORIZATION.as_str(), session.access.as_str())];
    let second_email = format!("second-{}", owner_of(&tenant));

    // Add unproved email on `a`, list on `b`.
    let (status, added, _) = a
        .send(
            Method::POST,
            "/v1/auth/contacts/email",
            &auth_header,
            json!({ "email": second_email }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: add contact {added}");
    let contact_id = added["id"].as_str().unwrap().to_owned();
    let (status, known, _) = b
        .send(Method::GET, "/v1/auth/contacts", &auth_header, Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: list contacts {known}");
    assert!(
        known.as_array().unwrap().contains(&added),
        "{case}: {known}"
    );

    // Roles created on one release, listed and assigned on the other, checked via `/v1/auth/can`
    // and `/v1/auth/rights`, edited by the older release without dropping newer permissions, and
    // revoked across releases.
    let (worker_membership, worker_email) = site.new_worker_member(&tenant).await;
    let checker_id = Uuid::now_v7();
    let checker_client = format!("checker-{}", checker_id.simple());
    let checker_path = format!("/v1/auth/services/{checker_id}");
    by_owner(
        a,
        Method::PUT,
        &checker_path,
        json!({ "client_id": checker_client, "name": "Checker" }),
    )
    .await;
    let checker_key = by_owner(b, Method::POST, &format!("{checker_path}/keys"), json!({})).await;
    let checker_service = Server::with_key(checker_key["key"].as_str().unwrap());
    let owner_headers = [(AUTHORIZATION.as_str(), session.access.as_str())];
    let (status, reader_role, _) = a
        .send(
            Method::POST,
            "/v1/auth/roles/create",
            &owner_headers,
            json!({ "name": "Reader", "permissions": ["resources:read"] }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{case}: create reader role {reader_role}"
    );
    let reader_role_id = reader_role["id"].as_str().unwrap().to_owned();
    let (status, asker_role, _) = a
        .send(
            Method::POST,
            "/v1/auth/roles/create",
            &owner_headers,
            json!({ "name": "Rights Asker", "permissions": ["auth.rights.ask"] }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{case}: create asker role {asker_role}"
    );
    let asker_role_id = asker_role["id"].as_str().unwrap().to_owned();

    let (status, listed_on_b, _) = b
        .send(Method::GET, "/v1/auth/roles", &owner_headers, Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: list roles {listed_on_b}");
    let listed_ids: BTreeSet<&str> = listed_on_b["roles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|role| role["id"].as_str().unwrap())
        .collect();
    assert!(
        listed_ids.contains(reader_role_id.as_str()) && listed_ids.contains(asker_role_id.as_str()),
        "{case}: roles created on {} missing on {}: {listed_on_b}",
        a.name,
        b.name
    );

    let (status, worker_assignment, _) = a
        .send(
            Method::POST,
            "/v1/auth/roles/assignments",
            &owner_headers,
            json!({
                "membership_id": worker_membership,
                "role_id": reader_role_id,
                "place_id": tenant
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{case}: assign reader role {worker_assignment}"
    );
    let worker_assignment_id = worker_assignment["id"].as_str().unwrap().to_owned();
    let (status, asker_assignment, _) = b
        .send(
            Method::POST,
            "/v1/auth/roles/assignments",
            &owner_headers,
            json!({
                "service_client_id": checker_client,
                "role_id": asker_role_id,
                "place_id": tenant
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{case}: assign asker role {asker_assignment}"
    );

    let worker_session = b.sign_in_as(&tenant, &worker_email).await;
    let worker_raw = worker_session.access.strip_prefix("Bearer ").unwrap();
    let checker_token = b.service_token(&checker_service).await.unwrap();
    let checker_headers = [(AUTHORIZATION.as_str(), checker_token.access.as_str())];
    let (status, can_before, _) = a
        .send(
            Method::POST,
            "/v1/auth/can",
            &checker_headers,
            json!({
                "subject_token": worker_raw,
                "questions": [{ "permission": "resources:read", "place_id": tenant }]
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: /can {can_before}");
    assert_eq!(can_before["active"], true, "{case}: {can_before}");
    assert_eq!(
        can_before["answers"],
        json!([{ "allowed": true }]),
        "{case}: {can_before}"
    );

    let worker_headers = [(AUTHORIZATION.as_str(), worker_session.access.as_str())];
    let (status, worker_rights, _) = b
        .send(Method::GET, "/v1/auth/rights", &worker_headers, Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: /rights {worker_rights}");
    assert!(
        worker_rights["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|perm| perm == "resources:read"),
        "{case}: worker rights missing resources:read: {worker_rights}"
    );

    // A role carrying a newer permission (`resources:export`) edited by the older release keeps
    // that unknown permission intact.
    if a.name == "new" && b.name == "old" {
        let (status, export_role, _) = a
            .send(
                Method::POST,
                "/v1/auth/roles/create",
                &owner_headers,
                json!({
                    "name": "Exporter",
                    "permissions": ["resources:read", "resources:export"]
                }),
            )
            .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{case}: create exporter role {export_role}"
        );
        let export_role_id = export_role["id"].as_str().unwrap();
        let (status, body, _) = b
            .send(
                Method::PATCH,
                &format!("/v1/auth/roles/{export_role_id}"),
                &owner_headers,
                json!({ "name": "Exporter Renamed" }),
            )
            .await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "{case}: old release edit preserving unknown perm: {body}"
        );
        let (status, listed_on_a, _) = a
            .send(Method::GET, "/v1/auth/roles", &owner_headers, Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK);
        let kept = listed_on_a["roles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|role| role["id"] == export_role_id)
            .expect("exporter role still listed");
        assert_eq!(kept["name"], "Exporter Renamed");
        assert!(
            kept["permissions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|perm| perm == "resources:export"),
            "{case}: old release erased unknown permission: {kept}"
        );
    }

    // Revoke the assignment on `b`, and `a` refuses on the very next `/v1/auth/can` call.
    let (status, body, _) = b
        .send(
            Method::DELETE,
            &format!("/v1/auth/roles/assignments/{worker_assignment_id}"),
            &owner_headers,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{case}: revoke {body}");
    let (status, can_after, _) = a
        .send(
            Method::POST,
            "/v1/auth/can",
            &checker_headers,
            json!({
                "subject_token": worker_raw,
                "questions": [{ "permission": "resources:read", "place_id": tenant }]
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: /can after revoke {can_after}"
    );
    assert_eq!(
        can_after["answers"],
        json!([{ "allowed": false, "reason": "permission_missing" }]),
        "{case}: {can_after}"
    );

    // Start email verification on `a`, verify the OTP code on `b`.
    let (status, otp_started, _) = a
        .send(
            Method::POST,
            "/v1/auth/email-otp/start",
            &auth_header,
            json!({
                "tenant_id": tenant,
                "contact_id": contact_id,
                "purpose": "address_validation",
                "language": "en"
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: contact otp start {otp_started}"
    );
    let verify_code = site
        .edge
        .wait_for_code(&second_email, "confirm your address")
        .await;
    let (status, otp_verified, _) = b
        .send(
            Method::POST,
            "/v1/auth/email-otp/verify",
            &[],
            json!({
                "challenge_id": otp_started["challenge_id"],
                "purpose": "address_validation",
                "code": verify_code
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: contact otp verify {otp_verified}"
    );
    assert_eq!(otp_verified["verified"], true, "{case}: {otp_verified}");
    assert_eq!(
        otp_verified["contact_id"], contact_id,
        "{case}: {otp_verified}"
    );

    // Promote the newly verified contact to primary on `a`, read back on `b`.
    let (status, body, _) = a
        .send(
            Method::POST,
            &format!("/v1/auth/contacts/{contact_id}/primary"),
            &auth_header,
            json!({}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{case}: primary {body}");
    let (status, contacts_after, _) = b
        .send(Method::GET, "/v1/auth/contacts", &auth_header, Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: {contacts_after}");
    let primary_row = contacts_after
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == contact_id)
        .expect("verified contact listed");
    assert_eq!(primary_row["proved"], true, "{case}: {primary_row}");
    assert_eq!(primary_row["primary"], true, "{case}: {primary_row}");

    // Account recovery: start code on `a`, verify on `b`, set new password on `a`.
    let (status, rec_started, _) = a
        .send(
            Method::POST,
            "/v1/auth/email-otp/start",
            &[],
            json!({
                "tenant_id": tenant,
                "email": second_email,
                "purpose": "account_recovery",
                "language": "en"
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: recovery otp start {rec_started}"
    );
    let rec_code = site
        .edge
        .wait_for_code(&second_email, "password reset code")
        .await;
    let (status, rec_verified, _) = b
        .send(
            Method::POST,
            "/v1/auth/email-otp/verify",
            &[],
            json!({
                "challenge_id": rec_started["challenge_id"],
                "purpose": "account_recovery",
                "code": rec_code
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: recovery otp verify {rec_verified}"
    );
    let recovery_token = rec_verified["recovery_token"].as_str().unwrap();
    let (status, body, _) = a
        .send(
            Method::POST,
            "/v1/auth/recovery/password",
            &[],
            json!({
                "recovery_token": recovery_token,
                "new_password": RECOVERED_PASSWORD
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NO_CONTENT,
        "{case}: recovery password {body}"
    );
    // Recovery revokes all active sessions across both releases and invalidates the old password.
    assert!(
        !a.accepts(&session).await && !b.accepts(&session).await,
        "{case}: old session must end after password recovery"
    );
    let (status, _, _) = b
        .send(
            Method::POST,
            "/v1/auth/login",
            &[],
            json!({ "tenant_id": tenant, "identifier": owner_of(&tenant), "password": PASSWORD }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "{case}: old password rejected"
    );
    let owner_session = b
        .sign_in_with(&tenant, &second_email, RECOVERED_PASSWORD)
        .await;
    assert!(
        a.accepts(&owner_session).await,
        "{case}: recovered session on neighbour"
    );

    // -------------------------------------------------------------------------
    // 4) invitation with requires_second_factor = true across releases.
    // -------------------------------------------------------------------------
    let invitee_email = format!("invited-{tenant}@example.org");
    let raw_invite_token = site
        .new_mfa_invitation(tenant_id, owner_membership_id, &invitee_email)
        .await;
    let invitee_gh_id = site.next_external_id();
    let (status, inv_start, inv_bind_cookie) = a
        .send(
            Method::POST,
            "/v1/auth/oauth/start",
            &[],
            json!({
                "tenant_id": tenant,
                "provider_id": "github",
                "redirect_uri": OAUTH_REDIRECT_URI,
                "scopes": ["read:user"],
                "link_current_user": false
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: invite oauth start {inv_start}"
    );
    let inv_bind_cookie = inv_bind_cookie.expect("oauth browser binding cookie");
    let (status, inv_cb, _) = b
        .send(
            Method::POST,
            "/v1/auth/oauth/callback",
            &[(COOKIE.as_str(), inv_bind_cookie.as_str())],
            json!({
                "state": inv_start["state"],
                "code": format!("gh-{invitee_gh_id}"),
                "redirect_uri": OAUTH_REDIRECT_URI,
                "invite_token": raw_invite_token
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::ACCEPTED,
        "{case}: requires_second_factor invitation must demand MFA enrollment: {inv_cb}"
    );
    assert_eq!(inv_cb["mfa_enrollment_required"], true, "{case}: {inv_cb}");
    let enroll_bearer = format!("Bearer {}", inv_cb["enrollment_token"].as_str().unwrap());

    // Confirm the DB invitation was consumed and the invitee's membership requires a second factor.
    let (invitee_person_id, inv_requires_mfa): (Uuid, bool) = sqlx::query_as(
        r#"
        SELECT i.accepted_by, m.requires_second_factor
        FROM auth.invitation i
        JOIN auth.membership m ON m.tenant_id = i.tenant_id AND m.person_id = i.accepted_by
        WHERE i.tenant_id = $1 AND i.accepted_at IS NOT NULL AND i.email IS NULL
        ORDER BY i.created_at DESC
        LIMIT 1
        "#,
    )
    .bind(tenant_id)
    .fetch_one(&site.superuser)
    .await
    .unwrap();
    assert!(
        inv_requires_mfa,
        "{case}: accepted invitation must set membership.requires_second_factor"
    );

    // Invitee enrolls TOTP on `a` using the enrollment token, confirms on `b`, and upgrades to a
    // full interactive session accepted by both releases.
    let engine = TotpEngine::new(TotpConfig::new("compat", TotpAlgorithm::Sha1).unwrap());
    let enroll_headers = [(AUTHORIZATION.as_str(), enroll_bearer.as_str())];
    let (status, inv_totp, _) = a
        .send(
            Method::POST,
            "/v1/auth/totp/enroll",
            &enroll_headers,
            json!({}),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: invitee totp enroll {inv_totp}"
    );
    let inv_secret = TotpSecret::from_base32(inv_totp["secret_base32"].as_str().unwrap()).unwrap();
    let inv_confirm_at = safe_past_totp_moment().await;
    let (status, inv_confirmed, inv_cookie) = b
        .send(
            Method::POST,
            "/v1/auth/totp/confirm",
            &enroll_headers,
            json!({
                "enrollment_id": inv_totp["enrollment_id"],
                "code": engine.generate_code(&inv_secret, inv_confirm_at).unwrap()
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: invitee totp confirm {inv_confirmed}"
    );
    let invitee_session = Session {
        access: format!(
            "Bearer {}",
            inv_confirmed["session"]["access_token"].as_str().unwrap()
        ),
        cookie: inv_cookie.expect("invitee refresh cookie"),
    };
    assert!(
        a.accepts(&invitee_session).await && b.accepts(&invitee_session).await,
        "{case}: upgraded invitee session accepted by both releases"
    );

    // -------------------------------------------------------------------------
    // 5) linked external accounts and refusal limiting (Brake).
    // -------------------------------------------------------------------------
    let owner_gh_id = site.next_external_id();
    let owner_auth = [(AUTHORIZATION.as_str(), owner_session.access.as_str())];

    // Owner starts OAuth link on `a` and finishes on `b`.
    let (status, link_start, link_cookie) = a
        .send(
            Method::POST,
            "/v1/auth/oauth/start",
            &owner_auth,
            json!({
                "tenant_id": tenant,
                "provider_id": "github",
                "redirect_uri": OAUTH_REDIRECT_URI,
                "scopes": ["read:user"],
                "link_current_user": true
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: link start {link_start}");
    let link_cookie = link_cookie.expect("link binding cookie");
    let (status, linked, _) = b
        .send(
            Method::POST,
            "/v1/auth/oauth/callback",
            &[
                (AUTHORIZATION.as_str(), owner_session.access.as_str()),
                (COOKIE.as_str(), link_cookie.as_str()),
            ],
            json!({
                "state": link_start["state"],
                "code": format!("gh-{owner_gh_id}"),
                "redirect_uri": OAUTH_REDIRECT_URI
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: link callback {linked}");
    assert_eq!(linked["linked"], true, "{case}: {linked}");
    assert_eq!(
        linked["subject"],
        owner_gh_id.to_string(),
        "{case}: {linked}"
    );

    // Invitee tries to steal the already-linked GitHub account (`b` -> `a`) -> 409 + refusal row.
    let invitee_auth = [(AUTHORIZATION.as_str(), invitee_session.access.as_str())];
    let (status, steal_start, steal_cookie) = b
        .send(
            Method::POST,
            "/v1/auth/oauth/start",
            &invitee_auth,
            json!({
                "tenant_id": tenant,
                "provider_id": "github",
                "redirect_uri": OAUTH_REDIRECT_URI,
                "scopes": ["read:user"],
                "link_current_user": true
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: steal start {steal_start}");
    let steal_cookie = steal_cookie.expect("steal binding cookie");
    let (status, stolen, _) = a
        .send(
            Method::POST,
            "/v1/auth/oauth/callback",
            &[
                (AUTHORIZATION.as_str(), invitee_session.access.as_str()),
                (COOKIE.as_str(), steal_cookie.as_str()),
            ],
            json!({
                "state": steal_start["state"],
                "code": format!("gh-{owner_gh_id}"),
                "redirect_uri": OAUTH_REDIRECT_URI
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "{case}: duplicate link {stolen}"
    );
    assert_eq!(
        stolen["error"], "identity_already_linked",
        "{case}: {stolen}"
    );

    // Wait for `Refusals` background writer to persist the failed link refusal in `audit_log`.
    let refusal_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let count: i64 = sqlx::query_scalar(
            r#"
            SELECT count(*) FROM auth.audit_log
            WHERE tenant_id = $1 AND actor_id = $2
              AND action = 'auth.external_identity_linked'
              AND result = 'failed'
              AND reason = 'identity_already_linked'
              AND details = '{"provider":"github"}'::jsonb
              AND session_id IS NOT NULL
            "#,
        )
        .bind(tenant_id)
        .bind(invitee_person_id)
        .fetch_one(&site.superuser)
        .await
        .unwrap();
        if count == 1 {
            break;
        }
        assert!(
            Instant::now() < refusal_deadline,
            "{case}: missing external_identity_linked refusal in audit_log"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Owner signs in through the linked GitHub account across `b` -> `a`.
    let (status, ext_start, ext_cookie) = b
        .send(
            Method::POST,
            "/v1/auth/oauth/start",
            &[],
            json!({
                "tenant_id": tenant,
                "provider_id": "github",
                "redirect_uri": OAUTH_REDIRECT_URI,
                "scopes": ["read:user"],
                "link_current_user": false
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: ext login start {ext_start}"
    );
    let ext_cookie = ext_cookie.expect("ext login binding cookie");
    let (status, ext_cb, ext_refresh_cookie) = a
        .send(
            Method::POST,
            "/v1/auth/oauth/callback",
            &[(COOKIE.as_str(), ext_cookie.as_str())],
            json!({
                "state": ext_start["state"],
                "code": format!("gh-{owner_gh_id}"),
                "redirect_uri": OAUTH_REDIRECT_URI
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: ext login cb {ext_cb}");
    assert_eq!(
        ext_cb["person_id"],
        owner_person_id.to_string(),
        "{case}: {ext_cb}"
    );
    let ext_session = Session {
        access: format!("Bearer {}", ext_cb["access_token"].as_str().unwrap()),
        cookie: ext_refresh_cookie.expect("ext session refresh cookie"),
    };
    assert!(b.accepts(&ext_session).await, "{case}: ext session on b");

    // Refusal limiting: invitee lacks `auth.journal.view`, triggers 25 denied
    // `GET /v1/auth/audit` calls on `b` (under the 60/min HTTP rate limit). When `a` and `b` are
    // the same process (`old then old`), the earlier failed external-link refusal already used 1
    // of the 20 per-minute slots for this actor, so Brake admits 19 more and counts 6; across two
    // distinct server processes, `b` admits 20 and counts 5.
    let expected_denied = if std::ptr::eq(a, b) { 19 } else { 20 };
    let expected_counted = 25 - expected_denied;
    for _ in 0..25 {
        let (status, body, _) = b
            .send(Method::GET, "/v1/auth/audit", &invitee_auth, Value::Null)
            .await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{case}: invitee audit must be denied: {body}"
        );
    }
    let brake_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let denied: i64 = sqlx::query_scalar(
            r#"
            SELECT count(*) FROM auth.audit_log
            WHERE tenant_id = $1 AND actor_id = $2 AND action = 'auth.access_denied'
            "#,
        )
        .bind(tenant_id)
        .bind(invitee_person_id)
        .fetch_one(&site.superuser)
        .await
        .unwrap();
        if denied == expected_denied {
            break;
        }
        assert!(
            denied <= expected_denied && Instant::now() < brake_deadline,
            "{case}: expected Brake to cap access_denied at {expected_denied}, got {denied}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Give the background writer a moment and confirm no extra row slipped past the brake.
    tokio::time::sleep(Duration::from_millis(250)).await;
    let denied_final: i64 = sqlx::query_scalar(
        r#"
        SELECT count(*) FROM auth.audit_log
        WHERE tenant_id = $1 AND actor_id = $2 AND action = 'auth.access_denied'
        "#,
    )
    .bind(tenant_id)
    .bind(invitee_person_id)
    .fetch_one(&site.superuser)
    .await
    .unwrap();
    assert_eq!(
        denied_final, expected_denied,
        "{case}: Brake must cap per-actor refusals at 20/min"
    );

    // -------------------------------------------------------------------------
    // 3) rewrap sealing keys: TOTP enrolled on old key in `a`, rewrapped
    //    onto new key, and verified during sign-in on `b`.
    // -------------------------------------------------------------------------
    let old_seal_kid = site.current_sealing_key_id();
    let (status, started, _) = a
        .send(Method::POST, "/v1/auth/totp/enroll", &owner_auth, json!({}))
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: owner totp enroll {started}"
    );
    let secret = TotpSecret::from_base32(started["secret_base32"].as_str().unwrap()).unwrap();
    let owner_confirm_at = safe_past_totp_moment().await;
    let (status, confirmed, _) = b
        .send(
            Method::POST,
            "/v1/auth/totp/confirm",
            &owner_auth,
            json!({
                "enrollment_id": started["enrollment_id"],
                "code": engine.generate_code(&secret, owner_confirm_at).unwrap()
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: owner totp confirm {confirmed}"
    );

    let owner_key_before: String = sqlx::query_scalar(
        "SELECT encrypted_seed->>'key_id' FROM auth.totp_active WHERE person_id = $1",
    )
    .bind(owner_person_id)
    .fetch_one(&site.superuser)
    .await
    .unwrap();
    assert_eq!(
        owner_key_before, old_seal_kid,
        "{case}: TOTP must start sealed on {old_seal_kid}"
    );

    // Roll out next sealing key with overlap, reload running server(s), and rewrap in batches.
    let (new_seal_kid, new_only_keys_path) = site.rotate_sealing_key();
    a.reload_keys().await;
    if !std::ptr::eq(a, b) {
        b.reload_keys().await;
    }
    let rewrap_report = second.run(&["rewrap-secrets", "--batch-size", "100"]);
    assert_eq!(
        rewrap_report["completed"], true,
        "{case}: rewrap {rewrap_report}"
    );
    assert_eq!(
        rewrap_report["other_keys_remaining"], 0,
        "{case}: rewrap {rewrap_report}"
    );
    assert!(
        rewrap_report["rewrapped_active"].as_u64().unwrap() >= 2,
        "{case}: expected owner + invitee TOTP secrets rewrapped: {rewrap_report}"
    );

    for (label, pid) in [("owner", owner_person_id), ("invitee", invitee_person_id)] {
        let key_after: String = sqlx::query_scalar(
            "SELECT encrypted_seed->>'key_id' FROM auth.totp_active WHERE person_id = $1",
        )
        .bind(pid)
        .fetch_one(&site.superuser)
        .await
        .unwrap();
        assert_eq!(
            key_after, new_seal_kid,
            "{case}: {label} TOTP must be rewrapped onto {new_seal_kid}"
        );
    }

    // Confirm `--check` with a keyfile containing only the new key passes cleanly.
    let check_report = first.run(&[
        "rewrap-secrets",
        "--keyring-file",
        new_only_keys_path.to_str().unwrap(),
        "--check",
    ]);
    assert_eq!(
        check_report["other_keys_remaining"], 0,
        "{case}: check {check_report}"
    );

    // Owner signs in on `a` (password -> MFA challenge) and completes TOTP on `b` using the
    // rewrapped secret.
    let (status, step, _) = a
        .send(
            Method::POST,
            "/v1/auth/login",
            &[],
            json!({
                "tenant_id": tenant,
                "identifier": second_email,
                "password": RECOVERED_PASSWORD
            }),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{case}: mfa login {step}");
    assert_eq!(step["mfa_required"], true, "{case}: {step}");
    let (status, mfa_done, mfa_cookie) = b
        .send(
            Method::POST,
            "/v1/auth/mfa/complete",
            &[],
            json!({
                "mfa_challenge_id": step["mfa_challenge_id"],
                "code": engine.generate_code(&secret, Utc::now()).unwrap()
            }),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: mfa complete after rewrap {mfa_done}"
    );
    let post_mfa_session = Session {
        access: format!("Bearer {}", mfa_done["access_token"].as_str().unwrap()),
        cookie: mfa_cookie.expect("post-mfa refresh cookie"),
    };
    assert!(
        a.accepts(&post_mfa_session).await,
        "{case}: post-mfa session accepted on a"
    );

    // Trusted networks and computers added on one release are visible and revocable on the other.
    let mfa_headers = [(AUTHORIZATION.as_str(), post_mfa_session.access.as_str())];
    let (status, net, _) = a
        .send(
            Method::POST,
            "/v1/auth/trusted-places/networks",
            &mfa_headers,
            json!({ "cidr": "203.0.113.0/24", "label": "Office" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: add network {net}");
    let (status, comp, _) = a
        .send(
            Method::POST,
            "/v1/auth/trusted-places/computers",
            &mfa_headers,
            json!({ "label": "Workstation" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: add computer {comp}");
    let (status, places, _) = b
        .send(
            Method::GET,
            "/v1/auth/trusted-places",
            &mfa_headers,
            Value::Null,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: list trusted places {places}"
    );
    assert!(
        places["networks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == net["id"]),
        "{case}: network missing on peer: {places}"
    );
    assert!(
        places["computers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == comp["id"]),
        "{case}: computer missing on peer: {places}"
    );
    let net_path = format!(
        "/v1/auth/trusted-places/networks/{}",
        net["id"].as_str().unwrap()
    );
    let comp_path = format!(
        "/v1/auth/trusted-places/computers/{}",
        comp["id"].as_str().unwrap()
    );
    for path in [&net_path, &comp_path] {
        let (status, body, _) = b
            .send(Method::DELETE, path, &mfa_headers, Value::Null)
            .await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "{case}: DELETE {path} {body}"
        );
    }

    // -------------------------------------------------------------------------
    // 2) audit room: action/since/until filters, cross-release cursor
    //    pagination (`a` <-> `b`), and streaming NDJSON export.
    // -------------------------------------------------------------------------
    let audit_auth = [(AUTHORIZATION.as_str(), post_mfa_session.access.as_str())];
    let since = exchange_start.to_rfc3339_opts(SecondsFormat::Secs, true);
    let until =
        (Utc::now() + chrono::Duration::seconds(60)).to_rfc3339_opts(SecondsFormat::Secs, true);

    // Paginate `limit=5` alternating `a` and `b`, passing `next_cursor` across releases.
    let mut paged_ids = Vec::new();
    let mut seen_ids = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut pages = 0usize;
    loop {
        let server = if pages.is_multiple_of(2) { a } else { b };
        let path = match &cursor {
            Some(c) => format!("/v1/auth/audit?limit=5&since={since}&until={until}&cursor={c}"),
            None => format!("/v1/auth/audit?limit=5&since={since}&until={until}"),
        };
        let (status, page, _) = server
            .send(Method::GET, &path, &audit_auth, Value::Null)
            .await;
        assert_eq!(status, StatusCode::OK, "{case}: audit page {pages} {page}");
        let entries = page["entries"].as_array().unwrap();
        for entry in entries {
            let id = entry["id"].as_str().unwrap().to_owned();
            assert!(
                seen_ids.insert(id.clone()),
                "{case}: duplicate audit entry id {id} across paginated releases"
            );
            paged_ids.push(id);
        }
        pages += 1;
        cursor = page["next_cursor"].as_str().map(str::to_owned);
        if cursor.is_none() {
            break;
        }
        assert!(pages < 40, "{case}: audit pagination did not terminate");
    }
    assert!(
        pages >= 3 && paged_ids.len() >= 15,
        "{case}: expected multi-page audit log, got {pages} pages / {} entries",
        paged_ids.len()
    );

    // Action filter on `b`.
    let (status, filtered, _) = b
        .send(
            Method::GET,
            &format!("/v1/auth/audit?action=auth.login_succeeded&since={since}&until={until}"),
            &audit_auth,
            Value::Null,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{case}: audit action filter {filtered}"
    );
    let login_entries = filtered["entries"].as_array().unwrap();
    assert_eq!(login_entries.len(), 9, "{case}: {filtered}");
    assert!(
        login_entries
            .iter()
            .all(|entry| entry["action"] == "auth.login_succeeded"),
        "{case}: unexpected action in filtered audit: {filtered}"
    );

    // Time window before the exchange returns empty entries on `a`.
    let past_until =
        (exchange_start - chrono::Duration::hours(1)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let (status, empty_window, _) = a
        .send(
            Method::GET,
            &format!("/v1/auth/audit?until={past_until}"),
            &audit_auth,
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: past window {empty_window}");
    assert!(
        empty_window["entries"].as_array().unwrap().is_empty(),
        "{case}: expected empty audit window: {empty_window}"
    );

    // Streaming NDJSON export on `b` matches the exact paginated set/order.
    let (status, _, content_type, export_bytes) = b
        .send_raw(
            Method::GET,
            &format!("/v1/auth/audit/export?since={since}&until={until}"),
            &audit_auth,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{case}: audit export failed");
    assert!(
        content_type.starts_with("application/x-ndjson"),
        "{case}: unexpected export content-type {content_type:?}"
    );
    let export_text = String::from_utf8(export_bytes).unwrap();
    let exported_ids: Vec<String> = export_text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let row: Value = serde_json::from_str(line)
                .unwrap_or_else(|err| panic!("{case}: invalid NDJSON line {line:?}: {err}"));
            row["id"].as_str().unwrap().to_owned()
        })
        .collect();
    assert_eq!(
        exported_ids, paged_ids,
        "{case}: NDJSON export must match cross-release cursor pagination"
    );

    // -------------------------------------------------------------------------
    // Verify security letters delivered by LetterCourier to FakeEdge.
    // -------------------------------------------------------------------------
    let owner_addr = owner_of(&tenant);
    for snippet in [
        "was added to your account",
        "The password of your account was changed",
        "Sign-in with GitHub was linked to your account",
        "A second sign-in step was added",
    ] {
        site.edge
            .wait_for_mail(&owner_addr, snippet, Duration::from_secs(15))
            .await;
    }

    // -------------------------------------------------------------------------
    // 6) Step-by-step erasure across neighbouring releases: request on `a`, observe status
    //    and `hold_person_here` across releases, cancel (`give_back`) and sign back in on `b`,
    //    then request again on `b` and drive erasure to `Stage::Erased` with explicit base mark.
    //    Runs once the new release's migrations have been applied and `site.store` is connected.
    // -------------------------------------------------------------------------
    let has_store = site.store.is_some();
    if has_store {
        let member_email = member_of(&tenant);
        let member_person_id = site
            .new_member_with_hash(&tenant, &member_email, owner_person_id)
            .await;
        let member_session = a
            .sign_in_with(&tenant, &member_email, RECOVERED_PASSWORD)
            .await;
        let member_headers = [(AUTHORIZATION.as_str(), member_session.access.as_str())];
        let (status, asked_a, _) = a
            .send(
                Method::POST,
                "/v1/auth/privacy/erasure",
                &member_headers,
                json!({ "grace_secs": 3600 }),
            )
            .await;
        assert_eq!(
            status,
            StatusCode::ACCEPTED,
            "{case}: erasure request on {} failed: {asked_a}",
            a.name
        );
        assert_eq!(asked_a["stage"], "can_come_back", "{case}: {asked_a}");
        let erasure_id = Uuid::parse_str(asked_a["erasure_id"].as_str().unwrap()).unwrap();
        let asked_until: chrono::DateTime<Utc> =
            serde_json::from_value(asked_a["until"].clone()).unwrap();

        assert!(
            !b.accepts(&member_session).await,
            "{case}: leaving session must be revoked on {}",
            b.name
        );
        let (status, seen_b, _) = b
            .send(
                Method::GET,
                &format!("/v1/auth/privacy/erasure/{erasure_id}"),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "{case}: status on {}: {seen_b}",
            b.name
        );
        assert_eq!(seen_b["stage"], "can_come_back", "{case}: {seen_b}");
        assert_eq!(seen_b["until"], asked_a["until"], "{case}: {seen_b}");
        assert_eq!(
            site.hold_person(tenant_id, member_person_id).await,
            PersonNow::Leaving {
                record: member_person_id,
                until: Some(asked_until),
            },
            "{case}: hold_person_here must see leaving person with leaves_at"
        );

        site.store()
            .give_back(erasure_id, Utc::now())
            .await
            .unwrap();
        let (status, after_back, _) = b
            .send(
                Method::GET,
                &format!("/v1/auth/privacy/erasure/{erasure_id}"),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{case}: {after_back}");
        assert_eq!(after_back["stage"], "came_back", "{case}: {after_back}");
        assert_eq!(
            site.hold_person(tenant_id, member_person_id).await,
            PersonNow::Same { blocked: false },
            "{case}: hold_person_here after give_back"
        );
        let returned_session = b
            .sign_in_with(&tenant, &member_email, RECOVERED_PASSWORD)
            .await;
        assert!(
            a.accepts(&returned_session).await,
            "{case}: session after returning must work on {}",
            a.name
        );

        let returned_headers = [(AUTHORIZATION.as_str(), returned_session.access.as_str())];
        let (status, asked_b, _) = b
            .send(
                Method::POST,
                "/v1/auth/privacy/erasure",
                &returned_headers,
                json!({ "grace_secs": 0 }),
            )
            .await;
        assert_eq!(
            status,
            StatusCode::ACCEPTED,
            "{case}: second erasure on {} failed: {asked_b}",
            b.name
        );
        let erasure_id_2 = Uuid::parse_str(asked_b["erasure_id"].as_str().unwrap()).unwrap();
        assert!(
            !a.accepts(&returned_session).await,
            "{case}: second leaving session must be revoked on {}",
            a.name
        );
        let (status, seen_a, _) = a
            .send(
                Method::GET,
                &format!("/v1/auth/privacy/erasure/{erasure_id_2}"),
                &[],
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{case}: {seen_a}");
        assert_eq!(seen_a["stage"], "can_come_back", "{case}: {seen_a}");

        let journal = CompatJournal::default();
        let steps = module_erasure_steps(site.store().db().clone()).unwrap();
        let eraser = Eraser::new(journal, steps).unwrap();
        let now = Utc::now().trunc_subsecs(6);
        site.store()
            .register_steps(eraser.steps(), now)
            .await
            .unwrap();
        let base_mark = site.store().readiness_state().await.unwrap().base_mark;
        let worker_cfg =
            ErasureWorkerConfig::new(Code::fixed("auth")).with_expected_base_mark(base_mark);
        let report = process_erasure_tick(
            site.store(),
            &eraser,
            &worker_cfg,
            now + chrono::Duration::seconds(2),
        )
        .await
        .unwrap();
        assert_eq!(report.sealed, 1, "{case}: {report:?}");
        assert_eq!(report.acknowledged, 1, "{case}: {report:?}");
        assert_eq!(report.stepped, 1, "{case}: {report:?}");
        for server in [a, b] {
            let (status, done, _) = server
                .send(
                    Method::GET,
                    &format!("/v1/auth/privacy/erasure/{erasure_id_2}"),
                    &[],
                    Value::Null,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{case}: {} {done}", server.name);
            assert_eq!(done["stage"], "erased", "{case}: {} {done}", server.name);
        }
        assert_eq!(
            site.hold_person(tenant_id, member_person_id).await,
            PersonNow::Erased,
            "{case}: hold_person_here after erasure"
        );
    }

    // Imported people from an older system (once the newer schema is migrated):
    // 1. One with an `imported:` password signs in on `a` (which replaces the hash transparently),
    //    and `b` accepts and refreshes the session and verifies the upgraded native hash.
    // 2. One with an `exchanged_session` refreshes across `a` and `b`, keeping `amr = ["exchanged"]`.
    let has_import_schema: bool =
        sqlx::query_scalar("SELECT to_regclass('auth.exchanged_session') IS NOT NULL")
            .fetch_one(&site.superuser)
            .await
            .unwrap();
    let import_logins = if has_import_schema {
        // Even before migration the old schema can already support import.
        // Only the installed binary can use it until the new store is connected.
        let (imported_id, imported_email, exchanged_id, exchanged_membership) = site
            .import_people(if has_store { &site.new } else { first }, &tenant)
            .await;
        let stored_before: String =
            sqlx::query_scalar("SELECT hash FROM auth.password_credential WHERE person_id = $1")
                .bind(imported_id)
                .fetch_one(&site.superuser)
                .await
                .unwrap();
        assert!(
            stored_before.starts_with("imported:"),
            "{case}: expected imported hash before first sign-in"
        );
        let imported_on_a = a.sign_in_as(&tenant, &imported_email).await;
        let stored_after: String =
            sqlx::query_scalar("SELECT hash FROM auth.password_credential WHERE person_id = $1")
                .bind(imported_id)
                .fetch_one(&site.superuser)
                .await
                .unwrap();
        assert!(
            !stored_after.starts_with("imported:"),
            "{case}: first sign-in must replace imported hash"
        );
        assert!(
            b.accepts(&imported_on_a).await,
            "{case}: foreign imported session"
        );
        let imported_on_b = b.refresh(&imported_on_a).await;
        assert!(
            a.accepts(&imported_on_b).await,
            "{case}: refreshed imported session"
        );
        let relogin_on_b = b.sign_in_as(&tenant, &imported_email).await;
        assert!(
            a.accepts(&relogin_on_b).await,
            "{case}: native hash written by {} must verify on {}",
            a.name,
            b.name
        );

        let (exchanged_sid, exchanged_refresh) = site
            .open_exchanged_session(&tenant, exchanged_id, exchanged_membership)
            .await;
        let (exchanged_access_a, exchanged_refresh_a) = a.refresh_app(&exchanged_refresh).await;
        let me_on_b = b.me(&exchanged_access_a).await;
        assert_eq!(
            me_on_b["amr"],
            json!([EXCHANGED_METHOD]),
            "{case}: exchanged session amr"
        );
        let (exchanged_access_b, _) = b.refresh_app(&exchanged_refresh_a).await;
        assert!(
            a.accepts(&Session {
                access: exchanged_access_b,
                cookie: String::new(),
            })
            .await,
            "{case}: exchanged session refreshed across neighbours"
        );
        let recorded_sid: Option<Uuid> = sqlx::query_scalar(
            "SELECT session_id FROM auth.exchanged_session WHERE session_id = $1",
        )
        .bind(exchanged_sid)
        .fetch_optional(&site.superuser)
        .await
        .unwrap();
        assert_eq!(
            recorded_sid,
            Some(exchanged_sid),
            "{case}: exchanged_session row stays intact"
        );
        2
    } else {
        0
    };

    // Core audit counts written jointly by both releases.
    let expected_created = if a.name == "new" && b.name == "old" {
        3
    } else {
        2
    };
    let expected_logins = 9 + if has_store { 2 } else { 0 } + import_logins;
    let expected_erasures = if has_store { 2 } else { 0 };
    for (action, times) in [
        ("auth.login_succeeded", expected_logins),
        ("auth.refresh_token_reused", 1),
        ("auth.totp_confirmed", 2),
        ("auth.contact_proved", 1),
        ("auth.external_identity_linked", 3),
        ("auth.erasure_requested", expected_erasures),
        ("auth.role_created", expected_created),
        ("auth.role_assigned", 2),
        ("auth.role_revoked", 1),
    ] {
        let written: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM auth.audit_log WHERE tenant_id = $1 AND action = $2",
        )
        .bind(tenant_id)
        .bind(action)
        .fetch_one(&site.superuser)
        .await
        .unwrap();
        assert_eq!(written, times, "{case}: {action} in the audit log");
    }

    merges::exchange_merges(site, first, a, b, &case).await;
    rooms::exchange_pin_and_erasure(site, first, a, b, &case).await;
    println!("ok: {case}");
    (tenant_id, expected_counted)
}

/// The installation both releases share.
struct Site {
    root: PathBuf,
    old: Release,
    new: Release,
    tenant_dsn: String,
    identity_dsn: String,
    store: Option<PgAuthStore>,
    edge: FakeEdge,
    sealing_gen: AtomicU8,
    external_seq: AtomicU64,
    superuser: PgPool,
    refresh_keys: SealingKeyRing,
    imported_hash: String,
    watchdog: Child,
}

impl Site {
    fn seed_hex(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn keyring_json(active_sealing: u8, overlap_sealing: &[u8]) -> Value {
        let overlap: Vec<Value> = overlap_sealing
            .iter()
            .map(|number| {
                json!({
                    "key_id": format!("seal-{number}"),
                    "key_hex": Self::seed_hex(100u8.wrapping_add(*number))
                })
            })
            .collect();
        json!({
            "access_jwt": { "active_kid": "access-1", "active_seed_hex": Self::seed_hex(1) },
            "id_jwt": { "active_kid": "id-1", "active_seed_hex": Self::seed_hex(2) },
            "sealing_keys": {
                "active_key_id": format!("seal-{active_sealing}"),
                "active_key_hex": Self::seed_hex(100u8.wrapping_add(active_sealing)),
                "overlap_keys": overlap
            },
            "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": Self::seed_hex(4) }
        })
    }

    fn current_sealing_key_id(&self) -> String {
        format!("seal-{}", self.sealing_gen.load(Ordering::SeqCst))
    }

    fn write_secret_file(path: &Path, content: &str) {
        std::fs::write(path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// Promote to the next sealing key while keeping all previous keys in `overlap_keys`,
    /// atomically replacing `keys.json`. Also writes a keyfile with ONLY the new key for `--check`.
    fn rotate_sealing_key(&self) -> (String, PathBuf) {
        let prev = self.sealing_gen.fetch_add(1, Ordering::SeqCst);
        let next = prev + 1;
        let overlap: Vec<u8> = (1..=prev).collect();
        let updated = Self::keyring_json(next, &overlap).to_string();
        let tmp = self.root.join(format!("keys.json.tmp.{next}"));
        let live = self.root.join("keys.json");
        Self::write_secret_file(&tmp, &updated);
        std::fs::rename(&tmp, &live).unwrap();

        let only_new_path = self.root.join(format!("keys-only-{next}.json"));
        let only_new = Self::keyring_json(next, &[]).to_string();
        Self::write_secret_file(&only_new_path, &only_new);

        (format!("seal-{next}"), only_new_path)
    }

    fn next_external_id(&self) -> u64 {
        self.external_seq.fetch_add(1, Ordering::SeqCst)
    }

    async fn install(root: &Path) -> Self {
        let id = Uuid::now_v7().simple().to_string();
        let (postgres, valkey) = (
            format!("oxi-auth-test-pg19-mixed-{id}"),
            format!("oxi-auth-test-vk9-mixed-{id}"),
        );
        let watchdog = spawn_watchdog(&[&postgres, &valkey]);
        let port = start_postgres(&postgres, 200);
        run_container(
            &valkey,
            "6379",
            &[
                "--memory",
                "128m",
                "--tmpfs",
                "/data:rw,noexec,nosuid,size=64m",
            ],
            "valkey/valkey:9-alpine",
            &["valkey-server", "--save", "", "--appendonly", "no"],
        );
        let valkey = resolve_docker_port(&valkey, "6379/tcp");
        let superuser = connect_when_ready(port).await;
        let edge = FakeEdge::start().await;

        let keys = Self::keyring_json(1, &[]);
        let providers = json!({
            "oauth_providers": [
                {
                    "provider_id": "github",
                    "kind": "github",
                    "issuer": "https://github.com",
                    "authorization_endpoint": format!("{}/oauth/authorize", edge.base_url),
                    "token_endpoint": format!("{}/oauth/token", edge.base_url),
                    "jwks_uri": Value::Null,
                    "userinfo_endpoint": format!("{}/oauth/user", edge.base_url),
                    "client_id": "compat-gh-client",
                    "client_auth": {
                        "method": "client_secret_post",
                        "secret": "compat-gh-secret"
                    },
                    "code_protection": "s256",
                    "allowed_redirect_uris": [OAUTH_REDIRECT_URI],
                    "allowed_scopes": ["read:user"],
                    "allowed_id_token_algs": []
                }
            ],
            "mail": {
                "languages": ["en", "ru", "kk"],
                "templates_dir": MAIL_TEMPLATES_DIR,
                "code_in_subject": false,
                "servers": [
                    {
                        "name": "local",
                        "resend": {
                            "endpoint": format!("{}/resend/emails", edge.base_url),
                            "api_key": "re_compat_test_key"
                        }
                    }
                ],
                "sender": {
                    "server": "local",
                    "name": "Compat Auth",
                    "address": "no-reply@example.org"
                }
            }
        });
        let file = |name: &str, content: &str| {
            let path = root.join(name);
            Self::write_secret_file(&path, content);
            path.to_str().unwrap().to_owned()
        };
        let dsn = |login| postgres_dsn(port, login, "postgres");
        let tenant_dsn = dsn("app");
        let identity_dsn = dsn("app_identity");
        let environment = vec![
            ("OXI_AUTH_DEPLOYMENT_REALM", "compat-realm".to_owned()),
            ("OXI_AUTH_ISSUER", SITE_ORIGIN.to_owned()),
            ("OXI_AUTH_AUDIENCE", "oxi-api".to_owned()),
            ("OXI_AUTH_SCHEMA", "auth".to_owned()),
            ("OXI_AUTH_DATABASE_URL", tenant_dsn.clone()),
            ("OXI_AUTH_IDENTITY_DATABASE_URL", identity_dsn.clone()),
            ("OXI_AUTH_MIGRATOR_DATABASE_URL", dsn("migrator")),
            (
                "OXI_AUTH_VALKEY_URL",
                format!("redis://127.0.0.1:{valkey}/0"),
            ),
            (
                "OXI_AUTH_KEYRING_FILE",
                file("keys.json", &keys.to_string()),
            ),
            (
                "OXI_AUTH_PROVIDERS_FILE",
                file("providers.json", &providers.to_string()),
            ),
            (
                "OXI_AUTH_PSEUDONYM_SALT_FILE",
                file("salt", "pseudonym-salt-for-tests"),
            ),
            ("OXI_AUTH_RP_ORIGIN", "http://localhost:8085".to_owned()),
            ("OXI_AUTH_IMPORTED_PASSWORDS", "true".to_owned()),
        ];
        let refresh_keys =
            SealingKeyRing::new(SealingKey::from_hex("refresh-1", &Self::seed_hex(4)).unwrap());
        let gate = PasswordGate::new(
            Arc::from(DynBreachChecker::new_box(NoBreaches)),
            WeakPasswordList::default(),
        );
        let admitted = gate
            .admit(
                &SecretString::new(PASSWORD),
                &PasswordEnrollmentContext {
                    mfa_enforced: false,
                    contextual_terms: Vec::new(),
                },
            )
            .await
            .unwrap();
        let imported_hash = PasswordHasher::default()
            .hash_new_password(&admitted)
            .unwrap();
        file("password", PASSWORD);
        // The new release brings a permission the old one has never heard of.
        let release = |name: &'static str, permissions: &[&str]| {
            let described: Vec<Value> = permissions
                .iter()
                .map(|code| json!({ "code": code, "scope": "place", "performers": ["person"] }))
                .collect();
            let described = json!({ "permissions": described }).to_string();
            let permissions = file(&format!("{name}-permissions.json"), &described);
            let mut environment = environment.clone();
            environment.push(("OXI_AUTH_PERMISSIONS_FILE", permissions));
            Release {
                name,
                dir: root.join(name),
                environment,
            }
        };
        let site = Self {
            root: root.to_path_buf(),
            old: release("old", &["resources:read"]),
            new: release("new", &["resources:read", "resources:export"]),
            tenant_dsn,
            identity_dsn,
            store: None,
            edge,
            sealing_gen: AtomicU8::new(1),
            external_seq: AtomicU64::new(10_000),
            superuser,
            refresh_keys,
            imported_hash,
            watchdog,
        };

        site.sql("CREATE ROLE migrator LOGIN PASSWORD 'test_password'")
            .await;
        site.sql("CREATE ROLE app LOGIN PASSWORD 'test_password'")
            .await;
        site.sql("CREATE ROLE app_identity LOGIN PASSWORD 'test_password'")
            .await;
        site.sql("GRANT CREATE ON DATABASE postgres TO migrator")
            .await;
        let roles = site
            .old
            .command()
            .args(["migrate", "--print-roles"])
            .args(["--tenant-login", "app", "--identity-login", "app_identity"])
            .output()
            .unwrap();
        site.sql(&String::from_utf8(roles.stdout).unwrap()).await;
        site
    }

    async fn connect_store(&mut self) {
        let schema = SchemaName::new("auth").unwrap();
        let rule = IsolationRule::new("auth_tenant", "auth_identity").unwrap();
        let pools = AuthPools::separate(
            &self.tenant_dsn.parse().unwrap(),
            2,
            &self.identity_dsn.parse().unwrap(),
            2,
        );
        let catalog = PermissionCatalog::of_project(
            vec![PermissionSpec {
                code: "resources:read".to_owned(),
                scope: Scope::Place,
                implies: vec![],
                confirmation: ConfirmationRule::NotNeeded,
                performers: vec![Performer::Person],
            }],
            vec![],
        )
        .unwrap();
        let db = AuthDb::connect(schema, rule, pools, Arc::new(catalog))
            .await
            .unwrap();
        self.store = Some(PgAuthStore::new(db));
    }

    fn store(&self) -> &PgAuthStore {
        self.store
            .as_ref()
            .expect("connect_store must run after migrate")
    }

    async fn new_member_with_hash(
        &self,
        tenant: &str,
        email: &str,
        hash_from_person: Uuid,
    ) -> Uuid {
        let tenant_id = Uuid::parse_str(tenant).unwrap();
        // Reuse the given person's OWASP Argon2id digest (`RECOVERED_PASSWORD`).
        let password_hash: String =
            sqlx::query_scalar("SELECT hash FROM auth.password_credential WHERE person_id = $1")
                .bind(hash_from_person)
                .fetch_one(&self.superuser)
                .await
                .unwrap();
        let now = Utc::now();
        let person = NewPerson {
            contacts: vec![NewContact::imported(
                Email::parse(email).unwrap().into(),
                now,
            )],
            password_hash: Some(SecretString::new(password_hash)),
            ..NewPerson::default()
        };
        let membership = NewMembership {
            tenant_id,
            requires_second_factor: false,
            role: None,
        };
        self.store()
            .create_member(person, membership, now)
            .await
            .unwrap()
            .person_id
    }

    async fn hold_person(&self, tenant_id: Uuid, person_id: Uuid) -> PersonNow {
        let mut tx = self.store().db().tenant_write(tenant_id).await.unwrap();
        let state = hold_person_here(&mut tx, person_id).await.unwrap();
        tx.commit().await.unwrap();
        state
    }

    async fn sql(&self, sql: &str) {
        sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
            .execute(&self.superuser)
            .await
            .unwrap_or_else(|err| panic!("{sql}: {err}"));
    }

    /// Tenant with an owner, made by the `bootstrap` command of this release.
    fn new_tenant(&self, release: &Release) -> String {
        let tenant = Uuid::now_v7().to_string();
        let password = release.dir.parent().unwrap().join("password");
        let created = release.run(&[
            "bootstrap",
            "--tenant-id",
            &tenant,
            "--tenant-name",
            "Tenant",
            "--admin-identifier",
            &owner_of(&tenant),
            "--admin-password-file",
            password.to_str().unwrap(),
            // Most of the exchange goes without a second step.
            "--require-mfa",
            "false",
        ]);
        assert_eq!(created["tenant_id"], tenant.as_str(), "{created}");
        tenant
    }

    /// Ordinary member of the tenant with the same password as the owner, for role exchange.
    async fn new_worker_member(&self, tenant: &str) -> (Uuid, String) {
        let tenant_id = Uuid::parse_str(tenant).unwrap();
        let person_id = Uuid::now_v7();
        let membership_id = Uuid::now_v7();
        let email = format!("worker-{}@example.org", person_id.simple());
        let hash: String = sqlx::query_scalar(
            r#"
            SELECT pc.hash
            FROM auth.password_credential pc
            JOIN auth.membership m ON m.person_id = pc.person_id
            WHERE m.tenant_id = $1
            LIMIT 1
            "#,
        )
        .bind(tenant_id)
        .fetch_one(&self.superuser)
        .await
        .unwrap();
        sqlx::query("INSERT INTO auth.person (id) VALUES ($1)")
            .bind(person_id)
            .execute(&self.superuser)
            .await
            .unwrap();
        sqlx::query(
            r#"
            INSERT INTO auth.contact (id, person_id, kind, entered, value_key, verified_at, is_primary)
            VALUES ($1, $2, 'email', $3, $3, NOW(), TRUE)
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(person_id)
        .bind(&email)
        .execute(&self.superuser)
        .await
        .unwrap();
        sqlx::query("INSERT INTO auth.password_credential (person_id, hash) VALUES ($1, $2)")
            .bind(person_id)
            .bind(&hash)
            .execute(&self.superuser)
            .await
            .unwrap();
        sqlx::query("INSERT INTO auth.membership (id, tenant_id, person_id) VALUES ($1, $2, $3)")
            .bind(membership_id)
            .bind(tenant_id)
            .bind(person_id)
            .execute(&self.superuser)
            .await
            .unwrap();
        (membership_id, email)
    }

    /// Create an ordinary non-owner role and an open invitation with `requires_second_factor = true`.
    async fn new_mfa_invitation(&self, tenant_id: Uuid, invited_by: Uuid, email: &str) -> String {
        let role_id = Uuid::now_v7();
        sqlx::query(
            r#"
            INSERT INTO auth.role (id, tenant_id, name, is_owner, permissions)
            VALUES ($1, $2, 'Member', FALSE, '{}')
            "#,
        )
        .bind(role_id)
        .bind(tenant_id)
        .execute(&self.superuser)
        .await
        .unwrap();

        let (raw_token, token_hash) = new_invitation_token();
        let expires_at = Utc::now() + chrono::Duration::days(1);
        sqlx::query(
            r#"
            INSERT INTO auth.invitation (
                id, tenant_id, place_id, email, locale, role_id,
                requires_second_factor, token_hash, invited_by, expires_at
            )
            VALUES ($1, $2, $2, $3, 'en', $4, TRUE, $5, $6, $7)
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(tenant_id)
        .bind(email)
        .bind(role_id)
        .bind(&token_hash)
        .bind(invited_by)
        .bind(expires_at)
        .execute(&self.superuser)
        .await
        .unwrap();
        raw_token.expose_secret().to_owned()
    }

    /// A member of `tenant` who signs in with [`PASSWORD`], reusing the owner's stored Argon2id hash.
    async fn new_member(&self, tenant: &str, label: &str) -> (Uuid, String) {
        let tenant_id = Uuid::parse_str(tenant).unwrap();
        let person_id = Uuid::now_v7();
        let email = format!("{label}-{person_id}@example.org");
        let hash: String = sqlx::query_scalar(
            "SELECT pc.hash FROM auth.password_credential pc
             JOIN auth.membership m ON m.person_id = pc.person_id
             WHERE m.tenant_id = $1 LIMIT 1",
        )
        .bind(tenant_id)
        .fetch_one(&self.superuser)
        .await
        .unwrap();
        sqlx::query("INSERT INTO auth.person (id) VALUES ($1)")
            .bind(person_id)
            .execute(&self.superuser)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO auth.contact (id, person_id, kind, entered, value_key, verified_at, is_primary)
             VALUES ($1, $2, 'email', $3, $3, NOW(), TRUE)",
        )
        .bind(Uuid::now_v7())
        .bind(person_id)
        .bind(&email)
        .execute(&self.superuser)
        .await
        .unwrap();
        sqlx::query("INSERT INTO auth.password_credential (person_id, hash) VALUES ($1, $2)")
            .bind(person_id)
            .bind(hash)
            .execute(&self.superuser)
            .await
            .unwrap();
        sqlx::query("INSERT INTO auth.membership (id, tenant_id, person_id) VALUES ($1, $2, $3)")
            .bind(Uuid::now_v7())
            .bind(tenant_id)
            .bind(person_id)
            .execute(&self.superuser)
            .await
            .unwrap();
        (person_id, email)
    }

    /// Import two people via `release`'s `import-people` CLI: one for `imported:` password sign-in
    /// and one for an `exchanged_session`.
    async fn import_people(&self, release: &Release, tenant: &str) -> (Uuid, String, Uuid, Uuid) {
        let login_id = Uuid::now_v7();
        let login_email = format!("imported-{tenant}@example.org");
        let exchanged_id = Uuid::now_v7();
        let exchanged_email = format!("exchanged-{tenant}@example.org");
        let line = |id: Uuid, email: &str| {
            json!({
                "v": 1,
                "id": id,
                "state": "active",
                "name": "Imported Reader",
                "locale": "en",
                "created_at": "2021-03-04T09:00:00Z",
                "contacts": [{
                    "kind": "email",
                    "value": email,
                    "proved_at": "2021-03-04T09:05:00Z",
                }],
                "password_hash": self.imported_hash,
                "memberships": [{
                    "organization": tenant,
                    "state": "active",
                    "requires_second_factor": false,
                    "roles": [],
                }],
                "consents": [],
            })
        };
        let input = format!(
            "{}\n{}\n",
            line(login_id, &login_email),
            line(exchanged_id, &exchanged_email)
        );
        let summary = release.run_with_stdin(&["import-people"], &input);
        assert_eq!(summary["created"], 2, "{summary}");

        let exchanged_membership: Uuid = sqlx::query_scalar(
            "SELECT id FROM auth.membership WHERE tenant_id = $1 AND person_id = $2",
        )
        .bind(Uuid::parse_str(tenant).unwrap())
        .bind(exchanged_id)
        .fetch_one(&self.superuser)
        .await
        .unwrap();
        (login_id, login_email, exchanged_id, exchanged_membership)
    }

    /// Open a native session linked to `auth.exchanged_session`, signed with the shared
    /// `refresh-1` key so both neighbouring servers can refresh and accept it.
    async fn open_exchanged_session(
        &self,
        tenant: &str,
        person_id: Uuid,
        membership_id: Uuid,
    ) -> (Uuid, String) {
        let tenant_id = Uuid::parse_str(tenant).unwrap();
        let now = Utc::now();
        let auth_time = now - chrono::Duration::days(10);
        let session_id = Uuid::now_v7();
        let refresh =
            RefreshRow::open(session_id, SITE_ORIGIN.to_owned(), &OsEntropy, now).unwrap();
        let raw_token = refresh.issue(&self.refresh_keys).unwrap();
        let stored = refresh.stored();
        let methods = vec![EXCHANGED_METHOD.to_owned()];

        sqlx::query(
            r#"
            INSERT INTO auth.session (
                id, tenant_id, place_id, membership_id, person_id, origin, platform, client_id,
                person_epoch, membership_epoch, methods, authenticated_at, second_factor_at,
                confirmed_at, sender_binding_hash, refresh_salt, refresh_counter, refresh_retries,
                rotated_at, created_at, last_seen_at, idle_expires_at, expires_at
            )
            VALUES (
                $1, $2, $2, $3, $4, $5, 'app', 'northwind-ios',
                1, 1, $6, $7, NULL,
                $7, NULL, $8, $9, $10,
                $11, $12, $12, $13, $14
            )
            "#,
        )
        .bind(session_id)
        .bind(tenant_id)
        .bind(membership_id)
        .bind(person_id)
        .bind(&stored.origin)
        .bind(&methods)
        .bind(auth_time)
        .bind(stored.salt.expose_secret())
        .bind(stored.counter)
        .bind(stored.retries)
        .bind(stored.rotated_at)
        .bind(now)
        .bind(now + chrono::Duration::days(7))
        .bind(now + chrono::Duration::days(30))
        .execute(&self.superuser)
        .await
        .unwrap();

        let fingerprint = format!("compat-fp-{}", Uuid::now_v7().simple());
        sqlx::query(
            r#"
            INSERT INTO auth.exchanged_session
                (fingerprint, tenant_id, person_id, session_id, exchanged_at, old_expires_at)
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
        )
        .bind(&fingerprint)
        .bind(tenant_id)
        .bind(person_id)
        .bind(session_id)
        .bind(now)
        .bind(now + chrono::Duration::days(365))
        .execute(&self.superuser)
        .await
        .unwrap();

        (session_id, raw_token.expose_secret().to_owned())
    }

    async fn contract(&self) -> Contract {
        let mut conn = self.superuser.acquire().await.unwrap();
        read(&mut conn, "auth", &ROLES).await.unwrap()
    }

    async fn assert_brake_summary_flushed(&self, tenant_id: Uuid, expected_counted: i64) {
        let counted: Option<i64> = sqlx::query_scalar(
            r#"
            SELECT (details->>'count')::bigint
            FROM auth.audit_log
            WHERE tenant_id = $1 AND action = 'auth.refusals_counted'
            ORDER BY at DESC
            LIMIT 1
            "#,
        )
        .bind(tenant_id)
        .fetch_optional(&self.superuser)
        .await
        .unwrap()
        .flatten();
        assert_eq!(
            counted,
            Some(expected_counted),
            "expected auth.refusals_counted with count={expected_counted} for tenant {tenant_id}"
        );
    }
}

#[tokio::test]
async fn old_and_new_release_share_one_database() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let root = PathBuf::from(
        std::env::var("OXI_AUTH_COMPAT_DIR").expect("run tests/compat/run.sh, it builds both"),
    );
    let mut site = Site::install(&root).await;
    let added: Vec<String> = site
        .new
        .migrations()
        .difference(&site.old.migrations())
        .cloned()
        .collect();
    println!("migrations only the new release has: {added:?}");

    // The old release alone, so there are rows to lose.
    site.old.run(&["migrate"]);
    let old_server = site.old.serve().await;
    let t1 = exchange(&site, &site.old, &site.old, &old_server, &old_server).await;
    let from_before = old_server.sign_in(&site.new_tenant(&site.old)).await;

    // The new release migrates while the old one is serving.
    let before = site.contract().await;
    let report = site.new.run(&["migrate"]);
    assert_eq!(
        report["applied"].as_array().unwrap().len(),
        added.len(),
        "{report}"
    );
    site.connect_store().await;
    let (old, new) = (&site.old, &site.new);
    let after = site.contract().await;
    let marks: Vec<String> = added
        .iter()
        .flat_map(|file| {
            marks(&std::fs::read_to_string(new.dir.join("migrations").join(file)).unwrap())
        })
        .collect();
    let found = breaking(&before, &after, &marks);
    assert!(
        found.is_empty(),
        "the migration breaks the release that is still running:\n{}",
        found
            .iter()
            .map(|breaking| format!("- {breaking}\n"))
            .collect::<String>()
    );

    let new_server = new.serve().await;
    let t2 = exchange(&site, old, new, &old_server, &new_server).await;
    let t3 = exchange(&site, new, old, &new_server, &old_server).await;
    let from_before = new_server.refresh(&from_before).await;
    let from_new = new_server.sign_in(&site.new_tenant(new)).await;

    // Back to the old release alone: graceful shutdown flushes refusal brake summaries first.
    old_server.stop();
    new_server.stop();
    for (tid, expected_counted) in [t1, t2, t3] {
        site.assert_brake_summary_flushed(tid, expected_counted)
            .await;
    }

    let report = old.run(&["migrate"]);
    assert_eq!(report["applied"], json!([]), "{report}");
    assert_eq!(
        report["database_is_newer"],
        json!(!added.is_empty()),
        "{report}"
    );
    assert_eq!(
        report["unmentioned_permissions"],
        json!(["resources:export"]),
        "{report}"
    );
    let old_server = old.serve().await;
    let from_before = old_server.refresh(&from_before).await;
    let from_new = old_server.refresh(&from_new).await;
    let t4 = exchange(&site, old, old, &old_server, &old_server).await;

    // And the new one again: nothing to repair, everything still there.
    let schema = site.contract().await;
    let report = new.run(&["migrate"]);
    assert_eq!(report["applied"], json!([]), "{report}");
    let now = site.contract().await;
    assert!(breaking(&schema, &now, &[]).is_empty() && breaking(&now, &schema, &[]).is_empty());
    let new_server = new.serve().await;
    for session in [&from_before, &from_new] {
        assert!(new_server.accepts(&new_server.refresh(session).await).await);
    }
    let t5 = exchange(&site, new, old, &new_server, &old_server).await;
    let t6 = exchange(&site, old, new, &old_server, &new_server).await;

    old_server.stop();
    new_server.stop();
    for (tid, expected_counted) in [t4, t5, t6] {
        site.assert_brake_summary_flushed(tid, expected_counted)
            .await;
    }

    if let Some(store) = site.store.take() {
        store.close().await;
    }
    site.superuser.close().await;
    let mut watchdog = site.watchdog;
    drop(watchdog.stdin.take());
    watchdog.wait().unwrap();
}
