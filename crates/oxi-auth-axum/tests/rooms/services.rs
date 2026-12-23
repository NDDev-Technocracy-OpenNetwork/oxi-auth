//! Services, keys handed out by people, and tokens of services.

use std::collections::BTreeSet;
use std::fs::Permissions;
use std::io::{Read, Write};
use std::net::TcpStream as StdTcpStream;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{Method, StatusCode};
use axum::routing::get;
use chrono::{DateTime, Utc};
use oxi_auth_axum::{
    AuthPrincipal, AuthRouterState, HttpAuthError, OperatorDoor, TENANT_HEADER, require_access,
};
use oxi_auth_core::AuthResult;
use oxi_auth_core::access_key::{Holder, KeyRow, ServiceRow};
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::delegation::Asker;
use oxi_auth_core::ports::{
    AccessKeyStore, AgentStore, AuditStore, ByServer, KeyActor, NewAgent, NewKeyRequest,
    NewService, PlaceStore, ServiceStore, StoredService,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::rights::auth;
use oxi_auth_pg::PgAuthStore;
use serde_json::{Value, json};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::support::{ALICE, LogCapture, PASSWORD, TestEnv, listen, send_get, send_json, sign_in};

/// Somebody who sends requests: a person with a token, or a program with a key.
struct Sender<'a> {
    app: &'a Router,
    bearer: String,
}

impl<'a> Sender<'a> {
    fn new(app: &'a Router, credential: &str) -> Self {
        let bearer = format!("Bearer {}", credential.trim_start_matches("Bearer "));
        Self { app, bearer }
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let headers = [(AUTHORIZATION.as_str(), self.bearer.as_str())];
        let (status, _, body) = send_get(self.app, path, &headers).await;
        (status, body)
    }

    async fn send(&self, method: Method, path: &str, body: Value) -> (StatusCode, Value) {
        let headers = [(AUTHORIZATION.as_str(), self.bearer.as_str())];
        let (status, _, body) = send_json(self.app, method.as_str(), path, &headers, body).await;
        (status, body)
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        self.send(Method::POST, path, body).await
    }
}

const TOKEN: &str = "/v1/auth/oauth/token";
const REPORTS_API: &str = "https://reports.example.org";

/// Alice owns the organization.
async fn owner(env: &TestEnv) -> (Uuid, String) {
    let tenant = env.tenant("services").await;
    env.alice(tenant).await;
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    (tenant, session.bearer)
}

async fn add_reports(alice: &Sender<'_>) -> Uuid {
    let id = Uuid::now_v7();
    let service = json!({
        "client_id": "reports", "name": "Reports", "audiences": [REPORTS_API]
    });
    let path = format!("/v1/auth/services/{id}");
    let (status, body) = alice.send(Method::PUT, &path, service).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    id
}

async fn new_key(alice: &Sender<'_>, holder: &str) -> (Uuid, String) {
    let (status, body) = alice.post(&format!("{holder}/keys"), json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = Uuid::parse_str(body["id"].as_str().unwrap()).unwrap();
    (id, body["key"].as_str().unwrap().to_owned())
}

#[tokio::test]
async fn service_comes_with_its_key_or_with_a_token_got_for_it() {
    let env = TestEnv::start().await;
    let (_, bearer) = owner(&env).await;
    let alice = Sender::new(&env.app, &bearer);
    let id = add_reports(&alice).await;
    let path = format!("/v1/auth/services/{id}");
    let (key_id, key) = new_key(&alice, &path).await;
    let other_copy = env.second_replica().await.app;
    let service = Sender::new(&other_copy, &key);

    let (status, me) = service.get("/v1/auth/me").await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(
        (&me["principal_kind"], &me["subject"]),
        (&json!("service"), &json!("service:reports"))
    );

    let (status, answer) = service.post(TOKEN, json!({})).await;
    assert_eq!(
        (status, &answer["expires_in_secs"]),
        (StatusCode::OK, &json!(300))
    );
    let with_token = Sender::new(&other_copy, answer["access_token"].as_str().unwrap());
    let (status, me) = with_token.get("/v1/auth/me").await;
    assert_eq!(
        (status, &me["subject"]),
        (StatusCode::OK, &json!("service:reports"))
    );
    // A token does not get another token, or it would live for ever.
    assert_eq!(
        with_token.post(TOKEN, json!({})).await.0,
        StatusCode::UNAUTHORIZED
    );

    // A token for another API is not for this one.
    let (status, answer) = service
        .post(TOKEN, json!({ "audience": REPORTS_API }))
        .await;
    assert_eq!(status, StatusCode::OK);
    let elsewhere = Sender::new(&other_copy, answer["access_token"].as_str().unwrap());
    assert_eq!(
        elsewhere.get("/v1/auth/me").await.0,
        StatusCode::UNAUTHORIZED
    );
    let (status, _) = service
        .post(TOKEN, json!({ "audience": "https://x.example" }))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Neither the key nor the token changes the credentials of a person.
    for sender in [&service, &with_token] {
        for path in ["/v1/auth/totp/enroll", "/v1/auth/passkeys/register/start"] {
            let (status, body) = sender.post(path, json!({})).await;
            assert_ne!(status, StatusCode::OK, "{path}: {body}");
            assert!(status.is_client_error(), "{path}: {body}");
        }
    }

    // Both stop with the next call on every copy, and stay so.
    let (status, _) = alice
        .send(Method::DELETE, &format!("{path}/keys/{key_id}"), json!({}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(service.get("/v1/auth/me").await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        with_token.get("/v1/auth/me").await.0,
        StatusCode::UNAUTHORIZED
    );

    // A new key works after the second of the revocation, the old token still does not.
    env.clock.advance(chrono::Duration::seconds(1));
    let (_, key) = new_key(&alice, &path).await;
    let service = Sender::new(&other_copy, &key);
    let (_, answer) = service.post(TOKEN, json!({})).await;
    let fresh = Sender::new(&other_copy, answer["access_token"].as_str().unwrap());
    assert_eq!(fresh.get("/v1/auth/me").await.0, StatusCode::OK);
    assert_eq!(
        with_token.get("/v1/auth/me").await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn service_that_is_switched_off_is_nobody_until_it_is_on_again() {
    let env = TestEnv::start().await;
    let (_, bearer) = owner(&env).await;
    let alice = Sender::new(&env.app, &bearer);
    let path = format!("/v1/auth/services/{}", add_reports(&alice).await);
    let (_, key) = new_key(&alice, &path).await;
    let service = Sender::new(&env.app, &key);
    let (_, answer) = service.post(TOKEN, json!({})).await;
    let with_token = Sender::new(&env.app, answer["access_token"].as_str().unwrap());
    for (switch, expected) in [("off", StatusCode::UNAUTHORIZED), ("on", StatusCode::OK)] {
        let (status, _) = alice.post(&format!("{path}/{switch}"), json!({})).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(service.get("/v1/auth/me").await.0, expected, "{switch}");
        assert_eq!(with_token.get("/v1/auth/me").await.0, expected, "{switch}");
    }
    let (_, list) = alice.get("/v1/auth/services").await;
    assert_eq!(
        (&list[0]["client_id"], &list[0]["active"]),
        (&json!("reports"), &json!(true))
    );
}

/// Whoever has the key of a service has all it may do. So the right to manage services is not a way
/// around the rule of handing out.
#[tokio::test]
async fn key_of_a_stronger_service_is_not_given_to_its_manager() {
    let env = TestEnv::start().await;
    let (tenant, bearer) = owner(&env).await;
    let alice = Sender::new(&env.app, &bearer);
    let id = add_reports(&alice).await;
    let path = format!("/v1/auth/services/{id}");
    let role = env.role(tenant, &[auth::JOURNAL_VIEW]).await;
    let assign = sqlx::query(
        "INSERT INTO role_assignment (id, tenant_id, service_client_id, role_id, place_id)
         VALUES (uuidv7(), $1, $2, $3, $1)",
    )
    .bind(tenant)
    .bind(id)
    .bind(role);
    env.execute_as_tenant(tenant, assign).await.unwrap();

    let manager = "manager@example.test";
    let member = env
        .member(tenant, manager, Some(PASSWORD), None, false)
        .await;
    env.give(&member, &[auth::SERVICES_MANAGE], tenant).await;
    let session = sign_in(&env.app, tenant, manager, PASSWORD).await;
    let manager = Sender::new(&env.app, &session.bearer);

    let keys = format!("{path}/keys");
    let (status, body) = manager.post(&keys, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (first, _) = new_key(&alice, &path).await;
    let (status, _) = manager
        .post(&format!("{keys}/{first}/replace"), json!({}))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(alice.get(&keys).await.1.as_array().unwrap().len(), 1);

    // Taking a key away gives nothing, and with the same right the key may be handed out.
    let (status, _) = manager
        .send(Method::DELETE, &format!("{keys}/{first}"), json!({}))
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    env.give(&member, &[auth::JOURNAL_VIEW], tenant).await;
    new_key(&manager, &path).await;
}

#[tokio::test]
async fn keys_are_for_those_who_may_manage_them() {
    let env = TestEnv::start().await;
    let (tenant, bearer) = owner(&env).await;
    let alice = Sender::new(&env.app, &bearer);
    let service = format!("/v1/auth/services/{}", add_reports(&alice).await);
    let agent = Uuid::now_v7();
    let new = NewAgent {
        id: agent,
        name: "Solver".to_owned(),
    };
    env.pg.add_agent(tenant, new, Asker::System).await.unwrap();
    let agent = format!("/v1/auth/agents/{agent}");

    let worker = "worker@example.test";
    env.member(tenant, worker, Some(PASSWORD), None, false)
        .await;
    let session = sign_in(&env.app, tenant, worker, PASSWORD).await;
    let worker = Sender::new(&env.app, &session.bearer);
    for holder in [&service, &agent] {
        let (id, key) = new_key(&alice, holder).await;
        let keys = format!("{holder}/keys");
        assert_eq!(worker.get(&keys).await.0, StatusCode::FORBIDDEN);
        for (method, path) in [
            (Method::POST, keys.clone()),
            (Method::POST, format!("{keys}/{id}/replace")),
            (Method::DELETE, format!("{keys}/{id}")),
        ] {
            let (status, _) = worker.send(method, &path, json!({})).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        }

        // The key is shown once, a list has only its beginning.
        let (status, list) = alice.get(&keys).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert!(key.starts_with(list[0]["begins_with"].as_str().unwrap()));
        assert!(!list.to_string().contains(key.rsplit('_').next().unwrap()));

        let (status, body) = alice
            .post(
                &format!("{keys}/{id}/replace"),
                json!({ "overlap_secs": 0 }),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let old = Sender::new(&env.app, &key)
            .get("/v1/auth/keys/current")
            .await;
        assert_eq!(old.0, StatusCode::UNAUTHORIZED);
        let new = Sender::new(&env.app, body["key"].as_str().unwrap());
        assert_eq!(new.get("/v1/auth/keys/current").await.0, StatusCode::OK);
        // An agent is not a person, whatever its key opens.
        if holder == &agent {
            assert_eq!(new.get("/v1/auth/me").await.0, StatusCode::FORBIDDEN);
            assert_eq!(new.post(TOKEN, json!({})).await.0, StatusCode::FORBIDDEN);
        }
    }

    // A key of another organization is not there at all.
    let strange = format!("/v1/auth/services/{}/keys", Uuid::now_v7());
    assert_eq!(
        alice.post(&strange, json!({})).await.0,
        StatusCode::NOT_FOUND
    );

    env.pg.settle_refusals().await;
    let query = AuditQuery::new(AuditAbout::Everything, 100);
    let log = env.pg.read_audit(tenant, query).await.unwrap();
    let written: BTreeSet<&str> = log.iter().map(|entry| entry.action.as_str()).collect();
    for action in [
        "auth.service_added",
        "auth.service_key_issued",
        "auth.service_key_replaced",
        "auth.agent_key_issued",
        "auth.agent_key_replaced",
        "auth.access_denied",
    ] {
        assert!(written.contains(action), "{action}: {written:?}");
    }
}

#[tokio::test]
async fn guessing_keys_is_limited() {
    let env = TestEnv::start().await;
    let tight = env.app_with(|b| b.network_failures(RateLimitPolicy::new(2, 60).unwrap()));
    let guess = Sender::new(&tight, "oxi_service_0123456789abcdef_guess");
    for expected in [
        StatusCode::UNAUTHORIZED,
        StatusCode::UNAUTHORIZED,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        assert_eq!(guess.post(TOKEN, json!({})).await.0, expected);
    }
}

/// Real `OperatorDoor` Unix socket mounted on a temporary 0o750 folder for one test.
struct OpenDoor {
    dir: PathBuf,
    socket: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl OpenDoor {
    async fn start(env: &TestEnv, app: Router) -> Self {
        let dir =
            std::env::temp_dir().join(format!("operator-door-test-{}", Uuid::now_v7().simple()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, Permissions::from_mode(0o750)).unwrap();
        let socket = dir.join("operator.sock");
        let (stop, stopped) = oneshot::channel::<()>();
        let door = OperatorDoor::new(&socket, &env.state);
        let task = tokio::spawn(async move {
            door.serve(app, async {
                let _ = stopped.await;
            })
            .await;
        });
        let started = Instant::now();
        while !socket.exists() {
            assert!(
                started.elapsed() < StdDuration::from_secs(10),
                "operator door did not open"
            );
            tokio::time::sleep(StdDuration::from_millis(20)).await;
        }
        Self {
            dir,
            socket,
            stop: Some(stop),
            task: Some(task),
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let socket = self.socket.clone();
        let method = method.as_str().to_owned();
        let path = path.to_owned();
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let payload = body.map(|value| value.to_string()).unwrap_or_default();
        tokio::task::spawn_blocking(move || unix_http(&socket, &method, &path, &headers, &payload))
            .await
            .unwrap()
    }

    async fn send_slow(
        &self,
        env: &TestEnv,
        key_id: Uuid,
        req: (Method, &str, Value),
        headers: &[(&str, &str)],
        interrupt: impl std::future::Future<Output = ()>,
    ) -> (StatusCode, Value) {
        let (method, path, body) = req;
        let socket = self.socket.clone();
        let method = method.as_str().to_owned();
        let path = path.to_owned();
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let payload = body.to_string();
        let mut stream = tokio::task::spawn_blocking(move || {
            let mut s = StdUnixStream::connect(&socket).unwrap();
            write!(
                s,
                "{method} {path} HTTP/1.0\r\nHost: door\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
                payload.len()
            )
            .unwrap();
            for (name, value) in &headers {
                write!(s, "{name}: {value}\r\n").unwrap();
            }
            write!(s, "\r\n").unwrap();
            s.flush().unwrap();
            (s, payload)
        })
        .await
        .unwrap();

        let started = Instant::now();
        loop {
            let keys = env.pg.keys_of(Holder::Operator).await.unwrap();
            if keys
                .iter()
                .any(|k| k.id == key_id && k.last_used_at.is_some())
            {
                break;
            }
            assert!(
                started.elapsed() < StdDuration::from_secs(10),
                "KeyCaller did not note Operator key use in time"
            );
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }

        interrupt.await;

        tokio::task::spawn_blocking(move || {
            stream.0.write_all(stream.1.as_bytes()).unwrap();
            stream.0.flush().unwrap();
            let mut raw = Vec::new();
            stream.0.read_to_end(&mut raw).unwrap();
            let split = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP response separator");
            let head = std::str::from_utf8(&raw[..split]).unwrap();
            let code: u16 = head
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let body = serde_json::from_slice(&raw[split + 4..]).unwrap_or(Value::Null);
            (StatusCode::from_u16(code).unwrap(), body)
        })
        .await
        .unwrap()
    }

    async fn close(mut self) {
        self.stop.take();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Drop for OpenDoor {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Minimal HTTP/1.0 client over a real Unix socket so the test exercises `OperatorDoor` directly
/// without adding extra dev-dependencies.
fn unix_http(
    socket: &Path,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    payload: &str,
) -> (StatusCode, Value) {
    let mut stream = StdUnixStream::connect(socket).unwrap();
    write!(stream, "{method} {path} HTTP/1.0\r\nHost: door\r\n").unwrap();
    if !payload.is_empty() {
        write!(
            stream,
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            payload.len()
        )
        .unwrap();
    }
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n").unwrap();
    }
    write!(stream, "\r\n").unwrap();
    if !payload.is_empty() {
        stream.write_all(payload.as_bytes()).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP response separator");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body = serde_json::from_slice(&raw[split + 4..]).unwrap_or(Value::Null);
    (StatusCode::from_u16(code).unwrap(), body)
}

async fn project_access_route(
    State(state): State<Arc<AuthRouterState>>,
    caller: AuthPrincipal,
    AxumPath((permission, place)): AxumPath<(String, Uuid)>,
) -> Result<StatusCode, HttpAuthError> {
    require_access(&state, &caller, &permission, place).await?;
    Ok(StatusCode::OK)
}

#[tokio::test]
async fn operator_acts_through_operator_door_without_client_audit_and_respects_boundaries() {
    let env = TestEnv::start().await;
    let (org_a, bearer_a) = owner(&env).await;
    let org_b = env.tenant("other").await;
    env.member(org_b, "bob@example.test", Some(PASSWORD), None, false)
        .await;
    let bob_session = sign_in(&env.app, org_b, "bob@example.test", PASSWORD).await;
    let alice_session = sign_in(&env.app, org_a, ALICE, PASSWORD).await;
    let alice = Sender::new(&env.app, &bearer_a);
    let branch_a = env.place(org_a, org_a, "branch").await;
    let branch_b = env.place(org_b, org_b, "branch").await;

    // A regular owner cannot switch organizations with X-Tenant-Id.
    let (status, _, body) = send_get(
        &env.app,
        "/v1/auth/services",
        &[
            (AUTHORIZATION.as_str(), bearer_a.as_str()),
            (TENANT_HEADER, &org_b.to_string()),
        ],
    )
    .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("tenant_isolation_violation"))
    );

    // Issue an Operator key (only KeyActor::System does this) and open the real OperatorDoor.
    let issued_operator = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let operator_key = issued_operator.key.text.expose_secret().to_owned();
    let operator_bearer = format!("Bearer {operator_key}");
    let org_a_str = org_a.to_string();
    let operator_headers = [
        (AUTHORIZATION.as_str(), operator_bearer.as_str()),
        (TENANT_HEADER, org_a_str.as_str()),
    ];

    // Mount a host project route guarded by require_access next to the auth routes.
    let project = Router::new()
        .route("/project/{permission}/{place}", get(project_access_route))
        .with_state(Arc::clone(&env.state));
    let app = env.app.clone().merge(project);
    let door = OpenDoor::start(&env, app).await;

    // 1. /v1/auth/keys/current works without X-Tenant-Id.
    let (status, body) = door
        .send(
            Method::GET,
            "/v1/auth/keys/current",
            &[(AUTHORIZATION.as_str(), operator_bearer.as_str())],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (&body["caller"], &body["key"]),
        (&json!("operator"), &json!(issued_operator.row.id))
    );

    // 2. Organization-scoped routes require a valid existing X-Tenant-Id.
    let (status, body) = door
        .send(
            Method::GET,
            "/v1/auth/services",
            &[(AUTHORIZATION.as_str(), operator_bearer.as_str())],
            None,
        )
        .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_tenant_header"))
    );
    for bad_tenant in ["not-a-uuid", &Uuid::nil().to_string()] {
        let (status, body) = door
            .send(
                Method::GET,
                "/v1/auth/services",
                &[
                    (AUTHORIZATION.as_str(), operator_bearer.as_str()),
                    (TENANT_HEADER, bad_tenant),
                ],
                None,
            )
            .await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_tenant_header"))
        );
    }
    let unknown_org = Uuid::now_v7().to_string();
    let (status, body) = door
        .send(
            Method::GET,
            "/v1/auth/services",
            &[
                (AUTHORIZATION.as_str(), operator_bearer.as_str()),
                (TENANT_HEADER, unknown_org.as_str()),
            ],
            None,
        )
        .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::NOT_FOUND, &json!("not_found"))
    );

    // 3. /v1/auth/me reports principal_kind = "operator" for the target organization.
    let (status, me) = door
        .send(Method::GET, "/v1/auth/me", &operator_headers, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert_eq!(
        (&me["principal_kind"], &me["tenant_id"], &me["auth_method"]),
        (&json!("operator"), &json!(org_a), &json!("operator_key"))
    );

    // Clear audit count baseline before Operator starts working (sign-in + key issue already ran).
    let audit_count = async |tenant: Uuid| -> Vec<String> {
        env.pg.settle_refusals().await;
        env.pg
            .read_audit(tenant, AuditQuery::new(AuditAbout::Everything, 200))
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.action)
            .collect()
    };
    let before_audit = audit_count(org_a).await;
    assert!(before_audit.contains(&"auth.operator_key_issued".to_owned()));

    // Suspend the root place of org_a: Alice's session and rights stop, Operator still repairs!
    env.pg
        .suspend_place(ByServer, org_a, org_a, env.clock.now())
        .await
        .unwrap();
    assert_eq!(
        alice.get("/v1/auth/services").await.0,
        StatusCode::UNAUTHORIZED
    );

    // 4. Operator adds a service, gives it a privileged role, switches it off/on, and manages its keys.
    let service_id = Uuid::now_v7();
    let service_path = format!("/v1/auth/services/{service_id}");
    let (status, body) = door
        .send(
            Method::PUT,
            &service_path,
            &operator_headers,
            Some(json!({
                "client_id": "repair-svc",
                "name": "Repair Service",
                "audiences": [REPORTS_API]
            })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let role = env.role(org_a, &[auth::JOURNAL_VIEW]).await;
    env.execute_as_tenant(
        org_a,
        sqlx::query(
            "INSERT INTO role_assignment (id, tenant_id, service_client_id, role_id, place_id)
             VALUES (uuidv7(), $1, $2, $3, $1)",
        )
        .bind(org_a)
        .bind(service_id)
        .bind(role),
    )
    .await
    .unwrap();

    let (status, list) = door
        .send(Method::GET, "/v1/auth/services", &operator_headers, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list[0]["client_id"], "repair-svc");

    for action in ["off", "on"] {
        let (status, body) = door
            .send(
                Method::POST,
                &format!("{service_path}/{action}"),
                &operator_headers,
                Some(json!({})),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{action}: {body}");
    }

    let svc_keys = format!("{service_path}/keys");
    let (status, issued_svc) = door
        .send(Method::POST, &svc_keys, &operator_headers, Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{issued_svc}");
    let svc_key_id = issued_svc["id"].as_str().unwrap();
    let svc_key_text = issued_svc["key"].as_str().unwrap().to_owned();

    let (status, listed_keys) = door
        .send(Method::GET, &svc_keys, &operator_headers, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{listed_keys}");
    assert_eq!(listed_keys.as_array().unwrap().len(), 1);

    let (status, replaced_svc) = door
        .send(
            Method::POST,
            &format!("{svc_keys}/{svc_key_id}/replace"),
            &operator_headers,
            Some(json!({ "overlap_secs": 0 })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{replaced_svc}");
    let svc_key_2_id = replaced_svc["id"].as_str().unwrap();
    let svc_key_2_text = replaced_svc["key"].as_str().unwrap().to_owned();

    // Service itself cannot manage services or keys, even with its live key.
    let service_sender = Sender::new(&env.app, &svc_key_2_text);
    assert_eq!(
        service_sender
            .send(
                Method::PUT,
                &format!("/v1/auth/services/{}", Uuid::now_v7()),
                json!({ "client_id": "nope", "name": "Nope" }),
            )
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        service_sender.post(&svc_keys, json!({})).await.0,
        StatusCode::FORBIDDEN
    );

    let (status, _) = door
        .send(
            Method::DELETE,
            &format!("{svc_keys}/{svc_key_2_id}"),
            &operator_headers,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // 5. Operator manages agent keys as well.
    let agent_id = Uuid::now_v7();
    env.pg
        .add_agent(
            org_a,
            NewAgent {
                id: agent_id,
                name: "Repair Agent".to_owned(),
            },
            Asker::Operator {
                key: issued_operator.row.id,
            },
        )
        .await
        .unwrap();
    let agent_keys = format!("/v1/auth/agents/{agent_id}/keys");
    let (status, issued_agent) = door
        .send(
            Method::POST,
            &agent_keys,
            &operator_headers,
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{issued_agent}");
    let agent_key_id = issued_agent["id"].as_str().unwrap();
    let agent_key_text = issued_agent["key"].as_str().unwrap().to_owned();
    let (status, listed_agent) = door
        .send(Method::GET, &agent_keys, &operator_headers, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{listed_agent}");
    assert_eq!(listed_agent.as_array().unwrap().len(), 1);
    let (status, replaced_agent) = door
        .send(
            Method::POST,
            &format!("{agent_keys}/{agent_key_id}/replace"),
            &operator_headers,
            Some(json!({ "overlap_secs": 0 })),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{replaced_agent}");
    let (status, _) = door
        .send(
            Method::DELETE,
            &format!("{agent_keys}/{}", replaced_agent["id"].as_str().unwrap()),
            &operator_headers,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // 6. require_access allows Operator on suspended places, confirmation-required permissions,
    //    and unknown permissions, while refusing foreign/unknown places with 404.
    for path in [
        format!("/project/resources:write/{org_a}"),
        format!("/project/auth.roles.assign/{branch_a}"),
        format!("/project/not.a.known.permission/{branch_a}"),
    ] {
        let (status, body) = door.send(Method::GET, &path, &operator_headers, None).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
    for path in [
        format!("/project/resources:read/{branch_b}"),
        format!("/project/resources:read/{}", Uuid::now_v7()),
    ] {
        let (status, body) = door.send(Method::GET, &path, &operator_headers, None).await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::NOT_FOUND, &json!("not_found")),
            "{path}"
        );
    }

    // Resume org_a so we can verify session revocation through Operator logout.
    env.pg
        .resume_place(ByServer, org_a, org_a, env.clock.now())
        .await
        .unwrap();
    assert_eq!(
        Sender::new(&env.app, &alice_session.bearer)
            .get("/v1/auth/me")
            .await
            .0,
        StatusCode::OK
    );

    // 7. Operator can revoke a specific session inside X-Tenant-Id, cannot revoke another org's
    //    session, and cannot call logout without session_id or with revoke_all_sessions.
    for forbidden_logout in [json!({}), json!({ "revoke_all_sessions": true })] {
        let (status, body) = door
            .send(
                Method::POST,
                "/v1/auth/logout",
                &operator_headers,
                Some(forbidden_logout),
            )
            .await;
        assert_eq!(
            (status, &body["error"]),
            (
                StatusCode::FORBIDDEN,
                &json!("interactive_principal_required")
            )
        );
    }
    let (status, body) = door
        .send(
            Method::POST,
            "/v1/auth/logout",
            &operator_headers,
            Some(json!({ "session_id": bob_session.session_id })),
        )
        .await;
    assert_eq!((status, &body["revoked"]), (StatusCode::OK, &json!(false)));
    assert_eq!(
        Sender::new(&env.app, &bob_session.bearer)
            .get("/v1/auth/me")
            .await
            .0,
        StatusCode::OK
    );

    let (status, body) = door
        .send(
            Method::POST,
            "/v1/auth/logout",
            &operator_headers,
            Some(json!({ "session_id": alice_session.session_id })),
        )
        .await;
    assert_eq!((status, &body["revoked"]), (StatusCode::OK, &json!(true)));
    assert_eq!(
        Sender::new(&env.app, &alice_session.bearer)
            .get("/v1/auth/me")
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    // 8. Every forbidden route refuses Operator through the operator door.
    let (status, body) = door
        .send(Method::POST, TOKEN, &operator_headers, Some(json!({})))
        .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("service_required"))
    );
    for (method, path, payload) in [
        (Method::POST, "/v1/auth/totp/enroll", Some(json!({}))),
        (
            Method::POST,
            "/v1/auth/totp/confirm",
            Some(json!({ "enrollment_id": Uuid::now_v7(), "code": "000000" })),
        ),
        (
            Method::POST,
            "/v1/auth/totp/verify",
            Some(json!({ "code": "000000" })),
        ),
        (
            Method::POST,
            "/v1/auth/totp/recovery",
            Some(json!({ "code": "AAAA-BBBB-CCCC" })),
        ),
        (
            Method::POST,
            "/v1/auth/passkeys/register/start",
            Some(json!({})),
        ),
        (
            Method::POST,
            "/v1/auth/passkeys/register/finish",
            Some(json!({})),
        ),
        (Method::GET, "/v1/auth/consents", None),
        (Method::GET, "/v1/auth/consents/due", None),
        (
            Method::POST,
            "/v1/auth/consents/accept",
            Some(json!({
                "code": "privacy",
                "of_organization": false,
                "request": Uuid::now_v7(),
                "version": 1,
                "language": "en",
                "method": "web"
            })),
        ),
        (
            Method::POST,
            "/v1/auth/consents/withdraw",
            Some(json!({
                "code": "privacy",
                "of_organization": false,
                "request": Uuid::now_v7(),
                "method": "web"
            })),
        ),
        (
            Method::POST,
            "/v1/auth/consents/claim",
            Some(json!({ "secret": "x" })),
        ),
        (
            Method::POST,
            "/v1/auth/privacy/erasure",
            Some(json!({ "jurisdiction": "gdpr" })),
        ),
    ] {
        let (status, body) = door.send(method, path, &operator_headers, payload).await;
        assert_eq!(
            (status, &body["error"]),
            (
                StatusCode::FORBIDDEN,
                &json!("interactive_principal_required")
            ),
            "{path}: {body}"
        );
    }

    // 9. Zero new audit rows in org_a from any of Operator's work!
    assert_eq!(audit_count(org_a).await, before_audit);

    // 10. Non-operator credentials are rejected at the operator door.
    let (status, fresh_svc_key) = door
        .send(Method::POST, &svc_keys, &operator_headers, Some(json!({})))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let fresh_svc_text = fresh_svc_key["key"].as_str().unwrap();
    let (_, svc_tok) = Sender::new(&env.app, fresh_svc_text)
        .post(TOKEN, json!({}))
        .await;
    let svc_jwt = svc_tok["access_token"].as_str().unwrap();
    let svc_key_bearer = format!("Bearer {fresh_svc_text}");
    let svc_jwt_bearer = format!("Bearer {svc_jwt}");
    let agent_key_bearer = format!("Bearer {agent_key_text}");
    let old_svc_bearer = format!("Bearer {svc_key_text}");
    for cred in [
        bearer_a.as_str(),
        svc_key_bearer.as_str(),
        svc_jwt_bearer.as_str(),
        agent_key_bearer.as_str(),
        old_svc_bearer.as_str(),
    ] {
        let (status, body) = door
            .send(
                Method::GET,
                "/v1/auth/services",
                &[
                    (AUTHORIZATION.as_str(), cred),
                    (TENANT_HEADER, org_a_str.as_str()),
                ],
                None,
            )
            .await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
            "cred rejected at door: {body}"
        );
    }

    // 11. The same live Operator key at the public address is refused everywhere and raises the alarm.
    let log = LogCapture::default();
    let _listening = listen(&log);
    let public_headers = [
        (AUTHORIZATION.as_str(), operator_bearer.as_str()),
        (TENANT_HEADER, org_a_str.as_str()),
    ];
    for (method, path) in [
        ("GET", "/v1/auth/services"),
        ("GET", "/v1/auth/me"),
        ("POST", "/v1/auth/totp/enroll"),
        ("POST", TOKEN),
    ] {
        let (status, _, body) = send_json(&env.app, method, path, &public_headers, json!({})).await;
        assert_eq!(
            (status, &body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
            "public {path}: {body}"
        );
    }
    let alarms = log
        .lines()
        .into_iter()
        .filter(|line| line.contains("a key of Operator was shown at the ordinary address"))
        .count();
    assert_eq!(
        alarms, 4,
        "every public use of Operator key raises the alarm"
    );

    // 12. Revoking the Operator key takes effect on the very next call at the operator door.
    env.pg
        .revoke_access_key(
            Holder::Operator,
            issued_operator.row.id,
            KeyActor::System,
            &env.clock,
        )
        .await
        .unwrap();
    let (status, body) = door
        .send(Method::GET, "/v1/auth/services", &operator_headers, None)
        .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key"))
    );

    door.close().await;
}

/// Send headers for `POST /v1/auth/oauth/token` with `Content-Length: 2` over a real TCP socket,
/// wait until `KeyCaller` has verified the key (evidenced by `last_used_at` in PostgreSQL), run
/// `interrupt` (revoke key or disable service), then finish sending `{}` and return the HTTP status.
async fn slow_body_token_race(
    env: &TestEnv,
    addr: std::net::SocketAddr,
    holder: Holder,
    key_id: Uuid,
    key_text: &str,
    interrupt: impl std::future::Future<Output = ()>,
) -> StatusCode {
    let key_text = key_text.to_owned();
    let mut stream = tokio::task::spawn_blocking(move || {
        let mut s = StdTcpStream::connect(addr).unwrap();
        write!(
            s,
            "POST {TOKEN} HTTP/1.1\r\n\
             Host: auth\r\n\
             Connection: close\r\n\
             Authorization: Bearer {key_text}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\
             \r\n"
        )
        .unwrap();
        s.flush().unwrap();
        s
    })
    .await
    .unwrap();

    // Wait until KeyCaller finishes checking the key (which writes last_used_at) before sending body.
    let started = Instant::now();
    loop {
        let keys = env.pg.keys_of(holder).await.unwrap();
        if keys
            .iter()
            .any(|k| k.id == key_id && k.last_used_at.is_some())
        {
            break;
        }
        assert!(
            started.elapsed() < StdDuration::from_secs(10),
            "KeyCaller did not note key use in time"
        );
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }

    interrupt.await;

    tokio::task::spawn_blocking(move || {
        stream.write_all(b"{}").unwrap();
        stream.flush().unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let head = std::str::from_utf8(&raw).unwrap();
        let code: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        StatusCode::from_u16(code).unwrap()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn slow_body_token_request_does_not_bypass_revocation_or_disable() {
    let env = TestEnv::start().await;
    let (tenant, bearer) = owner(&env).await;
    let alice = Sender::new(&env.app, &bearer);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let app = env.app.clone();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await;
    });

    // Case 1: key is revoked while /v1/auth/oauth/token is waiting for its JSON body,
    // and clock advances past works_until so a wrongly issued JWT would have iat > works_until.
    let svc_a = add_reports(&alice).await;
    let path_a = format!("/v1/auth/services/{svc_a}");
    let (key_id, key_text) = new_key(&alice, &path_a).await;
    let holder_a = Holder::Service {
        organization: tenant,
        service: svc_a,
    };
    let status = slow_body_token_race(&env, addr, holder_a, key_id, &key_text, async {
        let (st, _) = alice
            .send(
                Method::DELETE,
                &format!("{path_a}/keys/{key_id}"),
                json!({}),
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        env.clock.advance(chrono::Duration::seconds(2));
    })
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "revoked key during slow body must not issue token"
    );

    // Case 2: service is disabled while /v1/auth/oauth/token is waiting for its JSON body.
    let svc_b = Uuid::now_v7();
    let path_b = format!("/v1/auth/services/{svc_b}");
    let (st, _) = alice
        .send(
            Method::PUT,
            &path_b,
            json!({ "client_id": "worker-b", "name": "Worker B" }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let (key_b_id, key_b) = new_key(&alice, &path_b).await;
    let holder_b = Holder::Service {
        organization: tenant,
        service: svc_b,
    };
    let status = slow_body_token_race(&env, addr, holder_b, key_b_id, &key_b, async {
        let (st, _) = alice.post(&format!("{path_b}/off"), json!({})).await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    })
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "disabled service during slow body must not issue token"
    );

    let _ = stop_tx.send(());
    let _ = server.await;
}

/// Simulates the TOCTOU window in `AuthPrincipal::by_key`: disables the service right before
/// `service_with_key` runs (after `caller_by_key` already saw it active).
struct DisableBeforeRead {
    inner: PgAuthStore,
    clock: Arc<dyn Clock>,
}

impl ServiceStore for DisableBeforeRead {
    async fn add_service(
        &self,
        tenant_id: Uuid,
        by: KeyActor,
        service: NewService,
        clock: &dyn Clock,
    ) -> AuthResult<()> {
        self.inner.add_service(tenant_id, by, service, clock).await
    }

    async fn switch_service(
        &self,
        tenant_id: Uuid,
        by: KeyActor,
        service_id: Uuid,
        on: bool,
        clock: &dyn Clock,
    ) -> AuthResult<bool> {
        self.inner
            .switch_service(tenant_id, by, service_id, on, clock)
            .await
    }

    async fn services_of(
        &self,
        tenant_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<StoredService>> {
        self.inner.services_of(tenant_id, now).await
    }

    async fn service_by_id(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<ServiceRow>> {
        self.inner.service_by_id(tenant_id, service_id, now).await
    }

    async fn service_with_key(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        key_id: Uuid,
        clock: &dyn Clock,
    ) -> AuthResult<Option<(ServiceRow, KeyRow, DateTime<Utc>)>> {
        let _ = self
            .inner
            .switch_service(
                tenant_id,
                KeyActor::System,
                service_id,
                false,
                self.clock.as_ref(),
            )
            .await?;
        self.inner
            .service_with_key(tenant_id, service_id, key_id, clock)
            .await
    }

    async fn service_by_client_id(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<ServiceRow>> {
        self.inner
            .service_by_client_id(tenant_id, client_id, now)
            .await
    }
}

#[tokio::test]
async fn disabled_service_in_by_key_toctou_window_is_refused() {
    let env = TestEnv::start().await;
    let (_, bearer) = owner(&env).await;
    let alice = Sender::new(&env.app, &bearer);
    let id = add_reports(&alice).await;
    let (_, key) = new_key(&alice, &format!("/v1/auth/services/{id}")).await;

    let racing_app = env.app_with(|b| {
        b.services(DisableBeforeRead {
            inner: env.pg.clone(),
            clock: Arc::new(env.clock.clone()),
        })
    });
    let (status, body) = Sender::new(&racing_app, &key).get("/v1/auth/me").await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "by_key must refuse a service disabled after caller_by_key: {body}"
    );
}

#[tokio::test]
async fn duplicate_authorization_headers_are_refused_for_keys() {
    let env = TestEnv::start().await;
    let (_, bearer) = owner(&env).await;
    let alice = Sender::new(&env.app, &bearer);
    let id = add_reports(&alice).await;
    let (_, key) = new_key(&alice, &format!("/v1/auth/services/{id}")).await;
    let key_header = format!("Bearer {key}");

    for path in ["/v1/auth/keys/current", "/v1/auth/me"] {
        let (status, _, body) = send_get(
            &env.app,
            path,
            &[
                (AUTHORIZATION.as_str(), key_header.as_str()),
                (AUTHORIZATION.as_str(), bearer.as_str()),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}: {body}");
    }
}

#[tokio::test]
async fn slow_body_operator_revocation_is_refused_in_services_keys_and_logout() {
    let env = TestEnv::start().await;
    let (org, owner_bearer) = owner(&env).await;
    let alice = Sender::new(&env.app, &owner_bearer);
    let alice_session = sign_in(&env.app, org, ALICE, PASSWORD).await;
    let svc_id = add_reports(&alice).await;

    // Keep one spare Operator key live so OperatorDoor stays open across sub-cases.
    let _spare = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let door = OpenDoor::start(&env, env.app.clone()).await;
    let org_str = org.to_string();

    let issue_target_operator = async || {
        let issued = env
            .pg
            .issue_access_key(
                NewKeyRequest {
                    holder: Holder::Operator,
                    expires_at: None,
                    by: KeyActor::System,
                },
                &env.clock,
            )
            .await
            .unwrap();
        (
            issued.row.id,
            format!("Bearer {}", issued.key.text.expose_secret()),
        )
    };

    // 1. PUT /v1/auth/services/{id} (rooms/services.rs + Desk::open)
    let (k1, b1) = issue_target_operator().await;
    let new_svc = Uuid::now_v7();
    let (st, body) = door
        .send_slow(
            &env,
            k1,
            (
                Method::PUT,
                &format!("/v1/auth/services/{new_svc}"),
                json!({ "client_id": "slow-svc", "name": "Slow Svc" }),
            ),
            &[(AUTHORIZATION.as_str(), &b1), (TENANT_HEADER, &org_str)],
            async {
                assert!(
                    env.pg
                        .revoke_access_key(Holder::Operator, k1, KeyActor::System, &env.clock)
                        .await
                        .unwrap()
                );
            },
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "slow add_service: {body}");
    assert!(
        env.pg
            .service_by_id(org, new_svc, env.clock.now())
            .await
            .unwrap()
            .is_none(),
        "revoked Operator key must not create service"
    );

    // 2. POST /v1/auth/services/{id}/keys (rooms/keys.rs + Desk::open)
    let (k2, b2) = issue_target_operator().await;
    let (st, body) = door
        .send_slow(
            &env,
            k2,
            (
                Method::POST,
                &format!("/v1/auth/services/{svc_id}/keys"),
                json!({}),
            ),
            &[(AUTHORIZATION.as_str(), &b2), (TENANT_HEADER, &org_str)],
            async {
                assert!(
                    env.pg
                        .revoke_access_key(Holder::Operator, k2, KeyActor::System, &env.clock)
                        .await
                        .unwrap()
                );
            },
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "slow issue_key: {body}");
    assert!(
        env.pg
            .keys_of(Holder::Service {
                organization: org,
                service: svc_id,
            })
            .await
            .unwrap()
            .is_empty(),
        "revoked Operator key must not issue service key"
    );

    // 3. POST /v1/auth/logout (rooms/sessions.rs Operator logout)
    let (k3, b3) = issue_target_operator().await;
    let (st, body) = door
        .send_slow(
            &env,
            k3,
            (
                Method::POST,
                "/v1/auth/logout",
                json!({ "session_id": alice_session.session_id }),
            ),
            &[(AUTHORIZATION.as_str(), &b3), (TENANT_HEADER, &org_str)],
            async {
                assert!(
                    env.pg
                        .revoke_access_key(Holder::Operator, k3, KeyActor::System, &env.clock)
                        .await
                        .unwrap()
                );
            },
        )
        .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "slow oxi logout: {body}");
    let (me_status, _, _) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), alice_session.bearer.as_str())],
    )
    .await;
    assert_eq!(
        me_status,
        StatusCode::OK,
        "Alice's session must stay alive when Operator key was revoked before logout body arrived"
    );
    door.close().await;
}

/// Revokes the service key and advances the clock right AFTER `service_with_key` commits,
/// proving `/v1/auth/oauth/token` took `now` under `rely_on_rights` instead of after commit.
struct RevokeAfterServiceWithKey {
    inner: PgAuthStore,
    clock: crate::support::SharedClock,
}

impl ServiceStore for RevokeAfterServiceWithKey {
    async fn add_service(
        &self,
        tenant_id: Uuid,
        by: KeyActor,
        service: NewService,
        clock: &dyn Clock,
    ) -> AuthResult<()> {
        self.inner.add_service(tenant_id, by, service, clock).await
    }

    async fn switch_service(
        &self,
        tenant_id: Uuid,
        by: KeyActor,
        service_id: Uuid,
        on: bool,
        clock: &dyn Clock,
    ) -> AuthResult<bool> {
        self.inner
            .switch_service(tenant_id, by, service_id, on, clock)
            .await
    }

    async fn services_of(
        &self,
        tenant_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<StoredService>> {
        self.inner.services_of(tenant_id, now).await
    }

    async fn service_by_id(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<ServiceRow>> {
        self.inner.service_by_id(tenant_id, service_id, now).await
    }

    async fn service_with_key(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        key_id: Uuid,
        clock: &dyn Clock,
    ) -> AuthResult<Option<(ServiceRow, KeyRow, DateTime<Utc>)>> {
        let out = self
            .inner
            .service_with_key(tenant_id, service_id, key_id, clock)
            .await?;
        if out.is_some() {
            let holder = Holder::Service {
                organization: tenant_id,
                service: service_id,
            };
            let _ = self
                .inner
                .revoke_access_key(holder, key_id, KeyActor::System, &self.clock)
                .await?;
            self.clock.advance(chrono::Duration::seconds(2));
        }
        Ok(out)
    }

    async fn service_by_client_id(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<ServiceRow>> {
        self.inner
            .service_by_client_id(tenant_id, client_id, now)
            .await
    }
}

#[tokio::test]
async fn token_issued_in_revoke_race_after_service_with_key_is_refused() {
    let env = TestEnv::start().await;
    let (_, bearer) = owner(&env).await;
    let alice = Sender::new(&env.app, &bearer);
    let svc_id = add_reports(&alice).await;
    let (_, key_text) = new_key(&alice, &format!("/v1/auth/services/{svc_id}")).await;

    let racing_app = env.app_with(|b| {
        b.services(RevokeAfterServiceWithKey {
            inner: env.pg.clone(),
            clock: env.clock.clone(),
        })
    });
    let (status, body) = Sender::new(&racing_app, &key_text)
        .post(TOKEN, json!({}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let token = body["access_token"].as_str().unwrap();

    // Because revocation ran right after `service_with_key` committed, `iat` must be <=
    // `works_until` so the issued token is immediately rejected by `/v1/auth/me`.
    let (me_status, me_body) = Sender::new(&env.app, token).get("/v1/auth/me").await;
    assert_eq!(
        me_status,
        StatusCode::UNAUTHORIZED,
        "token minted with post-commit now bypassed revocation: {me_body}"
    );
}

#[tokio::test]
async fn replaced_service_key_overlap_allows_jwt_until_expiry_then_refuses_old_jwt() {
    let env = TestEnv::start().await;
    let (_, bearer) = owner(&env).await;
    let alice = Sender::new(&env.app, &bearer);
    let svc_id = add_reports(&alice).await;
    let svc_path = format!("/v1/auth/services/{svc_id}");
    let (k1_id, k1_text) = new_key(&alice, &svc_path).await;

    // Issue JWT from k1 at t0.
    let (st, tok1_body) = Sender::new(&env.app, &k1_text).post(TOKEN, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{tok1_body}");
    let jwt_old = tok1_body["access_token"].as_str().unwrap().to_owned();

    // Replace k1 with k2 at t0+5s with 60s overlap -> works_until = t0+65s.
    env.clock.advance(chrono::Duration::seconds(5));
    let (st, replaced) = alice
        .post(
            &format!("{svc_path}/keys/{k1_id}/replace"),
            json!({ "overlap_secs": 60 }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{replaced}");
    let k2_text = replaced["key"].as_str().unwrap().to_owned();

    // During overlap window (t0+10s, works_until > now): both old JWT and new JWT work.
    env.clock.advance(chrono::Duration::seconds(5));
    let (st, tok2_body) = Sender::new(&env.app, &k2_text).post(TOKEN, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{tok2_body}");
    let jwt_overlap = tok2_body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(
        Sender::new(&env.app, &jwt_old).get("/v1/auth/me").await.0,
        StatusCode::OK
    );
    assert_eq!(
        Sender::new(&env.app, &jwt_overlap)
            .get("/v1/auth/me")
            .await
            .0,
        StatusCode::OK
    );

    // At overlap expiry (t0+65s, works_until <= now): old JWT and any overlap JWT with
    // iat <= works_until are refused (fail-closed cutoff because Service JWTs carry no key id);
    // the service immediately mints a fresh token with k2.
    env.clock.advance(chrono::Duration::seconds(55));
    let (st, body) = Sender::new(&env.app, &jwt_old).get("/v1/auth/me").await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "old JWT must be refused once replaced key overlap expires: {body}"
    );
    let (st, body) = Sender::new(&env.app, &jwt_overlap).get("/v1/auth/me").await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "overlap JWT with iat <= works_until must be refused once overlap expires: {body}"
    );

    // Fresh JWT minted by k2 after works_until (t0+66s) is accepted!
    env.clock.advance(chrono::Duration::seconds(1));
    let (st, tok3_body) = Sender::new(&env.app, &k2_text).post(TOKEN, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{tok3_body}");
    let jwt_fresh = tok3_body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(
        Sender::new(&env.app, &jwt_fresh).get("/v1/auth/me").await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn another_site_refuses_both_service_keys_and_service_tokens() {
    let env = TestEnv::start().await;
    let (a, bearer) = owner(&env).await;
    let b = env.tenant("b").await;
    let alice = Sender::new(&env.app, &bearer);
    let id = add_reports(&alice).await;
    let (_, key) = new_key(&alice, &format!("/v1/auth/services/{id}")).await;
    let app = env.app_with(|builder| builder.sites(super::sites::two_sites(a, b)));
    let key = format!("Bearer {key}");
    let token = async |host: &str| {
        send_json(
            &app,
            "POST",
            TOKEN,
            &[("host", host), ("authorization", &key)],
            json!({}),
        )
        .await
    };
    let (status, _, body) = token("b.example").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_api_key");
    let (status, _, body) = token("a.example").await;
    assert_eq!(status, StatusCode::OK);
    let jwt = format!("Bearer {}", body["access_token"].as_str().unwrap());
    for credential in [&key, &jwt] {
        for (host, expected) in [
            ("b.example", StatusCode::UNAUTHORIZED),
            ("a.example", StatusCode::OK),
        ] {
            let (status, _, _) = send_get(
                &app,
                "/v1/auth/me",
                &[("host", host), ("authorization", credential)],
            )
            .await;
            assert_eq!(status, expected);
        }
    }
}

#[tokio::test]
async fn duplicate_service_does_not_return_database_details() {
    let env = TestEnv::start().await;
    let (_, bearer) = owner(&env).await;
    let alice = Sender::new(&env.app, &bearer);
    add_reports(&alice).await;
    let (status, body) = alice
        .send(
            Method::PUT,
            &format!("/v1/auth/services/{}", Uuid::now_v7()),
            json!({"client_id": "reports", "name": "Other", "audiences": [REPORTS_API]}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body, json!({"error": "conflict", "message": "conflict"}));
}
