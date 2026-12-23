//! A route of a project that asks whether the caller may do something at a place.

use std::collections::BTreeSet;
use std::fs::Permissions;
use std::io::{Read as _, Write as _};
use std::net::TcpStream as StdTcpStream;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration as StdDuration, Instant};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_axum::{
    AuthPrincipal, AuthRouterState, HttpAuthError, OperatorDoor, TENANT_HEADER, require_access,
};
use oxi_auth_core::AuthResult;
use oxi_auth_core::access_key::{Holder, IssuedKey, KeyRow, PresentedKey, Purpose, StoredKey};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::ports::{
    AccessKeyStore, KeyActor, NewKeyRequest, NewService, ServiceStore, StoredService,
};
use oxi_auth_pg::PgAuthStore;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, send_get, send_json, sign_in};

async fn read_resource(
    State(state): State<Arc<AuthRouterState>>,
    caller: AuthPrincipal,
    AxumPath((permission, place)): AxumPath<(String, Uuid)>,
) -> Result<StatusCode, HttpAuthError> {
    require_access(&state, &caller, &permission, place).await?;
    Ok(StatusCode::OK)
}

async fn write_resource(
    State(state): State<Arc<AuthRouterState>>,
    caller: AuthPrincipal,
    AxumPath((permission, place)): AxumPath<(String, Uuid)>,
    Json(_body): Json<Value>,
) -> Result<StatusCode, HttpAuthError> {
    require_access(&state, &caller, &permission, place).await?;
    Ok(StatusCode::OK)
}

#[tokio::test]
async fn a_route_opens_for_the_right_at_that_place_only() {
    let env = TestEnv::start().await;
    let (a, b) = (env.tenant("a").await, env.tenant("b").await);
    let (left, right) = (
        env.place(a, a, "branch").await,
        env.place(a, a, "branch").await,
    );
    let bob = env
        .member(a, "bob@example.test", Some(PASSWORD), None, false)
        .await;
    env.alice(a).await;
    env.give(&bob, &["resources:write", "auth.roles.assign"], left)
        .await;
    let app = Router::new()
        .route("/{permission}/{place}", get(read_resource))
        .with_state(Arc::clone(&env.state));
    let ask = async |header: (&str, &str), permission: &str, place: Uuid| {
        let (st, _, body) = send_get(&app, &format!("/{permission}/{place}"), &[header]).await;
        (st, body["error"].as_str().unwrap_or_default().to_owned())
    };
    let answer = |st: StatusCode, code: &str| (st, code.to_owned());
    let ok = || answer(StatusCode::OK, "");
    let missing = || answer(StatusCode::FORBIDDEN, "permission_missing");
    let nowhere = || answer(StatusCode::NOT_FOUND, "not_found");

    let signed_in = sign_in(&env.app, a, "bob@example.test", PASSWORD).await;
    let by_bob = (AUTHORIZATION.as_str(), signed_in.bearer.as_str());
    assert_eq!(ask(by_bob, "resources:write", left).await, ok());
    assert_eq!(ask(by_bob, "resources:read", left).await, ok());
    assert_eq!(ask(by_bob, "resources:read", right).await, missing());
    assert_eq!(ask(by_bob, "auth.members.manage", left).await, missing());
    // The other organization and a place that does not exist look the same.
    assert_eq!(ask(by_bob, "resources:read", b).await, nowhere());
    assert_eq!(
        ask(by_bob, "resources:read", Uuid::now_v7()).await,
        nowhere()
    );
    // It asks for a fresh confirmation, and Bob has just signed in.
    assert_eq!(ask(by_bob, "auth.roles.assign", left).await, ok());
    env.clock.advance(Duration::minutes(6));
    let stale = ask(by_bob, "auth.roles.assign", left).await;
    assert_eq!(stale, answer(StatusCode::FORBIDDEN, "step_up_required"));
    assert_eq!(ask(by_bob, "resources:write", left).await, ok());
    let elsewhere = ask(by_bob, "auth.roles.assign", right).await;
    assert_eq!(
        elsewhere,
        missing(),
        "a missing right asks for no confirmation"
    );
    let signed_in = sign_in(&env.app, a, "bob@example.test", PASSWORD).await;
    let by_bob = (AUTHORIZATION.as_str(), signed_in.bearer.as_str());

    let alice = sign_in(&env.app, a, ALICE, PASSWORD).await;
    let by_alice = (AUTHORIZATION.as_str(), alice.bearer.as_str());
    assert_eq!(ask(by_alice, "resources:write", right).await, ok());
    assert_eq!(ask(by_alice, "resources:write", b).await, nowhere());

    // The role goes, and the next request knows it.
    env.take(&bob, left).await;
    assert_eq!(ask(by_bob, "resources:read", left).await, missing());
}

/// Signals once when `AuthPrincipal::read` finishes looking up either a service JWT
/// (`service_by_client_id`) or a service access key (`service_with_key`), so the slow-body test
/// can revoke the key before transmitting the JSON payload.
struct NotifyServiceLookup {
    inner: PgAuthStore,
    on_key: bool,
    notified: AtomicBool,
    seen: Arc<Notify>,
}

impl ServiceStore for NotifyServiceLookup {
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
    ) -> AuthResult<Vec<oxi_auth_core::ports::StoredService>> {
        self.inner.services_of(tenant_id, now).await
    }

    async fn service_by_id(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<oxi_auth_core::access_key::ServiceRow>> {
        self.inner.service_by_id(tenant_id, service_id, now).await
    }

    async fn service_with_key(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        key_id: Uuid,
        clock: &dyn Clock,
    ) -> AuthResult<Option<(oxi_auth_core::access_key::ServiceRow, KeyRow, DateTime<Utc>)>> {
        let out = self
            .inner
            .service_with_key(tenant_id, service_id, key_id, clock)
            .await?;
        if self.on_key && out.is_some() && !self.notified.swap(true, Ordering::SeqCst) {
            self.seen.notify_one();
        }
        Ok(out)
    }

    async fn service_by_client_id(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<oxi_auth_core::access_key::ServiceRow>> {
        let out = self
            .inner
            .service_by_client_id(tenant_id, client_id, now)
            .await?;
        if !self.on_key && out.is_some() && !self.notified.swap(true, Ordering::SeqCst) {
            self.seen.notify_one();
        }
        Ok(out)
    }
}

/// Revokes a key immediately AFTER the first extractor lookup succeeds, proving that handlers
/// (`GET /v1/auth/me` and `GET /v1/auth/keys/current`) re-check liveness before answering.
struct RevokeOnFirstLookup {
    inner: PgAuthStore,
    holder: Holder,
    key_id: Uuid,
    clock: crate::support::SharedClock,
    fired: AtomicBool,
}

impl ServiceStore for RevokeOnFirstLookup {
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
    ) -> AuthResult<Option<oxi_auth_core::access_key::ServiceRow>> {
        self.inner.service_by_id(tenant_id, service_id, now).await
    }

    async fn service_with_key(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        key_id: Uuid,
        clock: &dyn Clock,
    ) -> AuthResult<Option<(oxi_auth_core::access_key::ServiceRow, KeyRow, DateTime<Utc>)>> {
        let out = self
            .inner
            .service_with_key(tenant_id, service_id, key_id, clock)
            .await?;
        if out.is_some() && !self.fired.swap(true, Ordering::SeqCst) {
            let _ = self
                .inner
                .revoke_access_key(self.holder, self.key_id, KeyActor::System, &self.clock)
                .await?;
        }
        Ok(out)
    }

    async fn service_by_client_id(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<oxi_auth_core::access_key::ServiceRow>> {
        let out = self
            .inner
            .service_by_client_id(tenant_id, client_id, now)
            .await?;
        if out.is_some() && !self.fired.swap(true, Ordering::SeqCst) {
            let _ = self
                .inner
                .revoke_access_key(self.holder, self.key_id, KeyActor::System, &self.clock)
                .await?;
        }
        Ok(out)
    }
}

impl AccessKeyStore for RevokeOnFirstLookup {
    async fn find_key(&self, presented: &PresentedKey) -> AuthResult<Option<StoredKey>> {
        let out = self.inner.find_key(presented).await?;
        if out.is_some() && !self.fired.swap(true, Ordering::SeqCst) {
            let _ = self
                .inner
                .revoke_access_key(self.holder, self.key_id, KeyActor::System, &self.clock)
                .await?;
        }
        Ok(out)
    }

    async fn operator_key_is_live(&self, key: Uuid, now: DateTime<Utc>) -> AuthResult<bool> {
        self.inner.operator_key_is_live(key, now).await
    }

    async fn note_key_use(
        &self,
        purpose: Purpose,
        key: Uuid,
        used_at: DateTime<Utc>,
    ) -> AuthResult<()> {
        self.inner.note_key_use(purpose, key, used_at).await
    }

    async fn keys_of(&self, holder: Holder) -> AuthResult<Vec<KeyRow>> {
        self.inner.keys_of(holder).await
    }

    async fn issue_access_key(
        &self,
        request: NewKeyRequest,
        clock: &dyn Clock,
    ) -> AuthResult<IssuedKey> {
        self.inner.issue_access_key(request, clock).await
    }

    async fn replace_access_key(
        &self,
        old: Uuid,
        overlap: Duration,
        request: NewKeyRequest,
        clock: &dyn Clock,
    ) -> AuthResult<IssuedKey> {
        self.inner
            .replace_access_key(old, overlap, request, clock)
            .await
    }

    async fn revoke_access_key(
        &self,
        holder: Holder,
        key: Uuid,
        by: KeyActor,
        clock: &dyn Clock,
    ) -> AuthResult<bool> {
        self.inner.revoke_access_key(holder, key, by, clock).await
    }
}

async fn send_slow_post(
    app: Router,
    path: &str,
    bearer: &str,
    seen: Arc<Notify>,
    while_body_in_flight: impl std::future::Future<Output = ()>,
) -> StatusCode {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await;
    });

    let payload = json!({ "note": "slow" }).to_string();
    let payload_len = payload.len();
    let path_owned = path.to_owned();
    let bearer_owned = bearer.to_owned();
    let mut stream = tokio::task::spawn_blocking(move || {
        let mut s = StdTcpStream::connect(addr).unwrap();
        write!(
            s,
            "POST {path_owned} HTTP/1.1\r\n\
             Host: auth\r\n\
             Connection: close\r\n\
             Authorization: {bearer_owned}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {payload_len}\r\n\
             \r\n"
        )
        .unwrap();
        s.flush().unwrap();
        s
    })
    .await
    .unwrap();

    tokio::time::timeout(StdDuration::from_secs(10), seen.notified())
        .await
        .expect("AuthPrincipal did not finish lookup in time");

    while_body_in_flight.await;

    let status = tokio::task::spawn_blocking(move || {
        stream.write_all(payload.as_bytes()).unwrap();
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
    .unwrap();

    let _ = stop_tx.send(());
    let _ = server.await;
    status
}

#[tokio::test]
async fn require_access_refuses_service_jwt_and_service_key_revoked_during_slow_body() {
    let env = TestEnv::start().await;
    let org = env.tenant("slow-access").await;
    let branch = env.place(org, org, "branch").await;
    let svc_id = Uuid::now_v7();
    env.pg
        .add_service(
            org,
            KeyActor::System,
            NewService {
                id: svc_id,
                client_id: "reports".to_owned(),
                name: "Reports".to_owned(),
                audiences: BTreeSet::new(),
            },
            &env.clock,
        )
        .await
        .unwrap();
    let role = env.role(org, &["resources:write"]).await;
    let assign = sqlx::query(
        "INSERT INTO role_assignment (id, tenant_id, service_client_id, role_id, place_id)
         VALUES (uuidv7(), $1, $2, $3, $4)",
    )
    .bind(org)
    .bind(svc_id)
    .bind(role)
    .bind(branch);
    env.execute_as_tenant(org, assign).await.unwrap();
    let svc_holder = Holder::Service {
        organization: org,
        service: svc_id,
    };

    // 1. Service JWT revoked while JSON body is still in flight -> require_access refuses (401).
    let k1 = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: svc_holder,
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let k1_bearer = format!("Bearer {}", k1.key.text.expose_secret());
    let (st, _, tok_body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), k1_bearer.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tok_body}");
    let jwt_bearer = format!("Bearer {}", tok_body["access_token"].as_str().unwrap());

    let seen_jwt = Arc::new(Notify::new());
    let jwt_state = env.state_with(|b| {
        b.services(NotifyServiceLookup {
            inner: env.pg.clone(),
            on_key: false,
            notified: AtomicBool::new(false),
            seen: Arc::clone(&seen_jwt),
        })
    });
    let jwt_app = Router::new()
        .route("/{permission}/{place}", post(write_resource))
        .with_state(jwt_state);
    let status = send_slow_post(
        jwt_app,
        &format!("/resources:write/{branch}"),
        &jwt_bearer,
        seen_jwt,
        async {
            assert!(
                env.pg
                    .revoke_access_key(svc_holder, k1.row.id, KeyActor::System, &env.clock)
                    .await
                    .unwrap()
            );
        },
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "revoked service JWT during slow body must be refused by require_access"
    );

    // 2. Service access key revoked while JSON body is still in flight -> require_access refuses (401).
    let k2 = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: svc_holder,
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let k2_bearer = format!("Bearer {}", k2.key.text.expose_secret());

    let seen_key = Arc::new(Notify::new());
    let key_state = env.state_with(|b| {
        b.services(NotifyServiceLookup {
            inner: env.pg.clone(),
            on_key: true,
            notified: AtomicBool::new(false),
            seen: Arc::clone(&seen_key),
        })
    });
    let key_app = Router::new()
        .route("/{permission}/{place}", post(write_resource))
        .with_state(key_state);
    let status = send_slow_post(
        key_app,
        &format!("/resources:write/{branch}"),
        &k2_bearer,
        seen_key,
        async {
            assert!(
                env.pg
                    .revoke_access_key(svc_holder, k2.row.id, KeyActor::System, &env.clock)
                    .await
                    .unwrap()
            );
        },
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "revoked service access key during slow body must be refused by require_access"
    );
}

fn unix_get(socket: &Path, path: &str, headers: &[(String, String)]) -> StatusCode {
    let mut stream = StdUnixStream::connect(socket).unwrap();
    write!(stream, "GET {path} HTTP/1.0\r\nHost: door\r\n").unwrap();
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n").unwrap();
    }
    write!(stream, "\r\n").unwrap();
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
}

struct DoorHandle {
    dir: PathBuf,
    socket: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl DoorHandle {
    async fn start(state: &AuthRouterState, app: Router) -> Self {
        let dir = std::env::temp_dir().join(format!("oxi-auth-access-door-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, Permissions::from_mode(0o750)).unwrap();
        let socket = dir.join("door.sock");
        let door = OperatorDoor::new(&socket, state);
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            door.serve(app, async move {
                let _ = stop_rx.await;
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
            stop: Some(stop_tx),
            task: Some(task),
        }
    }

    async fn close(mut self) {
        self.stop.take();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn me_and_current_key_recheck_revoked_service_and_oxi_credentials() {
    let env = TestEnv::start().await;
    let org = env.tenant("recheck-me").await;
    let svc_id = Uuid::now_v7();
    env.pg
        .add_service(
            org,
            KeyActor::System,
            NewService {
                id: svc_id,
                client_id: "billing".to_owned(),
                name: "Billing".to_owned(),
                audiences: BTreeSet::new(),
            },
            &env.clock,
        )
        .await
        .unwrap();
    let svc_holder = Holder::Service {
        organization: org,
        service: svc_id,
    };

    // 1. GET /v1/auth/me with Service JWT revoked right after extractor lookup -> 401.
    let k1 = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: svc_holder,
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let k1_bearer = format!("Bearer {}", k1.key.text.expose_secret());
    let (st, _, tok) = send_json(
        &env.app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), k1_bearer.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tok}");
    let jwt_bearer = format!("Bearer {}", tok["access_token"].as_str().unwrap());
    let app = env.app_with(|b| {
        b.services(RevokeOnFirstLookup {
            inner: env.pg.clone(),
            holder: svc_holder,
            key_id: k1.row.id,
            clock: env.clock.clone(),
            fired: AtomicBool::new(false),
        })
    });
    let (st, _, body) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), jwt_bearer.as_str())],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "me must re-check service JWT: {body}"
    );

    // 2. GET /v1/auth/me with Service key revoked right after extractor lookup -> 401.
    let k2 = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: svc_holder,
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let k2_bearer = format!("Bearer {}", k2.key.text.expose_secret());
    let app = env.app_with(|b| {
        b.services(RevokeOnFirstLookup {
            inner: env.pg.clone(),
            holder: svc_holder,
            key_id: k2.row.id,
            clock: env.clock.clone(),
            fired: AtomicBool::new(false),
        })
    });
    let (st, _, body) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), k2_bearer.as_str())],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "me must re-check service key: {body}"
    );

    // 3. GET /v1/auth/keys/current with Service key revoked right after KeyCaller -> 401.
    let k3 = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: svc_holder,
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let k3_bearer = format!("Bearer {}", k3.key.text.expose_secret());
    let app = env.app_with(|b| {
        b.access_keys(RevokeOnFirstLookup {
            inner: env.pg.clone(),
            holder: svc_holder,
            key_id: k3.row.id,
            clock: env.clock.clone(),
            fired: AtomicBool::new(false),
        })
    });
    let (st, _, body) = send_get(
        &app,
        "/v1/auth/keys/current",
        &[(AUTHORIZATION.as_str(), k3_bearer.as_str())],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "keys/current must re-check service key: {body}"
    );

    // 4. GET /v1/auth/me and GET /v1/auth/keys/current with Operator key revoked right after lookup -> 401.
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
    let org_str = org.to_string();
    for (path, with_tenant) in [("/v1/auth/me", true), ("/v1/auth/keys/current", false)] {
        let nk = env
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
        let nk_bearer = format!("Bearer {}", nk.key.text.expose_secret());
        let app = env.app_with(|b| {
            b.access_keys(RevokeOnFirstLookup {
                inner: env.pg.clone(),
                holder: Holder::Operator,
                key_id: nk.row.id,
                clock: env.clock.clone(),
                fired: AtomicBool::new(false),
            })
        });
        let door = DoorHandle::start(&env.state, app).await;
        let socket = door.socket.clone();
        let mut headers = vec![(AUTHORIZATION.as_str().to_owned(), nk_bearer)];
        if with_tenant {
            headers.push((TENANT_HEADER.to_owned(), org_str.clone()));
        }
        let path_owned = path.to_owned();
        let st = tokio::task::spawn_blocking(move || unix_get(&socket, &path_owned, &headers))
            .await
            .unwrap();
        door.close().await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "{path} must re-check Operator key liveness"
        );
    }
}
