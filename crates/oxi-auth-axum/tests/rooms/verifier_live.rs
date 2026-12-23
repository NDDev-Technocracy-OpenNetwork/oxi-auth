//! Live end-to-end check: a separate project service using only
//! `oxi-auth-verify` verifies real tokens from a running `oxi-auth-axum` over TCP and picks
//! up rotated signing keys from `/.well-known/jwks.json` without restarting.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration as StdDuration, Instant as StdInstant};

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use axum::middleware::{self, Next};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Duration;
use http_body_util::BodyExt;
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::claims::AccessTokenSpec;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::jwt::Ed25519JwtEngine;
use oxi_auth_core::keys::{
    Ed25519KeyPair, Ed25519KeyRing, KeyDomain, SIGNING_START_DELAY_SECS, sync_key_ring,
};
use oxi_auth_core::ports::{AccessKeyStore, KeyActor, NewKeyRequest, NewService, ServiceStore};
use oxi_auth_verify::{AccessPolicy, PrincipalKind, TokenVerifier};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{ALICE, AUDIENCE, ISSUER, PASSWORD, TestEnv, send_get, send_json};

/// Separate client service: depends ONLY on `axum` and
/// `oxi-auth-verify`, with no database, no Valkey, and no auth-server code.
mod client_service {
    use std::sync::Arc;

    use axum::extract::{FromRef, State};
    use axum::routing::get;
    use axum::{Json, Router};
    use oxi_auth_verify::{LocalJwksPrincipal, PrincipalKind, TokenVerifier};
    use serde_json::{Value, json};
    use uuid::Uuid;

    #[derive(Clone)]
    pub struct ProjectState {
        pub service: &'static str,
        pub tokens: TokenVerifier,
    }

    impl FromRef<ProjectState> for TokenVerifier {
        fn from_ref(state: &ProjectState) -> Self {
            state.tokens.clone()
        }
    }

    pub fn router(tokens: TokenVerifier) -> Router {
        let state = Arc::new(ProjectState {
            service: "example-template-api",
            tokens,
        });
        Router::new()
            .route("/api/whoami", get(whoami))
            .with_state(state)
    }

    async fn whoami(
        State(project): State<Arc<ProjectState>>,
        LocalJwksPrincipal { claims }: LocalJwksPrincipal,
    ) -> Json<Value> {
        let tenant_uuid = Uuid::parse_str(&claims.tenant_id).expect("canonical tenant UUID");
        // Safe lowercase UUID for `SET LOCAL app.tenant_id` in `oxi-auth-rls`.
        assert_eq!(claims.tenant_id, tenant_uuid.to_string());
        let principal_kind = match claims.principal_kind {
            PrincipalKind::Interactive => "interactive",
            PrincipalKind::Service => "service",
        };
        Json(json!({
            "service": project.service,
            "sub": claims.sub,
            "tenant_id": claims.tenant_id,
            "place_id": claims.place_id,
            "principal_kind": principal_kind,
            "kid": claims.kid,
            "sid": claims.sid,
            "scopes": claims.scopes,
        }))
    }
}

/// Real `oxi-auth-axum` bound to `127.0.0.1:0` on a dedicated thread over PostgreSQL 19.
struct LiveAuthServer {
    jwks_hits: Arc<AtomicUsize>,
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    server_thread: Option<std::thread::JoinHandle<()>>,
    /// Kept last: drops `TestDatabase` only after the TCP server and pools stop.
    env: TestEnv,
}

impl Drop for LiveAuthServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.server_thread.take() {
            let _ = thread.join();
        }
    }
}

impl LiveAuthServer {
    async fn start() -> Self {
        let env = TestEnv::start().await;
        // Persist initial `acc-v1` signer in PostgreSQL so live rotation follows the full DB flow.
        let initial_at = env.clock.now() - Duration::seconds(SIGNING_START_DELAY_SECS + 60);
        sync_key_ring(&env.pg, &env.access_ring, initial_at)
            .await
            .expect("initial access key sync");
        assert_eq!(env.access_ring.read().unwrap().active_kid(), Some("acc-v1"));

        let jwks_hits = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&jwks_hits);
        let auth_app =
            env.app
                .clone()
                .layer(middleware::from_fn(move |req: Request, next: Next| {
                    let hits = Arc::clone(&hits);
                    async move {
                        if req.uri().path() == "/.well-known/jwks.json" {
                            hits.fetch_add(1, Ordering::Relaxed);
                        }
                        next.run(req).await
                    }
                }));

        let (ready_tx, ready_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let server_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("auth server runtime");
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind live auth server");
                let addr = listener.local_addr().expect("local addr");
                let _ = ready_tx.send(addr);
                let svc = auth_app.into_make_service_with_connect_info::<SocketAddr>();
                tokio::select! {
                    _ = axum::serve(listener, svc) => {}
                    _ = stop_rx => {}
                }
            });
        });

        let addr = ready_rx.await.expect("auth server addr");
        let mut probe = TcpStream::connect(addr)
            .await
            .expect("connect to live auth server");
        probe
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("send healthz probe");
        let mut response = Vec::new();
        probe
            .read_to_end(&mut response)
            .await
            .expect("read healthz response");
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "auth server not ready: {}",
            String::from_utf8_lossy(&response)
        );
        assert_eq!(jwks_hits.load(Ordering::Relaxed), 0);

        Self {
            jwks_hits,
            addr,
            stop: Some(stop_tx),
            server_thread: Some(server_thread),
            env,
        }
    }

    fn jwks_url(&self) -> String {
        format!("http://{}/.well-known/jwks.json", self.addr)
    }

    fn jwks_hits(&self) -> usize {
        self.jwks_hits.load(Ordering::Relaxed)
    }

    async fn login(&self, tenant_id: Uuid, issue_id_token: bool) -> Value {
        let (status, _, body) = send_json(
            &self.env.app,
            "POST",
            "/v1/auth/login",
            &[],
            json!({
                "tenant_id": tenant_id,
                "identifier": ALICE,
                "password": PASSWORD,
                "issue_id_token": issue_id_token,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "login failed: {body}");
        body
    }

    async fn issue_service_token(&self, service_key: &str, audience: &str) -> String {
        let bearer = format!("Bearer {service_key}");
        let (status, _, body) = send_json(
            &self.env.app,
            "POST",
            "/v1/auth/oauth/token",
            &[(AUTHORIZATION.as_str(), bearer.as_str())],
            json!({ "audience": audience }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "oauth token failed: {body}");
        body["access_token"]
            .as_str()
            .expect("service access_token")
            .to_owned()
    }

    async fn rotate_access_key(&self, kid: &str, seed: [u8; 32]) {
        let next = Ed25519KeyPair::from_seed(kid, KeyDomain::AccessJwt, seed).unwrap();
        self.env
            .access_ring
            .write()
            .unwrap()
            .offer_signing_key(next)
            .unwrap();
        let now = self.env.clock.now();
        sync_key_ring(
            &self.env.pg,
            &self.env.access_ring,
            now - Duration::seconds(SIGNING_START_DELAY_SECS),
        )
        .await
        .expect("stage rotated access key");
        sync_key_ring(&self.env.pg, &self.env.access_ring, now)
            .await
            .expect("promote rotated access key");
        assert_eq!(self.env.access_ring.read().unwrap().active_kid(), Some(kid));
    }
}

async fn ask_client(app: &Router, authorization: Option<&str>) -> (StatusCode, Value) {
    let mut builder = Request::get("/api/whoami");
    if let Some(value) = authorization {
        builder = builder.header(AUTHORIZATION, value);
    }
    let request = builder.body(Body::empty()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).expect("JSON response");
    (status, json)
}

fn jwt_header_kid(token: &str) -> String {
    let header_b64 = token.split('.').next().expect("JWT header segment");
    let header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).unwrap()).unwrap();
    header["kid"]
        .as_str()
        .expect("kid in JWT header")
        .to_owned()
}

fn tamper_payload(token: &str) -> String {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3);
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    claims["sub"] = json!(Uuid::now_v7().to_string());
    let modified = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
    format!("{}.{}.{}", parts[0], modified, parts[2])
}

#[tokio::test]
async fn template_service_verifies_live_tokens_and_survives_key_rotation() {
    let server = LiveAuthServer::start().await;
    let tenant_a = server.env.tenant("example-alpha").await;
    let tenant_b = server.env.tenant("example-beta").await;
    let alice = server.env.alice(tenant_a).await;

    let service_id = Uuid::now_v7();
    server
        .env
        .pg
        .add_service(
            tenant_a,
            KeyActor::System,
            NewService {
                id: service_id,
                client_id: "example-worker".to_owned(),
                name: "Example Worker".to_owned(),
                audiences: BTreeSet::from([AUDIENCE.to_owned(), "other-api".to_owned()]),
            },
            &server.env.clock,
        )
        .await
        .expect("add service");
    let service_key = server
        .env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Service {
                    organization: tenant_a,
                    service: service_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &server.env.clock,
        )
        .await
        .expect("issue service key")
        .key
        .text
        .expose_secret()
        .to_owned();

    // Client project router uses ONLY `oxi-auth-verify` with the default real clock.
    let policy = AccessPolicy::new(
        ISSUER,
        AUDIENCE,
        &[PrincipalKind::Interactive, PrincipalKind::Service],
    )
    .expect("access policy");
    let verifier = TokenVerifier::new(&server.jwks_url(), policy).expect("token verifier");
    let client_app = client_service::router(verifier);

    // (a) Live human sign-in -> LocalJwksPrincipal accepts exact tenant_id, sub, Interactive.
    let login_v1 = server.login(tenant_a, true).await;
    let human_v1 = login_v1["access_token"].as_str().unwrap().to_owned();
    let id_token = login_v1["id_token_jwt"].as_str().unwrap().to_owned();
    let session_v1 = login_v1["session_id"].as_str().unwrap().to_owned();
    assert_eq!(jwt_header_kid(&human_v1), "acc-v1");

    let (status, body) = ask_client(&client_app, Some(&format!("Bearer {human_v1}"))).await;
    assert_eq!(status, StatusCode::OK, "human token rejected: {body}");
    assert_eq!(body["service"], "example-template-api");
    assert_eq!(body["sub"], alice.person_id.to_string());
    assert_eq!(body["tenant_id"], tenant_a.to_string());
    assert_eq!(body["principal_kind"], "interactive");
    assert_eq!(body["kid"], "acc-v1");
    assert_eq!(body["sid"], session_v1);
    assert_eq!(
        server.jwks_hits(),
        1,
        "first token loads JWKS once over TCP"
    );

    // (b) Live M2M service token -> LocalJwksPrincipal accepts exact tenant_id and Service.
    let service_v1 = server.issue_service_token(&service_key, AUDIENCE).await;
    assert_eq!(jwt_header_kid(&service_v1), "acc-v1");

    let (status, body) = ask_client(&client_app, Some(&format!("Bearer {service_v1}"))).await;
    assert_eq!(status, StatusCode::OK, "service token rejected: {body}");
    assert_eq!(body["sub"], "service:example-worker");
    assert_eq!(body["tenant_id"], tenant_a.to_string());
    assert_eq!(body["principal_kind"], "service");
    assert_eq!(body["kid"], "acc-v1");
    assert_eq!(body["scopes"], json!([]));
    assert_eq!(server.jwks_hits(), 1, "second token uses cached JWKS");

    // (c) Wrong audience, ID token, forged, expired, missing, non-Bearer, and wrong tenant -> 401.
    let (status, body) = ask_client(&client_app, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "missing_credentials");

    let (status, body) = ask_client(&client_app, Some("Basic dXNlcjpwYXNz")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_token");

    let wrong_audience = server.issue_service_token(&service_key, "other-api").await;

    let stranger_key = Ed25519KeyPair::from_seed("acc-v1", KeyDomain::AccessJwt, [0x99; 32])
        .expect("stranger key");
    let stranger_jwt = Ed25519JwtEngine::new(
        Arc::new(RwLock::new(Ed25519KeyRing::new(stranger_key))),
        Arc::clone(server.env.state.jwt().id_key_ring()),
        ISSUER,
        AUDIENCE,
    )
    .expect("stranger jwt engine");
    let now = server.env.clock.now();
    let sample_spec = AccessTokenSpec {
        sub: alice.person_id.to_string(),
        client_id: "web".to_owned(),
        audience: None,
        tenant_id: tenant_a,
        place_id: tenant_a,
        principal_kind: PrincipalKind::Interactive,
        sid: Some(session_v1.clone()),
        membership_ver: Some(1),
        auth_time: Some(now),
        scopes: vec![],
        amr: vec!["pwd".to_owned()],
        cnf: None,
    };
    let forged_stranger = stranger_jwt
        .issue_access_token(&sample_spec, now, Duration::minutes(15))
        .expect("stranger token");
    let tampered = tamper_payload(&human_v1);
    let expired_at = now - Duration::hours(1);
    let mut expired_spec = sample_spec;
    expired_spec.auth_time = Some(expired_at);
    let expired = server
        .env
        .state
        .jwt()
        .issue_access_token(&expired_spec, expired_at, Duration::minutes(5))
        .expect("expired token");

    for (label, bad_token) in [
        ("wrong_audience", wrong_audience),
        ("id_token_as_bearer", id_token),
        ("forged_stranger_key", forged_stranger),
        ("tampered_payload", tampered),
        ("expired_token", expired),
    ] {
        let (status, body) = ask_client(&client_app, Some(&format!("Bearer {bad_token}"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{label}: {body}");
        assert_eq!(body["error"], "invalid_token", "{label}: {body}");
    }

    // Tenant-pinned verifier refuses tokens of another organization.
    let beta_policy = AccessPolicy::new(
        ISSUER,
        AUDIENCE,
        &[PrincipalKind::Interactive, PrincipalKind::Service],
    )
    .unwrap()
    .require_tenant(&tenant_b.to_string())
    .unwrap();
    let beta_verifier = TokenVerifier::new(&server.jwks_url(), beta_policy).unwrap();
    let beta_app = client_service::router(beta_verifier);
    let (status, body) = ask_client(&beta_app, Some(&format!("Bearer {human_v1}"))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "wrong tenant: {body}");
    assert_eq!(body["error"], "invalid_token");
    assert_eq!(server.jwks_hits(), 2, "second verifier loads JWKS once");

    // (d) Live signing key (`kid`) rotation -> existing client verifier picks up `acc-v2` without restart.
    server.rotate_access_key("acc-v2", [0x22; 32]).await;
    let (_, _, jwks) = send_get(&server.env.app, "/.well-known/jwks.json", &[]).await;
    let kids: BTreeSet<&str> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key["kid"].as_str().unwrap())
        .collect();
    assert!(
        kids.contains("acc-v2") && kids.contains("acc-v1"),
        "expected both acc-v2 and retired acc-v1 in JWKS: {jwks}"
    );

    let login_v2 = server.login(tenant_a, false).await;
    let human_v2 = login_v2["access_token"].as_str().unwrap().to_owned();
    let session_v2 = login_v2["session_id"].as_str().unwrap().to_owned();
    let service_v2 = server.issue_service_token(&service_key, AUDIENCE).await;
    assert_eq!(jwt_header_kid(&human_v2), "acc-v2");
    assert_eq!(jwt_header_kid(&service_v2), "acc-v2");

    // Advance Tokio's monotonic timer past `UNKNOWN_KEY_PAUSE` (30s) without sleeping 30 real
    // seconds, then resume real time before performing live loopback HTTP reload.
    let before_jump = tokio::time::Instant::now();
    tokio::time::pause();
    tokio::time::advance(StdDuration::from_secs(31)).await;
    tokio::time::resume();
    assert!(before_jump.elapsed() >= StdDuration::from_secs(31));

    // Per the access token contract, the first token carrying an unknown kid is refused at once
    // and starts a background JWKS reload without blocking callers.
    let (status, body) = ask_client(&client_app, Some(&format!("Bearer {human_v2}"))).await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "first unknown kid: {body}"
    );
    assert_eq!(body["error"], "invalid_token");

    let deadline = StdInstant::now() + StdDuration::from_secs(5);
    let body = loop {
        let (status, body) = ask_client(&client_app, Some(&format!("Bearer {human_v2}"))).await;
        if status == StatusCode::OK {
            break body;
        }
        assert!(
            StdInstant::now() < deadline,
            "client verifier did not pick up rotated key acc-v2 in time: {status} {body}"
        );
        tokio::time::sleep(StdDuration::from_millis(20)).await;
    };
    assert_eq!(body["sub"], alice.person_id.to_string());
    assert_eq!(body["tenant_id"], tenant_a.to_string());
    assert_eq!(body["principal_kind"], "interactive");
    assert_eq!(body["kid"], "acc-v2");
    assert_eq!(body["sid"], session_v2);

    // Rotated M2M service token and still-valid retired `acc-v1` token both work without restart.
    let (status, body) = ask_client(&client_app, Some(&format!("Bearer {service_v2}"))).await;
    assert_eq!(status, StatusCode::OK, "rotated service token: {body}");
    assert_eq!(body["sub"], "service:example-worker");
    assert_eq!(body["tenant_id"], tenant_a.to_string());
    assert_eq!(body["principal_kind"], "service");
    assert_eq!(body["kid"], "acc-v2");

    let (status, body) = ask_client(&client_app, Some(&format!("Bearer {human_v1}"))).await;
    assert_eq!(status, StatusCode::OK, "retired acc-v1 overlap: {body}");
    assert_eq!(body["kid"], "acc-v1");

    assert_eq!(
        server.jwks_hits(),
        3,
        "expected initial load for client_app + beta_app + live rotation reload"
    );
}
