//! HTTP perimeter hardening: IP spoofing & rate-limit bypass, body size limits,
//! security headers on success and errors without input reflection, and fail-closed
//! handling of duplicate or malformed critical headers.

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HOST, ORIGIN, PRAGMA,
    REFERRER_POLICY, USER_AGENT, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::routing::get;
use chrono::{DateTime, Utc};
use futures_core::Stream;
use http_body_util::BodyExt;
use oxi_auth_axum::{
    BFF_PROOF_HEADER, MAX_AUTH_BODY_BYTES, RequireTenant, Site, Sites, TENANT_HEADER,
    TrustedProxyNet, build_auth_routes, resolve_client_ip,
};
use oxi_auth_core::ports::SessionStore;
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::screen_pin::PinProof;
use oxi_auth_core::session::{
    ActiveSessionSummary, LiveSession, NewSession, OwnSession, Presented, RefreshAttempt,
    RefreshOutcome, UnlockOutcome,
};
use oxi_auth_core::{AuthError, AuthResult};
use oxi_auth_pg::PgAuthStore;
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, extract_named_cookie_pair, send_json, sign_in};

struct ChunkedBodyStream {
    chunks: VecDeque<Vec<u8>>,
}

impl ChunkedBodyStream {
    fn from_bytes(bytes: Vec<u8>, chunk_size: usize) -> Self {
        let chunks = bytes
            .chunks(chunk_size)
            .map(ToOwned::to_owned)
            .collect::<VecDeque<_>>();
        Self { chunks }
    }
}

impl Stream for ChunkedBodyStream {
    type Item = Result<Vec<u8>, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.chunks.pop_front().map(Ok))
    }
}

/// Fault wrapper over the real PostgreSQL store to force a deterministic 500 Internal Server Error
/// and confirm security headers + non-reflection on 5xx responses.
#[derive(Clone)]
struct FailingSessionCheck {
    inner: PgAuthStore,
    secret_detail: &'static str,
}

impl SessionStore for FailingSessionCheck {
    async fn open_session(&self, session: NewSession) -> AuthResult<()> {
        self.inner.open_session(session).await
    }

    async fn check_session(
        &self,
        _tenant_id: Uuid,
        _session_id: Uuid,
        _now: DateTime<Utc>,
    ) -> AuthResult<Option<LiveSession>> {
        Err(AuthError::Serialization(self.secret_detail.to_owned()))
    }

    async fn refresh_session(&self, attempt: RefreshAttempt) -> AuthResult<RefreshOutcome> {
        self.inner.refresh_session(attempt).await
    }

    async fn identify(&self, attempt: &RefreshAttempt) -> AuthResult<Option<Presented>> {
        self.inner.identify(attempt).await
    }

    async fn lock_screen(
        &self,
        tenant_id: Uuid,
        person_id: Uuid,
        session_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        self.inner
            .lock_screen(tenant_id, person_id, session_id, now)
            .await
    }

    async fn unlock_screen_with_proof(
        &self,
        tenant_id: Uuid,
        session_id: Uuid,
        person_id: Uuid,
        proof: PinProof,
    ) -> AuthResult<UnlockOutcome> {
        self.inner
            .unlock_screen_with_proof(tenant_id, session_id, person_id, proof)
            .await
    }

    async fn sessions_of(
        &self,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<OwnSession>> {
        self.inner.sessions_of(person_id, now).await
    }

    async fn revoke_own_session(
        &self,
        person_id: Uuid,
        session_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<Uuid>> {
        self.inner
            .revoke_own_session(person_id, session_id, reason, now)
            .await
    }

    async fn revoke_session(
        &self,
        tenant_id: Uuid,
        owner: Option<Uuid>,
        session_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        self.inner
            .revoke_session(tenant_id, owner, session_id, reason, now)
            .await
    }

    async fn revoke_sessions_of(
        &self,
        person_id: Uuid,
        reason: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<u64> {
        self.inner.revoke_sessions_of(person_id, reason, now).await
    }

    async fn list_active_sessions_of(
        &self,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<ActiveSessionSummary>> {
        self.inner.list_active_sessions_of(person_id, now).await
    }

    async fn health_check(&self) -> AuthResult<()> {
        self.inner.health_check().await
    }
}

async fn send_raw(
    router: &Router,
    mut req: Request<Body>,
    peer: Option<SocketAddr>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    if let Some(addr) = peer {
        req.extensions_mut().insert(ConnectInfo(addr));
    }
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("collect response body")
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

fn assert_strict_security_headers(headers: &HeaderMap, context: &str) {
    assert_eq!(
        headers
            .get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff"),
        "{context}: missing X-Content-Type-Options: nosniff"
    );
    assert_eq!(
        headers.get(X_FRAME_OPTIONS).and_then(|v| v.to_str().ok()),
        Some("DENY"),
        "{context}: missing X-Frame-Options: DENY"
    );
    assert_eq!(
        headers.get(REFERRER_POLICY).and_then(|v| v.to_str().ok()),
        Some("no-referrer"),
        "{context}: missing Referrer-Policy: no-referrer"
    );
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "{context}: missing Cache-Control: no-store"
    );
    assert_eq!(
        headers.get(PRAGMA).and_then(|v| v.to_str().ok()),
        Some("no-cache"),
        "{context}: missing Pragma: no-cache"
    );
}

#[tokio::test]
async fn ip_spoofing_chains_ipv4_mapped_v6_and_untrusted_peers_cannot_bypass_rate_limit() {
    // 1. TrustedProxyNet canonicalizes IPv4-mapped IPv6 CIDRs consistently with to_canonical().
    let v4_net: TrustedProxyNet = "127.0.0.1/32".parse().expect("v4 CIDR");
    let mapped_host: TrustedProxyNet = "::ffff:127.0.0.1/128".parse().expect("mapped host CIDR");
    let mapped_subnet: TrustedProxyNet = "::ffff:10.0.0.0/104".parse().expect("mapped /104 CIDR");
    let v4_loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let v6_mapped_loopback = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    let v4_proxy = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 5));
    let v6_mapped_proxy = IpAddr::V6(Ipv4Addr::new(10, 42, 0, 5).to_ipv6_mapped());

    assert!(v4_net.contains(&v4_loopback));
    assert!(v4_net.contains(&v6_mapped_loopback));
    assert!(
        mapped_host.contains(&v4_loopback),
        "::ffff:127.0.0.1/128 must match canonical 127.0.0.1"
    );
    assert!(
        mapped_host.contains(&v6_mapped_loopback),
        "::ffff:127.0.0.1/128 must match ::ffff:127.0.0.1"
    );
    assert!(
        mapped_subnet.contains(&v4_proxy),
        "::ffff:10.0.0.0/104 must match 10.42.0.5"
    );
    assert!(
        mapped_subnet.contains(&v6_mapped_proxy),
        "::ffff:10.0.0.0/104 must match ::ffff:10.42.0.5"
    );
    assert!(!mapped_subnet.contains(&IpAddr::V4(Ipv4Addr::new(11, 0, 0, 1))));

    // Out-of-bounds prefix_len constructed directly via enum variants MUST fail closed (false).
    let bad_v4_prefix = TrustedProxyNet::V4 {
        network: Ipv4Addr::LOCALHOST,
        prefix_len: 33,
    };
    let bad_v6_prefix = TrustedProxyNet::V6 {
        network: Ipv6Addr::LOCALHOST,
        prefix_len: 129,
    };
    assert!(
        !bad_v4_prefix.contains(&v4_loopback),
        "V4 prefix_len > 32 must fail closed"
    );
    assert!(
        !bad_v6_prefix.contains(&IpAddr::V6(Ipv6Addr::LOCALHOST)),
        "V6 prefix_len > 128 must fail closed"
    );

    // 2. resolve_client_ip unit matrix: spoofed left XFF, untrusted peer, Forwarded, duplicate X-Real-IP.
    let trusted = vec![mapped_subnet];
    let trusted_peer = Some(SocketAddr::new(v6_mapped_proxy, 443));
    let untrusted_peer_v4 = Some(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)),
        5555,
    ));
    let untrusted_peer_v6_mapped = Some(SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(203, 0, 113, 9).to_ipv6_mapped()),
        6666,
    ));

    // Spoofed left IP + real client + inner trusted proxy on right.
    let mut headers = HeaderMap::new();
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_static("1.1.1.1, 198.51.100.77, 10.0.0.2"),
    );
    assert_eq!(
        resolve_client_ip(trusted_peer, &headers, &trusted),
        "198.51.100.77"
    );

    // Multiple X-Forwarded-For header lines with spoofed first line.
    let mut multi_xff = HeaderMap::new();
    multi_xff.append("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
    multi_xff.append(
        "x-forwarded-for",
        HeaderValue::from_static("::ffff:198.51.100.77, ::ffff:10.0.0.9"),
    );
    assert_eq!(
        resolve_client_ip(trusted_peer, &multi_xff, &trusted),
        "198.51.100.77"
    );

    // Untrusted peer sending X-Forwarded-For, X-Real-IP, and Forwarded CANNOT spoof its IP.
    let mut spoofed = HeaderMap::new();
    spoofed.insert("x-forwarded-for", HeaderValue::from_static("198.51.100.1"));
    spoofed.insert("x-real-ip", HeaderValue::from_static("198.51.100.2"));
    spoofed.insert("forwarded", HeaderValue::from_static("for=198.51.100.3"));
    assert_eq!(
        resolve_client_ip(untrusted_peer_v4, &spoofed, &trusted),
        "203.0.113.9"
    );
    assert_eq!(
        resolve_client_ip(untrusted_peer_v6_mapped, &spoofed, &trusted),
        "203.0.113.9"
    );

    // RFC 7239 Forwarded is not trusted even from a trusted peer.
    let mut only_forwarded = HeaderMap::new();
    only_forwarded.insert("forwarded", HeaderValue::from_static("for=198.51.100.3"));
    assert_eq!(
        resolve_client_ip(trusted_peer, &only_forwarded, &trusted),
        "10.42.0.5"
    );

    // Duplicate X-Real-IP headers from a trusted proxy MUST fail closed to peer IP,
    // never trusting the first (attacker-supplied) header.
    let mut dup_real_ip = HeaderMap::new();
    dup_real_ip.append("x-real-ip", HeaderValue::from_static("1.1.1.1"));
    dup_real_ip.append("x-real-ip", HeaderValue::from_static("198.51.100.77"));
    assert_eq!(
        resolve_client_ip(trusted_peer, &dup_real_ip, &trusted),
        "10.42.0.5",
        "duplicate X-Real-IP must fail closed to peer IP"
    );

    // Undocumented X-Real-IP without X-Forwarded-For is ignored even from a trusted proxy (falls back to peer IP).
    let mut single_real_ip = HeaderMap::new();
    single_real_ip.insert(
        "x-real-ip",
        HeaderValue::from_static("::ffff:198.51.100.77"),
    );
    assert_eq!(
        resolve_client_ip(trusted_peer, &single_real_ip, &trusted),
        "10.42.0.5"
    );

    // 3. End-to-end HTTP rate-limit test on real PostgreSQL + Valkey with ConnectInfo<SocketAddr>.
    let env = TestEnv::start().await;
    let app = env.app_with(|b| {
        b.trusted_proxies(vec![mapped_subnet])
            .network_failures(RateLimitPolicy {
                max_requests: 3,
                window_secs: 60,
            })
    });

    let bad_recovery_body = || {
        serde_json::to_vec(&serde_json::json!({
            "recovery_token": "nonexistent-recovery-token-for-rate-limit",
            "new_password": "Valid-Password-Check-2026-Strong!"
        }))
        .expect("json")
    };

    // 3a. Untrusted peer tries to bypass network_failures by rotating XFF, X-Real-IP, and Forwarded.
    let attacker_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)), 40001);
    let attacker_v6_mapped = SocketAddr::new(
        IpAddr::V6(Ipv4Addr::new(203, 0, 113, 50).to_ipv6_mapped()),
        40002,
    );
    for attempt in 1..=3 {
        let fake_ip = format!("198.51.100.{attempt}");
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/recovery/password")
            .header(CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", fake_ip.as_str())
            .header("x-real-ip", fake_ip.as_str())
            .header("forwarded", format!("for={fake_ip}"))
            .body(Body::from(bad_recovery_body()))
            .expect("request");
        let (status, _, _) = send_raw(&app, req, Some(attacker_v4)).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt} should fail auth before hitting limit"
        );
    }

    // 4th attempt from untrusted IPv4 with another spoofed XFF MUST hit 429.
    let req_4th = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/recovery/password")
        .header(CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", "198.51.100.250")
        .header("x-real-ip", "198.51.100.251")
        .header("forwarded", "for=198.51.100.252")
        .body(Body::from(bad_recovery_body()))
        .expect("request");
    let (status_4th, headers_4th, _) = send_raw(&app, req_4th, Some(attacker_v4)).await;
    assert_eq!(status_4th, StatusCode::TOO_MANY_REQUESTS);
    assert_strict_security_headers(&headers_4th, "429 untrusted peer");

    // Same attacker arriving as IPv4-mapped IPv6 MUST share the exact same 429 bucket!
    let req_mapped = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/recovery/password")
        .header(CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", "198.51.100.253")
        .body(Body::from(bad_recovery_body()))
        .expect("request");
    let (status_mapped, _, _) = send_raw(&app, req_mapped, Some(attacker_v6_mapped)).await;
    assert_eq!(
        status_mapped,
        StatusCode::TOO_MANY_REQUESTS,
        "::ffff:203.0.113.50 must hit the same rate-limit bucket as 203.0.113.50"
    );

    // 3b. Client behind trusted proxy rotates spoofed leftmost XFF hop: real right-most untrusted hop is still rate-limited.
    let proxy_peer = SocketAddr::new(v6_mapped_proxy, 443);
    for attempt in 1..=3 {
        let xff = format!("192.0.2.{attempt}, 198.51.100.88, 10.0.0.2");
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/recovery/password")
            .header(CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", xff)
            .body(Body::from(bad_recovery_body()))
            .expect("request");
        let (status, _, _) = send_raw(&app, req, Some(proxy_peer)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // 4th attempt with a fresh spoofed left IP still hits 429 for 198.51.100.88!
    let req_spoofed_chain = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/recovery/password")
        .header(CONTENT_TYPE, "application/json")
        .header(
            "x-forwarded-for",
            "192.0.2.200, ::ffff:198.51.100.88, 10.0.0.3",
        )
        .body(Body::from(bad_recovery_body()))
        .expect("request");
    let (status_chain, _, _) = send_raw(&app, req_spoofed_chain, Some(proxy_peer)).await;
    assert_eq!(
        status_chain,
        StatusCode::TOO_MANY_REQUESTS,
        "spoofed left XFF hop must not bypass rate limit for real client IP"
    );

    // A genuinely different client behind the same trusted proxy is NOT blocked.
    let req_other_client = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/recovery/password")
        .header(CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", "198.51.100.89, 10.0.0.3")
        .body(Body::from(bad_recovery_body()))
        .expect("request");
    let (status_other, _, _) = send_raw(&app, req_other_client, Some(proxy_peer)).await;
    assert_eq!(
        status_other,
        StatusCode::UNAUTHORIZED,
        "distinct client behind trusted proxy must have its own rate-limit bucket"
    );
}

#[tokio::test]
async fn oversized_json_bodies_are_rejected_with_413_and_security_headers() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("body-limit-org").await;
    env.alice(tenant).await;
    let signed = sign_in(&env.app, tenant, ALICE, PASSWORD).await;

    let padding = "x".repeat(MAX_AUTH_BODY_BYTES + 2048);
    let cases: [(&str, Option<&str>, Vec<u8>); 3] = [
        (
            "/v1/auth/login",
            None,
            serde_json::to_vec(&serde_json::json!({
                "tenant_id": tenant,
                "identifier": ALICE,
                "password": padding
            }))
            .expect("json"),
        ),
        (
            "/v1/auth/recovery/password",
            None,
            serde_json::to_vec(&serde_json::json!({
                "recovery_token": padding,
                "new_password": "Valid-Password-2026!"
            }))
            .expect("json"),
        ),
        (
            "/v1/auth/consents/accept",
            Some(signed.bearer.as_str()),
            serde_json::to_vec(&serde_json::json!({
                "code": "privacy",
                "of_organization": false,
                "version": 1,
                "language": "en",
                "request": padding
            }))
            .expect("json"),
        ),
    ];

    for (path, auth, payload) in cases {
        assert!(
            payload.len() > MAX_AUTH_BODY_BYTES,
            "{path}: test payload must exceed MAX_AUTH_BODY_BYTES"
        );

        // A. Explicit Content-Length > 64 KiB.
        let mut with_cl = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, payload.len());
        if let Some(bearer) = auth {
            with_cl = with_cl.header(AUTHORIZATION, bearer);
        }
        let (status, headers, _) = send_raw(
            &env.app,
            with_cl.body(Body::from(payload.clone())).expect("request"),
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "{path} with Content-Length must return 413"
        );
        assert_strict_security_headers(&headers, &format!("413 Content-Length {path}"));

        // B. Streaming/chunked body WITHOUT Content-Length (unknown size_hint) > 64 KiB.
        let mut chunked = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(CONTENT_TYPE, "application/json");
        if let Some(bearer) = auth {
            chunked = chunked.header(AUTHORIZATION, bearer);
        }
        let stream = ChunkedBodyStream::from_bytes(payload, 8 * 1024);
        let (status, headers, _) = send_raw(
            &env.app,
            chunked.body(Body::from_stream(stream)).expect("request"),
            None,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE,
            "{path} streaming chunked body must return 413"
        );
        assert_strict_security_headers(&headers, &format!("413 chunked {path}"));
    }
}

#[tokio::test]
async fn security_headers_present_on_success_and_all_errors_with_zero_input_reflection() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("sec-headers-org").await;
    env.alice(tenant).await;
    let signed = sign_in(&env.app, tenant, ALICE, PASSWORD).await;

    const SENTINEL_ORIGIN: &str = "https://sentinel-origin-no-reflect.example";
    const SENTINEL_HOST: &str = "sentinel-host-no-reflect.example";
    const SENTINEL_UA: &str = "SentinelUA-NoReflect-991827";
    const SENTINEL_XFF: &str = "sentinel-xff-no-reflect-value";
    const SENTINEL_TOKEN: &str = "sentinel-token-no-reflect-882716";
    const SENTINEL_COOKIE: &str = "sentinel-cookie-no-reflect-771625";
    const SENTINEL_TENANT: &str = "sentinel-tenant-no-reflect-661524";
    const SENTINEL_INTERNAL: &str = "sentinel-internal-pg-secret-551423";

    let assert_no_reflection = |headers: &HeaderMap, body: &[u8], context: &str| {
        let body_text = String::from_utf8_lossy(body);
        let header_dump = headers
            .iter()
            .map(|(k, v)| format!("{k}: {}", String::from_utf8_lossy(v.as_bytes())))
            .collect::<Vec<_>>()
            .join("\n");
        for sentinel in [
            SENTINEL_ORIGIN,
            SENTINEL_HOST,
            SENTINEL_UA,
            SENTINEL_XFF,
            SENTINEL_TOKEN,
            SENTINEL_COOKIE,
            SENTINEL_TENANT,
            SENTINEL_INTERNAL,
        ] {
            assert!(
                !body_text.contains(sentinel),
                "{context}: response body reflected sentinel '{sentinel}': {body_text}"
            );
            assert!(
                !header_dump.contains(sentinel),
                "{context}: response headers reflected sentinel '{sentinel}': {header_dump}"
            );
        }
    };

    // 200 OK (/v1/auth/me)
    let req_200 = Request::builder()
        .method(Method::GET)
        .uri("/v1/auth/me")
        .header(AUTHORIZATION, &signed.bearer)
        .header(USER_AGENT, SENTINEL_UA)
        .header("x-forwarded-for", SENTINEL_XFF)
        .body(Body::empty())
        .expect("req");
    let (status, headers, body) = send_raw(&env.app, req_200, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_strict_security_headers(&headers, "200 /v1/auth/me");
    assert_no_reflection(&headers, &body, "200 /v1/auth/me");

    // 400 Bad Request (malformed X-Tenant-Id sentinel)
    let req_400 = Request::builder()
        .method(Method::GET)
        .uri("/v1/auth/me")
        .header(AUTHORIZATION, &signed.bearer)
        .header(TENANT_HEADER, SENTINEL_TENANT)
        .header(USER_AGENT, SENTINEL_UA)
        .body(Body::empty())
        .expect("req");
    let (status, headers, body) = send_raw(&env.app, req_400, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_strict_security_headers(&headers, "400 invalid X-Tenant-Id");
    assert_no_reflection(&headers, &body, "400 invalid X-Tenant-Id");

    // 401 Unauthorized (bad bearer token + bad cookie)
    let req_401 = Request::builder()
        .method(Method::GET)
        .uri("/v1/auth/me")
        .header(AUTHORIZATION, format!("Bearer {SENTINEL_TOKEN}"))
        .header(COOKIE, format!("__Host-oxi_refresh={SENTINEL_COOKIE}"))
        .header(USER_AGENT, SENTINEL_UA)
        .header("x-forwarded-for", SENTINEL_XFF)
        .body(Body::empty())
        .expect("req");
    let (status, headers, body) = send_raw(&env.app, req_401, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_strict_security_headers(&headers, "401 /v1/auth/me");
    assert_no_reflection(&headers, &body, "401 /v1/auth/me");

    // 403 Forbidden (cross-site Origin mismatch)
    let req_403 = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .header(HOST, SENTINEL_HOST)
        .header(ORIGIN, SENTINEL_ORIGIN)
        .header("sec-fetch-site", "cross-site")
        .header(USER_AGENT, SENTINEL_UA)
        .body(Body::from("{}"))
        .expect("req");
    let (status, headers, body) = send_raw(&env.app, req_403, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_strict_security_headers(&headers, "403 cross-site");
    assert_no_reflection(&headers, &body, "403 cross-site");

    // 413 Payload Too Large
    let big = format!(
        r#"{{"identifier":"{}"}}"#,
        "a".repeat(MAX_AUTH_BODY_BYTES + 100)
    );
    let req_413 = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .header(CONTENT_LENGTH, big.len())
        .header(USER_AGENT, SENTINEL_UA)
        .header("x-forwarded-for", SENTINEL_XFF)
        .body(Body::from(big))
        .expect("req");
    let (status, headers, body) = send_raw(&env.app, req_413, None).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_strict_security_headers(&headers, "413 /v1/auth/login");
    assert_no_reflection(&headers, &body, "413 /v1/auth/login");

    // 429 Too Many Requests
    let limited_app = env.app_with(|b| {
        b.network_failures(RateLimitPolicy {
            max_requests: 1,
            window_secs: 60,
        })
    });
    let peer = Some(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)),
        41234,
    ));
    let make_429_req = || {
        Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/recovery/password")
            .header(CONTENT_TYPE, "application/json")
            .header(USER_AGENT, SENTINEL_UA)
            .header("x-forwarded-for", SENTINEL_XFF)
            .body(Body::from(
                r#"{"recovery_token":"bad","new_password":"Valid-Password-2026!"}"#,
            ))
            .expect("req")
    };
    let (first_status, _, _) = send_raw(&limited_app, make_429_req(), peer).await;
    assert_eq!(first_status, StatusCode::UNAUTHORIZED);
    let (status_429, headers_429, body_429) = send_raw(&limited_app, make_429_req(), peer).await;
    assert_eq!(status_429, StatusCode::TOO_MANY_REQUESTS);
    assert_strict_security_headers(&headers_429, "429 /v1/auth/recovery/password");
    assert_no_reflection(&headers_429, &body_429, "429 /v1/auth/recovery/password");

    // 500 Internal Server Error (forced store Serialization error)
    let failing_app = env.app_with(|b| {
        b.sessions(FailingSessionCheck {
            inner: env.pg.clone(),
            secret_detail: SENTINEL_INTERNAL,
        })
    });
    let req_500 = Request::builder()
        .method(Method::GET)
        .uri("/v1/auth/me")
        .header(AUTHORIZATION, &signed.bearer)
        .header(USER_AGENT, SENTINEL_UA)
        .header("x-forwarded-for", SENTINEL_XFF)
        .body(Body::empty())
        .expect("req");
    let (status_500, headers_500, body_500) = send_raw(&failing_app, req_500, None).await;
    assert_eq!(status_500, StatusCode::INTERNAL_SERVER_ERROR);
    assert_strict_security_headers(&headers_500, "500 /v1/auth/me");
    assert_no_reflection(&headers_500, &body_500, "500 /v1/auth/me");

    // JWKS: 200 OK keeps cacheability + nosniff; error response on JWKS MUST get Cache-Control: no-store.
    let req_jwks_ok = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/jwks.json")
        .body(Body::empty())
        .expect("req");
    let (status_jwks, headers_jwks, _) = send_raw(&env.app, req_jwks_ok, None).await;
    assert_eq!(status_jwks, StatusCode::OK);
    assert_eq!(
        headers_jwks
            .get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(
        headers_jwks
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("max-age=")),
        "200 JWKS should keep max-age Cache-Control"
    );

    let req_jwks_err = Request::builder()
        .method(Method::GET)
        .uri("/.well-known/jwks.json")
        .header(HOST, "auth.example.test")
        .header(HOST, "evil.example")
        .body(Body::empty())
        .expect("req");
    let (status_jwks_err, headers_jwks_err, _) = send_raw(&env.app, req_jwks_err, None).await;
    assert_eq!(status_jwks_err, StatusCode::BAD_REQUEST);
    assert_strict_security_headers(&headers_jwks_err, "400 /.well-known/jwks.json");

    // 404 Not Found on standalone build_router MUST carry strict security headers and never reflect input.
    let req_404 = Request::builder()
        .method(Method::GET)
        .uri("/v1/auth/nonexistent-route-404-probe")
        .header(USER_AGENT, SENTINEL_UA)
        .header("x-forwarded-for", SENTINEL_XFF)
        .body(Body::empty())
        .expect("req");
    let (status_404, headers_404, body_404) = send_raw(&env.app, req_404, None).await;
    assert_eq!(status_404, StatusCode::NOT_FOUND);
    assert_strict_security_headers(&headers_404, "404 standalone fallback");
    assert_no_reflection(&headers_404, &body_404, "404 standalone fallback");

    // Embedded build_auth_routes MUST NOT overwrite headers on host application's own routes.
    let embedded_host = Router::new()
        .route("/host-asset", get(|| async { "host-ok" }))
        .merge(build_auth_routes(Arc::clone(&env.state)));
    let req_host = Request::builder()
        .method(Method::GET)
        .uri("/host-asset")
        .body(Body::empty())
        .expect("req");
    let (status_host, headers_host, _) = send_raw(&embedded_host, req_host, None).await;
    assert_eq!(status_host, StatusCode::OK);
    assert!(
        headers_host.get(CACHE_CONTROL).is_none(),
        "build_auth_routes must not inject Cache-Control onto host service routes"
    );
}

#[tokio::test]
async fn duplicate_and_malformed_critical_headers_fail_closed_without_500() {
    let env = TestEnv::start().await;
    let tenant_a = env.tenant("hdr-org-a").await;
    let tenant_b = env.tenant("hdr-org-b").await;
    env.alice(tenant_a).await;

    // Sign in and capture both access token and refresh cookie.
    let (login_status, login_headers, login_body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": ALICE,
            "password": PASSWORD
        }),
    )
    .await;
    assert_eq!(login_status, StatusCode::OK, "{login_body}");
    let bearer = format!(
        "Bearer {}",
        login_body["access_token"].as_str().expect("access_token")
    );
    let refresh_cookie_name = env.state.refresh_cookie().name().to_owned();
    let refresh_cookie_pair = extract_named_cookie_pair(&login_headers, &refresh_cookie_name);

    // Mount a route that uses RequireTenant directly (testing extractor defense-in-depth outside build_auth_routes).
    let guard_router =
        Router::new()
            .route(
                "/guarded",
                get(
                    |RequireTenant { tenant_id, .. }: RequireTenant| async move {
                        tenant_id.to_string()
                    },
                ),
            )
            .with_state(Arc::clone(&env.state));

    let non_utf8 = HeaderValue::from_bytes(&[0xff, 0xfe, 0x80]).expect("raw non-utf8 bytes");

    // 1. X-Tenant-Id: duplicate, empty, whitespace, non-UTF-8 on BOTH RequireTenant and auth routes.
    let dup_tenant_guard = Request::builder()
        .method(Method::GET)
        .uri("/guarded")
        .header(AUTHORIZATION, &bearer)
        .header(TENANT_HEADER, tenant_a.to_string())
        .header(TENANT_HEADER, tenant_b.to_string())
        .body(Body::empty())
        .expect("req");
    let (st, _, _) = send_raw(&guard_router, dup_tenant_guard, None).await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "RequireTenant must reject duplicate X-Tenant-Id headers"
    );

    for (label, values) in [
        (
            "duplicate distinct X-Tenant-Id",
            vec![
                HeaderValue::from_str(&tenant_a.to_string()).expect("hdr"),
                HeaderValue::from_str(&tenant_b.to_string()).expect("hdr"),
            ],
        ),
        (
            "duplicate identical X-Tenant-Id",
            vec![
                HeaderValue::from_str(&tenant_a.to_string()).expect("hdr"),
                HeaderValue::from_str(&tenant_a.to_string()).expect("hdr"),
            ],
        ),
        ("empty X-Tenant-Id", vec![HeaderValue::from_static("")]),
        (
            "whitespace X-Tenant-Id",
            vec![HeaderValue::from_static("   ")],
        ),
        ("non-UTF-8 X-Tenant-Id", vec![non_utf8.clone()]),
    ] {
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/v1/auth/me")
            .header(AUTHORIZATION, &bearer)
            .body(Body::empty())
            .expect("req");
        for v in values {
            req.headers_mut()
                .append(HeaderName::from_static(TENANT_HEADER), v);
        }
        let (st, headers, _) = send_raw(&env.app, req, None).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "{label} must fail closed with 400"
        );
        assert_strict_security_headers(&headers, label);
    }

    // 2. Host: duplicate, empty, whitespace, non-UTF-8; plus multi-site CurrentSite check.
    for (label, values) in [
        (
            "duplicate Host",
            vec![
                HeaderValue::from_static("auth.example.test"),
                HeaderValue::from_static("evil.example"),
            ],
        ),
        ("empty Host", vec![HeaderValue::from_static("")]),
        (
            "whitespace Host",
            vec![HeaderValue::from_static("auth.example.test evil.example")],
        ),
        ("non-UTF-8 Host", vec![non_utf8.clone()]),
    ] {
        let mut req = Request::builder()
            .method(Method::GET)
            .uri("/v1/auth/me")
            .header(AUTHORIZATION, &bearer)
            .body(Body::empty())
            .expect("req");
        for v in values {
            req.headers_mut().append(HOST, v);
        }
        let (st, headers, _) = send_raw(&env.app, req, None).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "{label} must fail closed with 400"
        );
        assert_strict_security_headers(&headers, label);
    }

    // Multi-site CurrentSite with duplicate Host on login also fails closed.
    let multi_site_app = env.app_with(|b| {
        b.sites(
            Sites::new(vec![
                Site::new("https://a.example").expect("site a"),
                Site::new("https://b.example").expect("site b"),
            ])
            .expect("sites"),
        )
    });
    let mut dup_host_multi = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "tenant_id": tenant_a,
                "identifier": ALICE,
                "password": PASSWORD
            })
            .to_string(),
        ))
        .expect("req");
    dup_host_multi
        .headers_mut()
        .append(HOST, HeaderValue::from_static("a.example"));
    dup_host_multi
        .headers_mut()
        .append(HOST, HeaderValue::from_static("b.example"));
    let (st, _, _) = send_raw(&multi_site_app, dup_host_multi, None).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 3. Origin & Sec-Fetch-Site: duplicate, empty, non-UTF-8 MUST fail closed (closing tower-http empty-Origin bypass!).
    for (label, header_name, values) in [
        (
            "duplicate Origin (trusted + evil)",
            ORIGIN,
            vec![
                HeaderValue::from_static("https://auth.example.test"),
                HeaderValue::from_static("https://evil.example"),
            ],
        ),
        ("empty Origin", ORIGIN, vec![HeaderValue::from_static("")]),
        ("non-UTF-8 Origin", ORIGIN, vec![non_utf8.clone()]),
        (
            "duplicate Sec-Fetch-Site",
            HeaderName::from_static("sec-fetch-site"),
            vec![
                HeaderValue::from_static("same-origin"),
                HeaderValue::from_static("cross-site"),
            ],
        ),
        (
            "empty Sec-Fetch-Site",
            HeaderName::from_static("sec-fetch-site"),
            vec![HeaderValue::from_static("")],
        ),
        (
            "non-UTF-8 Sec-Fetch-Site",
            HeaderName::from_static("sec-fetch-site"),
            vec![non_utf8.clone()],
        ),
    ] {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/login")
            .header(CONTENT_TYPE, "application/json")
            .header(HOST, "auth.example.test")
            .body(Body::from(
                serde_json::json!({
                    "tenant_id": tenant_a,
                    "identifier": ALICE,
                    "password": PASSWORD
                })
                .to_string(),
            ))
            .expect("req");
        for v in values {
            req.headers_mut().append(header_name.clone(), v);
        }
        let (st, headers, _) = send_raw(&env.app, req, None).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "{label} must fail closed with 400 (never 200 or 500)"
        );
        assert_strict_security_headers(&headers, label);
    }

    // 4. Duplicate Authorization header MUST fail closed.
    let mut dup_auth = Request::builder()
        .method(Method::GET)
        .uri("/v1/auth/me")
        .body(Body::empty())
        .expect("req");
    dup_auth
        .headers_mut()
        .append(AUTHORIZATION, HeaderValue::from_str(&bearer).expect("hdr"));
    dup_auth
        .headers_mut()
        .append(AUTHORIZATION, HeaderValue::from_static("Bearer forged"));
    let (st, headers, _) = send_raw(&env.app, dup_auth, None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_strict_security_headers(&headers, "duplicate Authorization");

    // 5. Cookie: duplicate same-name auth cookie (same header & split headers) fails closed with
    //    400 mixed_credentials_rejected, while non-UTF-8 auth cookie and empty Cookie fail closed
    //    with 401 (never 200, never 500), and legitimate HTTP/2 distinct split cookies STILL
    //    succeed with 200 OK.
    let invalid_cookie_cases: [(&str, Vec<HeaderValue>, StatusCode); 4] = [
        (
            "duplicate refresh cookie in one header",
            vec![
                HeaderValue::from_str(&format!(
                    "{refresh_cookie_pair}; {refresh_cookie_name}=attacker-shadow"
                ))
                .expect("hdr"),
            ],
            StatusCode::BAD_REQUEST,
        ),
        (
            "duplicate refresh cookie across two Cookie headers",
            vec![
                HeaderValue::from_str(&refresh_cookie_pair).expect("hdr"),
                HeaderValue::from_str(&format!("{refresh_cookie_name}=attacker-shadow"))
                    .expect("hdr"),
            ],
            StatusCode::BAD_REQUEST,
        ),
        (
            "non-UTF-8 refresh cookie value",
            vec![
                HeaderValue::from_bytes(
                    [refresh_cookie_name.as_bytes(), b"=", &[0xff, 0xfe]]
                        .concat()
                        .as_slice(),
                )
                .expect("hdr"),
            ],
            StatusCode::UNAUTHORIZED,
        ),
        (
            "empty Cookie header",
            vec![HeaderValue::from_static("")],
            StatusCode::UNAUTHORIZED,
        ),
    ];

    for (label, cookie_headers, expected_status) in invalid_cookie_cases {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/v1/auth/refresh")
            .header(CONTENT_TYPE, "application/json")
            .header(HOST, "auth.example.test")
            .header(ORIGIN, "https://auth.example.test")
            .header("sec-fetch-site", "same-origin")
            .body(Body::from("{}"))
            .expect("req");
        for v in cookie_headers {
            req.headers_mut().append(COOKIE, v);
        }
        let (st, headers, _) = send_raw(&env.app, req, None).await;
        assert_eq!(
            st, expected_status,
            "{label} must fail closed with {expected_status}"
        );
        assert_strict_security_headers(&headers, label);
    }

    // Legitimate HTTP/2 split distinct cookies (sibling non-UTF-8 cookie + our valid refresh cookie) MUST pass!
    let mut split_valid = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/refresh")
        .header(CONTENT_TYPE, "application/json")
        .header(HOST, "auth.example.test")
        .header(ORIGIN, "https://auth.example.test")
        .header("sec-fetch-site", "same-origin")
        .body(Body::from("{}"))
        .expect("req");
    split_valid.headers_mut().append(
        COOKIE,
        HeaderValue::from_bytes(b"theme=dark; sibling=\xff\xfe").expect("hdr"),
    );
    split_valid.headers_mut().append(
        COOKIE,
        HeaderValue::from_str(&refresh_cookie_pair).expect("hdr"),
    );
    let (st_valid, headers_valid, _) = send_raw(&env.app, split_valid, None).await;
    assert_eq!(
        st_valid,
        StatusCode::OK,
        "legitimate HTTP/2 split cookies with distinct names must still succeed"
    );
    assert_strict_security_headers(&headers_valid, "200 /v1/auth/refresh split cookies");

    // 6. Non-UTF-8 User-Agent -> 401, non-UTF-8 X-Forwarded-For/X-Real-IP -> 400, and duplicate
    //    X-Oxi-Bff-Proof -> 401 (zero 500!).
    let mut bad_ua_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "tenant_id": tenant_a,
                "identifier": ALICE,
                "password": "wrong-password-no-500"
            })
            .to_string(),
        ))
        .expect("req");
    bad_ua_req
        .headers_mut()
        .insert(USER_AGENT, non_utf8.clone());
    let (st_ua, headers_ua, _) = send_raw(
        &env.app,
        bad_ua_req,
        Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 50000)),
    )
    .await;
    assert_eq!(st_ua, StatusCode::UNAUTHORIZED);
    assert_strict_security_headers(&headers_ua, "non-UTF-8 UA");

    let mut junk_headers_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "tenant_id": tenant_a,
                "identifier": ALICE,
                "password": "wrong-password-no-500"
            })
            .to_string(),
        ))
        .expect("req");
    junk_headers_req
        .headers_mut()
        .insert(USER_AGENT, non_utf8.clone());
    junk_headers_req
        .headers_mut()
        .insert(HeaderName::from_static("x-forwarded-for"), non_utf8.clone());
    junk_headers_req
        .headers_mut()
        .insert(HeaderName::from_static("x-real-ip"), non_utf8.clone());
    let (st_junk, headers_junk, _) = send_raw(
        &env.app,
        junk_headers_req,
        Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 50000)),
    )
    .await;
    assert_eq!(st_junk, StatusCode::BAD_REQUEST);
    assert_strict_security_headers(&headers_junk, "non-UTF-8 UA/XFF/X-Real-IP");

    let mut dup_bff = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/login")
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            serde_json::json!({
                "tenant_id": tenant_a,
                "identifier": ALICE,
                "password": PASSWORD
            })
            .to_string(),
        ))
        .expect("req");
    dup_bff.headers_mut().append(
        HeaderName::from_static(BFF_PROOF_HEADER),
        HeaderValue::from_static("first-proof"),
    );
    dup_bff.headers_mut().append(
        HeaderName::from_static(BFF_PROOF_HEADER),
        HeaderValue::from_static("second-proof"),
    );
    let (st_bff, headers_bff, _) = send_raw(&env.app, dup_bff, None).await;
    assert_eq!(
        st_bff,
        StatusCode::UNAUTHORIZED,
        "duplicate X-Oxi-Bff-Proof must fail closed with 401"
    );
    assert_strict_security_headers(&headers_bff, "duplicate BFF proof");
}
