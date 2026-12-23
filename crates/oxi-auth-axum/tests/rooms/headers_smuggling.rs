//! HTTP header smuggling, duplicate/malformed header rejection, Content-Type/CSRF hardening,
//! and response security-header / framework-rejection sanitization matrix against PostgreSQL 19.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, ORIGIN, PRAGMA,
    REFERRER_POLICY, RETRY_AFTER, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use oxi_auth_axum::{
    BFF_PROOF_HEADER, CrossSiteProtection, DEVICE_HEADER, OAUTH_BROWSER_BINDING_COOKIE,
    REQUEST_ID_HEADER, RequireTenant, Site, Sites, TENANT_HEADER, TrustedProxyNet,
    build_auth_routes, resolve_client_ip,
};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::session::sign_bff_sender_proof;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::support::{
    ALICE, PASSWORD, TestEnv, extract_named_cookie_pair, send_get, send_json, sign_in,
};

const REFRESH_COOKIE: &str = "__Host-oxi_refresh";
const SEC_FETCH_SITE: &str = "sec-fetch-site";

async fn send_raw(
    router: &Router,
    method: &str,
    uri: &str,
    headers: Vec<(&str, HeaderValue)>,
    body: Vec<u8>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let req = builder.body(Body::from(body)).expect("request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec();
    (status, hdrs, bytes)
}

fn hv(s: &str) -> HeaderValue {
    HeaderValue::from_str(s).expect("valid header")
}

fn hv_bytes(b: &[u8]) -> HeaderValue {
    HeaderValue::from_bytes(b).expect("valid raw header bytes")
}

fn assert_security_headers(headers: &HeaderMap, label: &str) {
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "{label}: missing Cache-Control: no-store in {headers:?}"
    );
    assert_eq!(
        headers.get(PRAGMA).and_then(|v| v.to_str().ok()),
        Some("no-cache"),
        "{label}: missing Pragma: no-cache in {headers:?}"
    );
    assert_eq!(
        headers
            .get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff"),
        "{label}: missing X-Content-Type-Options: nosniff in {headers:?}"
    );
    assert_eq!(
        headers.get(X_FRAME_OPTIONS).and_then(|v| v.to_str().ok()),
        Some("DENY"),
        "{label}: missing X-Frame-Options: DENY in {headers:?}"
    );
    assert_eq!(
        headers.get(REFERRER_POLICY).and_then(|v| v.to_str().ok()),
        Some("no-referrer"),
        "{label}: missing Referrer-Policy: no-referrer in {headers:?}"
    );
}

fn assert_clean_json_error(headers: &HeaderMap, bytes: &[u8], label: &str) -> Value {
    let ct = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("application/json"),
        "{label}: expected application/json error envelope, got content-type={ct:?} body={:?}",
        String::from_utf8_lossy(bytes)
    );
    let parsed: Value = serde_json::from_slice(bytes).unwrap_or_else(|e| {
        panic!(
            "{label}: expected valid JSON error body, err={e}, raw={:?}",
            String::from_utf8_lossy(bytes)
        )
    });
    assert!(
        parsed["error"].as_str().is_some_and(|s| !s.is_empty()),
        "{label}: missing error code in {parsed}"
    );
    assert!(
        parsed["message"].as_str().is_some_and(|s| !s.is_empty()),
        "{label}: missing error message in {parsed}"
    );
    let text = String::from_utf8_lossy(bytes);
    for forbidden in [
        "Failed to deserialize",
        "Failed to parse",
        "Expected request with",
        "uuid::Uuid",
        "expected a borrowed",
        "line 1 column",
        "missing field",
        "serde",
        "axum",
    ] {
        assert!(
            !text.contains(forbidden),
            "{label}: leaked framework/serde detail {forbidden:?} in {text}"
        );
    }
    parsed
}

#[tokio::test]
async fn duplicate_critical_security_headers_are_unambiguously_rejected() {
    let env = TestEnv::start().await;
    let org_a = env.tenant("dup-a").await;
    let org_b = env.tenant("dup-b").await;
    env.alice(org_a).await;

    // Login as browser to get bearer + real refresh cookie.
    let (st, login_hdrs, login_body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": org_a,
            "identifier": ALICE,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{login_body}");
    let bearer = format!("Bearer {}", login_body["access_token"].as_str().unwrap());
    let refresh_cookie = extract_named_cookie_pair(&login_hdrs, REFRESH_COOKIE);

    // Mount a RequireTenant-guarded host route on top of env.app.
    let guarded = env.app.clone().merge(
        Router::new()
            .route(
                "/project/guarded",
                get(|t: RequireTenant| async move { Json(json!({ "tenant_id": t.tenant_id })) }),
            )
            .with_state(Arc::clone(&env.state)),
    );

    // 1. Duplicate X-Tenant-Id (both different and identical UUIDs) MUST be rejected everywhere.
    let org_a_s = org_a.to_string();
    let org_b_s = org_b.to_string();
    for (path, second) in [
        ("/project/guarded", org_b_s.as_str()),
        ("/project/guarded", org_a_s.as_str()),
        ("/v1/auth/me", org_b_s.as_str()),
    ] {
        let (st, hdrs, body) = send_raw(
            &guarded,
            "GET",
            path,
            vec![
                (AUTHORIZATION.as_str(), hv(&bearer)),
                (TENANT_HEADER, hv(&org_a_s)),
                (TENANT_HEADER, hv(second)),
            ],
            vec![],
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "duplicate X-Tenant-Id on {path}: {}",
            String::from_utf8_lossy(&body)
        );
        let err = assert_clean_json_error(&hdrs, &body, "duplicate X-Tenant-Id");
        assert_eq!(err["error"], "invalid_tenant_header");
    }

    // 2. Duplicate Origin and duplicate Sec-Fetch-Site MUST be rejected on auth routes AND
    //    on standalone CrossSiteProtection, without revoking Alice's session.
    let standalone_csrf = Router::new()
        .route("/host/mutate", axum::routing::post(|| async { "ok" }))
        .layer(CrossSiteProtection::new([""; 0]).unwrap());

    let csrf_dup_cases: [(&str, Vec<(&str, HeaderValue)>); 4] = [
        (
            "duplicate Origin",
            vec![
                (HOST.as_str(), hv("auth.example.test")),
                (ORIGIN.as_str(), hv("https://auth.example.test")),
                (ORIGIN.as_str(), hv("https://evil.example")),
                (AUTHORIZATION.as_str(), hv(&bearer)),
                (CONTENT_TYPE.as_str(), hv("application/json")),
            ],
        ),
        (
            "duplicate Sec-Fetch-Site",
            vec![
                (HOST.as_str(), hv("auth.example.test")),
                (SEC_FETCH_SITE, hv("same-origin")),
                (SEC_FETCH_SITE, hv("cross-site")),
                (AUTHORIZATION.as_str(), hv(&bearer)),
                (CONTENT_TYPE.as_str(), hv("application/json")),
            ],
        ),
        (
            "duplicate Origin even with same-origin Sec-Fetch-Site",
            vec![
                (HOST.as_str(), hv("auth.example.test")),
                (SEC_FETCH_SITE, hv("same-origin")),
                (ORIGIN.as_str(), hv("https://auth.example.test")),
                (ORIGIN.as_str(), hv("https://evil.example")),
                (AUTHORIZATION.as_str(), hv(&bearer)),
                (CONTENT_TYPE.as_str(), hv("application/json")),
            ],
        ),
        (
            "duplicate Host",
            vec![
                (HOST.as_str(), hv("auth.example.test")),
                (HOST.as_str(), hv("evil.example")),
                (AUTHORIZATION.as_str(), hv(&bearer)),
                (CONTENT_TYPE.as_str(), hv("application/json")),
            ],
        ),
    ];

    for (label, hdrs_in) in &csrf_dup_cases {
        let (st, hdrs, body) = send_raw(
            &env.app,
            "POST",
            "/v1/auth/logout",
            hdrs_in.clone(),
            b"{}".to_vec(),
        )
        .await;
        assert!(
            matches!(st, StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN),
            "{label} on /v1/auth/logout: expected 400/403, got {st} {:?}",
            String::from_utf8_lossy(&body)
        );
        assert_security_headers(&hdrs, label);
        assert_clean_json_error(&hdrs, &body, label);

        let (st_host, _, _) = send_raw(
            &standalone_csrf,
            "POST",
            "/host/mutate",
            hdrs_in.clone(),
            b"{}".to_vec(),
        )
        .await;
        assert_eq!(
            st_host,
            StatusCode::FORBIDDEN,
            "{label} on standalone CrossSiteProtection must return 403"
        );
    }

    // Confirm Alice's session was NOT touched by any of the smuggled logout requests.
    let (st, _, _) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 3. Duplicate Host on multi-site login MUST be rejected.
    let multi = env.app_with(|b| {
        b.sites(
            Sites::new(vec![
                Site::new("https://a.example").unwrap(),
                Site::new("https://b.example").unwrap(),
            ])
            .unwrap(),
        )
    });
    let (st, hdrs, body) = send_raw(
        &multi,
        "POST",
        "/v1/auth/login",
        vec![
            (HOST.as_str(), hv("a.example")),
            (HOST.as_str(), hv("b.example")),
            (CONTENT_TYPE.as_str(), hv("application/json")),
        ],
        serde_json::to_vec(&json!({
            "tenant_id": org_a,
            "identifier": ALICE,
            "password": PASSWORD,
        }))
        .unwrap(),
    )
    .await;
    assert!(
        matches!(
            st,
            StatusCode::BAD_REQUEST | StatusCode::MISDIRECTED_REQUEST
        ),
        "duplicate Host on multi-site login: {st} {:?}",
        String::from_utf8_lossy(&body)
    );
    assert_security_headers(&hdrs, "duplicate Host multi-site");

    // 4. Duplicate X-Oxi-Device, X-Forwarded-Host, X-Forwarded-Proto, X-Real-IP, X-Request-Id,
    //    Idempotency-Key, Authorization, X-Oxi-Bff-Proof.
    let valid_bff_1 = sign_bff_sender_proof(
        &env.bff_key,
        "POST",
        "https://auth.example.test/v1/auth/login",
        "dup-n1",
        env.clock.now(),
    )
    .unwrap();
    let valid_bff_2 = sign_bff_sender_proof(
        &env.bff_key,
        "POST",
        "https://auth.example.test/v1/auth/login",
        "dup-n2",
        env.clock.now(),
    )
    .unwrap();

    for (header, v1, v2, expected_status) in [
        (DEVICE_HEADER, "mark-a", "mark-b", StatusCode::BAD_REQUEST),
        (
            "x-forwarded-host",
            "a.example",
            "b.example",
            StatusCode::BAD_REQUEST,
        ),
        (
            "x-forwarded-proto",
            "https",
            "http",
            StatusCode::BAD_REQUEST,
        ),
        (
            "x-real-ip",
            "198.51.100.1",
            "198.51.100.2",
            StatusCode::BAD_REQUEST,
        ),
        (
            REQUEST_ID_HEADER.as_str(),
            "req-1",
            "req-2",
            StatusCode::BAD_REQUEST,
        ),
        (
            "idempotency-key",
            "idem-1",
            "idem-2",
            StatusCode::BAD_REQUEST,
        ),
        (
            CONTENT_TYPE.as_str(),
            "application/json",
            "text/plain",
            StatusCode::BAD_REQUEST,
        ),
        (
            AUTHORIZATION.as_str(),
            bearer.as_str(),
            "Bearer bogus",
            StatusCode::UNAUTHORIZED,
        ),
        (
            BFF_PROOF_HEADER,
            valid_bff_1.as_str(),
            valid_bff_2.as_str(),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let mut req_hdrs = vec![(header, hv(v1)), (header, hv(v2))];
        if header != AUTHORIZATION.as_str() {
            req_hdrs.push((AUTHORIZATION.as_str(), hv(&bearer)));
        }
        let (st, hdrs, body) = send_raw(&env.app, "GET", "/v1/auth/me", req_hdrs, vec![]).await;
        assert_eq!(
            st,
            expected_status,
            "duplicate {header}: got {st} {:?}",
            String::from_utf8_lossy(&body)
        );
        assert_security_headers(&hdrs, &format!("duplicate {header}"));
        assert_clean_json_error(&hdrs, &body, &format!("duplicate {header}"));
    }

    // 5. Duplicate same-name refresh cookies (single Cookie header, split Cookie headers, and empty+real shadowing).
    let single_dup = format!("{refresh_cookie}; {REFRESH_COOKIE}=forged_second");
    let empty_before = format!("{REFRESH_COOKIE}=; {refresh_cookie}");
    let empty_after = format!("{refresh_cookie}; {REFRESH_COOKIE}=");
    for (label, cookie_hdrs) in [
        (
            "single header duplicate refresh cookie",
            vec![hv(&single_dup)],
        ),
        (
            "two Cookie headers with duplicate refresh cookie",
            vec![hv(&refresh_cookie), hv(&format!("{REFRESH_COOKIE}=forged"))],
        ),
        (
            "empty cookie before real refresh cookie",
            vec![hv(&empty_before)],
        ),
        (
            "real refresh cookie before empty cookie",
            vec![hv(&empty_after)],
        ),
    ] {
        let mut hdrs_in: Vec<(&str, HeaderValue)> = cookie_hdrs
            .into_iter()
            .map(|v| (COOKIE.as_str(), v))
            .collect();
        hdrs_in.push((CONTENT_TYPE.as_str(), hv("application/json")));
        let (st, hdrs, body) = send_raw(
            &env.app,
            "POST",
            "/v1/auth/refresh",
            hdrs_in,
            b"{}".to_vec(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "{label}: expected 400 mixed_credentials_rejected, got {st} {:?}",
            String::from_utf8_lossy(&body)
        );
        assert_security_headers(&hdrs, label);
        let err = assert_clean_json_error(&hdrs, &body, label);
        assert_eq!(err["error"], "mixed_credentials_rejected", "{label}");
    }

    // Duplicate OAuth browser binding cookie fails closed with 403 csrf_validation_failed.
    let (st, oauth_hdrs, oauth_body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/oauth/start",
        &[],
        json!({
            "tenant_id": org_a,
            "provider_id": "ext_oidc",
            "redirect_uri": "https://app.example.test/cb",
            "scopes": ["openid"],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{oauth_body}");
    let oauth_state = oauth_body["state"].as_str().unwrap();
    let bind_pair = extract_named_cookie_pair(&oauth_hdrs, OAUTH_BROWSER_BINDING_COOKIE);
    let (st, hdrs, body) = send_raw(
        &env.app,
        "POST",
        "/v1/auth/oauth/callback",
        vec![
            (CONTENT_TYPE.as_str(), hv("application/json")),
            (
                COOKIE.as_str(),
                hv(&format!(
                    "{bind_pair}; {OAUTH_BROWSER_BINDING_COOKIE}=second"
                )),
            ),
        ],
        serde_json::to_vec(&json!({
            "state": oauth_state,
            "code": "code-1",
            "redirect_uri": "https://app.example.test/cb",
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_security_headers(&hdrs, "duplicate oauth bind cookie");
    let err = assert_clean_json_error(&hdrs, &body, "duplicate oauth bind cookie");
    assert_eq!(err["error"], "csrf_validation_failed");

    // 6. Legitimate HTTP/2 split unrelated cookies + multi-hop X-Forwarded-For STILL succeed!
    let (st, hdrs, body) = send_raw(
        &env.app,
        "POST",
        "/v1/auth/refresh",
        vec![
            (CONTENT_TYPE.as_str(), hv("application/json")),
            (COOKIE.as_str(), hv("theme=dark")),
            (COOKIE.as_str(), hv(&refresh_cookie)),
            ("x-forwarded-for", hv("198.51.100.10")),
            ("x-forwarded-for", hv("10.0.0.1")),
        ],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "legitimate split cookies + multi-hop XFF must pass: {}",
        String::from_utf8_lossy(&body)
    );
    assert_security_headers(&hdrs, "legitimate split cookie refresh");
}

#[tokio::test]
async fn non_utf8_control_empty_and_oversized_headers_fail_closed_without_500_or_bypass() {
    let env = TestEnv::start().await;
    let org_a = env.tenant("malformed-hdr").await;
    env.alice(org_a).await;
    let signed = sign_in(&env.app, org_a, ALICE, PASSWORD).await;

    let guarded = env.app.clone().merge(
        Router::new()
            .route(
                "/project/guarded",
                get(|t: RequireTenant| async move { Json(json!({ "tenant_id": t.tenant_id })) }),
            )
            .with_state(Arc::clone(&env.state)),
    );

    let non_utf8 = hv_bytes(b"\xff\xfe\xfd");
    let tab_ctrl = hv_bytes(b"val\twith\ttab");
    let empty = hv("");
    let huge_20k = hv(&"a".repeat(20_000));
    let huge_5k = hv(&"a".repeat(5_000));

    // 1. Authorization: non-UTF8, tab, empty, oversized -> 401 invalid_token (never 500 or 200).
    for (label, bad) in [
        ("non-utf8", non_utf8.clone()),
        ("tab-control", hv_bytes(b"Bearer abc\tdef")),
        ("empty", empty.clone()),
        ("oversized", hv(&format!("Bearer {}", "a".repeat(20_000)))),
    ] {
        let (st, hdrs, body) = send_raw(
            &env.app,
            "GET",
            "/v1/auth/me",
            vec![(AUTHORIZATION.as_str(), bad)],
            vec![],
        )
        .await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "Authorization {label}: {}",
            String::from_utf8_lossy(&body)
        );
        assert_security_headers(&hdrs, &format!("Authorization {label}"));
        let err = assert_clean_json_error(&hdrs, &body, &format!("Authorization {label}"));
        assert_eq!(err["error"], "invalid_token");
    }

    // 2. X-Tenant-Id: non-UTF8, tab, empty, oversized -> 400 invalid_tenant_header everywhere.
    for path in ["/project/guarded", "/v1/auth/me"] {
        for (label, bad) in [
            ("non-utf8", non_utf8.clone()),
            ("tab-control", tab_ctrl.clone()),
            ("empty", empty.clone()),
            ("oversized", huge_5k.clone()),
        ] {
            let (st, hdrs, body) = send_raw(
                &guarded,
                "GET",
                path,
                vec![
                    (AUTHORIZATION.as_str(), hv(&signed.bearer)),
                    (TENANT_HEADER, bad),
                ],
                vec![],
            )
            .await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "X-Tenant-Id {label} on {path}: {}",
                String::from_utf8_lossy(&body)
            );
            let err = assert_clean_json_error(&hdrs, &body, &format!("X-Tenant-Id {label}"));
            assert_eq!(err["error"], "invalid_tenant_header");
        }
    }

    // 3. Origin and Sec-Fetch-Site: non-UTF8, empty, tab, oversized NEVER bypass CSRF on POST.
    for header in [ORIGIN.as_str(), SEC_FETCH_SITE] {
        for (label, bad) in [
            ("non-utf8", non_utf8.clone()),
            ("empty", empty.clone()),
            ("tab-control", tab_ctrl.clone()),
            ("oversized", huge_5k.clone()),
        ] {
            let (st, hdrs, body) = send_raw(
                &env.app,
                "POST",
                "/v1/auth/logout",
                vec![
                    (AUTHORIZATION.as_str(), hv(&signed.bearer)),
                    (CONTENT_TYPE.as_str(), hv("application/json")),
                    (header, bad),
                ],
                b"{}".to_vec(),
            )
            .await;
            assert!(
                matches!(st, StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN),
                "{header} {label}: expected 400/403, got {st} {:?}",
                String::from_utf8_lossy(&body)
            );
            assert_security_headers(&hdrs, &format!("{header} {label}"));
            assert_clean_json_error(&hdrs, &body, &format!("{header} {label}"));
        }
    }

    // 4. Host, X-Forwarded-Host, X-Forwarded-Proto, X-Real-IP, X-Request-Id, Idempotency-Key,
    //    X-Oxi-Device (except empty!), X-Forwarded-For, Forwarded.
    for (header, allow_empty) in [
        (HOST.as_str(), false),
        ("x-forwarded-host", false),
        ("x-forwarded-proto", false),
        ("x-real-ip", false),
        (REQUEST_ID_HEADER.as_str(), false),
        ("idempotency-key", false),
        (DEVICE_HEADER, true),
        ("x-forwarded-for", false),
        ("forwarded", false),
    ] {
        let mut cases = vec![
            ("non-utf8", non_utf8.clone()),
            ("tab-control", tab_ctrl.clone()),
            ("oversized", huge_5k.clone()),
        ];
        if !allow_empty {
            cases.push(("empty", empty.clone()));
        }
        for (label, bad) in cases {
            let (st, hdrs, body) = send_raw(
                &env.app,
                "GET",
                "/v1/auth/me",
                vec![(AUTHORIZATION.as_str(), hv(&signed.bearer)), (header, bad)],
                vec![],
            )
            .await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "{header} {label}: got {st} {:?}",
                String::from_utf8_lossy(&body)
            );
            assert_security_headers(&hdrs, &format!("{header} {label}"));
            assert_clean_json_error(&hdrs, &body, &format!("{header} {label}"));
        }
    }

    // Empty X-Oxi-Device: "" STILL works for first-time mobile app login!
    let (st, hdrs, body) = send_raw(
        &env.app,
        "POST",
        "/v1/auth/login",
        vec![
            (CONTENT_TYPE.as_str(), hv("application/json")),
            (DEVICE_HEADER, empty.clone()),
        ],
        serde_json::to_vec(&json!({
            "tenant_id": org_a,
            "identifier": ALICE,
            "password": PASSWORD,
            "client": "app",
        }))
        .unwrap(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "empty X-Oxi-Device must remain valid for app login: {}",
        String::from_utf8_lossy(&body)
    );
    assert!(hdrs.contains_key(DEVICE_HEADER));

    // 5. Cookie header: non-UTF8 refresh cookie value fails cleanly with 401 (never 500);
    //    oversized Cookie and tab-control Cookie fail with 400.
    let mut bad_refresh_cookie = format!("{REFRESH_COOKIE}=").into_bytes();
    bad_refresh_cookie.extend_from_slice(b"\xff\xfe");
    let (st, hdrs, body) = send_raw(
        &env.app,
        "POST",
        "/v1/auth/refresh",
        vec![
            (CONTENT_TYPE.as_str(), hv("application/json")),
            (COOKIE.as_str(), hv_bytes(&bad_refresh_cookie)),
        ],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_security_headers(&hdrs, "non-utf8 refresh cookie");
    let err = assert_clean_json_error(&hdrs, &body, "non-utf8 refresh cookie");
    assert_eq!(err["error"], "invalid_session");

    for (label, bad_cookie) in [
        ("oversized cookie", huge_20k),
        ("tab in cookie", hv_bytes(b"__Host-oxi_refresh=abc\tdef")),
    ] {
        let (st, hdrs, body) = send_raw(
            &env.app,
            "POST",
            "/v1/auth/refresh",
            vec![
                (CONTENT_TYPE.as_str(), hv("application/json")),
                (COOKIE.as_str(), bad_cookie),
            ],
            b"{}".to_vec(),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "{label}: {}",
            String::from_utf8_lossy(&body)
        );
        assert_security_headers(&hdrs, label);
        assert_clean_json_error(&hdrs, &body, label);
    }

    // 6. resolve_client_ip fail-closed unit checks: non-UTF8 X-Forwarded-For hop does NOT skip
    //    to an earlier spoofed IP, and duplicate X-Real-IP falls back to peer IP.
    let proxy = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 443);
    let trusted = [TrustedProxyNet::from_ip(proxy.ip())];

    let mut xff_hdrs = HeaderMap::new();
    xff_hdrs.append(
        HeaderName::from_static("x-forwarded-for"),
        hv("203.0.113.9"),
    );
    xff_hdrs.append(
        HeaderName::from_static("x-forwarded-for"),
        hv_bytes(b"\xff\xfe"),
    );
    assert_eq!(
        resolve_client_ip(Some(proxy), &xff_hdrs, &trusted),
        "10.0.0.1",
        "non-UTF8 XFF hop must fail closed to peer IP instead of falling through to spoofed IP"
    );

    let mut real_ip_hdrs = HeaderMap::new();
    real_ip_hdrs.append(HeaderName::from_static("x-real-ip"), hv("203.0.113.9"));
    real_ip_hdrs.append(HeaderName::from_static("x-real-ip"), hv("198.51.100.7"));
    assert_eq!(
        resolve_client_ip(Some(proxy), &real_ip_hdrs, &trusted),
        "10.0.0.1",
        "duplicate X-Real-IP must fail closed to peer IP"
    );
}

#[tokio::test]
async fn security_headers_and_clean_json_on_all_status_codes_and_malformed_requests() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("resp-hdrs").await;
    env.alice(tenant).await;
    let mfa_pw = "mfa-required-super-secure-nist-passphrase-2026!";
    env.member(tenant, "mfa@example.test", Some(mfa_pw), None, true)
        .await;

    // 200 OK (/v1/auth/login, /v1/auth/me, /healthz)
    let (st, hdrs, login_body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_security_headers(&hdrs, "200 login");
    let bearer = format!("Bearer {}", login_body["access_token"].as_str().unwrap());

    let (st, hdrs, _) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_security_headers(&hdrs, "200 me");

    let (st, hdrs, _) = send_get(&env.app, "/healthz", &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_security_headers(&hdrs, "200 healthz");

    // 202 Accepted (mandatory MFA enrollment required at login)
    let (st, hdrs, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": "mfa@example.test", "password": mfa_pw }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");
    assert_security_headers(&hdrs, "202 mfa enrollment");

    // 204 No Content (POST /v1/auth/contacts/{id}/primary)
    let (st, _, contacts) = send_get(
        &env.app,
        "/v1/auth/contacts",
        &[(AUTHORIZATION.as_str(), &bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let contact_id = contacts[0]["id"].as_str().unwrap();
    let (st, hdrs, _) = send_raw(
        &env.app,
        "POST",
        &format!("/v1/auth/contacts/{contact_id}/primary"),
        vec![(AUTHORIZATION.as_str(), hv(&bearer))],
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_security_headers(&hdrs, "204 contact primary");

    // 400 Bad Request: broken JSON syntax, invalid Path<Uuid>, invalid Query
    let (st, hdrs, body) = send_raw(
        &env.app,
        "POST",
        "/v1/auth/login",
        vec![(CONTENT_TYPE.as_str(), hv("application/json"))],
        b"{broken json".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_security_headers(&hdrs, "400 malformed json");
    assert_clean_json_error(&hdrs, &body, "400 malformed json");

    let (st, hdrs, body) = send_raw(
        &env.app,
        "DELETE",
        "/v1/auth/contacts/not-a-uuid",
        vec![(AUTHORIZATION.as_str(), hv(&bearer))],
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_security_headers(&hdrs, "400 bad path uuid");
    assert_clean_json_error(&hdrs, &body, "400 bad path uuid");

    let (st, hdrs, body) = send_raw(
        &env.app,
        "GET",
        "/v1/auth/audit?limit=notanumber",
        vec![(AUTHORIZATION.as_str(), hv(&bearer))],
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_security_headers(&hdrs, "400 bad query");
    assert_clean_json_error(&hdrs, &body, "400 bad query");

    // 401 Unauthorized
    let (st, hdrs, body) = send_raw(
        &env.app,
        "GET",
        "/v1/auth/me",
        vec![(AUTHORIZATION.as_str(), hv("Bearer bogus.jwt.value"))],
        vec![],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_security_headers(&hdrs, "401 bad bearer");
    assert_clean_json_error(&hdrs, &body, "401 bad bearer");

    // 403 Forbidden (CSRF cross-site)
    let (st, hdrs, body) = send_raw(
        &env.app,
        "POST",
        "/v1/auth/logout",
        vec![
            (AUTHORIZATION.as_str(), hv(&bearer)),
            (HOST.as_str(), hv("auth.example.test")),
            (ORIGIN.as_str(), hv("https://evil.example")),
            (SEC_FETCH_SITE, hv("cross-site")),
            (CONTENT_TYPE.as_str(), hv("application/json")),
        ],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_security_headers(&hdrs, "403 csrf");
    assert_clean_json_error(&hdrs, &body, "403 csrf");

    // 404 Not Found (unmatched route on standalone router)
    let (st, hdrs, body) =
        send_raw(&env.app, "GET", "/v1/auth/does-not-exist", vec![], vec![]).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_security_headers(&hdrs, "404 unmatched route");
    let err = assert_clean_json_error(&hdrs, &body, "404 unmatched route");
    assert_eq!(err["error"], "not_found");

    // 405 Method Not Allowed (including POST /.well-known/jwks.json -> must set Cache-Control: no-store!)
    for (method, path) in [
        ("GET", "/v1/auth/login"),
        ("DELETE", "/v1/auth/me"),
        ("POST", "/.well-known/jwks.json"),
    ] {
        let (st, hdrs, body) = send_raw(&env.app, method, path, vec![], vec![]).await;
        assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
        assert!(
            hdrs.contains_key(ALLOW),
            "{method} {path} must keep Allow header"
        );
        assert_security_headers(&hdrs, &format!("405 {method} {path}"));
        let err = assert_clean_json_error(&hdrs, &body, &format!("405 {method} {path}"));
        assert_eq!(err["error"], "method_not_allowed");
    }

    // 413 Payload Too Large (exceeds 64 KiB limit)
    let oversized_body = vec![b' '; 70 * 1024];
    let (st, hdrs, body) = send_raw(
        &env.app,
        "POST",
        "/v1/auth/login",
        vec![(CONTENT_TYPE.as_str(), hv("application/json"))],
        oversized_body,
    )
    .await;
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    assert_security_headers(&hdrs, "413 payload too large");
    let err = assert_clean_json_error(&hdrs, &body, "413 payload too large");
    assert_eq!(err["error"], "payload_too_large");

    // 415 Unsupported Media Type (text/plain and application/x-www-form-urlencoded on JSON POST route)
    for ct in ["text/plain", "application/x-www-form-urlencoded"] {
        let (st, hdrs, body) = send_raw(
            &env.app,
            "POST",
            "/v1/auth/login",
            vec![(CONTENT_TYPE.as_str(), hv(ct))],
            b"tenant_id=1&identifier=alice&password=secret".to_vec(),
        )
        .await;
        assert_eq!(st, StatusCode::UNSUPPORTED_MEDIA_TYPE, "Content-Type {ct}");
        assert_security_headers(&hdrs, &format!("415 {ct}"));
        let err = assert_clean_json_error(&hdrs, &body, &format!("415 {ct}"));
        assert_eq!(err["error"], "unsupported_media_type");
    }

    // 422 Unprocessable Entity (valid JSON with wrong field types -> zero Serde leakage!)
    let (st, hdrs, body) = send_raw(
        &env.app,
        "POST",
        "/v1/auth/login",
        vec![(CONTENT_TYPE.as_str(), hv("application/json"))],
        br#"{"tenant_id": 123, "identifier": [], "password": true}"#.to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_security_headers(&hdrs, "422 wrong json types");
    let err = assert_clean_json_error(&hdrs, &body, "422 wrong json types");
    assert_eq!(err["error"], "unprocessable_entity");

    // 429 Too Many Requests (preserves Retry-After + security headers)
    let tight = env.app_with(|b| b.network_failures(RateLimitPolicy::new(1, 60).unwrap()));
    let _ = send_json(
        &tight,
        "POST",
        "/v1/auth/refresh",
        &[],
        json!({ "refresh_token": "bogus" }),
    )
    .await;
    let (st, hdrs, body) = send_raw(
        &tight,
        "POST",
        "/v1/auth/refresh",
        vec![(CONTENT_TYPE.as_str(), hv("application/json"))],
        br#"{"refresh_token":"bogus"}"#.to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert!(hdrs.contains_key(RETRY_AFTER));
    assert_security_headers(&hdrs, "429 rate limited");
    assert_clean_json_error(&hdrs, &body, "429 rate limited");

    // Embedded `build_auth_routes` also sanitizes 413/415/422/405 with security headers without
    // hijacking the host app's own routes.
    let embedded = Router::new()
        .route("/host-ping", get(|| async { "pong" }))
        .merge(build_auth_routes(Arc::clone(&env.state)));
    let (st, hdrs, body) = send_raw(
        &embedded,
        "POST",
        "/v1/auth/login",
        vec![(CONTENT_TYPE.as_str(), hv("text/plain"))],
        b"nope".to_vec(),
    )
    .await;
    assert_eq!(st, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_security_headers(&hdrs, "embedded 415");
    assert_clean_json_error(&hdrs, &body, "embedded 415");

    let (st, host_hdrs, _) = send_raw(&embedded, "GET", "/host-ping", vec![], vec![]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!host_hdrs.contains_key(X_FRAME_OPTIONS));
}
