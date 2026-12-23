//! Multi-site `Host` enforcement across every mounted route, system-probe exemptions,
//! `OperatorDoor` admin access, and public `EvenLockedPrincipal` extractor behavior.

use std::collections::BTreeSet;

use axum::body::Body;
use axum::http::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST, ORIGIN, SET_COOKIE,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use http_body_util::BodyExt;
use oxi_auth_axum::extractors::EvenLockedPrincipal as ExtractorEvenLockedPrincipal;
use oxi_auth_axum::{
    AuthPrincipal, EvenLockedPrincipal, OAUTH_BROWSER_BINDING_COOKIE, Site, Sites,
    build_auth_routes, build_router,
};
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::ports::{AccessKeyStore, KeyActor, NewKeyRequest};
use serde_json::{Value, json};
use tower::ServiceExt;
use utoipa::openapi::HttpMethod;

use crate::support::{ALICE, OpenDoor, PASSWORD, TestEnv, send_get, send_json, sign_in};

const SOME_ID: &str = "019b4c1e-7a55-7c3f-8a01-000000000000";

fn fill_path_params(path: &str) -> String {
    path.split('/')
        .map(|part| if part.starts_with('{') { SOME_ID } else { part })
        .collect::<Vec<_>>()
        .join("/")
}

/// Discover every `(path, method)` actually mounted on `router` using its path table + `PROBE`.
async fn discover_operations(router: &Router, valid_host: &str) -> BTreeSet<(String, Method)> {
    let debug = format!("{router:?}");
    let (_, paths) = debug.split_once("Node { paths: ").expect("path table");
    let (paths, _) = paths.split_once("fallback_router").expect("table end");
    let mut ops = BTreeSet::new();
    for raw_path in paths.split('"').filter(|text| text.starts_with('/')) {
        let uri = fill_path_params(raw_path);
        assert!(!uri.contains('{'), "unfilled path param in {raw_path}");
        let req = Request::builder()
            .method("PROBE")
            .uri(&uri)
            .header(HOST, valid_host)
            .body(Body::empty())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::METHOD_NOT_ALLOWED,
            "expected 405 for PROBE {raw_path}"
        );
        for method in resp.headers()[ALLOW].to_str().unwrap().split(',') {
            let parsed: Method = method.trim().parse().unwrap();
            if parsed == Method::HEAD {
                continue;
            }
            ops.insert((raw_path.to_owned(), parsed));
        }
    }
    ops
}

fn openapi_operations() -> BTreeSet<(String, Method)> {
    let spec = oxi_auth_axum::openapi();
    let mut ops = BTreeSet::new();
    for path in spec.paths.paths.keys() {
        for (op_method, method) in [
            (HttpMethod::Get, Method::GET),
            (HttpMethod::Post, Method::POST),
            (HttpMethod::Put, Method::PUT),
            (HttpMethod::Patch, Method::PATCH),
            (HttpMethod::Delete, Method::DELETE),
        ] {
            if spec.paths.get_path_operation(path, op_method).is_some() {
                ops.insert((path.clone(), method));
            }
        }
    }
    ops
}

async fn send_request(
    router: &Router,
    method: Method,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for &(name, value) in headers {
        builder = builder.header(name, value);
    }
    let req = builder
        .body(match body {
            Some(text) => Body::from(text.to_owned()),
            None => Body::empty(),
        })
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, hdrs, parsed)
}

#[tokio::test]
async fn every_v1_auth_route_rejects_unknown_or_missing_host_when_multiple_sites_configured() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("multi-site-org").await;
    env.alice(tenant).await;
    let signed_in = sign_in(&env.app, tenant, ALICE, PASSWORD).await;

    let sites = Sites::new(vec![
        Site::new("https://a.example").unwrap(),
        Site::new("https://b.example").unwrap(),
    ])
    .unwrap();
    let state = env.state_with(|b| b.sites(sites));
    let standalone = build_router(state.clone());
    let embeddable = build_auth_routes(state.clone());

    let discovered = discover_operations(&standalone, "a.example").await;
    let expected = openapi_operations();
    assert_eq!(
        discovered, expected,
        "mounted standalone operations must match OpenAPI"
    );

    let v1_ops: Vec<&(String, Method)> = discovered
        .iter()
        .filter(|(path, _)| path.starts_with("/v1/auth/"))
        .collect();
    assert!(
        v1_ops.len() >= 50,
        "expected full /v1/auth/* surface, found {}",
        v1_ops.len()
    );
    assert!(
        v1_ops
            .iter()
            .any(|(p, m)| p == "/v1/auth/oauth/start" && m == Method::POST)
    );
    assert!(
        v1_ops
            .iter()
            .any(|(p, m)| p == "/v1/auth/own/{way}/start" && m == Method::POST)
    );
    assert!(
        v1_ops
            .iter()
            .any(|(p, m)| p == "/v1/auth/phone-code/start" && m == Method::POST)
    );
    assert!(
        v1_ops
            .iter()
            .any(|(p, m)| p == "/v1/auth/phone-code/verify" && m == Method::POST)
    );
    assert!(
        v1_ops
            .iter()
            .any(|(p, m)| p == "/v1/auth/me" && m == Method::GET)
    );

    // Every mounted `/v1/auth/*` operation on BOTH `build_router` and `build_auth_routes` must
    // reject unknown, wrong-port, and missing `Host` with `421 unknown_site` and zero `Set-Cookie`.
    for (router_label, router) in [("standalone", &standalone), ("embeddable", &embeddable)] {
        for (raw_path, method) in &v1_ops {
            let uri = fill_path_params(raw_path);
            let is_mutating = !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
            let body = is_mutating.then_some("{}");

            for (case_label, host_header) in [
                ("unknown Host", Some("evil.example")),
                ("wrong port Host", Some("a.example:8443")),
                ("missing Host", None),
            ] {
                let mut hdrs: Vec<(&str, &str)> =
                    vec![(AUTHORIZATION.as_str(), signed_in.bearer.as_str())];
                if let Some(host) = host_header {
                    hdrs.push((HOST.as_str(), host));
                    if is_mutating {
                        hdrs.push((CONTENT_TYPE.as_str(), "application/json"));
                        hdrs.push((ORIGIN.as_str(), "https://evil.example"));
                        hdrs.push(("sec-fetch-site", "cross-site"));
                    }
                } else if is_mutating {
                    hdrs.push((CONTENT_TYPE.as_str(), "application/json"));
                }

                let (status, resp_hdrs, resp_body) =
                    send_request(router, method.clone(), &uri, &hdrs, body).await;
                assert_eq!(
                    status,
                    StatusCode::MISDIRECTED_REQUEST,
                    "{router_label} {method} {raw_path} ({case_label}): {resp_body}"
                );
                assert_eq!(
                    resp_body["error"], "unknown_site",
                    "{router_label} {method} {raw_path} ({case_label}): {resp_body}"
                );
                assert!(
                    resp_hdrs.get_all(SET_COOKIE).iter().next().is_none(),
                    "{router_label} {method} {raw_path} ({case_label}) must not set cookies"
                );
                assert_eq!(resp_hdrs[X_CONTENT_TYPE_OPTIONS], "nosniff");
                assert_eq!(resp_hdrs[X_FRAME_OPTIONS], "DENY");
                assert_eq!(resp_hdrs[CACHE_CONTROL], "no-store");
            }
        }
    }

    // Check both a public route and one that reads the active session.
    let oauth_payload = json!({
        "tenant_id": tenant,
        "provider_id": "ext_oidc",
        "redirect_uri": "https://app.example.test/cb",
        "scopes": ["openid"]
    });
    let (st, hdrs, body) = send_json(
        &standalone,
        "POST",
        "/v1/auth/oauth/start",
        &[(HOST.as_str(), "evil.example")],
        oauth_payload.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::MISDIRECTED_REQUEST, "{body}");
    assert_eq!(body["error"], "unknown_site");
    assert!(hdrs.get_all(SET_COOKIE).iter().next().is_none());

    let (st, hdrs, body) = send_json(
        &standalone,
        "POST",
        "/v1/auth/oauth/start",
        &[(HOST.as_str(), "a.example")],
        oauth_payload,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert!(
        hdrs.get_all(SET_COOKIE).iter().any(|val| {
            val.to_str()
                .is_ok_and(|s| s.starts_with(&format!("{OAUTH_BROWSER_BINDING_COOKIE}=")))
        }),
        "valid Host must issue the OAuth browser binding cookie"
    );

    let (st, _, body) = send_get(
        &standalone,
        "/v1/auth/me",
        &[
            (HOST.as_str(), "evil.example"),
            (AUTHORIZATION.as_str(), signed_in.bearer.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::MISDIRECTED_REQUEST, "{body}");
    assert_eq!(body["error"], "unknown_site");

    let (st, _, body) = send_get(
        &standalone,
        "/v1/auth/me",
        &[
            (HOST.as_str(), "a.example"),
            (AUTHORIZATION.as_str(), signed_in.bearer.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    // System probes and public key sets stay reachable on loopback and arbitrary hosts.
    for path in [
        "/healthz",
        "/readyz",
        "/.well-known/jwks.json",
        "/.well-known/id-token-jwks.json",
    ] {
        for host in ["127.0.0.1:8080", "evil.example"] {
            let (st, _, body) = send_get(&standalone, path, &[(HOST.as_str(), host)]).await;
            assert_eq!(
                st,
                StatusCode::OK,
                "system endpoint {path} with Host {host} must stay reachable: {body}"
            );
        }
    }

    // Local `OperatorDoor` Unix-socket requests bypass public-site Host enforcement, while the same
    // Host over the network is rejected with `421 unknown_site`.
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
    let operator_bearer = format!("Bearer {}", issued.key.text.expose_secret());
    let tenant_hdr = tenant.to_string();

    let (net_st, _, net_body) = send_get(
        &standalone,
        "/v1/auth/services",
        &[
            (HOST.as_str(), "door"),
            (AUTHORIZATION.as_str(), operator_bearer.as_str()),
            ("x-tenant-id", tenant_hdr.as_str()),
        ],
    )
    .await;
    assert_eq!(net_st, StatusCode::MISDIRECTED_REQUEST, "{net_body}");
    assert_eq!(net_body["error"], "unknown_site");

    let door = OpenDoor::start(&env, standalone.clone()).await;
    let (door_st, door_body) = door
        .send(
            Method::GET,
            "/v1/auth/services",
            &[
                (AUTHORIZATION.as_str(), operator_bearer.as_str()),
                ("x-tenant-id", tenant_hdr.as_str()),
            ],
            None,
        )
        .await;
    assert_eq!(
        door_st,
        StatusCode::OK,
        "OperatorDoor must stay reachable on multi-site server: {door_body}"
    );
    door.close().await;
}

#[tokio::test]
async fn even_locked_principal_is_publicly_exported_and_allows_locked_sessions() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("lock-screen-host").await;
    let alice = env.alice(tenant).await;
    let signed_in = sign_in(&env.app, tenant, ALICE, PASSWORD).await;

    async fn locked_banner(EvenLockedPrincipal(caller): EvenLockedPrincipal) -> Json<Value> {
        // Verify crate-root and `extractors::` re-exports refer to the exact same public type.
        let same: ExtractorEvenLockedPrincipal = EvenLockedPrincipal(caller.clone());
        let dbg = format!("{same:?}");
        assert!(dbg.contains("kind:") && dbg.contains("locked:"), "{dbg}");
        let user = caller.interactive().unwrap();
        assert!(!dbg.contains(&user.person_id.to_string()), "{dbg}");
        assert!(!dbg.contains(&user.tenant_id.to_string()), "{dbg}");
        assert!(!dbg.contains(&user.sid), "{dbg}");
        Json(json!({
            "locked": user.locked,
            "person_id": user.person_id,
        }))
    }

    async fn normal_route(caller: AuthPrincipal) -> Json<Value> {
        let user = caller.interactive().unwrap();
        Json(json!({ "locked": user.locked }))
    }

    let host_app = Router::new()
        .route("/host/lock-banner", get(locked_banner))
        .route("/host/normal", get(normal_route))
        .with_state(env.state.clone())
        .merge(build_auth_routes(env.state.clone()));

    let auth_hdr = [(AUTHORIZATION.as_str(), signed_in.bearer.as_str())];
    let (st, _, pin_body) = send_json(
        &host_app,
        "POST",
        "/v1/auth/screen-pin/set",
        &auth_hdr,
        json!({ "pin": "482915" }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{pin_body}");
    let (st, _, lock_body) = send_json(
        &host_app,
        "POST",
        "/v1/auth/screen-pin/lock",
        &auth_hdr,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{lock_body}");

    let (st, _, body) = send_get(&host_app, "/host/normal", &auth_hdr).await;
    assert_eq!(st, StatusCode::LOCKED, "{body}");
    assert_eq!(body["error"], "session_locked");

    let (st, _, body) = send_get(&host_app, "/host/lock-banner", &auth_hdr).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["locked"], true);
    assert_eq!(body["person_id"], alice.person_id.to_string());
}

#[tokio::test]
async fn default_scheme_port_in_host_is_accepted_while_other_ports_and_trailing_dot_are_refused() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("site-port-org").await;
    env.alice(tenant).await;
    let signed_in = sign_in(&env.app, tenant, ALICE, PASSWORD).await;

    let sites = Sites::new(vec![
        Site::new("https://a.example").unwrap(),
        Site::new("http://localhost").unwrap(),
    ])
    .unwrap();
    let app = build_router(env.state_with(|b| b.sites(sites)));

    for accepted_host in ["a.example", "a.example:443", "localhost", "localhost:80"] {
        let (st, _, body) = send_get(
            &app,
            "/v1/auth/me",
            &[
                (HOST.as_str(), accepted_host),
                (AUTHORIZATION.as_str(), signed_in.bearer.as_str()),
            ],
        )
        .await;
        assert_eq!(
            st,
            StatusCode::OK,
            "Host `{accepted_host}` should match configured site: {body}"
        );
    }

    for refused_host in [
        "a.example:8443",
        "a.example:80",
        "a.example.",
        "a.example.:443",
        "localhost:443",
        "localhost.",
    ] {
        let (st, hdrs, body) = send_get(
            &app,
            "/v1/auth/me",
            &[
                (HOST.as_str(), refused_host),
                (AUTHORIZATION.as_str(), signed_in.bearer.as_str()),
            ],
        )
        .await;
        assert_eq!(
            st,
            StatusCode::MISDIRECTED_REQUEST,
            "Host `{refused_host}` must be rejected with 421: {body}"
        );
        assert_eq!(body["error"], "unknown_site", "{refused_host}: {body}");
        assert!(hdrs.get_all(SET_COOKIE).iter().next().is_none());
    }
}

pub(super) fn two_sites(a: uuid::Uuid, b: uuid::Uuid) -> Sites {
    Sites::new(vec![
        Site::new("https://a.example").unwrap().of_place(a, a),
        Site::new("https://b.example").unwrap().of_place(b, b),
    ])
    .unwrap()
}

#[tokio::test]
async fn mfa_mail_limits_follow_places_but_unanswered_sends_are_shared() {
    use crate::support::{EnvOptions, LimitStore, code_in, letters_to};
    use oxi_auth_core::sign_in::SignInRules;

    let env = TestEnv::start_with(EnvOptions {
        limits: LimitStore::PostgresOnly,
        ..EnvOptions::default()
    })
    .await;
    let tenant = env.tenant("staff").await;
    env.alice(tenant).await;
    let mut sites = Vec::new();
    let hosts = ["a.example", "b.example", "c.example", "alias.example"];
    let mut places = Vec::new();
    for _ in 0..3 {
        places.push(env.place(tenant, tenant, "office").await);
    }
    for (host, place) in hosts.iter().zip(places.iter().chain(&places[..1])) {
        sites.push(
            Site::new(&format!("https://{host}"))
                .unwrap()
                .of_place(tenant, *place),
        );
    }
    let app = env.app_with(|b| {
        b.sites(Sites::new(sites).unwrap())
            .sign_in_rules(SignInRules::staff_admin())
    });
    let post = async |host: &str, path: &str, body: Value| {
        send_json(&app, "POST", path, &[("host", host)], body).await
    };
    let login = async |host: &str| {
        let (status, _, body) = post(
            host,
            "/v1/auth/login",
            json!({
                "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD
            }),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        body["mfa_challenge_id"].as_str().unwrap().to_owned()
    };
    let send = async |host: &str, id: &str| {
        post(
            host,
            "/v1/auth/mfa/email/start",
            json!({"mfa_challenge_id": id}),
        )
        .await
    };
    let a = login(hosts[0]).await;
    let b = login(hosts[1]).await;
    assert_eq!(send(hosts[1], &a).await.0, StatusCode::UNAUTHORIZED);
    assert!(letters_to(&env, ALICE).await.is_empty());

    let mut last = Value::Null;
    for _ in 0..3 {
        let (status, _, body) = send(hosts[0], &a).await;
        assert_eq!(status, StatusCode::OK);
        last = body["email_challenge_id"].clone();
    }
    // A different place cannot draw a fourth unconfirmed letter from this source.
    // None of these refusals should consume a send at B.
    for _ in 0..3 {
        assert_eq!(send(hosts[1], &b).await.0, StatusCode::TOO_MANY_REQUESTS);
    }
    let letters = letters_to(&env, ALICE).await;
    assert_eq!(letters.len(), 3);
    let complete = async |host: &str, id: &str| {
        post(
            host,
            "/v1/auth/mfa/complete",
            json!({
                "mfa_challenge_id": id, "email_challenge_id": last,
                "email_code": code_in(letters.last().unwrap())
            }),
        )
        .await
        .0
    };
    assert_eq!(complete(hosts[1], &a).await, StatusCode::UNAUTHORIZED);
    assert_eq!(complete(hosts[1], &b).await, StatusCode::UNAUTHORIZED);
    // Even at the original place a different sign-in cannot use this code.
    let alias = login(hosts[3]).await;
    assert_eq!(complete(hosts[3], &alias).await, StatusCode::UNAUTHORIZED);
    assert_eq!(send(hosts[1], &b).await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(complete(hosts[0], &a).await, StatusCode::OK);
    // An alias shares the original place's spent quota even after successful delivery.
    assert_eq!(
        send(hosts[3], &alias).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(send(hosts[1], &b).await.0, StatusCode::OK);
    let c = login(hosts[2]).await;
    assert_eq!(send(hosts[2], &c).await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(letters_to(&env, ALICE).await.len(), 4);
}

#[tokio::test]
async fn another_site_refuses_the_session_before_any_room_uses_it() {
    let env = TestEnv::start().await;
    let a = env.tenant("a").await;
    let b = env.tenant("b").await;
    env.alice(a).await;
    let app = env.app_with(|builder| builder.sites(two_sites(a, b)));
    let (status, _, login) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[("host", "a.example")],
        json!({"tenant_id": a, "identifier": ALICE, "password": PASSWORD}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let bearer = format!("Bearer {}", login["access_token"].as_str().unwrap());
    let headers = |host| {
        [
            (HOST.as_str(), host),
            (AUTHORIZATION.as_str(), bearer.as_str()),
        ]
    };
    for room in [
        "me",
        "audit",
        "consents",
        "contacts",
        "members",
        "merges",
        "invitations",
        "sessions",
        "screen-pin",
        "sign-in-methods",
        "roles",
        "rights",
        "services",
        "trusted-places",
        "agents",
        "privacy/export",
    ] {
        let path = format!("/v1/auth/{room}");
        let (status, _, body) = send_get(&app, &path, &headers("b.example")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{room}");
        assert_eq!(body["error"], "invalid_credentials", "{room}");
        let (status, _, _) = send_get(&app, &path, &headers("a.example")).await;
        assert_eq!(status, StatusCode::OK, "{room}");
    }
    // A missing member is visible only on the employee's own site.
    let recover = async |host: &'static str| {
        send_json(
            &app,
            "POST",
            &format!("/v1/auth/members/{SOME_ID}/recover-contact"),
            &headers(host),
            json!({"lost_contact_id": SOME_ID, "new_email": "new@example.org"}),
        )
        .await
    };
    let (status, _, body) = recover("b.example").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_credentials");
    let (status, _, body) = recover("a.example").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body, json!({"error": "not_found", "message": "not found"}));

    let check_factor = async |path: &str, request: Value| {
        let (status, response, body) =
            send_json(&app, "POST", path, &headers("b.example"), request.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
        assert_eq!(body["error"], "invalid_credentials");
        assert!(!response.contains_key(SET_COOKIE));
        let (status, _, body) = send_json(&app, "POST", path, &headers("a.example"), request).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        body
    };
    let staged = check_factor("/v1/auth/totp/enroll", json!({})).await;
    let secret =
        oxi_auth_core::totp::TotpSecret::from_base32(staged["secret_base32"].as_str().unwrap())
            .unwrap();
    let code = || crate::support::totp_code(&env, &secret);
    check_factor(
        "/v1/auth/totp/confirm",
        json!({
            "enrollment_id": staged["enrollment_id"], "code": code()
        }),
    )
    .await;
    env.clock.advance(chrono::Duration::seconds(35));
    check_factor("/v1/auth/totp/verify", json!({"code": code()})).await;
    check_factor(
        "/v1/auth/totp/recovery",
        json!({
            "recovery_code": staged["recovery_codes"][0]
        }),
    )
    .await;
}

#[tokio::test]
async fn another_site_refuses_enrollment_only_tokens() {
    let env = TestEnv::start().await;
    let a = env.tenant("a").await;
    let b = env.tenant("b").await;
    env.member(a, ALICE, Some(PASSWORD), None, true).await;
    let app = env.app_with(|builder| {
        builder
            .sites(two_sites(a, b))
            .sign_in_rules(oxi_auth_core::sign_in::SignInRules {
                email_code_counts: false,
                ..Default::default()
            })
    });
    let (status, _, login) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[("host", "a.example")],
        json!({"tenant_id": a, "identifier": ALICE, "password": PASSWORD}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let bearer = format!("Bearer {}", login["enrollment_token"].as_str().unwrap());
    for (host, expected) in [
        ("b.example", StatusCode::UNAUTHORIZED),
        ("a.example", StatusCode::OK),
    ] {
        let (status, _, _) = send_json(
            &app,
            "POST",
            "/v1/auth/totp/enroll",
            &[("host", host), ("authorization", &bearer)],
            json!({}),
        )
        .await;
        assert_eq!(status, expected);
    }
}
