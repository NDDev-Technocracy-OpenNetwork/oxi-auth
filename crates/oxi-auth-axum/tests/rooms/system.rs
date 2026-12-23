//! Health, readiness, signing keys, and mounting into a host application.

use std::sync::Arc;

use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS};
use axum::routing::get;
use axum::{Json, Router};
use oxi_auth_axum::{
    LocalJwksPrincipal, REQUEST_ID_HEADER, TRACEPARENT_HEADER, TokenVerifier, build_auth_routes,
    build_router,
};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::Email;
use oxi_auth_core::keys::{Ed25519KeyPair, KeyDomain};
use oxi_auth_core::ports::MembershipStore;
use oxi_auth_verify_core::{AccessPolicy, KeySet, PrincipalKind};
use sqlx::postgres::PgPoolOptions;

use crate::support::{ALICE, AUDIENCE, ISSUER, PASSWORD, TestEnv, send_get, send_json, sign_in};

#[tokio::test]
async fn readyz_reports_every_real_store() {
    let env = TestEnv::start().await;
    let replica_a = env.app.clone();

    let (st, ready_headers, ready_json) = send_get(&replica_a, "/readyz", &[]).await;
    assert_eq!(st, StatusCode::OK, "readyz failed: {ready_json}");
    assert_eq!(ready_json["status"], "ready");
    assert_eq!(ready_json["checks"]["postgres_identity_rls"], "ok");
    // Ready, but openly on the tiny list for tests.
    assert_eq!(ready_json["checks"]["breached_passwords"], "test_list");
    // Layer-0 `TelemetryHttpLayer` emits sanitized W3C traceparent and x-request-id headers!
    assert!(
        ready_headers.contains_key(&REQUEST_ID_HEADER),
        "TelemetryHttpLayer must attach x-request-id response header"
    );
    let tp = ready_headers
        .get(&TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .expect("TelemetryHttpLayer must attach W3C traceparent response header");
    assert!(tp.starts_with("00-"), "unexpected traceparent format: {tp}");
}

#[tokio::test]
async fn tenant_rows_are_invisible_to_other_tenants_and_without_a_role() {
    let env = TestEnv::start().await;
    let pg_b = env.second_replica().await.pg;
    let tenant_a = env.tenant("tenant-a").await;
    let tenant_b = env.tenant("tenant-b").await;
    env.alice(tenant_a).await;

    // RLS proof: Tenant B cannot see Alice, AND the login itself reads nothing!
    assert!(
        pg_b.find_member_by_contact(tenant_b, &Email::parse(ALICE).unwrap().into())
            .await
            .unwrap()
            .is_none()
    );
    let raw_probe_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(env.tenant_dsn())
        .await
        .expect("raw RLS probe pool");
    let without_role = sqlx::query("SELECT id FROM auth.person")
        .fetch_all(&raw_probe_pool)
        .await;
    raw_probe_pool.close().await;
    assert_eq!(
        without_role
            .unwrap_err()
            .as_database_error()
            .and_then(|err| err.code())
            .as_deref(),
        Some("42501"),
        "a login that has not switched the role must not reach the module"
    );
}

#[tokio::test]
async fn staged_signing_key_keeps_previous_tokens_valid() {
    let env = TestEnv::start().await;
    let access_ring = Arc::clone(&env.access_ring);
    let access_k2 = Ed25519KeyPair::from_seed("acc-v2", KeyDomain::AccessJwt, [0x22; 32]).unwrap();
    let replica_b = env.second_replica().await.app;
    let tenant_a = env.tenant("tenant-a").await;
    env.alice(tenant_a).await;
    let signed_in = sign_in(&env.app, tenant_a, ALICE, PASSWORD).await;

    {
        let mut ring = access_ring.write().unwrap();
        ring.stage_next_key("acc-v2", access_k2.verifying_key())
            .unwrap();
    }
    let (st, _, jwks_pre) = send_get(&replica_b, "/.well-known/jwks.json", &[]).await;
    assert_eq!(st, StatusCode::OK);
    let kids: Vec<&str> = jwks_pre["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    assert!(kids.contains(&"acc-v1") && kids.contains(&"acc-v2"));
    {
        let mut ring = access_ring.write().unwrap();
        ring.promote_staged_key(access_k2).unwrap();
    }
    // Previous token signed by `acc-v1` STILL verifies on Replica B during overlap!
    let (st, _, _) = send_get(
        &replica_b,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn small_service_checks_a_real_token_with_the_published_keys() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("published").await;
    let user = env.alice(tenant).await;
    let (_, _, signed_in) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant,
            "identifier": ALICE,
            "password": PASSWORD,
            "issue_id_token": true
        }),
    )
    .await;

    let mut published = Vec::new();
    for (path, kid) in [
        ("/.well-known/jwks.json", "acc-v1"),
        ("/.well-known/id-token-jwks.json", "id-v1"),
    ] {
        let (status, headers, set) = send_get(&env.app, path, &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers[CACHE_CONTROL], "private, max-age=300", "{path}");
        let set = KeySet::from_json(set.to_string().as_bytes()).unwrap();
        assert!(set.kids().eq([kid]), "{path}: {set:?}");
        published.push(set);
    }

    // No database and no Valkey: only the keys, the rules, and a clock.
    let policy = AccessPolicy::new(ISSUER, AUDIENCE, &[PrincipalKind::Interactive]).unwrap();
    let clock = env.clock.clone();
    let verifier = TokenVerifier::with_key_set(policy, published.remove(0))
        .with_clock(move || clock.now().timestamp());
    let service = Router::new()
        .route(
            "/whoami",
            get(|caller: LocalJwksPrincipal| async move { Json(caller.claims) }),
        )
        .with_state(verifier);
    let ask = async |token: &str| {
        let bearer = format!("Bearer {}", signed_in[token].as_str().unwrap());
        send_get(&service, "/whoami", &[(AUTHORIZATION.as_str(), &bearer)]).await
    };
    let (status, _, caller) = ask("access_token").await;
    assert_eq!(status, StatusCode::OK, "{caller}");
    assert_eq!(caller["sub"], user.person_id.to_string());
    assert_eq!(caller["place_id"], tenant.to_string());
    assert_eq!(ask("id_token_jwt").await.0, StatusCode::UNAUTHORIZED);

    let valid = format!("Bearer {}", signed_in["access_token"].as_str().unwrap());
    let auth = AUTHORIZATION.as_str();
    for headers in [
        vec![(auth, valid.as_str()), (auth, "Bearer other")],
        vec![(auth, "Bearer other"), (auth, valid.as_str())],
        vec![(auth, "Bearer ")],
    ] {
        let (status, _, error) = send_get(&service, "/whoami", &headers).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(error["error"], "invalid_token");
    }
}

#[tokio::test]
async fn auth_routes_merge_into_a_host_application() {
    let env = TestEnv::start().await;
    let state = Arc::clone(&env.state);
    let tenant_id = env.tenant("merge-tenant").await;
    let pw = "merge-host-app-nist-passphrase-2026!";
    let user = env
        .member(tenant_id, "host-user@example.test", Some(pw), None, false)
        .await;

    // Host app already owns `/healthz`, `/readyz`, and its own fallback; merging `build_auth_routes`
    // MUST succeed cleanly without panicking and without hijacking host probes or fallback.
    let host_app = Router::new()
        .route(
            "/healthz",
            get(|| async { Json(serde_json::json!({ "owner": "host-app", "probe": "healthz" })) }),
        )
        .route(
            "/readyz",
            get(|| async { Json(serde_json::json!({ "owner": "host-app", "probe": "readyz" })) }),
        )
        .fallback(|| async {
            (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "owner": "host-app", "error": "not_found" })),
            )
        })
        .merge(build_auth_routes(Arc::clone(&state)));

    let (st, health_headers, health_json) = send_get(&host_app, "/healthz", &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health_json["owner"], "host-app");
    assert_eq!(health_json["probe"], "healthz");
    assert!(
        !health_headers.contains_key(X_FRAME_OPTIONS),
        "auth route_layer must not wrap host app /healthz"
    );

    let (st, _, ready_json) = send_get(&host_app, "/readyz", &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ready_json["owner"], "host-app");
    assert_eq!(ready_json["probe"], "readyz");

    let (st, _, fallback_json) = send_get(&host_app, "/unmatched-host-route", &[]).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(fallback_json["owner"], "host-app");
    assert_eq!(fallback_json["error"], "not_found");

    // Embedded auth JWKS endpoint works with auth security + telemetry headers.
    let (st, jwks_headers, jwks_json) = send_get(&host_app, "/.well-known/jwks.json", &[]).await;
    assert_eq!(st, StatusCode::OK, "jwks failed: {jwks_json}");
    let keys = jwks_json["keys"].as_array().expect("jwks keys array");
    assert!(
        keys.iter().any(|k| k["kid"] == "acc-v1"),
        "expected acc-v1 in JWKS: {jwks_json}"
    );
    assert_eq!(
        jwks_headers
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("private, max-age=300")
    );
    assert_eq!(
        jwks_headers
            .get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(jwks_headers.contains_key(&REQUEST_ID_HEADER));
    assert!(jwks_headers.contains_key(&TRACEPARENT_HEADER));

    // Embedded `/v1/auth/*` endpoints work end-to-end on the merged host router.
    let (st, login_headers, login_json) = send_json(
        &host_app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_id,
            "identifier": "host-user@example.test",
            "password": pw
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "login failed: {login_json}");
    assert_eq!(
        login_headers
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        login_headers
            .get(X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert!(login_headers.contains_key(&REQUEST_ID_HEADER));
    assert!(login_headers.contains_key(&TRACEPARENT_HEADER));

    let access_token = login_json["access_token"]
        .as_str()
        .expect("access_token present");
    let bearer = format!("Bearer {access_token}");
    let (st, _, me_json) = send_get(
        &host_app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "/v1/auth/me failed: {me_json}");
    assert_eq!(me_json["tenant_id"], tenant_id.to_string());
    assert_eq!(me_json["subject"], user.person_id.to_string());
}

#[tokio::test]
async fn standalone_router_serves_health_and_auth_routes() {
    let env = TestEnv::start().await;
    let state = Arc::clone(&env.state);
    let tenant_id = env.tenant("merge-tenant").await;
    let user = env.alice(tenant_id).await;
    let signed_in = sign_in(&env.app, tenant_id, ALICE, PASSWORD).await;

    // Standalone `build_router` retains 100% backwards-compatible `/healthz`, `/readyz`, JWKS,
    // and `/v1/auth/*` routes with full telemetry + security headers.
    let standalone = build_router(Arc::clone(&state));
    let (st, sa_health_headers, sa_health_json) = send_get(&standalone, "/healthz", &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(sa_health_json["status"], "ok");
    assert_eq!(sa_health_json["service"], "oxi-auth-test");
    assert!(sa_health_headers.contains_key(&REQUEST_ID_HEADER));
    assert!(sa_health_headers.contains_key(&TRACEPARENT_HEADER));
    assert_eq!(
        sa_health_headers
            .get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );

    let (st, sa_ready_headers, sa_ready_json) = send_get(&standalone, "/readyz", &[]).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "standalone readyz failed: {sa_ready_json}"
    );
    assert_eq!(sa_ready_json["status"], "ready");
    assert_eq!(sa_ready_json["checks"]["postgres_identity_rls"], "ok");
    assert!(sa_ready_headers.contains_key(&REQUEST_ID_HEADER));
    assert!(sa_ready_headers.contains_key(&TRACEPARENT_HEADER));

    let (st, _, sa_me_json) = send_get(
        &standalone,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "standalone /v1/auth/me failed: {sa_me_json}"
    );
    assert_eq!(sa_me_json["subject"], user.person_id.to_string());
}
