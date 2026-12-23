//! End-to-end session, refresh-token family, cookie attribute, and BFF sender-binding matrix
//! against real PostgreSQL 19.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, COOKIE, PRAGMA, REFERRER_POLICY, SET_COOKIE,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, StatusCode};
use chrono::Duration;
use cookie::{Cookie, SameSite};
use oxi_auth_axum::{AuthRouterState, AuthSetup, BFF_PROOF_HEADER, Sites};
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::people::{NewMembership, StartingRole};
use oxi_auth_core::ports::{AuditStore, ByServer, MembershipStore, PeopleStore};
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::session::{BffSigningKey, sign_bff_sender_proof};
use oxi_auth_providers::{PasskeyConfig, StandardProviders};
use serde_json::{Value, json};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};
use uuid::Uuid;

use crate::support::{
    ALICE, PASSWORD, TestEnv, extract_named_cookie_pair, listen, send_get, send_json,
};

const LOGIN: &str = "/v1/auth/login";
const REFRESH: &str = "/v1/auth/refresh";
const LOGOUT: &str = "/v1/auth/logout";
const ME: &str = "/v1/auth/me";
const DEFAULT_COOKIE: &str = "__Host-oxi_refresh";
const LEGACY_UNSAFE_SENDER_HEADER: &str = "x-oxi-sender-proof";

#[derive(Clone, Debug)]
struct BrowserSession {
    bearer: String,
    cookie_pair: String,
    session_id: Uuid,
}

#[derive(Clone, Debug)]
struct AppSession {
    bearer: String,
    refresh_token: String,
    session_id: Uuid,
}

fn find_set_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    let prefix = format!("{cookie_name}=");
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|raw| raw.starts_with(&prefix))
        .map(str::to_owned)
}

fn assert_strict_host_cookie(
    headers: &HeaderMap,
    cookie_name: &str,
    expect_cleared: bool,
    expected_max_age_secs: i64,
) -> String {
    assert!(
        cookie_name.starts_with("__Host-"),
        "expected __Host- cookie prefix, got {cookie_name}"
    );
    let raw = find_set_cookie(headers, cookie_name).unwrap_or_else(|| {
        panic!("expected Set-Cookie header for {cookie_name}, got: {headers:?}")
    });
    let parsed = Cookie::parse(raw.as_str()).expect("valid RFC 6265 Set-Cookie");
    assert_eq!(parsed.name(), cookie_name, "{raw}");
    assert_eq!(parsed.http_only(), Some(true), "missing HttpOnly: {raw}");
    assert_eq!(parsed.secure(), Some(true), "missing Secure: {raw}");
    assert_eq!(parsed.path(), Some("/"), "Path must be /: {raw}");
    assert_eq!(
        parsed.domain(),
        None,
        "__Host- cookie MUST NOT emit Domain attribute: {raw}"
    );
    assert!(
        !raw.to_ascii_lowercase().contains("domain="),
        "raw Set-Cookie MUST NOT contain Domain=: {raw}"
    );
    assert_eq!(
        parsed.same_site(),
        Some(SameSite::Strict),
        "expected SameSite=Strict: {raw}"
    );
    assert_eq!(
        parsed.max_age().map(|d| d.whole_seconds()),
        Some(expected_max_age_secs),
        "unexpected Max-Age: {raw}"
    );
    if expect_cleared {
        assert!(
            parsed.value().is_empty(),
            "expected empty cookie value: {raw}"
        );
        assert!(raw.contains("Max-Age=0"), "expected Max-Age=0: {raw}");
    } else {
        assert!(
            !parsed.value().is_empty(),
            "expected non-empty refresh token in cookie: {raw}"
        );
    }
    raw
}

fn assert_security_headers(headers: &HeaderMap) {
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers.get(PRAGMA).and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        headers
            .get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get(X_FRAME_OPTIONS).and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    assert_eq!(
        headers.get(REFERRER_POLICY).and_then(|v| v.to_str().ok()),
        Some("no-referrer")
    );
}

async fn login_browser(
    app: &Router,
    tenant: Uuid,
    cookie_name: &str,
    extra_headers: &[(&str, &str)],
) -> (BrowserSession, HeaderMap) {
    let (st, hdrs, body) = send_json(
        app,
        "POST",
        LOGIN,
        extra_headers,
        json!({
            "tenant_id": tenant,
            "identifier": ALICE,
            "password": PASSWORD,
            "client": "browser",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "browser login failed: {body}");
    assert!(
        body.get("refresh_token").is_none(),
        "browser login must never leak refresh_token in JSON body: {body}"
    );
    let session = BrowserSession {
        bearer: format!("Bearer {}", body["access_token"].as_str().unwrap()),
        cookie_pair: extract_named_cookie_pair(&hdrs, cookie_name),
        session_id: body["session_id"].as_str().unwrap().parse().unwrap(),
    };
    (session, hdrs)
}

async fn login_app(
    app: &Router,
    tenant: Uuid,
    extra_headers: &[(&str, &str)],
) -> (AppSession, HeaderMap) {
    let (st, hdrs, body) = send_json(
        app,
        "POST",
        LOGIN,
        extra_headers,
        json!({
            "tenant_id": tenant,
            "identifier": ALICE,
            "password": PASSWORD,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "app login failed: {body}");
    let session = AppSession {
        bearer: format!("Bearer {}", body["access_token"].as_str().unwrap()),
        refresh_token: body["refresh_token"].as_str().unwrap().to_owned(),
        session_id: body["session_id"].as_str().unwrap().parse().unwrap(),
    };
    (session, hdrs)
}

async fn refresh_browser(
    app: &Router,
    cookie_pair: &str,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Value) {
    let mut headers = vec![(COOKIE.as_str(), cookie_pair)];
    headers.extend_from_slice(extra_headers);
    send_json(app, "POST", REFRESH, &headers, json!({})).await
}

async fn me_status(app: &Router, bearer: &str) -> (StatusCode, Value) {
    let (st, _, body) = send_get(app, ME, &[(AUTHORIZATION.as_str(), bearer)]).await;
    (st, body)
}

fn bff_proof(
    key: &BffSigningKey,
    method: &str,
    path: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> String {
    let nonce = Uuid::now_v7().simple().to_string();
    let htu = format!("https://auth.example.test{path}");
    sign_bff_sender_proof(key, method, &htu, &nonce, now).unwrap()
}

#[derive(Debug, Default)]
struct EventFields(BTreeMap<String, String>);

impl Visit for EventFields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let value = format!("{value:?}").trim_matches('"').to_owned();
        self.0.insert(field.name().to_owned(), value);
    }
}

#[derive(Clone, Default)]
struct TheftWatcher(Arc<Mutex<Vec<(String, EventFields)>>>);

impl TheftWatcher {
    fn take(&self) -> Vec<(String, EventFields)> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

impl Subscriber for TheftWatcher {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        if event.metadata().target() == "oxi_auth.security" {
            let mut fields = EventFields::default();
            event.record(&mut fields);
            self.0
                .lock()
                .unwrap()
                .push((event.metadata().name().to_owned(), fields));
        }
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[tokio::test]
async fn set_cookie_attributes_across_login_refresh_logout_and_theft() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("cookies").await;
    env.alice(tenant).await;

    // 1. Default `__Host-oxi_refresh` cookie across login -> refresh -> logout -> theft.
    let (s1, login_hdrs) = login_browser(&env.app, tenant, DEFAULT_COOKIE, &[]).await;
    assert_security_headers(&login_hdrs);
    assert_strict_host_cookie(&login_hdrs, DEFAULT_COOKIE, false, 604_800);

    let (st, ref_hdrs, ref_body) = refresh_browser(&env.app, &s1.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::OK, "{ref_body}");
    assert!(ref_body.get("refresh_token").is_none());
    assert_security_headers(&ref_hdrs);
    assert_strict_host_cookie(&ref_hdrs, DEFAULT_COOKIE, false, 604_800);
    let bearer_2 = format!("Bearer {}", ref_body["access_token"].as_str().unwrap());

    let (st, logout_hdrs, logout_body) = send_json(
        &env.app,
        "POST",
        LOGOUT,
        &[(AUTHORIZATION.as_str(), bearer_2.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{logout_body}");
    assert_eq!(logout_body["revoked"], true);
    assert_security_headers(&logout_hdrs);
    assert_strict_host_cookie(&logout_hdrs, DEFAULT_COOKIE, true, 0);

    // 2. Custom configured `__Host-portal_session` name + theft detection clears cookie with Max-Age=0.
    let custom_name = "__Host-portal_session";
    let custom_app = env.app_with(|b| {
        b.session_cookie(custom_name)
            .session_length(Duration::seconds(7_200), Duration::days(30))
    });
    let (c1, c1_hdrs) = login_browser(&custom_app, tenant, custom_name, &[]).await;
    assert!(find_set_cookie(&c1_hdrs, DEFAULT_COOKIE).is_none());
    assert_strict_host_cookie(&c1_hdrs, custom_name, false, 7_200);

    let (st, c2_hdrs, _) = refresh_browser(&custom_app, &c1.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_strict_host_cookie(&c2_hdrs, custom_name, false, 7_200);
    let c2_cookie = extract_named_cookie_pair(&c2_hdrs, custom_name);

    let (st, c3_hdrs, _) = refresh_browser(&custom_app, &c2_cookie, &[]).await;
    assert_eq!(st, StatusCode::OK);
    assert_strict_host_cookie(&c3_hdrs, custom_name, false, 7_200);

    // Replaying c1 (counter 1 when counter is 3) triggers theft AND immediately clears the cookie.
    let (st, theft_hdrs, theft_body) = refresh_browser(&custom_app, &c1.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(theft_body["error"], "invalid_session");
    assert_strict_host_cookie(&theft_hdrs, custom_name, true, 0);

    // 3. App client login + refresh never emit a refresh Set-Cookie.
    let (app_sess, app_login_hdrs) = login_app(&env.app, tenant, &[]).await;
    assert!(find_set_cookie(&app_login_hdrs, DEFAULT_COOKIE).is_none());
    let (st, app_ref_hdrs, app_ref_body) = send_json(
        &env.app,
        "POST",
        REFRESH,
        &[],
        json!({ "refresh_token": app_sess.refresh_token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{app_ref_body}");
    assert_eq!(
        app_ref_body["session_id"].as_str(),
        Some(app_sess.session_id.to_string().as_str())
    );
    assert!(app_ref_body["refresh_token"].is_string());
    assert!(find_set_cookie(&app_ref_hdrs, DEFAULT_COOKIE).is_none());
}

#[tokio::test]
async fn bff_and_browser_sender_binding_is_symmetric_and_rejects_forged_mixed_or_duplicate_proofs()
{
    let env = TestEnv::start().await;
    let tenant = env.tenant("bff-matrix").await;
    let alice = env.alice(tenant).await;
    let bff_a = env.bff_key.clone();
    let bff_b = BffSigningKey {
        bff_id: "bff-beta".to_owned(),
        secret: SecretString::new("second-secret-bff-hmac-key-for-matrix-2026"),
    };
    let app = env.app_with(|b| b.bff_signing_key(bff_b.clone()));

    // 1. BFF-A session works with BFF-A proof, then fails and closes when moved to Browser (no proof).
    let p_login = bff_proof(&bff_a, "POST", LOGIN, env.clock.now());
    let (bff_s1, _) = login_browser(
        &app,
        tenant,
        DEFAULT_COOKIE,
        &[(BFF_PROOF_HEADER, &p_login)],
    )
    .await;
    let p_ref = bff_proof(&bff_a, "POST", REFRESH, env.clock.now());
    let (st, ref_hdrs, ref_body) =
        refresh_browser(&app, &bff_s1.cookie_pair, &[(BFF_PROOF_HEADER, &p_ref)]).await;
    assert_eq!(st, StatusCode::OK, "{ref_body}");
    let bff_cookie_2 = extract_named_cookie_pair(&ref_hdrs, DEFAULT_COOKIE);
    let bff_bearer_2 = format!("Bearer {}", ref_body["access_token"].as_str().unwrap());

    // Moving BFF-A refresh cookie into a direct Browser (missing X-Oxi-Bff-Proof) -> theft + Max-Age=0!
    let (st, theft_hdrs, theft_body) = refresh_browser(&app, &bff_cookie_2, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(theft_body["error"], "invalid_session");
    assert_strict_host_cookie(&theft_hdrs, DEFAULT_COOKIE, true, 0);
    assert_eq!(
        me_status(&app, &bff_bearer_2).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Even legitimate BFF-A can no longer refresh the closed session.
    let p_after = bff_proof(&bff_a, "POST", REFRESH, env.clock.now());
    let (st, _, _) = refresh_browser(&app, &bff_cookie_2, &[(BFF_PROOF_HEADER, &p_after)]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. BFF-A session fails and closes when presented by BFF-B (different BFF key).
    let p_login2 = bff_proof(&bff_a, "POST", LOGIN, env.clock.now());
    let (bff_s2, _) = login_browser(
        &app,
        tenant,
        DEFAULT_COOKIE,
        &[(BFF_PROOF_HEADER, &p_login2)],
    )
    .await;
    let p_other_bff = bff_proof(&bff_b, "POST", REFRESH, env.clock.now());
    let (st, other_hdrs, other_body) = refresh_browser(
        &app,
        &bff_s2.cookie_pair,
        &[(BFF_PROOF_HEADER, &p_other_bff)],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(other_body["error"], "invalid_session");
    assert_strict_host_cookie(&other_hdrs, DEFAULT_COOKIE, true, 0);
    assert_eq!(
        me_status(&app, &bff_s2.bearer).await.0,
        StatusCode::UNAUTHORIZED
    );

    // 3. Reverse direction: Browser session (NO BFF proof at login) MUST NOT be transferable to a BFF!
    let (browser_s, _) = login_browser(&app, tenant, DEFAULT_COOKIE, &[]).await;
    let p_smuggle = bff_proof(&bff_a, "POST", REFRESH, env.clock.now());
    let (st, smuggle_hdrs, smuggle_body) = refresh_browser(
        &app,
        &browser_s.cookie_pair,
        &[(BFF_PROOF_HEADER, &p_smuggle)],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "Browser cookie MUST NOT refresh via BFF proof: {smuggle_body}"
    );
    assert_eq!(smuggle_body["error"], "invalid_session");
    assert_strict_host_cookie(&smuggle_hdrs, DEFAULT_COOKIE, true, 0);
    assert_eq!(
        me_status(&app, &browser_s.bearer).await.0,
        StatusCode::UNAUTHORIZED,
        "session transferred from Browser to BFF must be closed"
    );

    // Verify all 3 sender-binding thefts were recorded in `audit_log` as `other_sender`.
    let events = env
        .pg
        .read_audit(tenant, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    let other_sender_events: Vec<_> = events
        .iter()
        .filter(|e| {
            e.action == "auth.refresh_token_reused" && e.reason.as_deref() == Some("other_sender")
        })
        .collect();
    assert_eq!(
        other_sender_events.len(),
        3,
        "expected 3 other_sender theft audit entries (BFF->browser, BFF-A->BFF-B, browser->BFF): {events:?}"
    );
    assert!(
        other_sender_events
            .iter()
            .all(|e| e.target_id == Some(alice.person_id))
    );

    // 4. Forged, expired, future, wrong-method, wrong-path, replayed, legacy, and duplicate BFF proofs.
    let p_login_live = bff_proof(&bff_a, "POST", LOGIN, env.clock.now());
    let (live_bff, _) = login_browser(
        &app,
        tenant,
        DEFAULT_COOKIE,
        &[(BFF_PROOF_HEADER, &p_login_live)],
    )
    .await;

    let expired_proof = bff_proof(
        &bff_a,
        "POST",
        REFRESH,
        env.clock.now() - Duration::seconds(61),
    );
    let future_proof = bff_proof(
        &bff_a,
        "POST",
        REFRESH,
        env.clock.now() + Duration::seconds(31),
    );
    let wrong_method = bff_proof(&bff_a, "GET", REFRESH, env.clock.now());
    let wrong_path = bff_proof(&bff_a, "POST", LOGIN, env.clock.now());
    let unknown_key = BffSigningKey {
        bff_id: "bff-unknown".to_owned(),
        secret: SecretString::new("unknown-key-secret-2026"),
    };
    let unknown_proof = bff_proof(&unknown_key, "POST", REFRESH, env.clock.now());
    let mut forged = bff_proof(&bff_a, "POST", REFRESH, env.clock.now());
    forged.push('X');

    for (label, bad_proof) in [
        ("forged", forged),
        ("unknown_key", unknown_proof),
        ("expired", expired_proof),
        ("future", future_proof),
        ("wrong_method", wrong_method),
        ("wrong_path", wrong_path),
    ] {
        let (st, _, body) = refresh_browser(
            &app,
            &live_bff.cookie_pair,
            &[(BFF_PROOF_HEADER, &bad_proof)],
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{label}: {body}");
        assert_eq!(body["error"], "invalid_token", "{label}: {body}");
    }

    // Legacy self-asserted header alone and alongside valid proof are both rejected.
    let p_valid = bff_proof(&bff_a, "POST", REFRESH, env.clock.now());
    let (st, _, body) = refresh_browser(
        &app,
        &live_bff.cookie_pair,
        &[
            (LEGACY_UNSAFE_SENDER_HEADER, "bff-alpha"),
            (BFF_PROOF_HEADER, &p_valid),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_token");

    // Duplicate X-Oxi-Bff-Proof headers MUST be rejected on both login and refresh.
    let p_dup_login_1 = bff_proof(&bff_a, "POST", LOGIN, env.clock.now());
    let p_dup_login_2 = bff_proof(&bff_a, "POST", LOGIN, env.clock.now());
    let (st, _, login_dup_body) = send_json(
        &app,
        "POST",
        LOGIN,
        &[
            (BFF_PROOF_HEADER, &p_dup_login_1),
            (BFF_PROOF_HEADER, &p_dup_login_2),
        ],
        json!({
            "tenant_id": tenant,
            "identifier": ALICE,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "duplicate X-Oxi-Bff-Proof headers on login must be rejected: {login_dup_body}"
    );
    assert_eq!(login_dup_body["error"], "invalid_token");

    let p_dup_1 = bff_proof(&bff_a, "POST", REFRESH, env.clock.now());
    let p_dup_2 = bff_proof(&bff_a, "POST", REFRESH, env.clock.now());
    let (st, _, body) = refresh_browser(
        &app,
        &live_bff.cookie_pair,
        &[(BFF_PROOF_HEADER, &p_dup_1), (BFF_PROOF_HEADER, &p_dup_2)],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "duplicate X-Oxi-Bff-Proof headers must be rejected: {body}"
    );
    assert_eq!(body["error"], "invalid_token");

    // Replayed BFF proof (exact same nonce) MUST be rejected on second use.
    let p_once = bff_proof(&bff_a, "POST", REFRESH, env.clock.now());
    let (st, ref_hdrs, body) =
        refresh_browser(&app, &live_bff.cookie_pair, &[(BFF_PROOF_HEADER, &p_once)]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let live_cookie_2 = extract_named_cookie_pair(&ref_hdrs, DEFAULT_COOKIE);
    let (st, _, replay_body) =
        refresh_browser(&app, &live_cookie_2, &[(BFF_PROOF_HEADER, &p_once)]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{replay_body}");
    assert_eq!(replay_body["error"], "invalid_token");

    // 5. Mixing refresh cookie + JSON body refresh_token is rejected with 400 mixed_credentials_rejected,
    //    and leaves the underlying session untouched.
    let raw_token = live_cookie_2
        .strip_prefix(&format!("{DEFAULT_COOKIE}="))
        .unwrap();
    let (st, _, mixed_body) = send_json(
        &app,
        "POST",
        REFRESH,
        &[(COOKIE.as_str(), live_cookie_2.as_str())],
        json!({ "refresh_token": raw_token }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{mixed_body}");
    assert_eq!(mixed_body["error"], "mixed_credentials_rejected");

    let p_still_good = bff_proof(&bff_a, "POST", REFRESH, env.clock.now());
    let (st, _, ok_body) =
        refresh_browser(&app, &live_cookie_2, &[(BFF_PROOF_HEADER, &p_still_good)]).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "mixed 400 must not destroy session: {ok_body}"
    );
}

#[tokio::test]
async fn idle_ttl_and_absolute_ttl_exact_boundaries_and_non_extension() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("ttl-matrix").await;
    env.alice(tenant).await;

    // 15m access token, 10m idle TTL, 25m absolute TTL so /me tests session TTL directly (not JWT exp).
    let idle = Duration::minutes(10);
    let absolute = Duration::minutes(25);
    let app = env.app_with(|b| {
        b.access_token_ttl(Duration::minutes(15))
            .session_length(idle, absolute)
    });

    // 1. Exact idle_ttl boundary without refresh: t-1s accepted, t+1s rejected with 401 + Max-Age=0.
    let (idle_s, _) = login_browser(&app, tenant, DEFAULT_COOKIE, &[]).await;
    env.clock.advance(idle - Duration::seconds(1));
    assert_eq!(me_status(&app, &idle_s.bearer).await.0, StatusCode::OK);

    env.clock.advance(Duration::seconds(2)); // idle_ttl + 1s
    let (st, body) = me_status(&app, &idle_s.bearer).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_session");
    let (st, hdrs, body) = refresh_browser(&app, &idle_s.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_session");
    assert_strict_host_cookie(&hdrs, DEFAULT_COOKIE, true, 0);

    // 2. Refreshing at idle_ttl - 1s extends idle_ttl, but NEVER extends absolute_ttl.
    let (abs_s, _) = login_browser(&app, tenant, DEFAULT_COOKIE, &[]).await;
    // t = 9m59s (idle - 1s): refresh succeeds and pushes idle to 19m59s.
    env.clock.advance(idle - Duration::seconds(1));
    let (st, hdrs1, body1) = refresh_browser(&app, &abs_s.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::OK, "{body1}");
    let cookie1 = extract_named_cookie_pair(&hdrs1, DEFAULT_COOKIE);

    // t = 19m58s (next idle - 1s): refresh succeeds; idle would be 29m58s, clamped to absolute = 25m00s.
    env.clock.advance(idle - Duration::seconds(1));
    let (st, hdrs2, body2) = refresh_browser(&app, &cookie1, &[]).await;
    assert_eq!(st, StatusCode::OK, "{body2}");
    let cookie2 = extract_named_cookie_pair(&hdrs2, DEFAULT_COOKIE);
    let bearer2 = format!("Bearer {}", body2["access_token"].as_str().unwrap());

    // t = 24m59s (absolute_ttl - 1s): BOTH /me and /refresh succeed.
    env.clock.advance(Duration::seconds(301)); // 19m58s + 5m01s = 24m59s
    assert_eq!(me_status(&app, &bearer2).await.0, StatusCode::OK);
    let (st, hdrs3, body3) = refresh_browser(&app, &cookie2, &[]).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "t = absolute_ttl - 1s must succeed: {body3}"
    );
    let cookie3 = extract_named_cookie_pair(&hdrs3, DEFAULT_COOKIE);
    let bearer3 = format!("Bearer {}", body3["access_token"].as_str().unwrap());

    // t = 25m01s (absolute_ttl + 1s, only 2 seconds after the last refresh!):
    // BOTH /me and /refresh MUST fail 401 invalid_session and clear the cookie.
    env.clock.advance(Duration::seconds(2));
    let (st, body) = me_status(&app, &bearer3).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "refreshing must never extend absolute_ttl for /me: {body}"
    );
    assert_eq!(body["error"], "invalid_session");
    let (st, hdrs4, body4) = refresh_browser(&app, &cookie3, &[]).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "refreshing must never extend absolute_ttl for /refresh: {body4}"
    );
    assert_eq!(body4["error"], "invalid_session");
    assert_strict_host_cookie(&hdrs4, DEFAULT_COOKIE, true, 0);

    // 3. AuthBuilder clamps refresh cookie Max-Age to min(idle_ttl, absolute_ttl).
    let keys = env.keys_with_access(Arc::clone(&env.access_ring));
    let passkeys = PasskeyConfig::new("localhost", "http://localhost:8085", "Test").unwrap();
    let providers = StandardProviders::new(&passkeys).unwrap();
    let built = AuthRouterState::builder(AuthSetup {
        store: env.pg.clone(),
        providers,
        keys,
        pseudonym_salt: SecretString::new("builder-test-pseudonym-salt-2026"),
        password_gate: env.state.password_gate().clone(),
        public_base_url: "https://auth.example.test".to_owned(),
        sites: Sites::single("https://auth.example.test").unwrap(),
        title: "Test".to_owned(),
        session_cookie: "__Host-clamped".to_owned(),
        phone_country: "KZ".parse().unwrap(),
    })
    .issuer("https://auth.example.test")
    .audience("https://api.example.test")
    .deployment_realm("test-realm")
    .session_length(Duration::minutes(20), Duration::minutes(10))
    .build()
    .unwrap();
    let issued = built
        .refresh_cookie()
        .issue(&SecretString::new("tok"))
        .unwrap();
    assert!(
        issued.to_str().unwrap().contains("Max-Age=600"),
        "cookie Max-Age must be clamped to absolute_ttl (600s), got: {issued:?}"
    );
}

#[tokio::test]
async fn refresh_family_grace_window_theft_audit_logout_non_reuse_and_session_isolation() {
    let env = TestEnv::start().await;
    let (tenant_a, tenant_b) = (env.tenant("fam-a").await, env.tenant("fam-b").await);
    let alice = env.alice(tenant_a).await;
    env.pg
        .add_member(
            alice.person_id,
            NewMembership {
                tenant_id: tenant_b,
                requires_second_factor: false,
                role: None,
            },
            env.clock.now(),
        )
        .await
        .unwrap();

    // 1. 10s free-repeat window + 3 counted repeats + 4th repeat closes family with telemetry + audit + Max-Age=0.
    let (s1, _) = login_browser(&env.app, tenant_a, DEFAULT_COOKIE, &[]).await;
    let (st, rot_hdrs, rot_body) = refresh_browser(&env.app, &s1.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::OK, "{rot_body}");
    let cookie_2 = extract_named_cookie_pair(&rot_hdrs, DEFAULT_COOKIE);
    let bearer_2 = format!("Bearer {}", rot_body["access_token"].as_str().unwrap());

    // 5 repeats within the 10s window (0s, 2s, 5s, 7s, 9s) all return the identical cookie_2
    // without consuming any of the 3 counted retries.
    for delta in [0, 2, 3, 2, 2] {
        env.clock.advance(Duration::seconds(delta));
        let (st, hdrs, _) = refresh_browser(&env.app, &s1.cookie_pair, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(extract_named_cookie_pair(&hdrs, DEFAULT_COOKIE), cookie_2);
    }

    // Past 10s (at t=11s): 3 counted repeats succeed with cookie_2.
    env.clock.advance(Duration::seconds(2));
    for _ in 0..3 {
        let (st, hdrs, _) = refresh_browser(&env.app, &s1.cookie_pair, &[]).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(extract_named_cookie_pair(&hdrs, DEFAULT_COOKIE), cookie_2);
    }

    // 4th counted repeat triggers theft, emits `session_theft_detected`, clears cookie, and kills cookie_2 & bearer_2!
    let watcher = TheftWatcher::default();
    let _listening = listen(&watcher);
    let (st, theft_hdrs, theft_body) = refresh_browser(&env.app, &s1.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(theft_body["error"], "invalid_session");
    assert_strict_host_cookie(&theft_hdrs, DEFAULT_COOKIE, true, 0);

    let sec_events = watcher.take();
    assert_eq!(
        sec_events
            .iter()
            .filter(|(name, _)| name == "session_theft_detected")
            .count(),
        1,
        "expected exactly one session_theft_detected event: {sec_events:?}"
    );
    assert_eq!(
        me_status(&env.app, &bearer_2).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (st, dead_hdrs, _) = refresh_browser(&env.app, &cookie_2, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_strict_host_cookie(&dead_hdrs, DEFAULT_COOKIE, true, 0);
    // Retrying on an already-closed session does NOT emit a second theft alert.
    assert!(watcher.take().is_empty());

    let audit = env
        .pg
        .read_audit(tenant_a, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    let theft_audit: Vec<_> = audit
        .iter()
        .filter(|e| e.action == "auth.refresh_token_reused")
        .collect();
    assert_eq!(theft_audit.len(), 1);
    assert_eq!(theft_audit[0].reason.as_deref(), Some("too_many_repeats"));
    assert_eq!(theft_audit[0].session_id, Some(s1.session_id));
    assert_eq!(theft_audit[0].target_id, Some(alice.person_id));

    // 2. Logout prevents token reuse without falsely logging theft, and concurrent own-logout always clears cookie.
    let (log_s, _) = login_browser(&env.app, tenant_a, DEFAULT_COOKIE, &[]).await;
    let logout_auth = [(AUTHORIZATION.as_str(), log_s.bearer.as_str())];
    let logout_req = || send_json(&env.app, "POST", LOGOUT, &logout_auth, json!({}));
    let ((st1, h1, _), (st2, h2, _)) = tokio::join!(logout_req(), logout_req());
    assert!(st1 == StatusCode::OK || st2 == StatusCode::OK);
    if st1 == StatusCode::OK {
        assert_strict_host_cookie(&h1, DEFAULT_COOKIE, true, 0);
    }
    if st2 == StatusCode::OK {
        assert_strict_host_cookie(&h2, DEFAULT_COOKIE, true, 0);
    }
    assert_eq!(
        me_status(&env.app, &log_s.bearer).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (st, post_logout_hdrs, post_logout_body) =
        refresh_browser(&env.app, &log_s.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(post_logout_body["error"], "invalid_session");
    assert_strict_host_cookie(&post_logout_hdrs, DEFAULT_COOKIE, true, 0);

    // 3. Isolation between sibling sessions + revoke_all_sessions closes every session across tenants.
    let (sib_1, _) = login_browser(&env.app, tenant_a, DEFAULT_COOKIE, &[]).await;
    let (sib_2, _) = login_browser(&env.app, tenant_a, DEFAULT_COOKIE, &[]).await;
    let (sib_b, _) = login_browser(&env.app, tenant_b, DEFAULT_COOKIE, &[]).await;

    // Revoking sib_1 from sib_2 does NOT clear sib_2's own cookie and leaves sib_2 + sib_b live!
    let (st, rev_hdrs, rev_body) = send_json(
        &env.app,
        "POST",
        LOGOUT,
        &[(AUTHORIZATION.as_str(), sib_2.bearer.as_str())],
        json!({ "session_id": sib_1.session_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rev_body}");
    assert_eq!(rev_body["revoked"], true);
    assert_eq!(rev_body["revoked_sessions"], 1);
    assert!(
        find_set_cookie(&rev_hdrs, DEFAULT_COOKIE).is_none(),
        "revoking a sibling session must not clear the caller's own cookie"
    );

    assert_eq!(
        me_status(&env.app, &sib_1.bearer).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh_browser(&env.app, &sib_1.cookie_pair, &[]).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(me_status(&env.app, &sib_2.bearer).await.0, StatusCode::OK);
    let (st, sib2_hdrs, sib2_body) = refresh_browser(&env.app, &sib_2.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::OK, "{sib2_body}");
    let sib2_cookie = extract_named_cookie_pair(&sib2_hdrs, DEFAULT_COOKIE);
    let sib2_bearer = format!("Bearer {}", sib2_body["access_token"].as_str().unwrap());
    assert_eq!(me_status(&env.app, &sib_b.bearer).await.0, StatusCode::OK);

    // revoke_all_sessions closes BOTH sib_2 (tenant_a) AND sib_b (tenant_b) and emits Max-Age=0!
    let (st, all_hdrs, all_body) = send_json(
        &env.app,
        "POST",
        LOGOUT,
        &[(AUTHORIZATION.as_str(), sib2_bearer.as_str())],
        json!({ "revoke_all_sessions": true }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{all_body}");
    assert_eq!(all_body["revoked"], true);
    assert_eq!(all_body["revoked_sessions"], 2);
    assert_strict_host_cookie(&all_hdrs, DEFAULT_COOKIE, true, 0);

    for (bearer, cookie) in [
        (&sib2_bearer, &sib2_cookie),
        (&sib_b.bearer, &sib_b.cookie_pair),
    ] {
        assert_eq!(
            me_status(&env.app, bearer).await.0,
            StatusCode::UNAUTHORIZED
        );
        let (st, hdrs, _) = refresh_browser(&env.app, cookie, &[]).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert_strict_host_cookie(&hdrs, DEFAULT_COOKIE, true, 0);
    }
}

#[tokio::test]
async fn blocked_person_and_suspended_or_ended_membership_immediately_reject_me_and_refresh() {
    let env = TestEnv::start().await;
    let (tenant_a, tenant_b) = (env.tenant("status-a").await, env.tenant("status-b").await);
    let alice = env.alice(tenant_a).await;
    // Second owner in tenant_a so suspending/ending Alice does not trip the last-owner guard.
    env.member(
        tenant_a,
        "co-owner@example.test",
        None,
        Some(StartingRole::OwnerByServer),
        false,
    )
    .await;
    env.pg
        .add_member(
            alice.person_id,
            NewMembership {
                tenant_id: tenant_b,
                requires_second_factor: false,
                role: None,
            },
            env.clock.now(),
        )
        .await
        .unwrap();

    // 1. Blocked person: sessions across ALL tenants fail immediately on /me and /refresh,
    //    and remain permanently dead even after unblock_person!
    let (br_a, _) = login_browser(&env.app, tenant_a, DEFAULT_COOKIE, &[]).await;
    let (app_b, _) = login_app(&env.app, tenant_b, &[]).await;
    assert_eq!(me_status(&env.app, &br_a.bearer).await.0, StatusCode::OK);
    assert_eq!(me_status(&env.app, &app_b.bearer).await.0, StatusCode::OK);

    env.pg
        .block_person(alice.person_id, env.clock.now())
        .await
        .unwrap();

    let (st, body) = me_status(&env.app, &br_a.bearer).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_session");
    let (st, hdrs, body) = refresh_browser(&env.app, &br_a.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_session");
    assert_strict_host_cookie(&hdrs, DEFAULT_COOKIE, true, 0);

    assert_eq!(
        me_status(&env.app, &app_b.bearer).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        REFRESH,
        &[],
        json!({ "refresh_token": app_b.refresh_token }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_session");

    env.pg
        .unblock_person(alice.person_id, env.clock.now())
        .await
        .unwrap();
    assert_eq!(
        me_status(&env.app, &br_a.bearer).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh_browser(&env.app, &br_a.cookie_pair, &[]).await.0,
        StatusCode::UNAUTHORIZED
    );

    // 2. Suspended membership: tenant_a session dies immediately on /me and /refresh, tenant_b stays live.
    let (br_a2, _) = login_browser(&env.app, tenant_a, DEFAULT_COOKIE, &[]).await;
    let (br_b2, _) = login_browser(&env.app, tenant_b, DEFAULT_COOKIE, &[]).await;
    env.pg
        .suspend_member(ByServer, tenant_a, alice.membership_id, env.clock.now())
        .await
        .unwrap();
    assert_eq!(
        me_status(&env.app, &br_a2.bearer).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (st, hdrs, _) = refresh_browser(&env.app, &br_a2.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_strict_host_cookie(&hdrs, DEFAULT_COOKIE, true, 0);
    assert_eq!(me_status(&env.app, &br_b2.bearer).await.0, StatusCode::OK);
    let (st, b2_hdrs, _) = refresh_browser(&env.app, &br_b2.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::OK);
    let br_b2_cookie = extract_named_cookie_pair(&b2_hdrs, DEFAULT_COOKIE);

    env.pg
        .resume_member(ByServer, tenant_a, alice.membership_id, env.clock.now())
        .await
        .unwrap();
    assert_eq!(
        me_status(&env.app, &br_a2.bearer).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh_browser(&env.app, &br_a2.cookie_pair, &[]).await.0,
        StatusCode::UNAUTHORIZED
    );

    // 3. Ended (dismissed) membership: tenant_a session dies immediately on /me and /refresh, tenant_b stays live.
    let (br_a3, _) = login_browser(&env.app, tenant_a, DEFAULT_COOKIE, &[]).await;
    env.pg
        .end_member(ByServer, tenant_a, alice.membership_id, env.clock.now())
        .await
        .unwrap();
    assert_eq!(
        me_status(&env.app, &br_a3.bearer).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (st, hdrs, _) = refresh_browser(&env.app, &br_a3.cookie_pair, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_strict_host_cookie(&hdrs, DEFAULT_COOKIE, true, 0);
    assert_eq!(me_status(&env.app, &br_b2.bearer).await.0, StatusCode::OK);
    assert_eq!(
        refresh_browser(&env.app, &br_b2_cookie, &[]).await.0,
        StatusCode::OK
    );
}
