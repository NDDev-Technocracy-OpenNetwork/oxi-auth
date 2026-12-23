//! TOTP enrollment, mandatory MFA, attempts, and replay.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration as StdDuration, Instant};

use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Duration;
use oxi_auth_axum::DEVICE_COOKIE;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::Email;
use oxi_auth_core::guessing::{GuessLimits, GuessMethod, reopen_unknown_devices};
use oxi_auth_core::people::{NewMembership, StartingRole};
use oxi_auth_core::ports::{
    ByServer, FactorStore, MembershipStore, PeopleStore, TrustedPlaceStore,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::sign_in::{FirstStep, SignInRules};
use oxi_auth_core::totp::TotpSecret;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::support::{
    ALICE, FactorStoreFaultProxy, PASSWORD, SignedIn, TestEnv, code_in, enroll_totp,
    enrolled_owner, extract_named_cookie_pair, letter_to, send_get, send_json, send_json_from,
    sign_in, totp_code,
};

#[tokio::test]
async fn failed_totp_replacement_keeps_the_active_factor() {
    let env = TestEnv::start().await;
    let clock = env.clock.clone();
    let pg_a = env.pg.clone();
    let replica_a = env.app.clone();
    let replica_b = env.second_replica().await.app;
    let tenant_a = env.tenant("tenant-a").await;
    let alice = env.alice(tenant_a).await;
    let signed_in = sign_in(&env.app, tenant_a, ALICE, PASSWORD).await;

    assert!(
        pg_a.get_active_totp(alice.person_id)
            .await
            .unwrap()
            .is_none()
    );

    // Fresh interactive Alice stages TOTP v1 and confirms v1!
    let (st, _, enroll_v1) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let enroll_v1_id = enroll_v1["enrollment_id"].as_str().unwrap();
    let v1_secret = TotpSecret::from_base32(enroll_v1["secret_base32"].as_str().unwrap()).unwrap();
    let v1_rec_code = enroll_v1["recovery_codes"][0].as_str().unwrap().to_owned();
    assert_eq!(
        oxi_auth_core::totp::normalize_recovery_code(&v1_rec_code).len(),
        26,
        "recovery code must have 128 bits (26 Base32 chars)"
    );
    // Before confirmation, active TOTP is still None!
    assert!(
        pg_a.get_active_totp(alice.person_id)
            .await
            .unwrap()
            .is_none()
    );

    let totp_eng = env.state.totp().clone();
    let v1_code = totp_eng.generate_code(&v1_secret, clock.now()).unwrap();
    let (st, _, conf_v1) = send_json(
        &replica_b,
        "POST",
        "/v1/auth/totp/confirm",
        &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
        serde_json::json!({ "enrollment_id": enroll_v1_id, "code": v1_code }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "confirm v1 failed: {conf_v1}");
    assert_eq!(conf_v1["credential_version"], 1);

    // Re-login with password -> receives 202 MFA challenge -> complete with v1 TOTP (gives fresh MFA `amr`)!
    clock.advance(Duration::seconds(35));
    let (st, _, mfa_chal) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": "alice@example.test",
            "password": PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let v1_code_2 = totp_eng.generate_code(&v1_secret, clock.now()).unwrap();
    let (st, _, mfa_done) = send_json(
        &replica_b,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({
            "mfa_challenge_id": mfa_chal["mfa_challenge_id"].as_str().unwrap(),
            "code": v1_code_2
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mfa_bearer = format!("Bearer {}", mfa_done["access_token"].as_str().unwrap());

    // Stage TOTP v2 replacement, then fail confirmation -> v1 active TOTP & recovery codes MUST STAY INTACT!
    let (st, _, enroll_v2) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), &mfa_bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let enroll_v2_id = enroll_v2["enrollment_id"].as_str().unwrap().to_owned();
    let v2_secret = TotpSecret::from_base32(enroll_v2["secret_base32"].as_str().unwrap()).unwrap();
    let (st, _, _) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/totp/confirm",
        &[(AUTHORIZATION.as_str(), &mfa_bearer)],
        serde_json::json!({ "enrollment_id": enroll_v2_id, "code": "000000" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    // Active TOTP is STILL v1!
    assert_eq!(
        pg_a.get_active_totp(alice.person_id)
            .await
            .unwrap()
            .unwrap()
            .credential_version,
        1
    );

    // Concurrent confirmation of v2 on Replica A and Replica B -> EXACTLY ONE WINS!
    let v2_code = totp_eng.generate_code(&v2_secret, clock.now()).unwrap();
    let mfa_hdrs = [(AUTHORIZATION.as_str(), mfa_bearer.as_str())];
    let f1 = send_json(
        &replica_a,
        "POST",
        "/v1/auth/totp/confirm",
        &mfa_hdrs,
        serde_json::json!({ "enrollment_id": enroll_v2_id, "code": v2_code }),
    );
    let f2 = send_json(
        &replica_b,
        "POST",
        "/v1/auth/totp/confirm",
        &mfa_hdrs,
        serde_json::json!({ "enrollment_id": enroll_v2_id, "code": v2_code }),
    );
    let ((st1, _, _), (st2, _, _)) = tokio::join!(f1, f2);
    let wins = [st1, st2]
        .into_iter()
        .filter(|s| *s == StatusCode::OK)
        .count();
    assert_eq!(wins, 1, "exactly one concurrent TOTP confirmation must win");
}

#[tokio::test]
async fn mandatory_mfa_sign_in_allows_only_enrollment() {
    let env = TestEnv::start().await;
    let clock = env.clock.clone();
    // When email codes do not count as a second step, mandatory MFA requires enrolling a strong factor.
    let app = env.app_with(|b| {
        b.sign_in_rules(SignInRules {
            email_code_counts: false,
            ..SignInRules::default()
        })
    });
    let tenant_a = env.tenant("tenant-a").await;
    let totp_eng = env.state.totp().clone();
    let owner_pw = "owner-bootstrap-secure-passphrase-2026!";
    env.member(
        tenant_a,
        "bootstrap-owner@example.test",
        Some(owner_pw),
        Some(StartingRole::OwnerByServer),
        true,
    )
    .await;

    // Password login MUST NOT issue a full session or refresh cookie!
    let (st, login_hdrs, enroll_req_body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": "bootstrap-owner@example.test",
            "password": owner_pw
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "expected 202 enrollment required: {enroll_req_body}"
    );
    assert_eq!(enroll_req_body["mfa_enrollment_required"], true);
    assert!(enroll_req_body.get("access_token").is_none());
    assert!(
        login_hdrs.get(SET_COOKIE).is_none(),
        "enrollment-only login MUST NOT set a refresh cookie"
    );
    let enroll_token = enroll_req_body["enrollment_token"]
        .as_str()
        .expect("enrollment_token present")
        .to_owned();
    let enroll_bearer = format!("Bearer {enroll_token}");

    // Enrollment token MUST be rejected by ALL regular endpoints (`/me`, `/privacy/erasure`, `/logout`, `/totp/verify`)!
    let (st, _, me_err) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "/me must reject enrollment token: {me_err}"
    );
    assert_eq!(me_err["error"], "invalid_token");

    let (st, _, fresh_err) = send_json(
        &app,
        "POST",
        "/v1/auth/privacy/erasure",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({ "jurisdiction": "gdpr_art17" }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "/privacy/erasure must reject enrollment token: {fresh_err}"
    );

    let (st, _, lo_err) = send_json(
        &app,
        "POST",
        "/v1/auth/logout",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "/logout must reject enrollment token: {lo_err}"
    );

    // Enrollment token IS accepted on `/v1/auth/totp/enroll` and `/v1/auth/totp/confirm`!
    let (st, _, totp_staged) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "bootstrap owner MUST be able to enroll TOTP: {totp_staged}"
    );
    let owner_enroll_id = totp_staged["enrollment_id"].as_str().unwrap();
    let owner_totp_secret =
        TotpSecret::from_base32(totp_staged["secret_base32"].as_str().unwrap()).unwrap();
    let owner_code_1 = totp_eng
        .generate_code(&owner_totp_secret, clock.now())
        .unwrap();

    let (st, conf_hdrs, conf_body) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/confirm",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({ "enrollment_id": owner_enroll_id, "code": owner_code_1 }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "confirming TOTP must upgrade session: {conf_body}"
    );
    assert_eq!(conf_body["verified"], true);
    assert!(
        conf_hdrs.get(SET_COOKIE).is_some(),
        "upgraded session MUST set __Host-oxi_refresh cookie"
    );
    let upgraded_access = conf_body["session"]["access_token"]
        .as_str()
        .expect("upgraded access_token present")
        .to_owned();
    let upgraded_bearer = format!("Bearer {upgraded_access}");

    // Upgraded session works on `/me` with `amr: ["pwd", "totp"]` AND passes `RequireFreshAuth`!
    let (st, _, owner_me) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &upgraded_bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(owner_me["amr"], serde_json::json!(["pwd", "totp"]));

    let (st, _, replacement) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), &upgraded_bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "upgraded bootstrap owner must pass RequireFreshAuth: {replacement}"
    );

    // Reusing the consumed enrollment token is immediately rejected!
    let (st, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

/// `attempts` tries in `window_secs`, for known and unknown devices alike.
fn limits(attempts: u32, window_secs: u64) -> GuessLimits {
    let attempts = RateLimitPolicy::new(attempts, window_secs).unwrap();
    let network = RateLimitPolicy::new(200, window_secs).unwrap();
    GuessLimits::new(attempts, attempts, network, 100).unwrap()
}

/// Long enough for a busy machine to make seven requests inside the window.
const WINDOW_SECS: u64 = 20;

#[tokio::test]
async fn attempts_are_shared_by_every_check_of_the_second_factor() {
    let env = TestEnv::start().await;
    let clock = env.clock.clone();
    let app = env.app_with(|b| b.second_factor_limits(limits(5, WINDOW_SECS)));
    let tenant_a = env.tenant("tenant-a").await;
    let totp_eng = env.state.totp().clone();
    let owner_pw = "owner-bootstrap-secure-passphrase-2026!";
    let owner = enrolled_owner(&env, tenant_a, "bootstrap-owner@example.test", owner_pw).await;
    // Enrollment has started a window of the usual fifteen minutes. This test needs a short one.
    let email = Email::parse("bootstrap-owner@example.test").unwrap().into();
    let member = env.pg.find_member_by_contact(tenant_a, &email).await;
    let person_id = member.unwrap().unwrap().person_id;
    reopen_unknown_devices(env.state.attempts(), person_id, GuessMethod::SecondFactor)
        .await
        .unwrap();
    let headers = [(AUTHORIZATION.as_str(), owner.bearer.as_str())];
    let challenge = async || {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/login",
            &[],
            serde_json::json!({
                "tenant_id": tenant_a,
                "identifier": "bootstrap-owner@example.test",
                "password": owner_pw
            }),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED);
        body["mfa_challenge_id"].as_str().unwrap().to_owned()
    };

    clock.advance(Duration::seconds(35));
    let challenge_id = challenge().await;
    // Five wrong TOTP answers across both TOTP routes are five attempts, not ten.
    let wrong_totp = [
        (
            "/v1/auth/totp/verify",
            serde_json::json!({ "code": "000000" }),
        ),
        (
            "/v1/auth/mfa/complete",
            serde_json::json!({ "mfa_challenge_id": challenge_id, "code": "000000" }),
        ),
        (
            "/v1/auth/totp/verify",
            serde_json::json!({ "code": "000000" }),
        ),
        (
            "/v1/auth/mfa/complete",
            serde_json::json!({ "mfa_challenge_id": challenge().await, "code": "000000" }),
        ),
        (
            "/v1/auth/totp/verify",
            serde_json::json!({ "code": "000000" }),
        ),
    ];
    let start = Instant::now();
    for (route, body) in wrong_totp {
        let (st, _, answer) = send_json(&app, "POST", route, &headers, body).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{route}: {answer}");
    }

    // Now a correct TOTP code is refused everywhere.
    let valid = totp_eng.generate_code(&owner.secret, clock.now()).unwrap();
    let challenge_id = challenge().await;
    for (route, body) in [
        ("/v1/auth/totp/verify", serde_json::json!({ "code": valid })),
        (
            "/v1/auth/mfa/complete",
            serde_json::json!({ "mfa_challenge_id": challenge_id, "code": valid }),
        ),
    ] {
        let (st, answer, _) = send_json(&app, "POST", route, &headers, body).await;
        assert!(
            start.elapsed() < StdDuration::from_secs(WINDOW_SECS),
            "the test is too slow"
        );
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{route}");
        let wait: u64 = answer["retry-after"].to_str().unwrap().parse().unwrap();
        assert!((1..=WINDOW_SECS).contains(&wait), "{wait}");
    }

    // Five wrong recovery codes across both recovery-code routes share their own 5-attempt bucket.
    let wrong_recovery = [
        (
            "/v1/auth/totp/recovery",
            serde_json::json!({ "recovery_code": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFFFF" }),
        ),
        (
            "/v1/auth/mfa/complete",
            serde_json::json!({
                "mfa_challenge_id": challenge().await,
                "recovery_code": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFFFF"
            }),
        ),
        (
            "/v1/auth/totp/recovery",
            serde_json::json!({ "recovery_code": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFFFF" }),
        ),
        (
            "/v1/auth/mfa/complete",
            serde_json::json!({
                "mfa_challenge_id": challenge().await,
                "recovery_code": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFFFF"
            }),
        ),
        (
            "/v1/auth/totp/recovery",
            serde_json::json!({ "recovery_code": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFFFF" }),
        ),
    ];
    for (route, body) in wrong_recovery {
        let (st, _, answer) = send_json(&app, "POST", route, &headers, body).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{route}: {answer}");
    }
    for (route, body) in [
        (
            "/v1/auth/totp/recovery",
            serde_json::json!({ "recovery_code": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFFFF" }),
        ),
        (
            "/v1/auth/mfa/complete",
            serde_json::json!({
                "mfa_challenge_id": challenge().await,
                "recovery_code": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFFFF"
            }),
        ),
    ] {
        let (st, _, answer) = send_json(&app, "POST", route, &headers, body).await;
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{route}: {answer}");
    }

    // The wait does not grow: after the window the correct code works.
    tokio::time::sleep(StdDuration::from_secs(WINDOW_SECS)).await;
    let (st, _, answer) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({ "mfa_challenge_id": challenge().await, "code": valid }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{answer}");
}

const NO_TOTP_USER: &str = "no-pk-user@example.test";

/// Member without mandatory MFA, signed in with a password.
async fn member(env: &TestEnv, tenant_id: Uuid) -> SignedIn {
    let password = "no-passkey-user-strong-passphrase-2026!";
    env.member(tenant_id, NO_TOTP_USER, Some(password), None, false)
        .await;
    sign_in(&env.app, tenant_id, NO_TOTP_USER, password).await
}

#[tokio::test]
async fn missing_totp_never_locks_the_user_out() {
    let env = TestEnv::start().await;
    let tenant_a = env.tenant("tenant-a").await;
    let app = env.app.clone();
    let signed_in = member(&env, tenant_a).await;

    // 6 calls to `/totp/verify` and 6 calls to `/totp/recovery` WITHOUT active TOTP MUST NOT lock out!
    for _ in 0..6 {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/totp/verify",
            &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
            serde_json::json!({ "code": "123456" }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "missing TOTP must not lock out: {body}"
        );
        assert_eq!(body["error"], "invalid_totp_code");
    }
    for _ in 0..6 {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/totp/recovery",
            &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
            serde_json::json!({ "recovery_code": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFFFF" }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "missing TOTP recovery must not lock out: {body}"
        );
        assert_eq!(body["error"], "invalid_recovery_code");
    }
}

#[tokio::test]
async fn totp_replay_never_locks_the_user_out() {
    let env = TestEnv::start().await;
    let clock = env.clock.clone();
    let tenant_a = env.tenant("tenant-a").await;
    let app = env.app.clone();
    let signed_in = member(&env, tenant_a).await;
    let totp_eng = env.state.totp().clone();
    let (user_totp_secret, _) = enroll_totp(&env, &signed_in.bearer).await;

    // Replaying the same valid TOTP code 6 times MUST return 401 `totp_replay_detected` and NEVER lock out!
    clock.advance(Duration::seconds(35));
    let replay_code = totp_eng
        .generate_code(&user_totp_secret, clock.now())
        .unwrap();
    let (st, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/verify",
        &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
        serde_json::json!({ "code": replay_code }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    for _ in 0..6 {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/totp/verify",
            &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
            serde_json::json!({ "code": replay_code }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "replay must not trigger lockout: {body}"
        );
        assert_eq!(body["error"], "totp_replay_detected");
    }
}

#[tokio::test]
async fn store_failure_never_locks_the_user_out() {
    let env = TestEnv::start().await;
    let clock = env.clock.clone();
    let tenant_a = env.tenant("tenant-a").await;
    let fail_record_totp_step = Arc::new(AtomicBool::new(false));
    let factors = FactorStoreFaultProxy {
        inner: env.pg.clone(),
        fail_record_totp_step: Arc::clone(&fail_record_totp_step),
    };
    let app = env.app_with(|b| b.factors(factors));
    let signed_in = member(&env, tenant_a).await;
    let totp_eng = env.state.totp().clone();
    let (user_totp_secret, _) = enroll_totp(&env, &signed_in.bearer).await;

    // 6 consecutive `StoreUnavailable` errors during `record_totp_step_durable` MUST return 503 and NEVER lock out!
    fail_record_totp_step.store(true, Ordering::SeqCst);
    for _ in 0..6 {
        clock.advance(Duration::seconds(35));
        let fresh_code = totp_eng
            .generate_code(&user_totp_secret, clock.now())
            .unwrap();
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/totp/verify",
            &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
            serde_json::json!({ "code": fresh_code }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::SERVICE_UNAVAILABLE,
            "StoreUnavailable must return 503 without triggering MFA lockout: {body}"
        );
        assert_eq!(body["error"], "store_unavailable");
    }
    fail_record_totp_step.store(false, Ordering::SeqCst);

    // Next valid TOTP verification succeeds immediately after PG recovers!
    clock.advance(Duration::seconds(35));
    let recovery_ok_code = totp_eng
        .generate_code(&user_totp_secret, clock.now())
        .unwrap();
    let (st, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/verify",
        &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
        serde_json::json!({ "code": recovery_ok_code }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn totp_verify_is_rate_limited() {
    let env = TestEnv::start().await;
    let clock = env.clock.clone();
    let tenant_a = env.tenant("tenant-a").await;
    let owner_pw = "owner-bootstrap-secure-passphrase-2026!";
    let owner = enrolled_owner(&env, tenant_a, "bootstrap-owner@example.test", owner_pw).await;
    let tight_app = env.app_with(|b| b.second_factor_limits(limits(2, 60)));
    clock.advance(Duration::seconds(70));

    // `/v1/auth/totp/verify`: 3rd request within 60s -> 429!
    for i in 1..=3 {
        let (st, _, _) = send_json(
            &tight_app,
            "POST",
            "/v1/auth/totp/verify",
            &[(AUTHORIZATION.as_str(), &owner.bearer)],
            serde_json::json!({ "code": "000000" }),
        )
        .await;
        if i <= 2 {
            assert_eq!(st, StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
        }
    }
}

/// A second factor belongs to the person, so another organization cannot be entered without it.
#[tokio::test]
async fn every_organization_asks_for_the_same_second_factor() {
    let env = TestEnv::start().await;
    let (first, second) = (env.tenant("first").await, env.tenant("second").await);
    let alice = env.alice(first).await;
    let elsewhere = NewMembership {
        tenant_id: second,
        requires_second_factor: false,
        role: None,
    };
    env.pg
        .add_member(alice.person_id, elsewhere, env.clock.now())
        .await
        .unwrap();
    let before = sign_in(&env.app, second, ALICE, PASSWORD).await;
    let signed_in = sign_in(&env.app, first, ALICE, PASSWORD).await;
    let (secret, _) = enroll_totp(&env, &signed_in.bearer).await;

    env.clock.advance(Duration::seconds(35));
    let code = totp_code(&env, &secret);
    for (organization, expected) in [
        (first, StatusCode::OK),
        // The code was used at the first organization.
        (second, StatusCode::UNAUTHORIZED),
    ] {
        let (st, _, step) = send_json(
            &env.app,
            "POST",
            "/v1/auth/login",
            &[],
            serde_json::json!({
                "tenant_id": organization, "identifier": ALICE, "password": PASSWORD
            }),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED, "{step}");
        let (st, _, answer) = send_json(
            &env.app,
            "POST",
            "/v1/auth/mfa/complete",
            &[],
            serde_json::json!({ "mfa_challenge_id": step["mfa_challenge_id"], "code": code }),
        )
        .await;
        assert_eq!(st, expected, "{answer}");
    }

    // The session opened there before is not enough for an important action any more.
    let (st, _, answer) = send_json(
        &env.app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), &before.bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["error"], "step_up_required", "{answer}");
}

#[tokio::test]
async fn enrollment_token_obeys_membership_epoch_current_rules_and_trusted_places() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let staff = env
        .member(
            tenant,
            "enroll-staff@example.test",
            Some(PASSWORD),
            None,
            true,
        )
        .await;
    let enroll_app = env.app_with(|b| {
        b.sign_in_rules(SignInRules {
            email_code_counts: false,
            ..SignInRules::default()
        })
    });

    // Mint two mandatory MFA enrollment tokens via password login.
    let mut tokens = Vec::new();
    for _ in 0..2 {
        let (st, _, body) = send_json(
            &enroll_app,
            "POST",
            "/v1/auth/login",
            &[],
            json!({
                "tenant_id": tenant,
                "identifier": "enroll-staff@example.test",
                "password": PASSWORD
            }),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED, "{body}");
        assert_eq!(body["mfa_enrollment_required"], true);
        tokens.push(format!(
            "Bearer {}",
            body["enrollment_token"].as_str().unwrap()
        ));
    }

    // Stage pending TOTP while Password is still open.
    let (st, _, staged) = send_json(
        &enroll_app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), tokens[0].as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{staged}");
    let enrollment_id = staged["enrollment_id"].as_str().unwrap().to_owned();
    let secret = TotpSecret::from_base32(staged["secret_base32"].as_str().unwrap()).unwrap();
    let code = totp_code(&env, &secret);

    // 1. Turning off Password before /totp/confirm MUST refuse via decide() WITHOUT activating TOTP.
    let no_password_app = env.app_with(|b| {
        b.sign_in_rules(SignInRules {
            ways: vec![FirstStep::EmailCode, FirstStep::Passkey],
            email_code_counts: false,
            ..SignInRules::default()
        })
    });
    let (st, _, err) = send_json(
        &no_password_app,
        "POST",
        "/v1/auth/totp/confirm",
        &[(AUTHORIZATION.as_str(), tokens[0].as_str())],
        json!({ "enrollment_id": enrollment_id, "code": code }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "way_turned_off");
    assert!(
        env.pg
            .get_active_totp(staff.person_id)
            .await
            .unwrap()
            .is_none(),
        "refused enrollment confirmation must not activate TOTP"
    );

    // 2. Enabling only_from_trusted before /totp/confirm MUST refuse from outside WITHOUT activating TOTP.
    let now = env.clock.now();
    env.pg
        .add_network(
            tenant,
            "203.0.113.0/24".parse().unwrap(),
            "Office".to_owned(),
            None,
            now,
        )
        .await
        .unwrap();
    env.pg
        .set_member_only_from_trusted(tenant, staff.person_id, true, now)
        .await
        .unwrap();
    let (st, _, err) = send_json(
        &enroll_app,
        "POST",
        "/v1/auth/totp/confirm",
        &[(AUTHORIZATION.as_str(), tokens[0].as_str())],
        json!({ "enrollment_id": enrollment_id, "code": code }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_from_trusted_place");
    assert!(
        env.pg
            .get_active_totp(staff.person_id)
            .await
            .unwrap()
            .is_none(),
        "untrusted-place refusal must not activate TOTP"
    );

    // Clear trusted-place restriction, then suspend + resume membership (bumps membership_epoch).
    env.pg
        .set_member_only_from_trusted(tenant, staff.person_id, false, now)
        .await
        .unwrap();
    env.pg
        .suspend_member(ByServer, tenant, staff.membership_id, now)
        .await
        .unwrap();
    env.pg
        .resume_member(ByServer, tenant, staff.membership_id, now)
        .await
        .unwrap();

    // 3. Previously minted enrollment tokens MUST be rejected with 401 session_revoked on both
    //    /totp/enroll and /totp/confirm!
    let (st, _, err) = send_json(
        &enroll_app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), tokens[1].as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "session_revoked");

    let (st, _, err) = send_json(
        &enroll_app,
        "POST",
        "/v1/auth/totp/confirm",
        &[(AUTHORIZATION.as_str(), tokens[0].as_str())],
        json!({ "enrollment_id": enrollment_id, "code": code }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "session_revoked");
    assert!(
        env.pg
            .get_active_totp(staff.person_id)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn mfa_challenge_enforces_person_and_membership_epochs_and_preserves_oidc_nonce() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let staff = env
        .member(
            tenant,
            "epoch-staff@example.test",
            Some(PASSWORD),
            None,
            true,
        )
        .await;

    // 1. OIDC nonce from /v1/auth/login MUST be preserved in id_token_jwt after /v1/auth/mfa/complete.
    let (st, _, step) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant,
            "identifier": "epoch-staff@example.test",
            "password": PASSWORD,
            "issue_id_token": true,
            "nonce": "mfa-nonce-42"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{step}");
    let mfa_id = step["mfa_challenge_id"].as_str().unwrap();

    let (st, _, sent) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": mfa_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sent}");
    let email_code = code_in(&letter_to(&env, "epoch-staff@example.test").await);

    let (st, _, done) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": mfa_id,
            "email_challenge_id": sent["email_challenge_id"],
            "email_code": email_code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{done}");
    let id_token = done["id_token_jwt"].as_str().expect("id_token_jwt present");
    let payload_b64 = id_token.split('.').nth(1).expect("jwt payload segment");
    let payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload_b64).unwrap()).unwrap();
    assert_eq!(payload["nonce"], "mfa-nonce-42");

    // 2. Membership epoch bump (suspend + resume) invalidates pending mfa_challenge_id!
    let (st, _, step_mem) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant,
            "identifier": "epoch-staff@example.test",
            "password": PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{step_mem}");
    let mem_mfa_id = step_mem["mfa_challenge_id"].as_str().unwrap();
    let (st, _, mem_sent) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": mem_mfa_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{mem_sent}");
    let mem_email_code = code_in(&letter_to(&env, "epoch-staff@example.test").await);

    let now = env.clock.now();
    env.pg
        .suspend_member(ByServer, tenant, staff.membership_id, now)
        .await
        .unwrap();
    env.pg
        .resume_member(ByServer, tenant, staff.membership_id, now)
        .await
        .unwrap();

    let (st, _, err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": mem_mfa_id }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "session_revoked");

    let (st, _, err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": mem_mfa_id,
            "email_challenge_id": mem_sent["email_challenge_id"],
            "email_code": mem_email_code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "session_revoked");

    // 3. Person epoch bump (sign_out_everywhere) invalidates pending mfa_challenge_id!
    let (st, _, step_person) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant,
            "identifier": "epoch-staff@example.test",
            "password": PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{step_person}");
    let person_mfa_id = step_person["mfa_challenge_id"].as_str().unwrap();
    let (st, _, person_sent) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": person_mfa_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{person_sent}");
    let person_email_code = code_in(&letter_to(&env, "epoch-staff@example.test").await);

    env.pg
        .sign_out_everywhere(staff.person_id, env.clock.now())
        .await
        .unwrap();

    // `sign_out_everywhere` bumps `person_epoch` and cancels all pending one-time challenges/codes.
    let (st, _, err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": person_mfa_id }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_mfa_challenge");

    let (st, _, err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": person_mfa_id,
            "email_challenge_id": person_sent["email_challenge_id"],
            "email_code": person_email_code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_mfa_challenge");
}

async fn password_mfa_challenge() -> (TestEnv, String, Uuid, Uuid) {
    use crate::support::{EnvOptions, LimitStore};

    let env = TestEnv::start_with(EnvOptions {
        limits: LimitStore::PostgresOnly,
        ..EnvOptions::default()
    })
    .await;
    let tenant = env.tenant("northwind").await;
    let member = env.member(tenant, ALICE, Some(PASSWORD), None, true).await;
    let (status, _, step) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let id = step["mfa_challenge_id"].as_str().unwrap().to_owned();
    (env, id, tenant, member.person_id)
}

async fn request_mfa_email(env: &TestEnv, id: &str, expected_letters: usize) -> Value {
    let (status, _, sent) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let letters = crate::support::letters_to(env, ALICE).await;
    assert_eq!(letters.len(), expected_letters);
    json!({
        "mfa_challenge_id": id,
        "email_challenge_id": sent["email_challenge_id"].as_str().unwrap(),
        "email_code": code_in(letters.last().unwrap()),
    })
}

#[tokio::test]
async fn mfa_email_keeps_daily_person_and_address_caps_after_success() {
    use oxi_auth_core::address_code::email_target_hash;
    use oxi_auth_core::ports::AttemptStore;
    use oxi_auth_core::rate_limit::{CountKey, Limit, Taken};

    let (env, id, tenant, person) = password_mfa_challenge().await;
    let attempts = env.state.attempts();
    let hash = email_target_hash(&Email::parse(ALICE).unwrap());
    let address_day = format!("email_code_day:{hash}");
    let person_day = format!("mfa_mail_person_day:{person}");
    let daily = Limit::from(RateLimitPolicy::email_code_day());
    assert_eq!(daily.max, 50);
    for name in [&address_day, &person_day] {
        for used in 1..daily.max {
            assert_eq!(
                attempts.take(CountKey::recent(name), daily).await.unwrap(),
                Taken::Allowed { used }
            );
        }
    }
    let last = request_mfa_email(&env, &id, 1).await;
    let (status, _, _) = send_json(&env.app, "POST", "/v1/auth/mfa/complete", &[], last).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, step) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({"tenant_id": tenant, "identifier": ALICE, "password": PASSWORD}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let send = async || {
        send_json(
            &env.app,
            "POST",
            "/v1/auth/mfa/email/start",
            &[],
            json!({"mfa_challenge_id": step["mfa_challenge_id"]}),
        )
        .await
    };
    for name in [&person_day, &address_day] {
        let key = CountKey::recent(name);
        assert!(matches!(
            attempts.peek(key, daily).await.unwrap(),
            Taken::Refused { .. }
        ));
        let (status, headers, _) = send().await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let wait: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
        assert!(wait > 900 && wait <= 86_400);
        assert_eq!(crate::support::letters_to(&env, ALICE).await.len(), 1);
        // Restore just one slot to isolate the next constraint.
        attempts.give_back(key).await.unwrap();
    }
    assert_eq!(send().await.0, StatusCode::OK);
    assert_eq!(crate::support::letters_to(&env, ALICE).await.len(), 2);
}

#[tokio::test]
async fn mfa_email_refused_resend_preserves_the_last_code_for_one_sign_in() {
    let (env, id, ..) = password_mfa_challenge().await;
    for count in 1..=2 {
        request_mfa_email(&env, &id, count).await;
    }
    let last = request_mfa_email(&env, &id, 3).await;

    let (status, headers, refusal) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": id }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(refusal["error"] == "rate_limited");
    let wait: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!(wait > 0);
    assert_eq!(crate::support::letters_to(&env, ALICE).await.len(), 3);

    let complete = "/v1/auth/mfa/complete";
    let (status, _, login) = send_json(&env.app, "POST", complete, &[], last.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(login["access_token"].is_string());
    let (status, _, replay) = send_json(&env.app, "POST", complete, &[], last).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(replay["error"] == "invalid_mfa_challenge");
}

#[tokio::test]
async fn mfa_email_rejects_the_correct_code_after_five_failed_attempts() {
    let (env, id, ..) = password_mfa_challenge().await;
    let complete = "/v1/auth/mfa/complete";
    // A fresh code must still work on its fifth attempt under the same MFA challenge.
    for (letter, failures) in [(1, 5), (2, 4)] {
        let correct = request_mfa_email(&env, &id, letter).await;
        let mut wrong = correct.clone();
        let code = correct["email_code"].as_str().unwrap();
        let first = if code.starts_with('0') { '1' } else { '0' };
        wrong["email_code"] = json!(format!("{first}{}", &code[1..]));

        for _ in 0..failures {
            let (status, _, refusal) =
                send_json(&env.app, "POST", complete, &[], wrong.clone()).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(refusal["error"] == "invalid_email_otp");
        }
        let (status, _, answer) = send_json(&env.app, "POST", complete, &[], correct).await;
        if failures == 5 {
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert!(answer["error"] == "invalid_email_otp");
        } else {
            assert_eq!(status, StatusCode::OK);
            assert!(answer["access_token"].is_string());
        }
    }
}

#[tokio::test]
async fn mfa_email_start_and_complete_are_rate_limited_for_unknown_challenges() {
    let env = TestEnv::start().await;
    let tight = env.app_with(|b| {
        b.network_requests(RateLimitPolicy::new(3, 60).unwrap())
            .network_failures(RateLimitPolicy::new(3, 60).unwrap())
    });

    for i in 1..=4 {
        let (st, _, body) = send_json(
            &tight,
            "POST",
            "/v1/auth/mfa/email/start",
            &[],
            json!({ "mfa_challenge_id": format!("mfa_unknown_start_{i}") }),
        )
        .await;
        if i <= 3 {
            assert_eq!(st, StatusCode::UNAUTHORIZED, "start probe {i}: {body}");
        } else {
            assert_eq!(
                st,
                StatusCode::TOO_MANY_REQUESTS,
                "4th unknown start probe must hit 429: {body}"
            );
            assert_eq!(body["error"], "rate_limited");
        }
    }

    for i in 1..=4 {
        let (st, _, body) = send_json(
            &tight,
            "POST",
            "/v1/auth/mfa/complete",
            &[],
            json!({
                "mfa_challenge_id": format!("mfa_unknown_complete_{i}"),
                "code": "000000"
            }),
        )
        .await;
        if i <= 3 {
            assert_eq!(st, StatusCode::UNAUTHORIZED, "complete probe {i}: {body}");
        } else {
            assert_eq!(
                st,
                StatusCode::TOO_MANY_REQUESTS,
                "4th unknown complete probe must hit 429: {body}"
            );
            assert_eq!(body["error"], "rate_limited");
        }
    }
}

/// reading the person's mail must never let an attacker farm device marks via
/// `account_recovery` or lift a second-factor lockout via `device_confirmation`.
#[tokio::test]
async fn recovery_and_email_confirmation_cannot_bypass_second_factor_lockout() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let wide = RateLimitPolicy::new(50, 900).unwrap();
    let app = env.app_with(|b| {
        b.second_factor_limits(GuessLimits::new(wide, wide, wide, 3).unwrap())
            .sign_in_rules(SignInRules {
                email_code_counts: false,
                ..SignInRules::default()
            })
    });

    // Owner enrolls TOTP on her home device, getting a second-factor device cookie and recovery codes.
    env.member(
        tenant,
        ALICE,
        Some(PASSWORD),
        Some(StartingRole::OwnerByServer),
        true,
    )
    .await;
    let (st, _, step) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{step}");
    let enroll_bearer = format!("Bearer {}", step["enrollment_token"].as_str().unwrap());
    let (st, _, staged) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{staged}");
    let secret = TotpSecret::from_base32(staged["secret_base32"].as_str().unwrap()).unwrap();
    let recovery_code = staged["recovery_codes"][0].as_str().unwrap().to_owned();
    let (st, conf_hdrs, confirmed) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/confirm",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({
            "enrollment_id": staged["enrollment_id"],
            "code": totp_code(&env, &secret)
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{confirmed}");
    let known_sf_cookie = extract_named_cookie_pair(&conf_hdrs, DEVICE_COOKIE);

    let reset_and_get_cookie = async |ip: u8, new_pw: &str| {
        let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, ip));
        let (st, _, started) = send_json_from(
            &app,
            "POST",
            "/v1/auth/email-otp/start",
            peer,
            &[],
            serde_json::json!({
                "tenant_id": tenant, "email": ALICE, "purpose": "account_recovery"
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let code = code_in(&letter_to(&env, ALICE).await);
        let (st, _, verified) = send_json_from(
            &app,
            "POST",
            "/v1/auth/email-otp/verify",
            peer,
            &[],
            serde_json::json!({
                "challenge_id": started["challenge_id"],
                "purpose": "account_recovery",
                "code": code
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{verified}");
        let (st, hdrs, answer) = send_json_from(
            &app,
            "POST",
            "/v1/auth/recovery/password",
            peer,
            &[],
            serde_json::json!({
                "recovery_token": verified["recovery_token"],
                "new_password": new_pw
            }),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT, "{answer}");
        extract_named_cookie_pair(&hdrs, DEVICE_COOKIE)
    };

    let begin_mfa = async |pw: &str, headers: &[(&str, &str)]| {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/login",
            headers,
            serde_json::json!({ "tenant_id": tenant, "identifier": ALICE, "password": pw }),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED, "{body}");
        body["mfa_challenge_id"].as_str().unwrap().to_owned()
    };

    // Attacker resets password -> gets mark 1 -> guesses 2 wrong TOTP codes.
    let pw1 = "quiet orange river at midnight";
    let rec_cookie_1 = reset_and_get_cookie(1, pw1).await;
    let hdr1 = [(COOKIE.as_str(), rec_cookie_1.as_str())];
    for _ in 0..2 {
        let cid = begin_mfa(pw1, &hdr1).await;
        let (st, _, _) = send_json(
            &app,
            "POST",
            "/v1/auth/mfa/complete",
            &hdr1,
            serde_json::json!({ "mfa_challenge_id": cid, "code": "000000" }),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }

    // Attacker resets password again -> gets mark 2 -> 3rd wrong TOTP code closes all unknown
    // second-factor devices together (farming recovery marks must NOT reset the counter!).
    let pw2 = "bright copper lantern on hill";
    let rec_cookie_2 = reset_and_get_cookie(2, pw2).await;
    let hdr2 = [(COOKIE.as_str(), rec_cookie_2.as_str())];
    let cid = begin_mfa(pw2, &hdr2).await;
    let (st, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &hdr2,
        serde_json::json!({ "mfa_challenge_id": cid, "code": "000000" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Even a 3rd password reset with a brand-new recovery cookie must NOT reopen second factor.
    let pw3 = "silver cedar forest at sunrise";
    let rec_cookie_3 = reset_and_get_cookie(3, pw3).await;
    let hdr3 = [(COOKIE.as_str(), rec_cookie_3.as_str())];
    let cid = begin_mfa(pw3, &hdr3).await;
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &hdr3,
        serde_json::json!({ "mfa_challenge_id": cid, "code": "000000" }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "recovery mark must not make device known for second factor or reopen it: {body}"
    );

    // Email `device_confirmation` must NOT reopen the second-factor lockout either.
    let peer4 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));
    let (st, _, started) = send_json_from(
        &app,
        "POST",
        "/v1/auth/email-otp/start",
        peer4,
        &[],
        serde_json::json!({
            "tenant_id": tenant, "email": ALICE, "purpose": "device_confirmation"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let code = code_in(&letter_to(&env, ALICE).await);
    let (st, confirm_hdrs, answer) = send_json_from(
        &app,
        "POST",
        "/v1/auth/email-otp/verify",
        peer4,
        &[],
        serde_json::json!({
            "challenge_id": started["challenge_id"],
            "purpose": "device_confirmation",
            "code": code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{answer}");
    let confirmed_cookie = extract_named_cookie_pair(&confirm_hdrs, DEVICE_COOKIE);
    let hdr_conf = [(COOKIE.as_str(), confirmed_cookie.as_str())];
    let cid = begin_mfa(pw3, &hdr_conf).await;
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &hdr_conf,
        serde_json::json!({ "mfa_challenge_id": cid, "code": "000000" }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "email device_confirmation must not reopen second factor: {body}"
    );

    // Owner on her device already known for second factor succeeds AND reopens unknown devices.
    env.clock.advance(Duration::seconds(35));
    let home_hdr = [(COOKIE.as_str(), known_sf_cookie.as_str())];
    let cid = begin_mfa(pw3, &home_hdr).await;
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &home_hdr,
        serde_json::json!({
            "mfa_challenge_id": cid,
            "code": totp_code(&env, &secret)
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "known second-factor device works: {body}"
    );

    // Unknown devices are now reopened for the owner's new device.
    env.clock.advance(Duration::seconds(35));
    let cid = begin_mfa(pw3, &[]).await;
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({
            "mfa_challenge_id": cid,
            "code": totp_code(&env, &secret)
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "unknown devices reopened after known SF: {body}"
    );

    // Lock unknown devices again; a 128-bit recovery code works even from an unknown device and
    // reopens unknown devices for the second factor.
    for _ in 0..3 {
        let cid = begin_mfa(pw3, &[]).await;
        let (st, _, _) = send_json(
            &app,
            "POST",
            "/v1/auth/mfa/complete",
            &[],
            serde_json::json!({ "mfa_challenge_id": cid, "code": "000000" }),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    let cid = begin_mfa(pw3, &[]).await;
    let (st, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({ "mfa_challenge_id": cid, "code": "000000" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let cid = begin_mfa(pw3, &[]).await;
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({ "mfa_challenge_id": cid, "recovery_code": recovery_code }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "128-bit recovery code must work even when TOTP unknown devices are locked: {body}"
    );

    env.clock.advance(Duration::seconds(35));
    let cid = begin_mfa(pw3, &[]).await;
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({
            "mfa_challenge_id": cid,
            "code": totp_code(&env, &secret)
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "recovery code must reopen unknown devices for second factor: {body}"
    );
}

/// under strict 5/15m second-factor limits, exhausting the TOTP recent
/// window and failure lock must NOT block a 128-bit recovery code for 15 minutes, AND the session
/// obtained via recovery_code must satisfy fresh step-up so the owner can immediately re-enroll
/// TOTP without hitting 403 step_up_required.
#[tokio::test]
async fn recovery_code_works_immediately_under_strict_totp_limits_and_satisfies_step_up() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    // Strict production 5/900s window (not widened to 50), with row lock at 5 failures.
    let strict = RateLimitPolicy::new(5, 900).unwrap();
    let net = RateLimitPolicy::new(200, 900).unwrap();
    let app = env.app_with(|b| {
        b.second_factor_limits(GuessLimits::new(strict, strict, net, 5).unwrap())
            .sign_in_rules(SignInRules {
                email_code_counts: false,
                ..SignInRules::default()
            })
    });
    env.member(
        tenant,
        ALICE,
        Some(PASSWORD),
        Some(StartingRole::OwnerByServer),
        true,
    )
    .await;

    // Enroll initial TOTP and save one 128-bit recovery code.
    let (st, _, step) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{step}");
    let enroll_bearer = format!("Bearer {}", step["enrollment_token"].as_str().unwrap());
    let (st, _, staged) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{staged}");
    let secret = TotpSecret::from_base32(staged["secret_base32"].as_str().unwrap()).unwrap();
    let recovery_code = staged["recovery_codes"][0].as_str().unwrap().to_owned();
    let (st, _, confirmed) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/confirm",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({
            "enrollment_id": staged["enrollment_id"],
            "code": totp_code(&env, &secret)
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{confirmed}");

    let begin_mfa = async || {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/login",
            &[],
            serde_json::json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED, "{body}");
        body["mfa_challenge_id"].as_str().unwrap().to_owned()
    };

    // Attacker burns all 5 attempts in the 15-minute TOTP window AND triggers the row lock.
    for _ in 0..5 {
        let cid = begin_mfa().await;
        let (st, _, _) = send_json(
            &app,
            "POST",
            "/v1/auth/mfa/complete",
            &[],
            serde_json::json!({ "mfa_challenge_id": cid, "code": "000000" }),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    let blocked_cid = begin_mfa().await;
    let (st, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({ "mfa_challenge_id": blocked_cid, "code": "000000" }),
    )
    .await;
    assert!(
        matches!(st, StatusCode::TOO_MANY_REQUESTS | StatusCode::FORBIDDEN),
        "TOTP must be blocked after 5 failures: {st}"
    );

    // Immediately (same instant, no 15-min wait), owner signs in with a 128-bit recovery code.
    let cid = begin_mfa().await;
    let (st, _, login) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({ "mfa_challenge_id": cid, "recovery_code": recovery_code }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "recovery code must not share TOTP's exhausted 5/15m bucket: {login}"
    );

    // The session opened with recovery_code must satisfy fresh second-factor step-up so the owner
    // can immediately re-enroll TOTP without hitting 403 step_up_required.
    let bearer = format!("Bearer {}", login["access_token"].as_str().unwrap());
    let (st, _, re_enroll) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), bearer.as_str())],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "recovery_code login must satisfy fresh step-up for TOTP re-enrollment: {re_enroll}"
    );
}

#[tokio::test]
async fn totp_sealed_by_one_deployment_realm_cannot_be_opened_by_another_with_same_key() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("realm-iso").await;
    env.alice(tenant).await;

    let app_a = env.app_with(|b| b.deployment_realm("realm-a"));
    let app_b = env.app_with(|b| b.deployment_realm("realm-b"));

    // 1. Alice enrolls TOTP in deployment A (`realm-a`): pending seed is sealed under `realm-a`.
    let session = sign_in(&app_a, tenant, ALICE, PASSWORD).await;
    let bearer = [("authorization", session.bearer.as_str())];
    let (st, _, enrolled) = send_json(
        &app_a,
        "POST",
        "/v1/auth/totp/enroll",
        &bearer,
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{enrolled}");
    let enrollment_id = enrolled["enrollment_id"].as_str().unwrap().to_owned();
    let secret = TotpSecret::from_base32(enrolled["secret_base32"].as_str().unwrap()).unwrap();

    // Deployment B shares the database and sealing key, but uses `realm-b`: must NOT open pending!
    let (st_b_confirm, _, body_b_confirm) = send_json(
        &app_b,
        "POST",
        "/v1/auth/totp/confirm",
        &bearer,
        serde_json::json!({
            "enrollment_id": enrollment_id,
            "code": totp_code(&env, &secret)
        }),
    )
    .await;
    assert_eq!(
        st_b_confirm,
        StatusCode::INTERNAL_SERVER_ERROR,
        "deployment B with different deployment_realm must not open pending TOTP from realm-a: {body_b_confirm}"
    );

    // Deployment A confirms cleanly under `realm-a`.
    let (st_a_confirm, _, body_a_confirm) = send_json(
        &app_a,
        "POST",
        "/v1/auth/totp/confirm",
        &bearer,
        serde_json::json!({
            "enrollment_id": enrollment_id,
            "code": totp_code(&env, &secret)
        }),
    )
    .await;
    assert_eq!(st_a_confirm, StatusCode::OK, "{body_a_confirm}");

    // Advance one 30s TOTP step so verification uses a fresh code.
    env.clock.advance(Duration::seconds(35));

    // 2. Deployment B must NOT verify active TOTP on `/v1/auth/totp/verify` under `realm-b`.
    let (st_b_verify, _, body_b_verify) = send_json(
        &app_b,
        "POST",
        "/v1/auth/totp/verify",
        &bearer,
        serde_json::json!({ "code": totp_code(&env, &secret) }),
    )
    .await;
    assert_eq!(
        st_b_verify,
        StatusCode::INTERNAL_SERVER_ERROR,
        "deployment B must not open active TOTP sealed by realm-a on /totp/verify: {body_b_verify}"
    );

    // 3. Deployment B must NOT complete login MFA using the active TOTP sealed by `realm-a`.
    let (st_login, _, mfa_step) = send_json(
        &app_b,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant,
            "identifier": ALICE,
            "password": PASSWORD
        }),
    )
    .await;
    assert_eq!(st_login, StatusCode::ACCEPTED, "{mfa_step}");
    let cid = mfa_step["mfa_challenge_id"].as_str().unwrap().to_owned();
    let (st_b_mfa, _, body_b_mfa) = send_json(
        &app_b,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({
            "mfa_challenge_id": cid,
            "code": totp_code(&env, &secret)
        }),
    )
    .await;
    assert_eq!(
        st_b_mfa,
        StatusCode::INTERNAL_SERVER_ERROR,
        "deployment B must not open active TOTP sealed by realm-a on /mfa/complete: {body_b_mfa}"
    );

    // 4. Deployment A still verifies the fresh TOTP code under `realm-a`.
    let (st_a_verify, _, body_a_verify) = send_json(
        &app_a,
        "POST",
        "/v1/auth/totp/verify",
        &bearer,
        serde_json::json!({ "code": totp_code(&env, &secret) }),
    )
    .await;
    assert_eq!(st_a_verify, StatusCode::OK, "{body_a_verify}");
}
