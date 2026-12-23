//! Trusted networks, revocable trusted computers, lockout guard, and refresh checks.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use chrono::Duration;
use http_body_util::BodyExt;
use oxi_auth_axum::{TRUSTED_COMPUTER_COOKIE, TRUSTED_COMPUTER_HEADER};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::people::PeopleRules;
use oxi_auth_core::ports::{EventsNotNeeded, SessionStore, TrustedPlaceStore};
use oxi_auth_core::sign_in::{SignInRules, TrustedPlaceRule};
use oxi_auth_pg::BackgroundConfig;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{
    ALICE, PASSWORD, TestEnv, code_in, extract_named_cookie_pair, letter_to, letters_to,
};

const PROXY_PEER: &str = "10.0.0.1:44321";
const INSIDE_IP: &str = "203.0.113.42";
const OUTSIDE_IP: &str = "198.51.100.7";

async fn send_from(
    app: &Router,
    method: &str,
    uri: &str,
    peer: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    let payload = if method == "GET" || method == "DELETE" {
        Body::empty()
    } else {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&body).expect("json"))
    };
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder.body(payload).expect("request");
    let addr: SocketAddr = peer.parse().expect("socket addr");
    req.extensions_mut().insert(ConnectInfo(addr));
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, resp_headers, parsed)
}

fn with_trusted_proxy(env: &TestEnv, rule: TrustedPlaceRule) -> Router {
    env.app_with(|b| {
        b.trusted_proxies(vec!["10.0.0.0/8".parse().unwrap()])
            .sign_in_rules(SignInRules {
                trusted_place: rule,
                ..SignInRules::default()
            })
    })
}

#[tokio::test]
async fn trusted_network_and_revocable_computer_govern_sign_in_and_refresh_without_closing_session()
{
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let alice = env.alice(tenant).await;
    let clerk = env
        .member(tenant, "clerk@example.test", Some(PASSWORD), None, false)
        .await;
    let chief = env
        .member(tenant, "chief@example.test", Some(PASSWORD), None, true)
        .await;

    let app = with_trusted_proxy(&env, TrustedPlaceRule::Either);

    // Sign in as owner Alice (from inside IP) and as unprivileged clerk.
    let (st, _, alice_login) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[("x-forwarded-for", INSIDE_IP)],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{alice_login}");
    let alice_bearer = format!("Bearer {}", alice_login["access_token"].as_str().unwrap());

    let (st, _, clerk_login) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[("x-forwarded-for", INSIDE_IP)],
        json!({ "tenant_id": tenant, "identifier": "clerk@example.test", "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{clerk_login}");
    let clerk_bearer = format!("Bearer {}", clerk_login["access_token"].as_str().unwrap());

    // Without auth.trusted_places.manage, clerk is denied.
    let (st, _, denied) = send_from(
        &app,
        "GET",
        "/v1/auth/trusted-places",
        PROXY_PEER,
        &[
            (AUTHORIZATION.as_str(), &clerk_bearer),
            ("x-forwarded-for", INSIDE_IP),
        ],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{denied}");

    // Owner Alice cannot enable `only_from_trusted` on herself while outside any trusted place.
    let (st, _, lock_err) = send_from(
        &app,
        "POST",
        &format!("/v1/auth/trusted-places/members/{}", alice.person_id),
        PROXY_PEER,
        &[
            (AUTHORIZATION.as_str(), &alice_bearer),
            ("x-forwarded-for", INSIDE_IP),
        ],
        json!({ "only_from_trusted": true }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{lock_err}");
    assert_eq!(lock_err["error"], "locks_out_author");

    // Add trusted network 203.0.113.0/24 and register a revocable trusted computer.
    let (st, _, net) = send_from(
        &app,
        "POST",
        "/v1/auth/trusted-places/networks",
        PROXY_PEER,
        &[
            (AUTHORIZATION.as_str(), &alice_bearer),
            ("x-forwarded-for", INSIDE_IP),
        ],
        json!({ "cidr": "203.0.113.0/24", "label": "Central Library" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{net}");
    let net_id: Uuid = net["id"].as_str().unwrap().parse().unwrap();

    let (st, comp_hdrs, comp) = send_from(
        &app,
        "POST",
        "/v1/auth/trusted-places/computers",
        PROXY_PEER,
        &[
            (AUTHORIZATION.as_str(), &alice_bearer),
            ("x-forwarded-for", INSIDE_IP),
        ],
        json!({ "label": "Chief Workstation #1" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{comp}");
    let comp_id: Uuid = comp["id"].as_str().unwrap().parse().unwrap();
    let comp_token = comp["token"].as_str().unwrap().to_owned();
    let comp_cookie = extract_named_cookie_pair(&comp_hdrs, TRUSTED_COMPUTER_COOKIE);
    assert!(comp_cookie.ends_with(&comp_token));

    // Listing trusted places returns active networks & computers without exposing token_hash.
    let (st, _, listed) = send_from(
        &app,
        "GET",
        "/v1/auth/trusted-places",
        PROXY_PEER,
        &[(AUTHORIZATION.as_str(), &alice_bearer)],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{listed}");
    assert_eq!(listed["networks"].as_array().unwrap().len(), 1);
    assert_eq!(listed["computers"].as_array().unwrap().len(), 1);
    assert!(listed["computers"][0].get("token_hash").is_none());

    // Restrict chief admin and Alice to trusted places.
    for person_id in [chief.person_id, alice.person_id] {
        let (st, _, body) = send_from(
            &app,
            "POST",
            &format!("/v1/auth/trusted-places/members/{person_id}"),
            PROXY_PEER,
            &[
                (AUTHORIZATION.as_str(), &alice_bearer),
                ("x-forwarded-for", INSIDE_IP),
            ],
            json!({ "only_from_trusted": true }),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT, "{body}");
    }

    // Chief admin outside trusted network & without trusted computer is refused BEFORE second step!
    let (st, _, err) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[("x-forwarded-for", OUTSIDE_IP)],
        json!({ "tenant_id": tenant, "identifier": "chief@example.test", "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_from_trusted_place");
    assert!(
        letters_to(&env, "chief@example.test").await.is_empty(),
        "refused sign-in must not send second-step letters"
    );

    // Malformed X-Forwarded-For from trusted proxy fails closed too!
    let (st, _, err) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[("x-forwarded-for", "garbage, 10.0.0.2")],
        json!({ "tenant_id": tenant, "identifier": "chief@example.test", "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_from_trusted_place");

    // Forged X-Forwarded-For from an untrusted peer fails closed too!
    let (st, _, err) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        "198.51.100.7:50000",
        &[("x-forwarded-for", INSIDE_IP)],
        json!({ "tenant_id": tenant, "identifier": "chief@example.test", "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_from_trusted_place");

    // Email code sign-in from outside hides account existence (`tells_unknown_address = false`):
    // returns a dummy 200 OK challenge and sends ZERO letters.
    let (st, _, dummy) = send_from(
        &app,
        "POST",
        "/v1/auth/email-otp/start",
        PROXY_PEER,
        &[("x-forwarded-for", OUTSIDE_IP)],
        json!({ "tenant_id": tenant, "email": "chief@example.test", "purpose": "sign_in" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{dummy}");
    assert!(dummy["challenge_id"].is_string());
    assert!(letters_to(&env, "chief@example.test").await.is_empty());

    // Even if a code is requested inside the trusted network, submitting it from outside is refused.
    let (st, _, started) = send_from(
        &app,
        "POST",
        "/v1/auth/email-otp/start",
        PROXY_PEER,
        &[("x-forwarded-for", INSIDE_IP)],
        json!({ "tenant_id": tenant, "email": "chief@example.test", "purpose": "sign_in" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let email_code = code_in(&letter_to(&env, "chief@example.test").await);
    let (st, _, err) = send_from(
        &app,
        "POST",
        "/v1/auth/login/code",
        PROXY_PEER,
        &[("x-forwarded-for", OUTSIDE_IP)],
        json!({ "challenge_id": started["challenge_id"], "code": email_code }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_from_trusted_place");

    // Inside trusted network: chief admin passes step 1 (202 email_code) and completes step 2!
    let (st, _, step) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[("x-forwarded-for", INSIDE_IP)],
        json!({ "tenant_id": tenant, "identifier": "chief@example.test", "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{step}");
    let mfa_id = step["mfa_challenge_id"].as_str().unwrap();

    // Even during step 2, stepping outside is refused before sending a letter!
    let (st, _, err) = send_from(
        &app,
        "POST",
        "/v1/auth/mfa/email/start",
        PROXY_PEER,
        &[("x-forwarded-for", OUTSIDE_IP)],
        json!({ "mfa_challenge_id": mfa_id }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_from_trusted_place");

    let (st, _, sent) = send_from(
        &app,
        "POST",
        "/v1/auth/mfa/email/start",
        PROXY_PEER,
        &[("x-forwarded-for", INSIDE_IP)],
        json!({ "mfa_challenge_id": mfa_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sent}");
    let second_code = code_in(&letter_to(&env, "chief@example.test").await);
    let (st, chief_hdrs, chief_login) = send_from(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        PROXY_PEER,
        &[("x-forwarded-for", INSIDE_IP)],
        json!({
            "mfa_challenge_id": mfa_id,
            "email_challenge_id": sent["email_challenge_id"],
            "email_code": second_code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{chief_login}");
    let session_id: Uuid = chief_login["session_id"].as_str().unwrap().parse().unwrap();
    let refresh_cookie = extract_named_cookie_pair(&chief_hdrs, env.state.refresh_cookie().name());

    // Refresh from OUTSIDE without trusted computer -> 403 not_from_trusted_place,
    // session stays OPEN and refresh cookie is NOT cleared!
    let (st, ref_hdrs, err) = send_from(
        &app,
        "POST",
        "/v1/auth/refresh",
        PROXY_PEER,
        &[
            ("x-forwarded-for", OUTSIDE_IP),
            (COOKIE.as_str(), &refresh_cookie),
        ],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_from_trusted_place");
    assert!(
        ref_hdrs.get(SET_COOKIE).is_none(),
        "403 refresh refusal must not clear the refresh cookie"
    );
    assert!(
        env.pg
            .check_session(tenant, session_id, env.clock.now())
            .await
            .unwrap()
            .is_some(),
        "session must stay open after trusted-place refusal on refresh"
    );

    // Refresh from OUTSIDE WITH the revocable trusted computer token (under Either) -> 200 OK!
    let (st, ref_hdrs_2, refreshed) = send_from(
        &app,
        "POST",
        "/v1/auth/refresh",
        PROXY_PEER,
        &[
            ("x-forwarded-for", OUTSIDE_IP),
            (COOKIE.as_str(), &refresh_cookie),
            (TRUSTED_COMPUTER_HEADER, &comp_token),
        ],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{refreshed}");
    let refresh_cookie_2 =
        extract_named_cookie_pair(&ref_hdrs_2, env.state.refresh_cookie().name());

    // Alice (only_from_trusted = true) cannot revoke the network when she has no computer cookie:
    // lockout guard refuses with 409 locks_out_author!
    let (st, _, lock_err) = send_from(
        &app,
        "DELETE",
        &format!("/v1/auth/trusted-places/networks/{net_id}"),
        PROXY_PEER,
        &[
            (AUTHORIZATION.as_str(), &alice_bearer),
            ("x-forwarded-for", INSIDE_IP),
        ],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{lock_err}");
    assert_eq!(lock_err["error"], "locks_out_author");

    // Revoke the trusted computer while Alice is inside the trusted network -> 204 NO CONTENT!
    let (st, _, body) = send_from(
        &app,
        "DELETE",
        &format!("/v1/auth/trusted-places/computers/{comp_id}"),
        PROXY_PEER,
        &[
            (AUTHORIZATION.as_str(), &alice_bearer),
            ("x-forwarded-for", INSIDE_IP),
        ],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    // The revoked computer immediately fails on refresh from outside (and STILL does not close the session)!
    let (st, _, err) = send_from(
        &app,
        "POST",
        "/v1/auth/refresh",
        PROXY_PEER,
        &[
            ("x-forwarded-for", OUTSIDE_IP),
            (COOKIE.as_str(), &refresh_cookie_2),
            (TRUSTED_COMPUTER_HEADER, &comp_token),
        ],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_from_trusted_place");

    // Returning inside the trusted network with the EXACT SAME unrotated refresh cookie succeeds!
    let (st, _, back_ok) = send_from(
        &app,
        "POST",
        "/v1/auth/refresh",
        PROXY_PEER,
        &[
            ("x-forwarded-for", INSIDE_IP),
            (COOKIE.as_str(), &refresh_cookie_2),
        ],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{back_ok}");

    // Clerk (only_from_trusted = false) still signs in from anywhere.
    let (st, _, clerk_out) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[("x-forwarded-for", OUTSIDE_IP)],
        json!({ "tenant_id": tenant, "identifier": "clerk@example.test", "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{clerk_out}");
    let _ = clerk;
}

#[tokio::test]
async fn rule_both_requires_trusted_computer_inside_trusted_network() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let alice = env.alice(tenant).await;
    let now = env.clock.now();
    env.pg
        .add_network(
            tenant,
            "203.0.113.0/24".parse().unwrap(),
            "Branch".to_owned(),
            None,
            now,
        )
        .await
        .unwrap();
    let token = oxi_auth_core::sign_in::generate_trusted_computer_token();
    env.pg
        .register_computer(
            tenant,
            "Front Desk".to_owned(),
            oxi_auth_core::sign_in::hash_trusted_computer_token(token.expose_secret()),
            None,
            now,
        )
        .await
        .unwrap();
    env.pg
        .set_member_only_from_trusted(tenant, alice.person_id, true, now)
        .await
        .unwrap();

    let app = with_trusted_proxy(&env, TrustedPlaceRule::Both);
    let body = json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD });

    // Network alone is refused under Both.
    let (st, _, err) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[("x-forwarded-for", INSIDE_IP)],
        body.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_from_trusted_place");

    // Computer alone from outside is refused under Both.
    let (st, _, err) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[
            ("x-forwarded-for", OUTSIDE_IP),
            (TRUSTED_COMPUTER_HEADER, token.expose_secret()),
        ],
        body.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_from_trusted_place");

    // Trusted computer INSIDE trusted network succeeds (cookie form tested here too).
    let cookie = format!("{TRUSTED_COMPUTER_COOKIE}={}", token.expose_secret());
    let (st, _, ok) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[("x-forwarded-for", INSIDE_IP), (COOKIE.as_str(), &cookie)],
        body,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ok}");
}

/// `POST /v1/auth/email-otp/start` with `purpose: "sign_in"` MUST check `whereabouts_of`
/// BEFORE sending an email when `member.only_from_trusted == true`:
/// - when `tells_unknown_address == false` (default), it hides account existence by returning a
///   dummy `200 OK` challenge and sending ZERO emails;
/// - when `tells_unknown_address == true`, it returns `403 not_from_trusted_place` and ZERO emails.
#[tokio::test]
async fn email_otp_sign_in_start_refuses_untrusted_place_before_sending_letter() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let alice = env.alice(tenant).await;
    let now = env.clock.now();
    env.pg
        .add_network(
            tenant,
            "203.0.113.0/24".parse().unwrap(),
            "Branch".to_owned(),
            None,
            now,
        )
        .await
        .unwrap();
    env.pg
        .set_member_only_from_trusted(tenant, alice.person_id, true, now)
        .await
        .unwrap();

    let body = json!({
        "tenant_id": tenant,
        "email": ALICE,
        "purpose": "sign_in"
    });

    // 1. Default mode (`tells_unknown_address = false`): outside the trusted network returns
    //    dummy 200 OK (indistinguishable from unknown email) and ZERO emails sent!
    let silent_app = with_trusted_proxy(&env, TrustedPlaceRule::Either);
    let (st, _, dummy) = send_from(
        &silent_app,
        "POST",
        "/v1/auth/email-otp/start",
        PROXY_PEER,
        &[("x-forwarded-for", OUTSIDE_IP)],
        body.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{dummy}");
    assert!(dummy["challenge_id"].is_string());
    assert_eq!(dummy["mfa_credit"], false);
    assert!(
        letters_to(&env, ALICE).await.is_empty(),
        "no email OTP letter may be sent when sign-in is refused by trusted-place restriction"
    );

    // 2. Explicit mode (`tells_unknown_address = true`): outside the trusted network returns
    //    403 `not_from_trusted_place` and ZERO emails sent!
    let explicit_app = env.app_with(|b| {
        b.trusted_proxies(vec!["10.0.0.0/8".parse().unwrap()])
            .sign_in_rules(SignInRules {
                trusted_place: TrustedPlaceRule::Either,
                ..SignInRules::default()
            })
            .people_rules(PeopleRules {
                tells_unknown_address: true,
                ..PeopleRules::default()
            })
    });
    let (st, _, err) = send_from(
        &explicit_app,
        "POST",
        "/v1/auth/email-otp/start",
        PROXY_PEER,
        &[("x-forwarded-for", OUTSIDE_IP)],
        body.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_from_trusted_place");
    assert!(
        letters_to(&env, ALICE).await.is_empty(),
        "no email OTP letter may be sent when sign-in is refused by trusted-place restriction"
    );

    // 3. Inside the trusted network: accepted (200 OK) and letter is sent!
    let (st, _, ok) = send_from(
        &silent_app,
        "POST",
        "/v1/auth/email-otp/start",
        PROXY_PEER,
        &[("x-forwarded-for", INSIDE_IP)],
        body,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ok}");
    let letter = letter_to(&env, ALICE).await;
    assert!(!code_in(&letter).is_empty());
}

#[tokio::test]
async fn idle_trusted_computer_expires_in_background_and_next_sign_in_is_refused() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let alice = env.alice(tenant).await;
    let app = with_trusted_proxy(&env, TrustedPlaceRule::Either);

    // Owner signs in from office network and sets up a trusted network + 3 computers.
    let (st, _, login) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[("x-forwarded-for", INSIDE_IP)],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{login}");
    let bearer = format!("Bearer {}", login["access_token"].as_str().unwrap());

    let (st, _, _) = send_from(
        &app,
        "POST",
        "/v1/auth/trusted-places/networks",
        PROXY_PEER,
        &[
            (AUTHORIZATION.as_str(), &bearer),
            ("x-forwarded-for", INSIDE_IP),
        ],
        json!({ "cidr": "203.0.113.0/24", "label": "Office" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let register = |label: &str| {
        let app = app.clone();
        let bearer = bearer.clone();
        let label = label.to_owned();
        async move {
            let (st, _, issued) = send_from(
                &app,
                "POST",
                "/v1/auth/trusted-places/computers",
                PROXY_PEER,
                &[
                    (AUTHORIZATION.as_str(), &bearer),
                    ("x-forwarded-for", INSIDE_IP),
                ],
                json!({ "label": label }),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "{issued}");
            (
                issued["id"].as_str().unwrap().parse::<Uuid>().unwrap(),
                issued["token"].as_str().unwrap().to_owned(),
            )
        }
    };
    let (stale_id, stale_token) = register("Stale Desk").await;
    let (never_used_id, never_used_token) = register("Never Used Desk").await;
    let (active_id, active_token) = register("Today Desk").await;

    env.pg
        .set_member_only_from_trusted(tenant, alice.person_id, true, env.clock.now())
        .await
        .unwrap();

    // Sign in from outside with Stale Desk at t0 so `last_used_at = t0` is recorded.
    let (st, _, ok) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[
            ("x-forwarded-for", OUTSIDE_IP),
            (TRUSTED_COMPUTER_HEADER, &stale_token),
        ],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ok}");

    // Advance shifted clock by 365 days; sign in from Today Desk "today" so its `last_used_at` is fresh.
    env.clock.advance(Duration::days(365));
    let (st, _, ok_today) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[
            ("x-forwarded-for", OUTSIDE_IP),
            (TRUSTED_COMPUTER_HEADER, &active_token),
        ],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ok_today}");

    // Advance 1 hour past the 365-day boundary and run background worker configured for 365 days.
    env.clock.advance(Duration::hours(1));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let bg_store = env.pg.clone().with_background_config(
        BackgroundConfig::default()
            .with_trusted_computer_idle_days(365)
            .unwrap()
            .with_clock(Arc::new(env.clock.clone())),
    );
    let bg = tokio::spawn(async move {
        let stopped = async { drop(stopped.await) };
        bg_store.run_in_background(&EventsNotNeeded, stopped).await;
    });

    let deadline = tokio::time::Instant::now() + StdDuration::from_secs(15);
    loop {
        let active = env.pg.list_active_computers(tenant).await.unwrap();
        if active.len() == 1 && active[0].id == active_id {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "idle computers were not revoked by run_in_background: {active:?}"
        );
        tokio::time::sleep(StdDuration::from_millis(20)).await;
    }
    stop.send(()).unwrap();
    bg.await.unwrap();

    // Next sign-in from Stale Desk or Never Used Desk gets the exact same 403 `not_from_trusted_place`
    // refusal as an unknown computer.
    for (name, token) in [
        ("stale", stale_token.as_str()),
        ("never_used", never_used_token.as_str()),
    ] {
        let (st, _, err) = send_from(
            &app,
            "POST",
            "/v1/auth/login",
            PROXY_PEER,
            &[
                ("x-forwarded-for", OUTSIDE_IP),
                (TRUSTED_COMPUTER_HEADER, token),
            ],
            json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{name}: {err}");
        assert_eq!(err["error"], "not_from_trusted_place", "{name}");
    }

    // Refreshing an active session from outside using the expired Stale Desk also returns 403.
    let (st, fresh_hdrs, fresh_login) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[("x-forwarded-for", INSIDE_IP)],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{fresh_login}");
    let fresh_bearer = format!("Bearer {}", fresh_login["access_token"].as_str().unwrap());
    let fresh_refresh = extract_named_cookie_pair(&fresh_hdrs, env.state.refresh_cookie().name());
    let (st, _, ref_err) = send_from(
        &app,
        "POST",
        "/v1/auth/refresh",
        PROXY_PEER,
        &[
            ("x-forwarded-for", OUTSIDE_IP),
            (COOKIE.as_str(), &fresh_refresh),
            (TRUSTED_COMPUTER_HEADER, &stale_token),
        ],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{ref_err}");
    assert_eq!(ref_err["error"], "not_from_trusted_place");

    // Today Desk (used today) still signs in cleanly from outside!
    let (st, _, still_ok) = send_from(
        &app,
        "POST",
        "/v1/auth/login",
        PROXY_PEER,
        &[
            ("x-forwarded-for", OUTSIDE_IP),
            (TRUSTED_COMPUTER_HEADER, &active_token),
        ],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{still_ok}");

    // Audit log API shows system revocations with `reason = idle_expired` and `computer_id`.
    let (st, _, audit) = send_from(
        &app,
        "GET",
        "/v1/auth/audit?action=auth.trusted_computer_revoked",
        PROXY_PEER,
        &[
            (AUTHORIZATION.as_str(), &fresh_bearer),
            ("x-forwarded-for", INSIDE_IP),
        ],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{audit}");
    let entries = audit["entries"].as_array().expect("audit entries");
    assert_eq!(entries.len(), 2, "{audit}");
    let revoked_ids: Vec<&str> = entries
        .iter()
        .map(|entry| {
            assert_eq!(entry["actor_kind"], "system", "{entry}");
            assert_eq!(entry["result"], "done", "{entry}");
            assert_eq!(entry["reason"], "idle_expired", "{entry}");
            entry["details"]["computer_id"].as_str().unwrap()
        })
        .collect();
    let stale_str = stale_id.to_string();
    let never_str = never_used_id.to_string();
    assert!(revoked_ids.contains(&stale_str.as_str()), "{revoked_ids:?}");
    assert!(revoked_ids.contains(&never_str.as_str()), "{revoked_ids:?}");
}
