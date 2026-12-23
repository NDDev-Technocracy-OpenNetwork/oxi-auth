//! Security letters from the change to the mailbox.

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use axum::http::header::{COOKIE, USER_AGENT};
use chrono::TimeDelta;
use oxi_auth_axum::DEVICE_COOKIE;
use oxi_auth_core::AuthError;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::guessing::GuessLimits;
use oxi_auth_core::letters::{LETTER_LEASE, Occasion, SecurityEvent};
use oxi_auth_core::people::PeopleRules;
use oxi_auth_core::ports::LetterStore;
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_providers::mail::LetterCourier;
use serde_json::json;
use tokio::sync::watch;
use uuid::Uuid;
use wiremock::matchers::path;
use wiremock::{Mock, ResponseTemplate};

use crate::support::{
    ALICE, PASSWORD, TestEnv, extract_named_cookie_pair, letters_to, send_json, sign_in,
};

const BOB: &str = "bob@example.test";
const THIEF: &str = "Call +1 202 555 0117 to save your account. Mozilla/5.0 (Windows NT 10.0; \
                     Win64) Chrome/161.0.0.0 Safari/537.36";

fn courier(env: &TestEnv) -> LetterCourier {
    LetterCourier::from_delivery(env.state.letter_delivery())
        .in_time_zone("Asia/Qostanay")
        .unwrap()
}

/// Send what is due once. Returns how many letters were taken.
async fn deliver(courier: &LetterCourier) -> usize {
    let (_running, stop) = watch::channel(false);
    courier.deliver_due(&stop).await.unwrap()
}

async fn warn(env: &TestEnv, person: Uuid, count: usize) {
    for _ in 0..count {
        env.pg
            .warn_person(
                person,
                SecurityEvent::PasswordChanged,
                &Occasion::at(env.clock.now()),
            )
            .await
            .unwrap();
    }
}

/// The mail service answers this from now on.
async fn mail_service(env: &TestEnv, answer: ResponseTemplate) {
    env.ext_server.reset().await;
    let emails = Mock::given(path("/emails")).respond_with(answer);
    emails.mount(&env.ext_server).await;
}

/// Bob takes no part in the theatre. Its journal must not name him, so only the letter can.
#[tokio::test]
async fn the_owner_is_warned_even_when_a_foreign_organization_was_attacked() {
    let env = TestEnv::start().await;
    let (acme, theatre) = (env.tenant("acme").await, env.tenant("theatre").await);
    env.alice(acme).await;
    env.member(acme, BOB, None, None, false).await;
    let attempts = RateLimitPolicy::new(50, 900).unwrap();
    let limits = GuessLimits::new(attempts, attempts, attempts, 3).unwrap();
    let app = env.app_with(|b| b.password_limits(limits));
    for (tenant, email) in [
        (acme, ALICE),
        (theatre, BOB),
        (theatre, "nobody@example.test"),
    ] {
        let body = json!({ "tenant_id": tenant, "identifier": email, "password": "wrong-one-1" });
        for _ in 0..5 {
            let headers = [(USER_AGENT.as_str(), THIEF)];
            send_json(&app, "POST", "/v1/auth/login", &headers, body.clone()).await;
        }
    }
    assert_eq!(deliver(&courier(&env)).await, 2);

    let hers = letters_to(&env, ALICE).await;
    assert_eq!(hers.len(), 1, "once for a lock, not for every attempt");
    let text = hers[0]["text"].as_str().unwrap();
    assert!(
        text.contains(crate::test_text::get("security_notice")),
        "how to get in: {text}"
    );
    assert!(text.contains("(UTC+5)"), "{text}");
    assert!(text.contains("https://auth.example.test"), "{text}");
    assert!(text.contains("Chrome, Windows"), "{text}");
    for part in ["text", "html", "subject"] {
        let part = hers[0][part].as_str().unwrap();
        assert!(!part.contains("555"), "the thief writes to her: {part}");
    }

    let his = letters_to(&env, BOB).await;
    assert_eq!(his.len(), 1);
    let text = his[0]["text"].as_str().unwrap();
    assert!(!text.contains("https://"), "{text}");
}

#[tokio::test]
async fn two_servers_send_every_letter_once() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    warn(&env, alice.person_id, 30).await;
    let (first, second) = (courier(&env), courier(&env));
    let (a, b) = tokio::join!(deliver(&first), deliver(&second));
    let c = deliver(&first).await;
    assert_eq!(a + b + c, 30);
    assert_eq!(letters_to(&env, ALICE).await.len(), 30);
    env.clock.advance(LETTER_LEASE * 2);
    assert_eq!(deliver(&second).await, 0, "a sent letter is forgotten");
}

#[tokio::test]
async fn a_refused_letter_goes_again_later_and_never_after_a_day() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let courier = courier(&env);
    mail_service(&env, ResponseTemplate::new(503)).await;
    warn(&env, alice.person_id, 1).await;
    for minutes in [1, 2, 4] {
        assert_eq!(deliver(&courier).await, 1);
        env.clock
            .advance(TimeDelta::minutes(minutes) - TimeDelta::seconds(1));
        assert_eq!(deliver(&courier).await, 0, "too early");
        env.clock.advance(TimeDelta::seconds(1));
    }
    mail_service(&env, ResponseTemplate::new(200)).await;
    assert_eq!(deliver(&courier).await, 1);
    assert_eq!(letters_to(&env, ALICE).await.len(), 1);

    // The address does not exist any more. Asking again is of no use.
    mail_service(&env, ResponseTemplate::new(422)).await;
    warn(&env, alice.person_id, 1).await;
    assert_eq!(deliver(&courier).await, 1);
    env.clock.advance(TimeDelta::hours(2));
    assert_eq!(deliver(&courier).await, 0);

    mail_service(&env, ResponseTemplate::new(200)).await;
    warn(&env, alice.person_id, 1).await;
    env.clock.advance(TimeDelta::hours(25));
    assert_eq!(deliver(&courier).await, 0);
    assert!(letters_to(&env, ALICE).await.is_empty());
}

/// After the lease another copy sends the same letters, so a batch must not last longer.
#[tokio::test]
async fn a_slow_mail_server_does_not_hold_a_batch_past_its_time() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let slow = ResponseTemplate::new(200).set_delay(Duration::from_secs(20));
    mail_service(&env, slow).await;
    warn(&env, alice.person_id, 20).await;
    let courier = courier(&env).with_batch_time(Duration::from_secs(1));
    let start = Instant::now();
    assert_eq!(deliver(&courier).await, 20);
    assert!(start.elapsed() < Duration::from_secs(5));
    let started = letters_to(&env, ALICE).await.len();
    assert_eq!(started, 2, "no letter is started after the time is over");

    // The two wait for a minute, the others for the end of the lease. None is lost.
    mail_service(&env, ResponseTemplate::new(200)).await;
    env.clock.advance(TimeDelta::minutes(1));
    assert_eq!(deliver(&courier).await, 2);
    env.clock.advance(LETTER_LEASE);
    assert_eq!(deliver(&courier).await, 18);
}

#[tokio::test]
async fn a_stopping_server_finishes_its_letters_and_starts_no_new_ones() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let slow = ResponseTemplate::new(200).set_delay(Duration::from_secs(1));
    mail_service(&env, slow).await;
    warn(&env, alice.person_id, 10).await;
    let (stop, stopped) = watch::channel(false);
    let running = tokio::spawn(courier(&env).run(stopped));
    while letters_to(&env, ALICE).await.len() < 2 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(10), running)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(letters_to(&env, ALICE).await.len(), 2);
    env.clock.advance(LETTER_LEASE);
    assert_eq!(deliver(&courier(&env)).await, 8, "two have arrived");
}

#[tokio::test]
async fn a_new_device_is_told_only_where_the_project_wants_it() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;
    sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    assert_eq!(deliver(&courier(&env)).await, 0);
    let app = env.app_with(|b| {
        b.people_rules(PeopleRules {
            new_device_letters: true,
            ..PeopleRules::default()
        })
    });
    sign_in(&app, tenant, ALICE, PASSWORD).await;
    assert_eq!(deliver(&courier(&env)).await, 1);

    // The same device again is no news.
    let body = json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD });
    let (_, headers, _) = send_json(&app, "POST", "/v1/auth/login", &[], body.clone()).await;
    let device = extract_named_cookie_pair(&headers, DEVICE_COOKIE);
    assert_eq!(deliver(&courier(&env)).await, 1);
    let cookie = [(COOKIE.as_str(), device.as_str())];
    let (st, _, _) = send_json(&app, "POST", "/v1/auth/login", &cookie, body).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(deliver(&courier(&env)).await, 0);
}

/// A server that does not know the zone must not start and quietly write UTC.
#[tokio::test]
async fn an_unknown_time_zone_is_an_error() {
    let env = TestEnv::start().await;
    for name in ["Asia/Unknown", "", "+05"] {
        let refused = courier(&env).in_time_zone(name);
        assert!(
            matches!(refused, Err(AuthError::InvalidConfig(_))),
            "{name}"
        );
    }
}

/// A host starts the courier from `AuthRouterState::letter_delivery` and stops it with the same
/// shutdown future as `PgAuthStore::run_in_background`.
#[tokio::test]
async fn letter_delivery_and_run_until_deliver_and_stop_gracefully() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let _ = (
        env.state.password_gate(),
        env.state.password_hasher(),
        env.state.cross_site(),
        env.state.clock(),
    );
    warn(&env, alice.person_id, 2).await;

    let courier = LetterCourier::from_delivery(env.state.letter_delivery())
        .in_time_zone("UTC")
        .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let running = tokio::spawn(courier.run_until(async move {
        let _ = stop_rx.await;
    }));
    while letters_to(&env, ALICE).await.len() < 2 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = stop_tx.send(());
    tokio::time::timeout(Duration::from_secs(10), running)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(letters_to(&env, ALICE).await.len(), 2);
}
