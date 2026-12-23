//! A stranger guesses the password: who is stopped, who is not, and how the owner gets back in.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use oxi_auth_axum::{DEVICE_COOKIE, DEVICE_HEADER};
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::Phone;
use oxi_auth_core::guessing::GuessLimits;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::password::Argon2Policy;
use oxi_auth_core::people::NewMembership;
use oxi_auth_core::ports::{AuditStore, ContactStore, MembershipStore};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_providers::TokioPasswordHasher;
use oxi_auth_providers::password_pool::{DEFAULT_MAX_WAIT, parallel_on_this_machine};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::support::{
    ALICE, EnvOptions, LimitStore, PASSWORD, TestAuthBuilder, TestEnv, code_in, enrolled_owner,
    extract_named_cookie_pair, letter_to, send_json,
};

type Answer = (StatusCode, HeaderMap, Value);

async fn login(
    app: &Router,
    tenant: Uuid,
    identifier: &str,
    password: &str,
    headers: &[(&str, &str)],
) -> Answer {
    let body = json!({ "tenant_id": tenant, "identifier": identifier, "password": password });
    send_json(app, "POST", "/v1/auth/login", headers, body).await
}

fn device_cookie(headers: &HeaderMap) -> String {
    extract_named_cookie_pair(headers, DEVICE_COOKIE)
}

fn has_device_cookie(headers: &HeaderMap) -> bool {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .any(|value| value.to_str().unwrap().starts_with(DEVICE_COOKIE))
}

async fn start_code(
    app: &Router,
    tenant: Uuid,
    email: &str,
    purpose: &str,
    headers: &[(&str, &str)],
) -> Answer {
    let body = json!({ "tenant_id": tenant, "email": email, "purpose": purpose });
    send_json(app, "POST", "/v1/auth/email-otp/start", headers, body).await
}

/// Ask for a code by email, read the letter, and confirm this device. Returns its cookie.
async fn confirm_device(env: &TestEnv, app: &Router, tenant: Uuid, email: &str) -> String {
    let (st, _, started) = start_code(app, tenant, email, "device_confirmation", &[]).await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let code = code_in(&letter_to(env, email).await);
    let body = json!({
        "challenge_id": started["challenge_id"],
        "purpose": "device_confirmation",
        "code": code
    });
    let (st, headers, answer) =
        send_json(app, "POST", "/v1/auth/email-otp/verify", &[], body).await;
    assert_eq!(st, StatusCode::OK, "{answer}");
    device_cookie(&headers)
}

/// Requests of these tests have no peer address, so all of them come from one network.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_library_signs_in_while_a_stranger_guesses() {
    // The pools of the standalone server: with two connections three hundred people wait too long.
    let env = TestEnv::start_with(EnvOptions {
        tenant_connections: 20,
        identity_connections: 10,
        ..EnvOptions::default()
    })
    .await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;
    for reader in 0..300 {
        env.member(
            tenant,
            &format!("reader-{reader}@example.test"),
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    }
    // All readers press the button in the same second. A machine busy with tests may be slow.
    let hasher =
        TokioPasswordHasher::new(Argon2Policy::owasp_default(), 8, Duration::from_secs(3_600));
    let hasher = hasher.unwrap();
    let wide = |builder: TestAuthBuilder| builder.password_hasher(hasher.clone());
    let first = env.app_with(wide);
    let second = env.second_replica_with(wide).await;

    let (st, headers, _) = login(&first, tenant, ALICE, PASSWORD, &[]).await;
    assert_eq!(st, StatusCode::OK);
    let home = device_cookie(&headers);

    let stranger = async {
        let mut answers = Vec::new();
        for guess in 0..14 {
            let app = if guess % 2 == 0 { &first } else { &second };
            answers.push(
                login(app, tenant, ALICE, &format!("guess-number-{guess}"), &[])
                    .await
                    .0,
            );
        }
        answers
    };
    let readers = async {
        let tasks: Vec<_> = (0..300)
            .map(|reader| {
                let app = if reader % 2 == 0 {
                    first.clone()
                } else {
                    second.clone()
                };
                tokio::spawn(async move {
                    let identifier = format!("reader-{reader}@example.test");
                    login(&app, tenant, &identifier, PASSWORD, &[]).await.0
                })
            })
            .collect();
        let mut answers = BTreeMap::new();
        for task in tasks {
            *answers.entry(task.await.unwrap()).or_default() += 1;
        }
        answers
    };
    let (answers, readers) = tokio::join!(stranger, readers);
    assert_eq!(readers, BTreeMap::from([(StatusCode::OK, 300)]));
    let compared = answers
        .iter()
        .filter(|st| **st == StatusCode::UNAUTHORIZED)
        .count();
    let refused = answers
        .iter()
        .filter(|st| **st == StatusCode::TOO_MANY_REQUESTS)
        .count();
    assert_eq!((compared, refused), (10, 4), "both copies count together");

    // The owner: from home as always, from a new device after a code by email.
    let cookie = [(COOKIE.as_str(), home.as_str())];
    assert_eq!(
        login(&second, tenant, ALICE, PASSWORD, &cookie).await.0,
        StatusCode::OK
    );
    let (st, headers, _) = login(&first, tenant, ALICE, PASSWORD, &[]).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    let wait: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=900).contains(&wait), "{wait}");
    let confirmed = confirm_device(&env, &first, tenant, ALICE).await;
    let cookie = [(COOKIE.as_str(), confirmed.as_str())];
    assert_eq!(
        login(&second, tenant, ALICE, PASSWORD, &cookie).await.0,
        StatusCode::OK
    );
}

fn closing_after(failures: u32) -> GuessLimits {
    let attempts = RateLimitPolicy::new(50, 900).unwrap();
    GuessLimits::new(attempts, attempts, attempts, failures).unwrap()
}

#[tokio::test]
async fn the_last_failure_closes_unknown_devices_and_the_owner_is_warned_once() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let app = env.app_with(|b| b.password_limits(closing_after(3)));

    let mut answers = Vec::new();
    for identifier in [ALICE, "nobody@example.test"] {
        let mut seen = Vec::new();
        for _ in 0..5 {
            let (st, headers, body) =
                login(&app, tenant, identifier, "wrong-password-1", &[]).await;
            assert!(!has_device_cookie(&headers));
            seen.push((st, body));
        }
        answers.push(seen);
    }
    assert_eq!(
        answers[0], answers[1],
        "the answer does not tell who exists"
    );
    let statuses: Vec<_> = answers[0].iter().map(|(st, _)| st.as_u16()).collect();
    assert_eq!(statuses, [401, 401, 401, 403, 403]);
    assert_eq!(answers[0][3].1["error"], "device_confirmation_required");

    // The right password does not help an unknown device either.
    let (st, _, _) = login(&app, tenant, ALICE, PASSWORD, &[]).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let page = AuditQuery::new(AuditAbout::Everything, 100);
    let events = env.pg.read_audit(tenant, page).await.unwrap();
    let warnings: Vec<_> = events
        .iter()
        .filter(|event| event.action == "auth.unknown_devices_closed")
        .collect();
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].actor_kind, "anonymous");
    assert!(warnings[0].target_id.is_some(), "the person to warn");

    // One confirmation opens the way for all devices of the owner.
    confirm_device(&env, &app, tenant, ALICE).await;
    let (st, _, _) = login(&app, tenant, ALICE, PASSWORD, &[]).await;
    assert_eq!(st, StatusCode::OK);
}

/// A password works at every organization of the person, so guessing it at each of them in turn gives
/// no more attempts. Where the person takes part must not show either.
#[tokio::test]
async fn guesses_at_all_organizations_are_counted_together() {
    let env = TestEnv::start().await;
    let (acme, theatre) = (env.tenant("acme").await, env.tenant("theatre").await);
    let alice = env.alice(acme).await;
    let both = NewMembership {
        tenant_id: theatre,
        requires_second_factor: false,
        role: None,
    };
    env.pg
        .add_member(alice.person_id, both, env.clock.now())
        .await
        .unwrap();
    let bob = env
        .member(acme, "bob@example.test", Some(PASSWORD), None, false)
        .await;
    let (st, headers, _) = login(&env.app, acme, ALICE, PASSWORD, &[]).await;
    assert_eq!(st, StatusCode::OK);
    let home = device_cookie(&headers);

    for identifier in [ALICE, "bob@example.test", "nobody@example.test"] {
        for guess in 0..12 {
            let tenant = if guess % 2 == 0 { acme } else { theatre };
            let (st, _, _) = login(&env.app, tenant, identifier, "wrong-password-1", &[]).await;
            let expected = if guess < 10 {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::TOO_MANY_REQUESTS
            };
            assert_eq!(st, expected, "{identifier}, guess {guess}");
        }
    }
    // The device she uses at the workspace is known at the theatre as well.
    let cookie = [(COOKIE.as_str(), home.as_str())];
    let (st, _, _) = login(&env.app, theatre, ALICE, PASSWORD, &cookie).await;
    assert_eq!(st, StatusCode::OK);

    // The theatre learns nothing about Bob, who does not take part in it.
    let named = async |tenant: Uuid| {
        let page = AuditQuery::new(AuditAbout::DoneTo(bob.person_id), 100);
        !env.pg.read_audit(tenant, page).await.unwrap().is_empty()
    };
    assert!(named(acme).await && !named(theatre).await);
}

/// Otherwise the number of attempts would tell which phone numbers have an account.
#[tokio::test]
async fn spellings_of_one_address_are_counted_together_for_everybody() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let alice = env.alice(tenant).await;
    let now = env.clock.now();
    // KZ national dialing needs local examples from libphonenumber (territory KZ).
    // https://github.com/google/libphonenumber/blob/master/resources/PhoneNumberMetadata.xml
    // The mobile example belongs to the member. The fixed-line example is unregistered.
    let hers = Phone::parse("+77710009998", "KZ".parse().unwrap())
        .unwrap()
        .into();
    let hers = env.pg.add_contact(alice.person_id, &hers, now).await;
    env.pg
        .confirm_contact(alice.person_id, hers.unwrap().id, &Occasion::at(now))
        .await
        .unwrap();
    let mut answers = Vec::new();
    for spellings in [
        ["8 771 000 99 98", "+77710009998", "+7 (771) 000-99-98"],
        ["8 712 345 67 89", "+77123456789", "+7 (712) 345-67-89"],
    ] {
        let mut statuses = Vec::new();
        for attempt in 0..12 {
            let phone = spellings[attempt % 3];
            statuses.push(
                login(&env.app, tenant, phone, "wrong-password-1", &[])
                    .await
                    .0,
            );
        }
        answers.push(statuses);
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0][9], StatusCode::UNAUTHORIZED);
    assert_eq!(answers[0][10], StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_mark_works_for_its_owner_only() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let bob = "bob@example.test";
    env.member(tenant, bob, Some(PASSWORD), None, false).await;
    let (_, headers, _) = login(&env.app, tenant, bob, PASSWORD, &[]).await;
    let bobs = device_cookie(&headers);
    let mut forged = bobs.clone();
    let last = forged.pop().unwrap();
    forged.push(if last == 'A' { 'E' } else { 'A' });

    for _ in 0..10 {
        let (st, _, _) = login(&env.app, tenant, ALICE, "wrong-password-1", &[]).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    for cookie in [bobs.as_str(), forged.as_str(), "__Host-oxi_device=junk"] {
        let cookie = [(COOKIE.as_str(), cookie)];
        let (st, _, _) = login(&env.app, tenant, ALICE, PASSWORD, &cookie).await;
        assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    }
}

#[tokio::test]
async fn six_people_share_one_computer() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let mut cookie = String::from("__Host-oxi_device=");
    for reader in 0..6 {
        let identifier = format!("reader-{reader}@example.test");
        env.member(tenant, &identifier, Some(PASSWORD), None, false)
            .await;
        let sent = [(COOKIE.as_str(), cookie.as_str())];
        let (st, headers, _) = login(&env.app, tenant, &identifier, PASSWORD, &sent).await;
        assert_eq!(st, StatusCode::OK, "{identifier}");
        let raw = headers
            .get_all(SET_COOKIE)
            .iter()
            .find_map(|value| value.to_str().ok().filter(|v| v.starts_with(DEVICE_COOKIE)))
            .unwrap();
        for wanted in [
            "Path=/",
            "HttpOnly",
            "Secure",
            "SameSite=Strict",
            "Max-Age=31536000",
        ] {
            assert!(raw.contains(wanted), "{raw}");
        }
        cookie = device_cookie(&headers);
    }
    // The first one was pushed out and is met as on an unknown device: they still sign in.
    let sent = [(COOKIE.as_str(), cookie.as_str())];
    let (st, _, _) = login(&env.app, tenant, "reader-0@example.test", PASSWORD, &sent).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn an_application_gets_the_mark_in_a_header() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let empty = [(DEVICE_HEADER, "")];
    let (st, headers, _) = login(&env.app, tenant, ALICE, PASSWORD, &empty).await;
    assert_eq!(st, StatusCode::OK);
    assert!(!has_device_cookie(&headers));
    let mark = headers[DEVICE_HEADER].to_str().unwrap().to_owned();

    for _ in 0..10 {
        login(&env.app, tenant, ALICE, "wrong-password-1", &[]).await;
    }
    let (st, _, _) = login(&env.app, tenant, ALICE, PASSWORD, &[(DEVICE_HEADER, &mark)]).await;
    assert_eq!(st, StatusCode::OK);
    // A browser never sees the mark outside of the cookie that scripts cannot read.
    let (st, headers, _) = login(&env.app, tenant, "nobody@example.test", PASSWORD, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert!(headers.get(DEVICE_HEADER).is_none());
}

#[tokio::test]
async fn a_password_alone_does_not_make_a_device_known() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let owner = "owner@example.test";
    let password = "owner-bootstrap-secure-passphrase-2026!";
    enrolled_owner(&env, tenant, owner, password).await;
    let (st, headers, _) = login(&env.app, tenant, owner, password, &[]).await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert!(!has_device_cookie(&headers));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_overloaded_server_does_not_blame_the_person() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let hasher =
        TokioPasswordHasher::new(Argon2Policy::owasp_default(), 1, Duration::ZERO).unwrap();
    let app = env.app_with(|b| {
        b.password_hasher(hasher)
            .password_limits(closing_after(100))
    });
    let mut overloaded = 0;
    for _ in 0..3 {
        let tasks: Vec<_> = (0..10)
            .map(|_| {
                let app = app.clone();
                tokio::spawn(async move { login(&app, tenant, ALICE, PASSWORD, &[]).await })
            })
            .collect();
        for task in tasks {
            let (st, headers, body) = task.await.unwrap();
            match st {
                StatusCode::OK => {}
                StatusCode::SERVICE_UNAVAILABLE => {
                    assert_eq!(body["error"], "password_queue_full");
                    let wait: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
                    assert!(wait >= 1);
                    overloaded += 1;
                }
                other => panic!("a right password was answered with {other}"),
            }
        }
    }
    assert!(overloaded > 0, "the test did not overload anything");
    // With the usual limits the same person still has all attempts.
    for _ in 0..10 {
        let (st, _, _) = login(&env.app, tenant, ALICE, "wrong-password-1", &[]).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
}

/// How a morning rush ends on this machine. Not a check: run it by name in a release build, with
/// `taskset` to choose the cores.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "a measurement"]
async fn measure_a_morning_rush() {
    let cores = std::thread::available_parallelism().unwrap();
    // The pools of the standalone server.
    let env = TestEnv::start_with(EnvOptions {
        tenant_connections: 20,
        identity_connections: 10,
        limits: LimitStore::PostgresOnly,
    })
    .await;
    let tenant = env.tenant("acme").await;
    for reader in 0..1_000 {
        let name = format!("reader-{reader}@example.test");
        env.member(tenant, &name, Some(PASSWORD), None, false).await;
    }
    for max_wait in [Duration::from_secs(60), DEFAULT_MAX_WAIT] {
        let policy = Argon2Policy::owasp_default();
        let parallel = parallel_on_this_machine(policy);
        let hasher = TokioPasswordHasher::new(policy, parallel, max_wait).unwrap();
        let app = env.app_with(|b| b.password_hasher(hasher));
        // The queue knows how long one takes.
        assert_eq!(
            login(&app, tenant, "reader-0@example.test", PASSWORD, &[])
                .await
                .0,
            StatusCode::OK
        );
        for people in [300, 1_000] {
            let start = Instant::now();
            let tasks: Vec<_> = (0..people)
                .map(|reader| {
                    let app = app.clone();
                    tokio::spawn(async move {
                        let name = format!("reader-{reader}@example.test");
                        let (st, _, body) = login(&app, tenant, &name, PASSWORD, &[]).await;
                        (st, body["error"].to_string(), start.elapsed())
                    })
                })
                .collect();
            let (mut served, mut refused) = (Vec::new(), Vec::new());
            for task in tasks {
                match task.await.unwrap() {
                    (StatusCode::OK, _, when) => served.push(when),
                    (_, error, when) => refused.push((when, error)),
                }
            }
            served.sort_unstable();
            refused.sort_unstable();
            println!(
                "{cores} cores, {people} people, wait {max_wait:?}: {} signed in, median {:?}, \
                 last {:?}; {} refused, median {:?}",
                served.len(),
                served[served.len() / 2],
                served[served.len() - 1],
                refused.len(),
                refused.get(refused.len() / 2),
            );
        }
    }
}

#[tokio::test]
async fn a_stranger_cannot_use_up_the_letters_of_the_owner() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let (_, headers, _) = login(&env.app, tenant, ALICE, PASSWORD, &[]).await;
    let home = device_cookie(&headers);
    let ask = async |headers: &[(&str, &str)]| {
        start_code(&env.app, tenant, ALICE, "sign_in", headers)
            .await
            .0
    };
    for _ in 0..3 {
        assert_eq!(ask(&[]).await, StatusCode::OK);
    }
    assert_eq!(ask(&[]).await, StatusCode::TOO_MANY_REQUESTS);
    let cookie = [(COOKIE.as_str(), home.as_str())];
    for _ in 0..5 {
        assert_eq!(ask(&cookie).await, StatusCode::OK);
    }
    assert_eq!(ask(&cookie).await, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_code_for_another_purpose_is_refused_and_not_spent() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let (_, _, started) = start_code(&env.app, tenant, ALICE, "account_recovery", &[]).await;
    let code = code_in(&letter_to(&env, ALICE).await);
    let verify = async |purpose: &str| {
        let body = json!({
            "challenge_id": started["challenge_id"], "purpose": purpose, "code": code
        });
        send_json(&env.app, "POST", "/v1/auth/email-otp/verify", &[], body).await
    };
    // More than the five attempts a code has.
    for _ in 0..6 {
        let (st, headers, _) = verify("device_confirmation").await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert!(!has_device_cookie(&headers));
    }
    let (st, headers, _) = verify("account_recovery").await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !has_device_cookie(&headers),
        "only a confirmation makes a device known"
    );
}
