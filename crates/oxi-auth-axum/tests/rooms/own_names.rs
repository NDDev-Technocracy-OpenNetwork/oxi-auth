//! Starting sign-in by a name the project gives to people (such as a member card number).

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::{HOST, RETRY_AFTER, SET_COOKIE};
use oxi_auth_axum::{Background, Site, Sites, build_router};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::Email;
use oxi_auth_core::one_time::{
    CODE_ATTEMPTS, CodeChannel, CodeClaim, CodePurpose, check_code, hash_code_id,
};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson, PeopleRules};
use oxi_auth_core::ports::{
    ByServer, MAX_RAW_NAME_BYTES, MembershipStore, OneTimeStore, PeopleStore, PersonFinder,
    SessionStore, TrustedPlaceStore, TypedName,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::sign_in::{
    Decision, FirstStep, Proof, Proofs, SecondStep, SignInAttempt, SignInRules, TrustedPlaceRule,
    Ways, Whereabouts, decide,
};
use oxi_auth_core::{AuthError, AuthResult};
use serde_json::{Value, json};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};
use uuid::Uuid;

use crate::support::{
    ALICE, PSEUDONYM_SALT, TestAuthBuilder, TestEnv, code_in, letter_to, letters_to, listen,
    send_json, send_json_from,
};

const BOB: &str = "bob@example.test";
const CAROL: &str = "carol@example.test";

#[derive(Clone, Default)]
struct MapFinder {
    entries: Arc<BTreeMap<String, Option<Uuid>>>,
    delay_for: Option<(String, Duration)>,
    calls: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<String>>>,
}

impl MapFinder {
    fn new(entries: impl IntoIterator<Item = (&'static str, Uuid)>) -> Self {
        Self {
            entries: Arc::new(
                entries
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), Some(v)))
                    .collect(),
            ),
            delay_for: None,
            calls: Arc::new(AtomicUsize::new(0)),
            seen: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn with_delay(mut self, name: &str, delay: Duration) -> Self {
        self.delay_for = Some((name.to_owned(), delay));
        self
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

impl PersonFinder for MapFinder {
    async fn find(&self, _tenant_id: Uuid, name: &TypedName) -> AuthResult<Option<Uuid>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.seen.lock().unwrap().push(name.as_str().to_owned());
        if let Some((slow, delay)) = &self.delay_for
            && slow == name.as_str()
        {
            tokio::time::sleep(*delay).await;
        }
        Ok(self.entries.get(name.as_str()).copied().flatten())
    }
}

struct FailingFinder;

impl PersonFinder for FailingFinder {
    async fn find(&self, _tenant_id: Uuid, _name: &TypedName) -> AuthResult<Option<Uuid>> {
        Err(AuthError::StoreUnavailable(
            "secret-project-db-10.9.8.7 refused connection".to_owned(),
        ))
    }
}

struct HangingFinder;

impl PersonFinder for HangingFinder {
    async fn find(&self, _tenant_id: Uuid, _name: &TypedName) -> AuthResult<Option<Uuid>> {
        std::future::pending().await
    }
}

#[derive(Debug, Default)]
struct Fields(BTreeMap<String, String>);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let value = format!("{value:?}").trim_matches('"').to_owned();
        self.0.insert(field.name().to_owned(), value);
    }
}

#[derive(Clone, Default)]
struct Journal(Arc<Mutex<Vec<(String, Fields)>>>);

impl Journal {
    fn take(&self) -> Vec<(String, Fields)> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

impl Subscriber for Journal {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        if event.metadata().target().starts_with("oxi_auth.") {
            let mut fields = Fields::default();
            event.record(&mut fields);
            let name = event.metadata().name().to_owned();
            self.0.lock().unwrap().push((name, fields));
        }
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

fn own_rules() -> SignInRules {
    SignInRules {
        ways: vec![FirstStep::Own, FirstStep::EmailCode, FirstStep::Password],
        ..SignInRules::default()
    }
}

fn masked_rules() -> PeopleRules {
    PeopleRules {
        tells_unknown_address: true,
        shows_masked_email: true,
        ..PeopleRules::default()
    }
}

fn app_with_finder<F: PersonFinder + 'static>(
    env: &TestEnv,
    way: &str,
    finder: F,
    extra: impl FnOnce(TestAuthBuilder) -> TestAuthBuilder,
) -> (Router, Background) {
    let state = env.state_with(|b| extra(b.sign_in_rules(own_rules()).person_finder(way, finder)));
    let background = state.background();
    (build_router(state), background)
}

async fn start_own(
    app: &Router,
    way: &str,
    tenant: Uuid,
    name: &str,
    language: Option<&str>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let body = match language {
        Some(lang) => json!({ "tenant_id": tenant, "name": name, "language": lang }),
        None => json!({ "tenant_id": tenant, "name": name }),
    };
    send_json(app, "POST", &format!("/v1/auth/own/{way}/start"), &[], body).await
}

#[tokio::test]
async fn same_answer_for_known_and_unknown_even_when_finder_is_slow() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let alice = env.alice(tenant).await;
    let suspended = env.member(tenant, BOB, None, None, false).await;
    env.pg
        .suspend_member(ByServer, tenant, suspended.membership_id, env.clock.now())
        .await
        .unwrap();
    let unverified = env
        .pg
        .create_member(
            NewPerson {
                contacts: vec![NewContact::unverified(Email::parse(CAROL).unwrap().into())],
                ..NewPerson::default()
            },
            NewMembership {
                tenant_id: tenant,
                requires_second_factor: false,
                role: None,
            },
            env.clock.now(),
        )
        .await
        .unwrap();

    let finder = MapFinder::new([
        ("AB-100", alice.person_id),
        ("AB-200", suspended.person_id),
        ("AB-300", unverified.person_id),
    ])
    .with_delay("AB-100", Duration::from_millis(400));
    let (app, bg) = app_with_finder(&env, "card", finder.clone(), |b| b);

    // Known card with a 400ms finder answers immediately before the search finishes.
    let before = Instant::now();
    let (st_known, headers_known, mut body_known) =
        start_own(&app, "card", tenant, "  AB-100  ", Some("ru-KZ")).await;
    let elapsed = before.elapsed();
    assert_eq!(st_known, StatusCode::OK, "{body_known}");
    assert!(
        elapsed < Duration::from_millis(250),
        "answer waited for slow finder: {elapsed:?}"
    );
    assert!(headers_known.get(SET_COOKIE).is_none());
    assert!(body_known.get("masked_email").is_none());
    assert!(body_known.get("access_token").is_none());
    let known_id = body_known["challenge_id"]
        .take()
        .as_str()
        .unwrap()
        .to_owned();

    // Unknown, suspended, and unverified-email cards return the exact same shape.
    let mut unknown_id = String::new();
    for card in ["NO-999", "AB-200", "AB-300"] {
        let (st, _, mut body) = start_own(&app, "card", tenant, card, None).await;
        assert_eq!(st, StatusCode::OK, "{card}: {body}");
        let id = body["challenge_id"].take().as_str().unwrap().to_owned();
        if card == "NO-999" {
            unknown_id = id;
        }
        assert_eq!(body, body_known, "answer shape differed for {card}");
    }

    // Wait for Alice's letter and drain background jobs.
    let letter = letter_to(&env, ALICE).await;
    assert_eq!(letter["subject"], crate::test_text::get("sign_in_subject"));
    bg.finish().await;

    let seen = finder.seen();
    assert_eq!(seen.len(), 4);
    assert!(
        seen.contains(&"AB-100".to_owned()),
        "spaces must be trimmed: {seen:?}"
    );
    assert!(letters_to(&env, BOB).await.is_empty());
    assert!(letters_to(&env, CAROL).await.is_empty());

    // The known code is stored with Alice's person_id and OwnWay("card").
    let code = code_in(&letter);
    let verified = check_code(
        &env.pg,
        &known_id,
        CodeChannel::Email,
        CodePurpose::SignIn,
        &code,
        PSEUDONYM_SALT.as_bytes(),
        env.clock.now(),
    )
    .await
    .unwrap();
    assert_eq!(verified.person_id, Some(alice.person_id));
    assert_eq!(verified.claim, Some(CodeClaim::OwnWay("card".to_owned())));

    // The unknown number also wrote a OneTimeCode row (person_id: None, Letter::None), so code
    // verification behaves identically.
    let unknown_row = env
        .pg
        .try_code(
            &hash_code_id(&unknown_id),
            CodeChannel::Email,
            CodePurpose::SignIn,
            env.clock.now(),
        )
        .await
        .unwrap()
        .expect("unknown card must still create a one-time code row");
    assert_eq!(unknown_row.person_id, None);
    assert_eq!(
        unknown_row.claim,
        Some(CodeClaim::OwnWay("card".to_owned()))
    );
    assert_eq!(unknown_row.attempts_left, CODE_ATTEMPTS - 1);

    // Invalid names are refused with 400 before calling the finder.
    let calls_before = finder.calls();
    let long = "1".repeat(129);
    for bad in ["", "   ", "12\n34", long.as_str()] {
        let (st, _, body) = start_own(&app, "card", tenant, bad, None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad:?}");
        assert_eq!(body["error"], "invalid_name");
    }
    assert_eq!(finder.calls(), calls_before);
}

#[tokio::test]
async fn second_step_and_trusted_place_cannot_be_bypassed() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let staff = env
        .member(tenant, ALICE, Some("staff-passphrase-2026!"), None, true)
        .await;
    let finder = MapFinder::new([("CARD-01", staff.person_id)]);
    let (app, bg) = app_with_finder(&env, "card", finder, |b| b);

    let (st, headers, started) = start_own(&app, "card", tenant, "CARD-01", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(headers.get(SET_COOKIE).is_none());
    let challenge_id = started["challenge_id"].as_str().unwrap();

    let letter = letter_to(&env, ALICE).await;
    bg.finish().await;
    let code = code_in(&letter);

    // /v1/auth/email-otp/verify refuses sign-in codes and leaves the code intact.
    let (st, _, err) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": challenge_id,
            "purpose": "sign_in",
            "code": code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(err["error"], "purpose_not_allowed");

    // Checking the code yields the OwnWay("card") claim; feed [email_code, own:card] into decide().
    let checked = check_code(
        &env.pg,
        challenge_id,
        CodeChannel::Email,
        CodePurpose::SignIn,
        &code,
        PSEUDONYM_SALT.as_bytes(),
        env.clock.now(),
    )
    .await
    .unwrap();

    // No session was opened by starting an own-name flow (checked after `check_code` because
    // `revoke_sessions_of` calls `sign_out_everywhere`, which also cancels pending one-time codes).
    let open_sessions = env
        .pg
        .revoke_sessions_of(staff.person_id, "test_check", env.clock.now())
        .await
        .unwrap();
    assert_eq!(open_sessions, 0);
    let Some(CodeClaim::OwnWay(way)) = checked.claim else {
        panic!("expected CodeClaim::OwnWay");
    };
    let card_only = Proofs::of(Proof::Own(way.clone()));
    let card_and_code = Proofs::of(Proof::EmailCode).and(Proof::Own(way));
    let rules = own_rules();
    let now = env.clock.now();

    let staff_ways = Ways {
        password: true,
        email: true,
        second_step_required: staff.requires_second_factor,
        only_from_trusted: false,
        ..Ways::default()
    };
    assert_eq!(
        decide(
            &SignInAttempt {
                ways: staff_ways,
                proofs: &card_only,
                from: Whereabouts::Trusted,
                device: None,
                now,
            },
            &rules,
        ),
        Decision::NothingProved
    );
    // Card + email code still requires the second step (password): card proves nothing.
    assert_eq!(
        decide(
            &SignInAttempt {
                ways: staff_ways,
                proofs: &card_and_code,
                from: Whereabouts::Elsewhere,
                device: None,
                now,
            },
            &rules,
        ),
        Decision::Prove(vec![Proof::Password])
    );
    // Trusted-place rule cannot be bypassed either.
    let trusted_only = Ways {
        only_from_trusted: true,
        ..staff_ways
    };
    assert_eq!(
        decide(
            &SignInAttempt {
                ways: trusted_only,
                proofs: &card_and_code,
                from: Whereabouts::Elsewhere,
                device: None,
                now,
            },
            &rules,
        ),
        Decision::NotFromHere
    );
    assert_eq!(
        decide(
            &SignInAttempt {
                ways: trusted_only,
                proofs: &card_and_code.and(Proof::Password),
                from: Whereabouts::Trusted,
                device: None,
                now,
            },
            &rules,
        ),
        Decision::Enter(SecondStep::Proved)
    );
}

#[tokio::test]
async fn brute_force_and_email_quota_are_limited() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let alice = env.alice(tenant).await;
    let bob = env.member(tenant, BOB, None, None, false).await;

    // Part A: brute-forcing different numbers hits network_requests limit.
    let finder = MapFinder::new([("A1", alice.person_id)]);
    let (capped_app, capped_bg) = app_with_finder(&env, "card", finder.clone(), |b| {
        b.network_requests(RateLimitPolicy::new(3, 900).unwrap())
    });
    for i in 0..3 {
        let (st, _, _) = start_own(&capped_app, "card", tenant, &format!("GUESS-{i}"), None).await;
        assert_eq!(st, StatusCode::OK);
    }
    capped_bg.finish().await;
    let calls_before = finder.calls();
    let (st, headers, body) = start_own(&capped_app, "card", tenant, "GUESS-3", None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"], "rate_limited");
    assert!(headers.get(RETRY_AFTER).is_some());
    assert_eq!(finder.calls(), calls_before);

    // Part B: own-name sign-in shares the email letter quota with /v1/auth/email-otp/start.
    let (app, bg) = app_with_finder(
        &env,
        "card",
        MapFinder::new([("ALICE-1", alice.person_id), ("BOB-1", bob.person_id)]),
        |b| b,
    );
    // Use 2 of Alice's 3 per-network letters via /v1/auth/email-otp/start.
    for _ in 0..2 {
        let (st, _, _) = send_json(
            &app,
            "POST",
            "/v1/auth/email-otp/start",
            &[],
            json!({ "tenant_id": tenant, "email": ALICE, "purpose": "sign_in" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        letter_to(&env, ALICE).await;
    }
    // 3rd letter goes out via her card.
    let (st, _, _) = start_own(&app, "card", tenant, "ALICE-1", None).await;
    assert_eq!(st, StatusCode::OK);
    letter_to(&env, ALICE).await;
    // Now /v1/auth/email-otp/start for Alice is capped at 429: card shared the quota!
    let (st, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({ "tenant_id": tenant, "email": ALICE, "purpose": "sign_in" }),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

    // Reverse direction for Bob: 3 via card, 4th via card sends no letter, email-otp returns 429.
    for _ in 0..3 {
        let (st, _, _) = start_own(&app, "card", tenant, "BOB-1", None).await;
        assert_eq!(st, StatusCode::OK);
        letter_to(&env, BOB).await;
    }
    let (st, _, _) = start_own(&app, "card", tenant, "BOB-1", None).await;
    assert_eq!(st, StatusCode::OK);
    bg.finish().await;
    assert_eq!(letters_to(&env, BOB).await.len(), 3);
    let (st, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({ "tenant_id": tenant, "email": BOB, "purpose": "sign_in" }),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn foreign_organization_and_unknown_tenant_get_no_letter() {
    let env = TestEnv::start().await;
    let tenant_a = env.tenant("lib-a").await;
    let tenant_b = env.tenant("lib-b").await;
    let alice = env.alice(tenant_a).await;

    // Even if a buggy finder returns Alice's person_id for tenant_b, the module checks membership.
    let finder = MapFinder::new([("ALICE-CARD", alice.person_id)]);
    let (app, bg) = app_with_finder(&env, "card", finder.clone(), |b| b);

    let (st, _, _) = start_own(&app, "card", tenant_b, "ALICE-CARD", None).await;
    assert_eq!(st, StatusCode::OK);
    bg.finish().await;
    assert!(letters_to(&env, ALICE).await.is_empty());

    // In masked-email mode, a foreign tenant member is treated as NameUnknown.
    let (masked_app, _) = app_with_finder(&env, "card", finder.clone(), |b| {
        b.people_rules(masked_rules())
    });
    let (st, _, err) = start_own(&masked_app, "card", tenant_b, "ALICE-CARD", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(err["error"], "name_unknown");
    assert!(letters_to(&env, ALICE).await.is_empty());

    // Unknown tenant fails before invoking the finder.
    let calls_before = finder.calls();
    let (st, _, _) = start_own(&app, "card", Uuid::now_v7(), "ALICE-CARD", None).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(finder.calls(), calls_before);

    // Site bound to tenant_a refuses requests for tenant_b before calling the finder.
    let (site_app, _) = app_with_finder(&env, "card", finder.clone(), |b| {
        b.sites(
            Sites::new(vec![
                Site::new("https://a.example")
                    .unwrap()
                    .of_place(tenant_a, tenant_a),
            ])
            .unwrap(),
        )
    });
    let (st, _, _) = send_json(
        &site_app,
        "POST",
        "/v1/auth/own/card/start",
        &[(HOST.as_str(), "a.example")],
        json!({ "tenant_id": tenant_b, "name": "ALICE-CARD" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(finder.calls(), calls_before);

    // Without a mail sender, the route answers 503 immediately.
    let (no_mail, _) = app_with_finder(&env, "card", finder, |b| b.without_mail_sender());
    let (st, _, _) = start_own(&no_mail, "card", tenant_a, "ALICE-CARD", None).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn merged_person_follows_merged_into() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let bob = env.member(tenant, BOB, None, None, false).await;
    let carol = env.member(tenant, CAROL, None, None, false).await;

    // Merge Carol into Bob in PostgreSQL: Carol's contacts become former and her record points to Bob.
    env.pg
        .end_member(ByServer, tenant, carol.membership_id, env.clock.now())
        .await
        .unwrap();
    env.execute_as_identity(
        sqlx::query(
            "UPDATE contact SET person_id = $2, use = 'former', is_primary = false WHERE person_id = $1",
        )
        .bind(carol.person_id)
        .bind(bob.person_id),
    )
    .await
    .unwrap();
    env.execute_as_identity(
        sqlx::query("UPDATE person SET status = 'merged', merged_into = $2 WHERE id = $1")
            .bind(carol.person_id)
            .bind(bob.person_id),
    )
    .await
    .unwrap();

    // The project's finder still knows Carol's old person_id for her member card.
    let finder = MapFinder::new([("OLD-CAROL", carol.person_id)]);
    let (app, bg) = app_with_finder(&env, "card", finder.clone(), |b| b);

    let (st, _, started) = start_own(&app, "card", tenant, "OLD-CAROL", None).await;
    assert_eq!(st, StatusCode::OK);
    let letter = letter_to(&env, BOB).await;
    bg.finish().await;
    assert!(letters_to(&env, CAROL).await.is_empty());

    let verified = check_code(
        &env.pg,
        started["challenge_id"].as_str().unwrap(),
        CodeChannel::Email,
        CodePurpose::SignIn,
        &code_in(&letter),
        PSEUDONYM_SALT.as_bytes(),
        env.clock.now(),
    )
    .await
    .unwrap();
    assert_eq!(verified.person_id, Some(bob.person_id));
    assert_eq!(verified.claim, Some(CodeClaim::OwnWay("card".to_owned())));

    // Masked-email mode also follows merged_into and shows Bob's masked email.
    let (masked_app, _) = app_with_finder(&env, "card", finder, |b| b.people_rules(masked_rules()));
    let (st, _, body) = start_own(&masked_app, "card", tenant, "OLD-CAROL", None).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["masked_email"], "b***@***.test");
}

#[tokio::test]
async fn turned_off_way_is_refused() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let alice = env.alice(tenant).await;
    let finder = MapFinder::new([("A-1", alice.person_id)]);

    // FirstStep::Own not open (default SignInRules on env.app).
    let (st, _, err) = start_own(&env.app, "card", tenant, "A-1", None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "way_turned_off");
    assert_eq!(finder.calls(), 0);

    // FirstStep::Own open, but requested way is not connected.
    let (open_app, _) = app_with_finder(&env, "card", finder.clone(), |b| b);
    let (st, _, err) = start_own(&open_app, "passport", tenant, "A-1", None).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(err["error"], "way_turned_off");
    assert_eq!(finder.calls(), 0);
}

#[tokio::test]
async fn finder_error_emits_event_and_is_not_treated_as_unknown() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    env.alice(tenant).await;

    // Silent mode: immediate 200 OK, background emits person_finder_failed and creates no code row.
    // Pass a peer address so the process-once `client_address_missing` warning cannot race with
    // the exact single-event assertion below when this test runs first.
    let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    let (silent_app, bg) = app_with_finder(&env, "card", FailingFinder, |b| b);
    let journal = Journal::default();
    let _listening = listen(&journal);
    let (st, _, started) = send_json_from(
        &silent_app,
        "POST",
        "/v1/auth/own/card/start",
        peer,
        &[],
        json!({ "tenant_id": tenant, "name": "CARD-ERR" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    bg.finish().await;

    let events = journal.take();
    let finder_errors: Vec<_> = events
        .iter()
        .filter(|(name, _)| name == "person_finder_failed")
        .collect();
    assert_eq!(finder_errors.len(), 1, "{events:?}");
    let (name, Fields(fields)) = finder_errors[0];
    assert_eq!(name, "person_finder_failed");
    assert_eq!(fields["error_category"], "upstream");
    assert_eq!(fields["route_template"], "/v1/auth/own/{way}/start");
    let dumped = format!("{fields:?}");
    assert!(!dumped.contains("10.9.8.7"), "must not leak finder error");
    assert!(!dumped.contains("CARD-ERR"), "must not leak card number");

    let row = env
        .pg
        .try_code(
            &hash_code_id(started["challenge_id"].as_str().unwrap()),
            CodeChannel::Email,
            CodePurpose::SignIn,
            env.clock.now(),
        )
        .await
        .unwrap();
    assert!(row.is_none(), "finder failure must not mimic unknown name");

    // Masked-email mode: 503 (never 404 name_unknown) and does NOT consume network_failures.
    let (masked_app, _) = app_with_finder(&env, "card", FailingFinder, |b| {
        b.people_rules(masked_rules())
            .network_failures(RateLimitPolicy::new(1, 900).unwrap())
    });
    for _ in 0..2 {
        let (st, _, err) = start_own(&masked_app, "card", tenant, "CARD-ERR", None).await;
        assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err["error"], "store_unavailable");
    }
    let names: Vec<String> = journal.take().into_iter().map(|(n, _)| n).collect();
    assert!(
        names.iter().any(|n| n == "person_finder_failed"),
        "{names:?}"
    );
}

#[tokio::test]
async fn finder_timeout_emits_event_and_is_not_treated_as_unknown() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    env.alice(tenant).await;

    let journal = Journal::default();
    let _listening = listen(&journal);

    // Silent mode returns immediately; masked-email mode waits 5s and returns 503. Run both
    // timeouts concurrently so the test finishes in ~5s total.
    let (silent_app, bg) = app_with_finder(&env, "card", HangingFinder, |b| b);
    let (masked_app, _) = app_with_finder(&env, "card", HangingFinder, |b| {
        b.people_rules(masked_rules())
    });

    let before = Instant::now();
    let (st_silent, _, started_silent) =
        start_own(&silent_app, "card", tenant, "HANG-1", None).await;
    assert_eq!(st_silent, StatusCode::OK);
    assert!(
        before.elapsed() < Duration::from_secs(1),
        "silent response must not wait for hanging finder"
    );

    let ((), (st_masked, _, err_masked)) = tokio::join!(
        bg.finish(),
        start_own(&masked_app, "card", tenant, "HANG-2", None),
    );
    assert_eq!(st_masked, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(err_masked["error"], "store_unavailable");

    let events = journal.take();
    let timeouts: Vec<_> = events
        .iter()
        .filter(|(name, Fields(f))| {
            name == "person_finder_failed"
                && f.get("error_category").map(String::as_str) == Some("timeout")
        })
        .collect();
    assert_eq!(timeouts.len(), 2, "{events:?}");

    let row = env
        .pg
        .try_code(
            &hash_code_id(started_silent["challenge_id"].as_str().unwrap()),
            CodeChannel::Email,
            CodePurpose::SignIn,
            env.clock.now(),
        )
        .await
        .unwrap();
    assert!(row.is_none());
}

#[tokio::test]
async fn masked_email_waits_for_finder_and_limits_unknown_names() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let alice = env.alice(tenant).await;
    let suspended = env.member(tenant, BOB, None, None, false).await;
    env.pg
        .suspend_member(ByServer, tenant, suspended.membership_id, env.clock.now())
        .await
        .unwrap();

    let finder = MapFinder::new([("AB-100", alice.person_id), ("AB-200", suspended.person_id)]);
    let (app, _) = app_with_finder(&env, "card", finder, |b| {
        b.people_rules(masked_rules())
            .network_failures(RateLimitPolicy::new(3, 900).unwrap())
    });

    // Known card waits for lookup, sends letter before answering, and shows masked email.
    // Known cards do not consume the network_failures budget.
    let (st, _, body) = start_own(&app, "card", tenant, "AB-100", Some("en")).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["masked_email"], "a***@***.test");
    assert_eq!(body["expires_in_secs"], 600);
    let challenge_id = body["challenge_id"].as_str().unwrap();
    // Letter was already delivered before the response returned.
    let letters = letters_to(&env, ALICE).await;
    assert_eq!(letters.len(), 1);
    let (st, _, second_known) = start_own(&app, "card", tenant, "AB-100", Some("en")).await;
    assert_eq!(st, StatusCode::OK, "{second_known}");
    assert_eq!(second_known["masked_email"], "a***@***.test");
    let verified = check_code(
        &env.pg,
        challenge_id,
        CodeChannel::Email,
        CodePurpose::SignIn,
        &code_in(&letters[0]),
        PSEUDONYM_SALT.as_bytes(),
        env.clock.now(),
    )
    .await
    .unwrap();
    assert_eq!(verified.person_id, Some(alice.person_id));
    assert_eq!(verified.claim, Some(CodeClaim::OwnWay("card".to_owned())));

    // Suspended member and unknown numbers return 404 name_unknown and count against network_failures.
    for card in ["AB-200", "NO-1", "NO-2"] {
        let (st, _, err) = start_own(&app, "card", tenant, card, None).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{card}");
        assert_eq!(err["error"], "name_unknown");
    }
    // 4th attempt is rate-limited (429) by judged_by_failures.
    let (st, headers, err) = start_own(&app, "card", tenant, "NO-3", None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err["error"], "rate_limited");
    assert!(headers.get(RETRY_AFTER).is_some());
}

#[tokio::test]
async fn per_name_and_network_limits_are_configurable_for_northwind() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let alice = env.alice(tenant).await;
    let bob = env.member(tenant, BOB, None, None, false).await;

    // Default per-name limit (10 attempts per 15 minutes per card).
    assert_eq!(
        env.state.own_name_rate_limit(),
        RateLimitPolicy::own_name_default()
    );
    assert_eq!(env.state.own_name_rate_limit().max_requests, 10);
    assert_eq!(env.state.own_name_rate_limit().window_secs, 900);

    // 1. Per-name limit caps a single card (case-insensitively) before invoking the finder,
    //    identically for known and unknown cards, while leaving other cards unaffected.
    let finder = MapFinder::new([("AB-100", alice.person_id), ("AB-200", bob.person_id)]);
    let (per_name_app, per_name_bg) = app_with_finder(&env, "card", finder.clone(), |b| {
        b.own_name_rate_limit(RateLimitPolicy::new(2, 900).unwrap())
            .own_name_network_limit(RateLimitPolicy::new(50, 900).unwrap())
    });

    let (st, _, first_known) = start_own(&per_name_app, "card", tenant, "AB-100", None).await;
    assert_eq!(st, StatusCode::OK, "{first_known}");
    let (st, _, _) = start_own(&per_name_app, "card", tenant, "ab-100", None).await;
    assert_eq!(st, StatusCode::OK);
    per_name_bg.finish().await;

    let calls_before = finder.calls();
    let (st, headers, err) = start_own(&per_name_app, "card", tenant, "Ab-100", None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{err}");
    assert_eq!(err["error"], "rate_limited");
    assert!(headers.get(RETRY_AFTER).is_some());
    assert_eq!(
        finder.calls(),
        calls_before,
        "per-name cap must fire before PersonFinder"
    );

    // Unknown card hits the exact same per-name cap (zero enumeration oracle).
    for _ in 0..2 {
        let (st, _, _) = start_own(&per_name_app, "card", tenant, "UNKNOWN-42", None).await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st, headers, err) = start_own(&per_name_app, "card", tenant, "unknown-42", None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{err}");
    assert_eq!(err["error"], "rate_limited");
    assert!(headers.get(RETRY_AFTER).is_some());

    // Different card on the same IP is unaffected by AB-100's per-name cap.
    let (st, _, _) = start_own(&per_name_app, "card", tenant, "AB-200", None).await;
    assert_eq!(st, StatusCode::OK);

    // Complete a real ticket sign-in via POST /v1/auth/login/code using the first AB-100 letter.
    let letter = letter_to(&env, ALICE).await;
    let code = code_in(&letter);
    let (st, _, login) = send_json(
        &per_name_app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({
            "challenge_id": first_known["challenge_id"],
            "code": code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "login/code with ticket failed: {login}");
    assert!(login["access_token"].as_str().is_some());

    // 2. Per-network override (`own_name_network_limit`) caps distinct cards independently of
    //    `network_requests`.
    let env2 = TestEnv::start().await;
    let tenant2 = env2.tenant("northwind-net").await;
    let finder2 = MapFinder::default();
    let (net_app, net_bg) = app_with_finder(&env2, "card", finder2.clone(), |b| {
        b.network_requests(RateLimitPolicy::new(100, 900).unwrap())
            .own_name_network_limit(RateLimitPolicy::new(2, 900).unwrap())
    });
    for i in 0..2 {
        let (st, _, _) = start_own(&net_app, "card", tenant2, &format!("CARD-{i}"), None).await;
        assert_eq!(st, StatusCode::OK);
    }
    net_bg.finish().await;
    let calls_before = finder2.calls();
    let (st, headers, err) = start_own(&net_app, "card", tenant2, "CARD-2", None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{err}");
    assert_eq!(err["error"], "rate_limited");
    assert!(headers.get(RETRY_AFTER).is_some());
    assert_eq!(finder2.calls(), calls_before);
}

#[tokio::test]
async fn only_from_trusted_blocks_untrusted_own_name_in_silent_and_masked_modes() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind-trusted").await;
    let alice = env.alice(tenant).await;
    let now = env.clock.now();

    env.pg
        .add_network(
            tenant,
            "203.0.113.0/24".parse().unwrap(),
            "Reading Room".to_owned(),
            None,
            now,
        )
        .await
        .unwrap();
    env.pg
        .set_member_only_from_trusted(tenant, alice.person_id, true, now)
        .await
        .unwrap();

    let trusted_rules = || SignInRules {
        trusted_place: TrustedPlaceRule::Either,
        ..own_rules()
    };
    let finder = MapFinder::new([("STAFF-01", alice.person_id)]);
    let untrusted_silent_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10));
    let untrusted_masked_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11));
    let trusted_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42));

    // 1. Silent mode: untrusted peer receives the exact same 200 OK shape as an unknown card,
    //    writes a dummy person_id=None code row, and sends ZERO emails.
    let (silent_app, silent_bg) = app_with_finder(&env, "card", finder.clone(), |b| {
        b.sign_in_rules(trusted_rules())
    });
    let (st_staff, _, mut body_staff) = send_json_from(
        &silent_app,
        "POST",
        "/v1/auth/own/card/start",
        untrusted_silent_ip,
        &[],
        json!({ "tenant_id": tenant, "name": "STAFF-01" }),
    )
    .await;
    let (st_unknown, _, mut body_unknown) = send_json_from(
        &silent_app,
        "POST",
        "/v1/auth/own/card/start",
        untrusted_silent_ip,
        &[],
        json!({ "tenant_id": tenant, "name": "NO-SUCH-CARD" }),
    )
    .await;
    assert_eq!(st_staff, StatusCode::OK, "{body_staff}");
    assert_eq!(st_unknown, StatusCode::OK, "{body_unknown}");
    let staff_challenge = body_staff["challenge_id"]
        .take()
        .as_str()
        .unwrap()
        .to_owned();
    body_unknown["challenge_id"].take();
    assert_eq!(body_staff, body_unknown);
    assert!(body_staff.get("masked_email").is_none());

    silent_bg.finish().await;
    assert!(
        letters_to(&env, ALICE).await.is_empty(),
        "silent mode must send zero emails for only_from_trusted member from untrusted place"
    );
    let dummy_row = env
        .pg
        .try_code(
            &hash_code_id(&staff_challenge),
            CodeChannel::Email,
            CodePurpose::SignIn,
            now,
        )
        .await
        .unwrap()
        .expect("untrusted silent attempt must fall through to send_for_unknown");
    assert_eq!(dummy_row.person_id, None);
    assert_eq!(dummy_row.claim, Some(CodeClaim::OwnWay("card".to_owned())));

    // 2. Masked/open mode: untrusted peer receives 403 `not_from_trusted_place`, counts against
    //    `network_failures`, and sends ZERO emails.
    let (masked_app, _) = app_with_finder(&env, "card", finder.clone(), |b| {
        b.sign_in_rules(trusted_rules())
            .people_rules(masked_rules())
            .network_failures(RateLimitPolicy::new(2, 900).unwrap())
    });
    for _ in 0..2 {
        let (st, _, err) = send_json_from(
            &masked_app,
            "POST",
            "/v1/auth/own/card/start",
            untrusted_masked_ip,
            &[],
            json!({ "tenant_id": tenant, "name": "STAFF-01" }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
        assert_eq!(err["error"], "not_from_trusted_place");
    }
    let (st, _, err) = send_json_from(
        &masked_app,
        "POST",
        "/v1/auth/own/card/start",
        untrusted_masked_ip,
        &[],
        json!({ "tenant_id": tenant, "name": "STAFF-01" }),
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{err}");
    assert_eq!(err["error"], "rate_limited");
    assert!(
        letters_to(&env, ALICE).await.is_empty(),
        "masked mode must send zero emails when refused by trusted place"
    );

    // 3. Trusted network works in BOTH silent and masked modes and delivers Alice's code email.
    let (st, _, body) = send_json_from(
        &masked_app,
        "POST",
        "/v1/auth/own/card/start",
        trusted_ip,
        &[],
        json!({ "tenant_id": tenant, "name": "STAFF-01" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["masked_email"], "a***@***.test");
    assert_eq!(letters_to(&env, ALICE).await.len(), 1);

    let (silent_app2, silent_bg2) =
        app_with_finder(&env, "card", finder, |b| b.sign_in_rules(trusted_rules()));
    let (st, _, body) = send_json_from(
        &silent_app2,
        "POST",
        "/v1/auth/own/card/start",
        trusted_ip,
        &[],
        json!({ "tenant_id": tenant, "name": "STAFF-01" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    silent_bg2.finish().await;
    assert_eq!(letters_to(&env, ALICE).await.len(), 2);
}

#[tokio::test]
async fn invalid_names_and_unknown_tenants_are_rate_limited_before_validation() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind-invalid-rl").await;
    let alice = env.alice(tenant).await;
    let finder = MapFinder::new([("AB-100", alice.person_id)]);

    let (app, _) = app_with_finder(&env, "card", finder.clone(), |b| {
        b.own_name_network_limit(RateLimitPolicy::new(3, 900).unwrap())
            .own_name_rate_limit(RateLimitPolicy::new(50, 900).unwrap())
    });

    let oversized = format!("{}AB-100", " ".repeat(MAX_RAW_NAME_BYTES));
    for bad in ["", "AB\u{202E}100", oversized.as_str()] {
        let (st, _, err) = start_own(&app, "card", tenant, bad, None).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad:?}: {err}");
        assert_eq!(err["error"], "invalid_name");
    }

    // 4th attempt hits 429 BEFORE TypedName::parse and BEFORE require_known_tenant / PersonFinder.
    let (st, headers, err) = start_own(&app, "card", tenant, "", None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{err}");
    assert_eq!(err["error"], "rate_limited");
    assert!(headers.get(RETRY_AFTER).is_some());

    let (st, headers, err) = start_own(&app, "card", Uuid::now_v7(), "AB-100", None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{err}");
    assert_eq!(err["error"], "rate_limited");
    assert!(headers.get(RETRY_AFTER).is_some());

    let (st, _, err) = start_own(&app, "card", tenant, "AB-100", None).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{err}");
    assert_eq!(err["error"], "rate_limited");
    assert_eq!(finder.calls(), 0);
}
