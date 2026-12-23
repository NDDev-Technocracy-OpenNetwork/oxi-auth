//! The PIN of a screen: who may set it, and how often somebody may be wrong.

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, RETRY_AFTER};
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::guessing::GuessLimits;
use oxi_auth_core::password::Argon2Policy;
use oxi_auth_core::ports::{
    AsyncPasswordHasher, AttemptStore, AuditStore, DynAsyncPasswordHasher, DynAttemptStore,
    DynScreenPinStore, PeopleStore, ScreenPinStore, SessionStore,
};
use oxi_auth_core::rate_limit::{CountKey, Limit, RateLimitPolicy, Taken};
use oxi_auth_core::screen_pin::{PinCheck, PinLength, ScreenPinPolicy, ScreenPins};
use oxi_auth_core::session::UnlockOutcome;
use oxi_auth_core::{AuthError, SecretString};
use oxi_auth_providers::TokioPasswordHasher;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use tokio::sync::Barrier;
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, PSEUDONYM_SALT, TestEnv, send_get, send_json, sign_in};

const PIN: &str = "482915";
const PATH: &str = "/v1/auth/screen-pin";
const SET: &str = "/v1/auth/screen-pin/set";
const REMOVE: &str = "/v1/auth/screen-pin/remove";
const LOCK: &str = "/v1/auth/screen-pin/lock";
const UNLOCK: &str = "/v1/auth/screen-pin/unlock";

fn pin(text: &str) -> SecretString {
    SecretString::new(text)
}

/// Alice with a PIN, and the service that checks it.
async fn alice_with_a_pin(env: &TestEnv) -> (Uuid, ScreenPins) {
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await.person_id;
    let pins = env.state.screen_pins().clone();
    pins.set(alice, &pin(PIN), env.clock.now()).await.unwrap();
    (alice, pins)
}

async fn is_right(pins: &ScreenPins, session: Uuid, person: Uuid, text: &str) -> bool {
    let answer = pins.check(session, person, &pin(text)).await.unwrap();
    matches!(answer, PinCheck::Right(_))
}

#[tokio::test]
async fn only_a_fresh_confirmation_sets_a_pin() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await.person_id;
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let bearer = [(AUTHORIZATION.as_str(), session.bearer.as_str())];
    let put = async |text: &str| {
        let (status, _, body) =
            send_json(&env.app, "POST", SET, &bearer, json!({"pin": text})).await;
        (status, body["error"].clone())
    };
    let shown = async || send_get(&env.app, PATH, &bearer).await.2;
    assert_eq!(shown().await, json!({"is_set": false, "digits": 6}));
    for refused in ["123456", "4829", "48291a"] {
        let answer = put(refused).await;
        let expected = (StatusCode::BAD_REQUEST, json!("screen_pin_refused"));
        assert_eq!(answer, expected, "{refused}");
    }
    assert_eq!(put(PIN).await, (StatusCode::NO_CONTENT, Value::Null));
    assert_eq!(shown().await["is_set"], true);

    // Somebody finds the computer open ten minutes later.
    env.clock.advance(chrono::Duration::minutes(10));
    let (status, error) = put("739204").await;
    assert_eq!(
        (status, error),
        (StatusCode::FORBIDDEN, json!("step_up_required"))
    );
    let (status, _, _) = send_json(&env.app, "POST", REMOVE, &bearer, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let pins = env.state.screen_pins();
    assert!(is_right(pins, Uuid::now_v7(), alice, PIN).await);

    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let bearer = [(AUTHORIZATION.as_str(), session.bearer.as_str())];
    let (status, _, _) = send_json(&env.app, "POST", REMOVE, &bearer, json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let answer = pins.check(Uuid::now_v7(), alice, &pin(PIN)).await.unwrap();
    assert_eq!(answer, PinCheck::NotSet);
}

#[tokio::test]
async fn five_wrong_pins_in_a_row_use_up_one_session() {
    let env = TestEnv::start().await;
    let (alice, pins) = alice_with_a_pin(&env).await;
    let (first, second) = (Uuid::now_v7(), Uuid::now_v7());
    let wrong = async |session, text: &str| pins.check(session, alice, &pin(text)).await.unwrap();
    for attempts_left in [4, 3, 2, 1] {
        let answer = wrong(first, "111222").await;
        assert_eq!(answer, PinCheck::Wrong { attempts_left });
    }
    // The right one starts the count again.
    assert!(is_right(&pins, first, alice, PIN).await);
    for text in ["", "x", "482914", &"4".repeat(5000)] {
        assert!(matches!(wrong(first, text).await, PinCheck::Wrong { .. }));
    }
    assert_eq!(wrong(first, "111222").await, PinCheck::UsedUp);
    // Now it is too late, also on another copy of the server.
    let other = env.second_replica().await;
    assert_eq!(wrong(first, PIN).await, PinCheck::UsedUp);
    drop(other);
    assert!(is_right(&pins, second, alice, PIN).await);
}

/// Attempts sent at once do not all pass before the first one is counted.
#[tokio::test]
async fn twenty_guesses_at_once_get_five_attempts() {
    let env = TestEnv::start().await;
    let (alice, pins) = alice_with_a_pin(&env).await;
    let session = Uuid::now_v7();
    let mut guesses = tokio::task::JoinSet::new();
    for guess in 0..20 {
        let pins = pins.clone();
        let text = pin(&format!("{}", 100_200 + guess));
        guesses.spawn(async move { pins.check(session, alice, &text).await.unwrap() });
    }
    let answers = guesses.join_all().await;
    let compared = answers
        .iter()
        .filter(|answer| matches!(answer, PinCheck::Wrong { .. }))
        .count();
    assert_eq!(compared, 4, "{answers:?}");
    assert!(
        answers
            .iter()
            .all(|a| !matches!(a, PinCheck::Right(_) | PinCheck::NotSet))
    );
}

/// The proof says which PIN was compared. The number of a PIN never comes back.
#[tokio::test]
async fn a_proof_belongs_to_one_session_one_person_and_one_pin() {
    let env = TestEnv::start().await;
    let (alice, pins) = alice_with_a_pin(&env).await;
    let session = Uuid::now_v7();
    let proof = async |text: &str| match pins.check(session, alice, &pin(text)).await.unwrap() {
        PinCheck::Right(proof) => proof,
        other => panic!("{other:?}"),
    };
    let first = proof(PIN).await;
    assert_eq!((first.session_id(), first.person_id()), (session, alice));
    // Whoever unlocks compares the version alone, so each change by itself has to raise it.
    let stored = async || {
        let mut conn = PgConnection::connect(env.identity_dsn()).await.unwrap();
        let sql = "SELECT version FROM auth.screen_pin";
        let role = "SET ROLE auth_identity";
        sqlx::query(role).execute(&mut conn).await.unwrap();
        let version: i64 = sqlx::query_scalar(sql).fetch_one(&mut conn).await.unwrap();
        u64::try_from(version).unwrap()
    };
    let now = env.clock.now();
    assert_eq!(first.version(), stored().await);
    pins.set(alice, &pin("739204"), now).await.unwrap();
    let second = stored().await;
    assert!(second > first.version());
    assert!(pins.remove(alice, now).await.unwrap());
    let third = stored().await;
    assert!(third > second);
    assert!(!pins.remove(alice, now).await.unwrap());
    pins.set(alice, &pin(PIN), now).await.unwrap();
    assert!(proof(PIN).await.version() > third);
}

#[tokio::test]
async fn the_same_pin_of_two_people_looks_different_and_needs_the_server() {
    let env = TestEnv::start().await;
    let (alice, pins) = alice_with_a_pin(&env).await;
    let bob = env.person("Bob").await.id;
    pins.set(bob, &pin(PIN), env.clock.now()).await.unwrap();
    let hash_of = async |person| env.pg.find_pin(person).await.unwrap().unwrap().hash;
    let (hers, his) = (hash_of(alice).await, hash_of(bob).await);
    assert_ne!(hers.expose_secret(), his.expose_secret());
    // Her row put in his place opens nothing for him.
    env.pg
        .set_pin(bob, hers.expose_secret(), env.clock.now())
        .await
        .unwrap();
    assert!(!is_right(&pins, Uuid::now_v7(), bob, PIN).await);
    // Whoever has a copy of the database and guesses the PIN right still cannot tell.
    let plain = env
        .password_hasher
        .verify_password(pin(PIN), hers.expose_secret().to_owned());
    assert!(matches!(plain.await, Err(AuthError::InvalidCredentials)));
}

#[tokio::test]
async fn a_blocked_person_has_no_pin() {
    let env = TestEnv::start().await;
    let (alice, pins) = alice_with_a_pin(&env).await;
    let now = env.clock.now();
    env.pg.block_person(alice, now).await.unwrap();
    assert!(!pins.has_pin(alice).await.unwrap());
    let answer = pins.check(Uuid::now_v7(), alice, &pin(PIN)).await.unwrap();
    assert_eq!(answer, PinCheck::NotSet);
    env.pg.unblock_person(alice, now).await.unwrap();
    assert!(is_right(&pins, Uuid::now_v7(), alice, PIN).await);
    // A record that was merged gets no PIN any more: it would be of nobody.
    let bob = env.person("Bob").await.id;
    let merge = "UPDATE person SET status = 'merged', merged_into = $2 WHERE id = $1";
    env.execute_as_identity(sqlx::query(merge).bind(alice).bind(bob))
        .await
        .unwrap();
    let merged = pins.set(alice, &pin(PIN), now).await;
    assert!(matches!(merged, Err(AuthError::NotFound(_))), "{merged:?}");
    let merged_remove = pins.remove(alice, now).await;
    assert!(
        matches!(merged_remove, Err(AuthError::NotFound(_))),
        "{merged_remove:?}"
    );
    let nobody = pins.set(Uuid::now_v7(), &pin(PIN), now).await;
    assert!(matches!(nobody, Err(AuthError::NotFound(_))), "{nobody:?}");
    let nobody_remove = pins.remove(Uuid::now_v7(), now).await;
    assert!(
        matches!(nobody_remove, Err(AuthError::NotFound(_))),
        "{nobody_remove:?}"
    );
}

#[tokio::test]
async fn removing_a_pin_closes_locked_sessions_for_good() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let locked_session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let open_session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let locked_id: Uuid = locked_session.session_id.parse().unwrap();
    let open_bearer = [(AUTHORIZATION.as_str(), open_session.bearer.as_str())];
    let locked_bearer = [(AUTHORIZATION.as_str(), locked_session.bearer.as_str())];

    let (st, _, _) = send_json(&env.app, "POST", SET, &open_bearer, json!({ "pin": PIN })).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let now = env.clock.now();
    assert!(
        env.pg
            .lock_screen(tenant, alice.person_id, locked_id, now)
            .await
            .unwrap()
    );
    // While locked, `/me` (which allows locked sessions) still sees the session as locked.
    let (st, _, me) = send_get(&env.app, "/v1/auth/me", &locked_bearer).await;
    assert_eq!(st, StatusCode::OK, "{me}");
    assert_eq!(me["person"]["screen_locked"], true);

    // Removing the PIN revokes the locked session immediately while keeping unlocked ones alive.
    let (st, _, _) = send_json(&env.app, "POST", REMOVE, &open_bearer, json!({})).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    assert!(
        env.pg
            .check_session(tenant, locked_id, env.clock.now())
            .await
            .unwrap()
            .is_none(),
        "locked session must be revoked when the PIN is removed"
    );
    let (st, _, _) = send_get(&env.app, "/v1/auth/me", &locked_bearer).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, me) = send_get(&env.app, "/v1/auth/me", &open_bearer).await;
    assert_eq!(st, StatusCode::OK, "{me}");

    // Setting a new PIN afterwards must NOT resurrect the previously locked session.
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        SET,
        &open_bearer,
        json!({ "pin": "739204" }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = send_get(&env.app, "/v1/auth/me", &locked_bearer).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

/// A server that is too busy to compare says nothing about the PIN.
#[tokio::test]
async fn an_overloaded_server_does_not_use_up_attempts() {
    let env = TestEnv::start().await;
    let (alice, _) = alice_with_a_pin(&env).await;
    let policy = Argon2Policy::owasp_default();
    let hasher = TokioPasswordHasher::new(policy, 1, Duration::ZERO).unwrap();
    let pins = ScreenPins::new(
        Arc::from(DynScreenPinStore::new_box(env.pg.clone())),
        Arc::from(DynAttemptStore::new_box(env.pg.clone())),
        Arc::from(DynAsyncPasswordHasher::new_box(hasher.clone())),
        SecretString::new(PSEUDONYM_SALT),
        PinLength::default(),
    );
    let session = Uuid::now_v7();
    let right = pin(PIN);
    let mut refused = 0;
    while refused < 7 {
        // Somebody else's password takes the only thread.
        let busy = hasher.check_sign_in(pin("somebody else"), None);
        let (_, answer) = tokio::join!(busy, pins.check(session, alice, &right));
        refused += u32::from(answer.is_err());
    }
    assert!(is_right(&pins, session, alice, PIN).await);
}

/// `POST /v1/auth/screen-pin/lock` and `/unlock` strictly operate on the caller's own session,
/// validate `PinProof` (including `screen_pin.version`) atomically under `FOR UPDATE`, and revoke
/// the session when attempts are exhausted or the PIN is removed/changed.
#[tokio::test]
async fn lock_and_unlock_routes_enforce_own_session_pin_proof_version_and_revocation() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let bob = env
        .member(tenant, "bob@example.test", Some(PASSWORD), None, false)
        .await;

    let alice_s1 = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let alice_s2 = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let bob_s = sign_in(&env.app, tenant, "bob@example.test", PASSWORD).await;
    let alice_b1 = [(AUTHORIZATION.as_str(), alice_s1.bearer.as_str())];
    let alice_b2 = [(AUTHORIZATION.as_str(), alice_s2.bearer.as_str())];
    let bob_b = [(AUTHORIZATION.as_str(), bob_s.bearer.as_str())];

    // 1. Locking without a configured PIN is refused (409).
    let (st, _, body) = send_json(&env.app, "POST", LOCK, &alice_b1, json!({})).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("screen_pin_not_set"))
    );

    // Set PIN for Alice.
    let (st, _, _) = send_json(&env.app, "POST", SET, &alice_b1, json!({ "pin": PIN })).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Unlocking an unlocked session is refused (409).
    let (st, _, body) = send_json(&env.app, "POST", UNLOCK, &alice_b1, json!({ "pin": PIN })).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("session_not_locked"))
    );

    // 2. Locking even with a foreign `session_id` in the body locks ONLY caller's own session.
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        LOCK,
        &alice_b1,
        json!({ "session_id": bob_s.session_id }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Bob's session and Alice's second session remain unlocked; Alice's first session is locked.
    assert_eq!(
        send_get(&env.app, "/v1/auth/consents", &bob_b).await.0,
        StatusCode::OK
    );
    assert_eq!(
        send_get(&env.app, "/v1/auth/consents", &alice_b2).await.0,
        StatusCode::OK
    );
    assert_eq!(
        send_get(&env.app, "/v1/auth/consents", &alice_b1).await.0,
        StatusCode::LOCKED
    );
    assert_eq!(
        send_json(&env.app, "POST", LOCK, &alice_b1, json!({}))
            .await
            .0,
        StatusCode::LOCKED
    );
    let (st, _, me) = send_get(&env.app, "/v1/auth/me", &alice_b1).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["person"]["screen_locked"], true);

    // 3. Wrong PIN returns 401 `wrong_screen_pin`, then right PIN unlocks atomically (204).
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        UNLOCK,
        &alice_b1,
        json!({ "pin": "111222" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "wrong_screen_pin");
    assert_eq!(
        send_get(&env.app, "/v1/auth/consents", &alice_b1).await.0,
        StatusCode::LOCKED
    );

    let (st, _, _) = send_json(&env.app, "POST", UNLOCK, &alice_b1, json!({ "pin": PIN })).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(
        send_get(&env.app, "/v1/auth/consents", &alice_b1).await.0,
        StatusCode::OK
    );
    let (_, _, me) = send_get(&env.app, "/v1/auth/me", &alice_b1).await;
    assert_eq!(me["person"]["screen_locked"], false);

    // 4. Stale `PinProof` (after PIN version bumps) and mismatched person/session are rejected!
    let (st, _, _) = send_json(&env.app, "POST", LOCK, &alice_b1, json!({})).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let sid1: Uuid = alice_s1.session_id.parse().unwrap();
    let sid2: Uuid = alice_s2.session_id.parse().unwrap();
    let PinCheck::Right(stale_proof) = env
        .state
        .screen_pins()
        .check(sid1, alice.person_id, &pin(PIN))
        .await
        .unwrap()
    else {
        panic!("expected PinProof");
    };
    // Mismatched session_id or person_id must not unlock.
    assert_eq!(
        env.pg
            .unlock_screen_with_proof(tenant, sid2, alice.person_id, stale_proof)
            .await
            .unwrap(),
        UnlockOutcome::PinChanged
    );
    assert_eq!(
        env.pg
            .unlock_screen_with_proof(tenant, sid1, bob.person_id, stale_proof)
            .await
            .unwrap(),
        UnlockOutcome::PinChanged
    );
    // Rotate PIN -> stale proof version no longer matches current screen_pin.version!
    env.state
        .screen_pins()
        .set(alice.person_id, &pin("739204"), env.clock.now())
        .await
        .unwrap();
    assert_eq!(
        env.pg
            .unlock_screen_with_proof(tenant, sid1, alice.person_id, stale_proof)
            .await
            .unwrap(),
        UnlockOutcome::PinChanged,
        "stale PinProof after PIN change must be rejected under FOR UPDATE"
    );
    assert_eq!(
        send_get(&env.app, "/v1/auth/consents", &alice_b1).await.0,
        StatusCode::LOCKED
    );

    // 5. Five wrong PINs on `/unlock` exhaust attempts and permanently close ONLY that session!
    for attempt in 1..=4 {
        let (st, _, body) = send_json(
            &env.app,
            "POST",
            UNLOCK,
            &alice_b1,
            json!({ "pin": "111222" }),
        )
        .await;
        assert_eq!(
            (st, body["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("wrong_screen_pin")),
            "attempt {attempt}: {body}"
        );
    }
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        UNLOCK,
        &alice_b1,
        json!({ "pin": "111222" }),
    )
    .await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("session_revoked")),
        "5th wrong PIN must revoke the session: {body}"
    );
    // Session 1 is permanently closed (even with the new right PIN), while session 2 stays alive.
    assert_eq!(
        send_get(&env.app, "/v1/auth/me", &alice_b1).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_json(
            &env.app,
            "POST",
            UNLOCK,
            &alice_b1,
            json!({ "pin": "739204" })
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_get(&env.app, "/v1/auth/me", &alice_b2).await.0,
        StatusCode::OK
    );

    // 6. If the PIN is gone while a session is locked (`PinCheck::NotSet`), `/unlock` revokes it.
    let (st, _, _) = send_json(&env.app, "POST", LOCK, &alice_b2, json!({})).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    env.execute_as_identity(
        sqlx::query("UPDATE screen_pin SET hash = NULL WHERE person_id = $1").bind(alice.person_id),
    )
    .await
    .unwrap();
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        UNLOCK,
        &alice_b2,
        json!({ "pin": "739204" }),
    )
    .await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("session_revoked")),
        "NotSet during unlock must revoke session: {body}"
    );
    assert_eq!(
        send_get(&env.app, "/v1/auth/me", &alice_b2).await.0,
        StatusCode::UNAUTHORIZED
    );
}

/// A double-click or concurrent `POST /v1/auth/screen-pin/unlock` must never revoke the
/// just-unlocked session: the winner gets `204` (`UnlockOutcome::Unlocked`), the loser gets
/// `409 session_not_locked` (`UnlockOutcome::AlreadyUnlocked`), and the session stays live.
#[tokio::test]
async fn concurrent_and_repeated_screen_pin_unlock_returns_conflict_without_revoking_session() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("unlock-double-click").await;
    let alice = env.alice(tenant).await;
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let sid: Uuid = session.session_id.parse().unwrap();
    let auth = [(AUTHORIZATION.as_str(), session.bearer.as_str())];

    let (st, _, _) = send_json(&env.app, "POST", SET, &auth, json!({ "pin": PIN })).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // 1. Sequential repeated `unlock_screen_with_proof` on store level: Unlocked -> AlreadyUnlocked.
    let (st, _, _) = send_json(&env.app, "POST", LOCK, &auth, json!({})).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let PinCheck::Right(proof) = env
        .state
        .screen_pins()
        .check(sid, alice.person_id, &pin(PIN))
        .await
        .unwrap()
    else {
        panic!("expected PinProof");
    };
    assert_eq!(
        env.pg
            .unlock_screen_with_proof(tenant, sid, alice.person_id, proof)
            .await
            .unwrap(),
        UnlockOutcome::Unlocked
    );
    assert_eq!(
        env.pg
            .unlock_screen_with_proof(tenant, sid, alice.person_id, proof)
            .await
            .unwrap(),
        UnlockOutcome::AlreadyUnlocked
    );
    let live = env
        .pg
        .check_session(tenant, sid, env.clock.now())
        .await
        .unwrap()
        .expect("session must stay alive after repeated unlock");
    assert!(live.locked_at.is_none());

    // 2. Concurrent store-level `unlock_screen_with_proof` with two tasks synchronized via Barrier.
    let (st, _, _) = send_json(&env.app, "POST", LOCK, &auth, json!({})).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let PinCheck::Right(proof2) = env
        .state
        .screen_pins()
        .check(sid, alice.person_id, &pin(PIN))
        .await
        .unwrap()
    else {
        panic!("expected PinProof");
    };
    let barrier = Arc::new(Barrier::new(2));
    let (pg1, pg2) = (env.pg.clone(), env.pg.clone());
    let (b1, b2) = (Arc::clone(&barrier), Arc::clone(&barrier));
    let t1 = tokio::spawn(async move {
        b1.wait().await;
        pg1.unlock_screen_with_proof(tenant, sid, alice.person_id, proof2)
            .await
            .unwrap()
    });
    let t2 = tokio::spawn(async move {
        b2.wait().await;
        pg2.unlock_screen_with_proof(tenant, sid, alice.person_id, proof2)
            .await
            .unwrap()
    });
    let mut store_outcomes = [t1.await.unwrap(), t2.await.unwrap()];
    store_outcomes.sort_by_key(|o| match o {
        UnlockOutcome::Unlocked => 0,
        UnlockOutcome::AlreadyUnlocked => 1,
        UnlockOutcome::PinChanged => 2,
        UnlockOutcome::NotFound => 3,
    });
    assert_eq!(
        store_outcomes,
        [UnlockOutcome::Unlocked, UnlockOutcome::AlreadyUnlocked]
    );

    // 3. Concurrent HTTP double-click on `POST /v1/auth/screen-pin/unlock`:
    //    one gets 204 No Content, the other gets 409 session_not_locked, session stays alive!
    let (st, _, _) = send_json(&env.app, "POST", LOCK, &auth, json!({})).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let http_barrier = Arc::new(Barrier::new(2));
    let (app1, app2) = (env.app.clone(), env.app.clone());
    let (tok1, tok2) = (session.bearer.clone(), session.bearer.clone());
    let (hb1, hb2) = (Arc::clone(&http_barrier), Arc::clone(&http_barrier));
    let h1 = tokio::spawn(async move {
        hb1.wait().await;
        send_json(
            &app1,
            "POST",
            UNLOCK,
            &[(AUTHORIZATION.as_str(), tok1.as_str())],
            json!({ "pin": PIN }),
        )
        .await
    });
    let h2 = tokio::spawn(async move {
        hb2.wait().await;
        send_json(
            &app2,
            "POST",
            UNLOCK,
            &[(AUTHORIZATION.as_str(), tok2.as_str())],
            json!({ "pin": PIN }),
        )
        .await
    });
    let (st1, _, body1) = h1.await.unwrap();
    let (st2, _, body2) = h2.await.unwrap();
    let mut results = [
        (st1, body1["error"].as_str().map(str::to_owned)),
        (st2, body2["error"].as_str().map(str::to_owned)),
    ];
    results.sort_by_key(|(status, _)| status.as_u16());
    assert_eq!(
        results,
        [
            (StatusCode::NO_CONTENT, None),
            (StatusCode::CONFLICT, Some("session_not_locked".to_owned())),
        ],
        "double-click unlock must return 204 + 409 session_not_locked, never 401 session_revoked"
    );

    // Session must remain alive and unlocked!
    assert_eq!(
        send_get(&env.app, "/v1/auth/consents", &auth).await.0,
        StatusCode::OK
    );
    let (st, _, me) = send_get(&env.app, "/v1/auth/me", &auth).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["person"]["screen_locked"], false);

    // 4. Revoked session returns `UnlockOutcome::NotFound`.
    let (st, _, _) = send_json(&env.app, "POST", LOCK, &auth, json!({})).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let PinCheck::Right(proof3) = env
        .state
        .screen_pins()
        .check(sid, alice.person_id, &pin(PIN))
        .await
        .unwrap()
    else {
        panic!("expected PinProof");
    };
    env.pg
        .revoke_session(tenant, Some(alice.person_id), sid, "test", env.clock.now())
        .await
        .unwrap();
    assert_eq!(
        env.pg
            .unlock_screen_with_proof(tenant, sid, alice.person_id, proof3)
            .await
            .unwrap(),
        UnlockOutcome::NotFound
    );
}

/// Configurable `ScreenPinPolicy` on `AuthBuilder`: warning threshold, cooldown pause after N
/// errors (without consuming attempts during the pause), and higher revocation threshold (e.g. 10
/// attempts for Example readers).
#[tokio::test]
async fn configurable_screen_pin_policy_warns_pauses_and_revokes_at_custom_limit() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind-readers").await;
    env.alice(tenant).await;

    // Invalid policies fail closed at `AuthBuilder::build()`.
    assert!(matches!(
        env.try_state_with(|b| b.screen_pin_policy(ScreenPinPolicy {
            max_attempts: 0,
            ..ScreenPinPolicy::default()
        })),
        Err(AuthError::InvalidConfig(_))
    ));
    assert!(matches!(
        env.try_state_with(|b| b.screen_pin_policy(ScreenPinPolicy {
            max_attempts: 10,
            warn_after: None,
            pause_after: Some(5),
            pause_duration: chrono::Duration::zero(),
        })),
        Err(AuthError::InvalidConfig(_))
    ));

    // Short 2s pause for real wall-clock waiting over PostgreSQL + Valkey AttemptStore.
    let policy = ScreenPinPolicy {
        max_attempts: 10,
        warn_after: Some(3),
        pause_after: Some(5),
        pause_duration: chrono::Duration::seconds(2),
    };
    let state = env.state_with(|b| b.screen_pin_policy(policy));
    assert_eq!(state.screen_pins().policy(), policy);
    let app = oxi_auth_axum::build_router(state);

    let s1 = sign_in(&app, tenant, ALICE, PASSWORD).await;
    let s2 = sign_in(&app, tenant, ALICE, PASSWORD).await;
    let b1 = [(AUTHORIZATION.as_str(), s1.bearer.as_str())];
    let b2 = [(AUTHORIZATION.as_str(), s2.bearer.as_str())];

    let (st, _, _) = send_json(&app, "POST", SET, &b1, json!({ "pin": PIN })).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = send_json(&app, "POST", LOCK, &b1, json!({})).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Attempts 1..=2: plain 401 `wrong_screen_pin`.
    for expected_left in [9_u32, 8] {
        let (st, _, body) = send_json(&app, "POST", UNLOCK, &b1, json!({ "pin": "111222" })).await;
        assert_eq!(
            (st, body["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("wrong_screen_pin")),
            "{body}"
        );
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains(&expected_left.to_string()),
            "{body}"
        );
    }

    // Attempts 3..=4: 401 `screen_pin_warning`.
    for expected_left in [7_u32, 6] {
        let (st, _, body) = send_json(&app, "POST", UNLOCK, &b1, json!({ "pin": "111222" })).await;
        assert_eq!(
            (st, body["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("screen_pin_warning")),
            "{body}"
        );
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains(&expected_left.to_string()),
            "{body}"
        );
    }

    // Attempt 5: hits `pause_after = 5`, returns 429 `screen_pin_paused` with `Retry-After`.
    let (st, headers, body) =
        send_json(&app, "POST", UNLOCK, &b1, json!({ "pin": "111222" })).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("screen_pin_paused")),
        "{body}"
    );
    let retry: u64 = headers[RETRY_AFTER].to_str().unwrap().parse().unwrap();
    assert!((1..=2).contains(&retry), "Retry-After={retry}");

    // Retries during the active pause (even with the right PIN or repeated wrong PINs) MUST return
    // 429 `screen_pin_paused` without consuming any of the 5 remaining attempts.
    for tried in [PIN, "111222", "999888"] {
        let (st, headers, body) =
            send_json(&app, "POST", UNLOCK, &b1, json!({ "pin": tried })).await;
        assert_eq!(
            (st, body["error"].as_str()),
            (StatusCode::TOO_MANY_REQUESTS, Some("screen_pin_paused")),
            "retry during pause with {tried}: {body}"
        );
        let retry: u64 = headers[RETRY_AFTER].to_str().unwrap().parse().unwrap();
        assert!((1..=2).contains(&retry), "Retry-After={retry}");
    }

    // Wait for the 2s pause to expire.
    tokio::time::sleep(Duration::from_millis(2200)).await;

    // Attempts 6..=9: 401 `screen_pin_warning` (still 4..1 attempts left, proving pause retries
    // did not burn attempts).
    for expected_left in [4_u32, 3, 2, 1] {
        let (st, _, body) = send_json(&app, "POST", UNLOCK, &b1, json!({ "pin": "111222" })).await;
        assert_eq!(
            (st, body["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("screen_pin_warning")),
            "expected_left={expected_left}: {body}"
        );
        assert!(
            body["message"]
                .as_str()
                .unwrap()
                .contains(&expected_left.to_string()),
            "{body}"
        );
    }

    // Attempt 10: revokes session 1 (`401 session_revoked`), leaving session 2 untouched.
    let (st, _, body) = send_json(&app, "POST", UNLOCK, &b1, json!({ "pin": "111222" })).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("session_revoked")),
        "{body}"
    );
    assert_eq!(
        send_get(&app, "/v1/auth/me", &b1).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Session 2: unlock with the right PIN AFTER the pause expires clears attempts and pause.
    let (st, _, _) = send_json(&app, "POST", LOCK, &b2, json!({})).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    for _ in 0..4 {
        assert_eq!(
            send_json(&app, "POST", UNLOCK, &b2, json!({ "pin": "111222" }))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        send_json(&app, "POST", UNLOCK, &b2, json!({ "pin": "111222" }))
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(
        send_json(&app, "POST", UNLOCK, &b2, json!({ "pin": PIN }))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    // Re-lock and check the counter started cleanly from 0 (9 left after 1 wrong PIN).
    assert_eq!(
        send_json(&app, "POST", LOCK, &b2, json!({})).await.0,
        StatusCode::NO_CONTENT
    );
    let (st, _, body) = send_json(&app, "POST", UNLOCK, &b2, json!({ "pin": "111222" })).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("wrong_screen_pin")),
        "{body}"
    );
    assert!(body["message"].as_str().unwrap().contains("9"), "{body}");

    // Exact 30-second pause configuration reports `Retry-After` in 28..=30.
    let readers_30s = env.app_with(|b| {
        b.screen_pin_policy(ScreenPinPolicy {
            max_attempts: 10,
            warn_after: Some(3),
            pause_after: Some(5),
            pause_duration: chrono::Duration::seconds(30),
        })
    });
    let s3 = sign_in(&readers_30s, tenant, ALICE, PASSWORD).await;
    let b3 = [(AUTHORIZATION.as_str(), s3.bearer.as_str())];
    assert_eq!(
        send_json(&readers_30s, "POST", LOCK, &b3, json!({}))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    for _ in 0..4 {
        assert_eq!(
            send_json(
                &readers_30s,
                "POST",
                UNLOCK,
                &b3,
                json!({ "pin": "111222" })
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }
    let (st, headers, body) = send_json(
        &readers_30s,
        "POST",
        UNLOCK,
        &b3,
        json!({ "pin": "111222" }),
    )
    .await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("screen_pin_paused")),
        "{body}"
    );
    assert_eq!(headers[RETRY_AFTER].to_str().unwrap(), "30");
    let (st, headers, _) =
        send_json(&readers_30s, "POST", UNLOCK, &b3, json!({ "pin": PIN })).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = headers[RETRY_AFTER].to_str().unwrap().parse().unwrap();
    assert!((28..=30).contains(&retry), "Retry-After={retry}");
}

/// Configurable network limits on `AuthBuilder`: defaults stay 200 failures / 1000 requests per 15
/// minutes; raising `network_failures` propagates to `password_limits` and `second_factor_limits`
/// unless explicitly overridden.
#[tokio::test]
async fn network_limits_on_auth_builder_keep_defaults_and_propagate_to_guessing_limits() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind-limits").await;
    env.alice(tenant).await;

    // 1. 0.2.0 defaults remain 200 failures / 15 min and 1000 requests / 15 min.
    let default_failures = RateLimitPolicy::new(200, 900).unwrap();
    let default_requests = RateLimitPolicy::new(1_000, 900).unwrap();
    assert_eq!(env.state.network_failures(), default_failures);
    assert_eq!(env.state.network_requests(), default_requests);
    assert_eq!(
        env.state.password_limits().network_failures(),
        default_failures
    );
    assert_eq!(
        env.state.second_factor_limits().network_failures(),
        default_failures
    );

    // 2. Example readers: 300 failures / 15 min propagates to password and second-factor limits.
    let reader_failures = RateLimitPolicy::new(300, 900).unwrap();
    let reader_requests = RateLimitPolicy::new(1_500, 900).unwrap();
    let reader_state = env.state_with(|b| {
        b.network_failures(reader_failures)
            .network_requests(reader_requests)
    });
    assert_eq!(reader_state.network_failures(), reader_failures);
    assert_eq!(reader_state.network_requests(), reader_requests);
    assert_eq!(
        reader_state.password_limits().network_failures(),
        reader_failures
    );
    assert_eq!(
        reader_state.second_factor_limits().network_failures(),
        reader_failures
    );

    // 3. Explicit `password_limits` is preserved even when `network_failures` is also configured.
    let custom_pwd =
        GuessLimits::password().with_network_failures(RateLimitPolicy::new(50, 300).unwrap());
    let mixed_state = env.state_with(|b| {
        b.password_limits(custom_pwd)
            .network_failures(reader_failures)
    });
    assert_eq!(mixed_state.network_failures(), reader_failures);
    assert_eq!(
        mixed_state.password_limits().network_failures(),
        RateLimitPolicy::new(50, 300).unwrap()
    );
    assert_eq!(
        mixed_state.second_factor_limits().network_failures(),
        reader_failures
    );

    // 4. Zero limits fail closed at `AuthBuilder::build()`.
    assert!(matches!(
        env.try_state_with(|b| b.network_failures(RateLimitPolicy {
            max_requests: 0,
            window_secs: 900,
        })),
        Err(AuthError::InvalidConfig(_))
    ));
    assert!(matches!(
        env.try_state_with(|b| b.network_requests(RateLimitPolicy {
            max_requests: 10,
            window_secs: 0,
        })),
        Err(AuthError::InvalidConfig(_))
    ));

    // 5. End-to-end proof: setting ONLY `.network_failures(3/900s)` enforces 3 password failures on
    //    `POST /v1/auth/login` from the same IP across distinct accounts.
    let tight_app = env.app_with(|b| b.network_failures(RateLimitPolicy::new(3, 900).unwrap()));
    for i in 0..3 {
        let (st, _, body) = send_json(
            &tight_app,
            "POST",
            "/v1/auth/login",
            &[],
            json!({
                "tenant_id": tenant,
                "identifier": format!("reader-{i}@northwind.example"),
                "password": "Wrong-Password-2026!",
            }),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "attempt {i}: {body}");
    }
    let (st, headers, body) = send_json(
        &tight_app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant,
            "identifier": "reader-3@northwind.example",
            "password": "Wrong-Password-2026!",
        }),
    )
    .await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")),
        "{body}"
    );
    assert!(headers.contains_key(RETRY_AFTER));
}

/// Concurrent wrong PIN bursts must never bypass `pause_after` or prematurely revoke the session,
/// and a dropped/crashed attempt at `pause_after` (where `count == pause_after` without
/// `pause_key`) must still arm the pause on the next attempt without burning it.
#[tokio::test]
async fn screen_pin_pause_holds_under_concurrency_and_recovers_from_dropped_threshold_attempt() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind-pause-race").await;
    env.alice(tenant).await;

    let policy = ScreenPinPolicy {
        max_attempts: 10,
        warn_after: Some(3),
        pause_after: Some(5),
        pause_duration: chrono::Duration::seconds(2),
    };
    let state = env.state_with(|b| b.screen_pin_policy(policy));
    let app = oxi_auth_axum::build_router(Arc::clone(&state));

    let s1 = sign_in(&app, tenant, ALICE, PASSWORD).await;
    let s2 = sign_in(&app, tenant, ALICE, PASSWORD).await;
    let s3 = sign_in(&app, tenant, ALICE, PASSWORD).await;
    let b1 = [(AUTHORIZATION.as_str(), s1.bearer.as_str())];
    let b2 = [(AUTHORIZATION.as_str(), s2.bearer.as_str())];
    let b3 = [(AUTHORIZATION.as_str(), s3.bearer.as_str())];

    assert_eq!(
        send_json(&app, "POST", SET, &b1, json!({ "pin": PIN }))
            .await
            .0,
        StatusCode::NO_CONTENT
    );

    // 1. Burst of 12 simultaneous wrong PINs (> max_attempts = 10, pause_after = 5):
    //    only attempts 1..=5 may run verification; requests 6..=12 must be paused without
    //    advancing the counter past 5 or revoking the session.
    assert_eq!(
        send_json(&app, "POST", LOCK, &b1, json!({})).await.0,
        StatusCode::NO_CONTENT
    );
    let sid1: Uuid = s1.session_id.parse().unwrap();
    let burst = 12usize;
    let barrier = Arc::new(Barrier::new(burst));
    let mut tasks = Vec::with_capacity(burst);
    for _ in 0..burst {
        let app_c = app.clone();
        let bearer_c = s1.bearer.clone();
        let barrier_c = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            barrier_c.wait().await;
            send_json(
                &app_c,
                "POST",
                UNLOCK,
                &[(AUTHORIZATION.as_str(), bearer_c.as_str())],
                json!({ "pin": "111222" }),
            )
            .await
        }));
    }
    let mut wrong_or_warned = 0usize;
    let mut paused = 0usize;
    for task in tasks {
        let (st, headers, body) = task.await.unwrap();
        match (st, body["error"].as_str()) {
            (StatusCode::UNAUTHORIZED, Some("wrong_screen_pin" | "screen_pin_warning")) => {
                wrong_or_warned += 1;
            }
            (StatusCode::TOO_MANY_REQUESTS, Some("screen_pin_paused")) => {
                paused += 1;
                let retry: u64 = headers[RETRY_AFTER].to_str().unwrap().parse().unwrap();
                assert!((1..=2).contains(&retry), "Retry-After={retry}");
            }
            other => {
                panic!("unexpected concurrent unlock outcome (must never revoke): {other:?} {body}")
            }
        }
    }
    assert_eq!(
        wrong_or_warned, 4,
        "only attempts 1..=4 may return wrong/warning before pause_after=5"
    );
    assert_eq!(
        paused,
        burst - 4,
        "attempt 5 and all excess concurrent requests must return 429 screen_pin_paused"
    );
    // Counter must sit at exactly 5 (5 remaining attempts) and session must stay locked, not revoked.
    let count_name = format!("screen_pin:{sid1}");
    let full_limit = Limit {
        max: 10,
        window_secs: Some(90 * 86_400),
    };
    assert_eq!(
        state
            .attempts()
            .peek(CountKey::lasting(&count_name), full_limit)
            .await
            .unwrap(),
        Taken::Allowed { used: 5 },
        "concurrent burst must not advance count past pause_after=5"
    );
    assert_eq!(
        send_get(&app, "/v1/auth/consents", &b1).await.0,
        StatusCode::LOCKED
    );
    let (st, _, me) = send_get(&app, "/v1/auth/me", &b1).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["person"]["screen_locked"], true);

    // Wait for the 2s pause to expire, then unlock cleanly with the right PIN.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    assert_eq!(
        send_json(&app, "POST", UNLOCK, &b1, json!({ "pin": PIN }))
            .await
            .0,
        StatusCode::NO_CONTENT
    );

    // 2. Dropped/crashed 5th attempt: `count == 5` without `pause_key` or `paused_marker`.
    //    The next request must still arm the pause without burning attempt 6.
    assert_eq!(
        send_json(&app, "POST", LOCK, &b2, json!({})).await.0,
        StatusCode::NO_CONTENT
    );
    let sid2: Uuid = s2.session_id.parse().unwrap();
    for _ in 0..4 {
        assert_eq!(
            send_json(&app, "POST", UNLOCK, &b2, json!({ "pin": "111222" }))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    let sid2_count = format!("screen_pin:{sid2}");
    assert_eq!(
        state
            .attempts()
            .take(CountKey::lasting(&sid2_count), full_limit)
            .await
            .unwrap(),
        Taken::Allowed { used: 5 },
        "simulate 5th attempt crashing right after take(count) before arming pause"
    );
    let (st, headers, body) =
        send_json(&app, "POST", UNLOCK, &b2, json!({ "pin": "111222" })).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("screen_pin_paused")),
        "next attempt after crashed 5th must still trigger pause: {body}"
    );
    let retry: u64 = headers[RETRY_AFTER].to_str().unwrap().parse().unwrap();
    assert!((1..=2).contains(&retry), "Retry-After={retry}");
    assert_eq!(
        state
            .attempts()
            .peek(CountKey::lasting(&sid2_count), full_limit)
            .await
            .unwrap(),
        Taken::Allowed { used: 5 },
        "arming the recovered pause must not burn attempt 6"
    );
    // After the 2s pause expires, attempt 6 runs normally and leaves 4 attempts.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let (st, _, body) = send_json(&app, "POST", UNLOCK, &b2, json!({ "pin": "111222" })).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("screen_pin_warning")),
        "{body}"
    );
    assert!(
        body["message"].as_str().unwrap().contains('4'),
        "attempt 6 after pause must leave 4 attempts: {body}"
    );
    assert_eq!(
        send_json(&app, "POST", UNLOCK, &b2, json!({ "pin": PIN }))
            .await
            .0,
        StatusCode::NO_CONTENT
    );

    // 3. Edge case: concurrent 5th right PIN + 6th wrong PIN never revokes the session, and stale
    //    pause keys left behind when `count` is cleared do not block a fresh unlock after re-lock.
    assert_eq!(
        send_json(&app, "POST", LOCK, &b3, json!({})).await.0,
        StatusCode::NO_CONTENT
    );
    let sid3: Uuid = s3.session_id.parse().unwrap();
    for _ in 0..4 {
        assert_eq!(
            send_json(&app, "POST", UNLOCK, &b3, json!({ "pin": "111222" }))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    let race_barrier = Arc::new(Barrier::new(2));
    let (app_r, app_w) = (app.clone(), app.clone());
    let (tok_r, tok_w) = (s3.bearer.clone(), s3.bearer.clone());
    let (br_r, br_w) = (Arc::clone(&race_barrier), Arc::clone(&race_barrier));
    let t_right = tokio::spawn(async move {
        br_r.wait().await;
        send_json(
            &app_r,
            "POST",
            UNLOCK,
            &[(AUTHORIZATION.as_str(), tok_r.as_str())],
            json!({ "pin": PIN }),
        )
        .await
    });
    let t_wrong = tokio::spawn(async move {
        br_w.wait().await;
        send_json(
            &app_w,
            "POST",
            UNLOCK,
            &[(AUTHORIZATION.as_str(), tok_w.as_str())],
            json!({ "pin": "111222" }),
        )
        .await
    });
    let (st_r, _, body_r) = t_right.await.unwrap();
    let (st_w, _, body_w) = t_wrong.await.unwrap();
    // Valid atomic outcomes:
    // - right PIN took slot 5 -> 204 unlocked, wrong PIN took >5 -> 429 paused (or 409 already unlocked)
    // - wrong PIN took slot 5 -> 429 paused, right PIN took >5 -> 429 paused
    assert_ne!(
        body_r["error"].as_str(),
        Some("session_revoked"),
        "right PIN must never revoke: {body_r}"
    );
    assert_ne!(
        body_w["error"].as_str(),
        Some("session_revoked"),
        "wrong PIN must never revoke: {body_w}"
    );
    if st_r == StatusCode::NO_CONTENT {
        assert!(
            matches!(
                (st_w, body_w["error"].as_str()),
                (StatusCode::TOO_MANY_REQUESTS, Some("screen_pin_paused"))
                    | (StatusCode::CONFLICT, Some("session_not_locked"))
            ),
            "wrong PIN racing 5th right PIN: {st_w} {body_w}"
        );
        // Even if the racing wrong PIN left stale pause keys after right PIN cleared `count`,
        // re-locking and unlocking immediately with the right PIN must succeed.
        assert_eq!(
            send_json(&app, "POST", LOCK, &b3, json!({})).await.0,
            StatusCode::NO_CONTENT
        );
        assert_eq!(
            send_json(&app, "POST", UNLOCK, &b3, json!({ "pin": PIN }))
                .await
                .0,
            StatusCode::NO_CONTENT
        );
    } else {
        assert_eq!(
            (st_r, body_r["error"].as_str()),
            (StatusCode::TOO_MANY_REQUESTS, Some("screen_pin_paused")),
            "{body_r}"
        );
        assert_eq!(
            (st_w, body_w["error"].as_str()),
            (StatusCode::TOO_MANY_REQUESTS, Some("screen_pin_paused")),
            "{body_w}"
        );
        tokio::time::sleep(Duration::from_millis(2200)).await;
        assert_eq!(
            send_json(&app, "POST", UNLOCK, &b3, json!({ "pin": PIN }))
                .await
                .0,
            StatusCode::NO_CONTENT
        );
    }

    // Deterministic check of stale pause keys when `count` is 0 (e.g. racing pause arm right after
    // right-PIN clear): locking and unlocking immediately must clear stale keys and succeed.
    assert_eq!(
        send_json(&app, "POST", LOCK, &b3, json!({})).await.0,
        StatusCode::NO_CONTENT
    );
    let sid3_pause = format!("screen_pin_pause:{sid3}");
    let sid3_marker = format!("screen_pin_paused:{sid3}");
    state
        .attempts()
        .take(
            CountKey::lasting(&sid3_pause),
            Limit {
                max: 1,
                window_secs: Some(30),
            },
        )
        .await
        .unwrap();
    state
        .attempts()
        .take(
            CountKey::lasting(&sid3_marker),
            Limit {
                max: 1,
                window_secs: Some(90 * 86_400),
            },
        )
        .await
        .unwrap();
    assert_eq!(
        send_json(&app, "POST", UNLOCK, &b3, json!({ "pin": PIN }))
            .await
            .0,
        StatusCode::NO_CONTENT,
        "stale pause keys with count == 0 must be cleared and not block unlock"
    );
}

/// `POST /v1/auth/screen-pin/unlock` shares the same PIN verification, lockout, and
/// `ScreenPinFailed` / `SessionRevoked` audit logging as `POST /v1/auth/unlock`.
#[tokio::test]
async fn screen_pin_unlock_records_screen_pin_failed_and_session_revoked_audit() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("pin-audit-compat").await;
    let alice = env.alice(tenant).await;
    let policy = ScreenPinPolicy {
        max_attempts: 4,
        warn_after: Some(2),
        pause_after: Some(3),
        pause_duration: chrono::Duration::seconds(2),
    };
    let app = env.app_with(|b| b.screen_pin_policy(policy));
    let session = sign_in(&app, tenant, ALICE, PASSWORD).await;
    let sid: Uuid = session.session_id.parse().unwrap();
    let bearer = [(AUTHORIZATION.as_str(), session.bearer.as_str())];

    let (st, _, _) = send_json(&app, "POST", SET, &bearer, json!({ "pin": PIN })).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = send_json(&app, "POST", LOCK, &bearer, json!({})).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // 1st wrong PIN -> 401 wrong_screen_pin
    let (st, _, body) = send_json(&app, "POST", UNLOCK, &bearer, json!({ "pin": "111222" })).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("wrong_screen_pin")),
        "{body}"
    );
    // 2nd wrong PIN -> 401 screen_pin_warning
    let (st, _, body) = send_json(&app, "POST", UNLOCK, &bearer, json!({ "pin": "111222" })).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("screen_pin_warning")),
        "{body}"
    );
    // 3rd wrong PIN -> 429 screen_pin_paused
    let (st, _, body) = send_json(&app, "POST", UNLOCK, &bearer, json!({ "pin": "111222" })).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("screen_pin_paused")),
        "{body}"
    );
    // Wait out the 2s pause, then 4th wrong PIN -> 401 session_revoked
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let (st, _, body) = send_json(&app, "POST", UNLOCK, &bearer, json!({ "pin": "111222" })).await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("session_revoked")),
        "{body}"
    );

    let events = env
        .pg
        .read_audit(tenant, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    let mut failed_reasons: Vec<&str> = events
        .iter()
        .filter(|e| {
            e.action == "auth.screen_pin_failed"
                && e.result == "failed"
                && e.actor_kind == "anonymous"
                && e.target_id == Some(alice.person_id)
                && e.session_id == Some(sid)
        })
        .filter_map(|e| e.reason.as_deref())
        .collect();
    failed_reasons.sort_unstable();
    assert_eq!(
        failed_reasons,
        vec![
            "screen_pin_attempts",
            "screen_pin_paused",
            "screen_pin_warning",
            "wrong_screen_pin",
        ],
        "screen-pin/unlock must record ScreenPinFailed for every failure mode: {events:?}"
    );

    let revoked = events.iter().any(|e| {
        e.action == "auth.session_revoked"
            && e.result == "refused"
            && e.actor_kind == "system"
            && e.target_id == Some(alice.person_id)
            && e.session_id == Some(sid)
            && e.reason.as_deref() == Some("screen_pin_attempts")
    });
    assert!(
        revoked,
        "screen-pin/unlock exhaustion must record SessionRevoked audit entry: {events:?}"
    );
}
