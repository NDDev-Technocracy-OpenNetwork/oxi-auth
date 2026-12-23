//! Addresses the signed-in person adds and removes.

use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use chrono::Duration;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::Email;
use oxi_auth_core::people::PeopleRules;
use oxi_auth_core::ports::{ContactStore, LetterStore};
use serde_json::{Value, json};

use crate::support::{ALICE, PASSWORD, TestEnv, code_in, letter_to, send_get, send_json, sign_in};

const PATH: &str = "/v1/auth/contacts";
const ADD: &str = "/v1/auth/contacts/email";
const SECOND: &str = "Alice.Second@example.test";

/// `address` with `*` at the main one and `?` at an unproved one.
async fn list(env: &TestEnv, bearer: &str) -> Vec<String> {
    let (st, _, answer) = send_get(&env.app, PATH, &[(AUTHORIZATION.as_str(), bearer)]).await;
    assert_eq!(st, StatusCode::OK, "{answer}");
    let shown = |contact: &Value| {
        let main = if contact["primary"] == true { "*" } else { "" };
        let unproved = if contact["proved"] == true { "" } else { "?" };
        format!("{}{main}{unproved}", contact["value"].as_str().unwrap())
    };
    let mut contacts: Vec<_> = answer.as_array().unwrap().iter().map(shown).collect();
    contacts.sort();
    contacts
}

#[tokio::test]
async fn an_address_is_added_proved_made_the_main_one_and_removed() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let bearer = [(AUTHORIZATION.as_str(), session.bearer.as_str())];
    let call = |method: &'static str, path: String, body: Value| {
        let app = &env.app;
        async move {
            let (st, _, answer) = send_json(app, method, &path, &bearer, body).await;
            (st, answer)
        }
    };
    let (st, _, first) = send_get(&env.app, PATH, &bearer).await;
    assert_eq!(st, StatusCode::OK);
    let first = first[0]["id"].as_str().unwrap().to_owned();

    let (st, _) = call("POST", ADD.to_owned(), json!({ "email": "no address" })).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, added) = call("POST", ADD.to_owned(), json!({ "email": SECOND })).await;
    assert_eq!(st, StatusCode::OK, "{added}");
    let second = added["id"].as_str().unwrap();
    assert_eq!(
        list(&env, &session.bearer).await,
        [format!("{SECOND}?"), format!("{ALICE}*")]
    );
    let (st, _) = call("DELETE", format!("{PATH}/{first}"), Value::Null).await;
    assert_eq!(st, StatusCode::CONFLICT, "nothing else signs in");
    let (st, _) = call("POST", format!("{PATH}/{second}/primary"), Value::Null).await;
    assert_eq!(st, StatusCode::CONFLICT, "it is not proved");

    let body = json!({
        "tenant_id": tenant, "contact_id": second, "purpose": "address_validation"
    });
    let (st, started) = call("POST", "/v1/auth/email-otp/start".to_owned(), body).await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let code = code_in(&letter_to(&env, &SECOND.to_lowercase()).await);
    let body = json!({
        "challenge_id": started["challenge_id"], "purpose": "address_validation", "code": code
    });
    let (st, _) = call("POST", "/v1/auth/email-otp/verify".to_owned(), body).await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = call("POST", format!("{PATH}/{second}/primary"), Value::Null).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Both contacts are fresh (under 7 days old), so removing the first happens immediately.
    let (st, _, _) = send_json(
        &env.app,
        "DELETE",
        &format!("{PATH}/{first}"),
        &bearer,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    assert_eq!(list(&env, &session.bearer).await, [format!("{SECOND}*")]);

    let letters = env.pg.take_letters(env.clock.now(), 10).await.unwrap();
    let mut told: Vec<_> = letters
        .iter()
        .map(|letter| (letter.event.as_str(), letter.recipient.key().to_owned()))
        .collect();
    told.sort();
    let second = SECOND.to_lowercase();
    assert_eq!(
        told,
        [
            ("address_added", ALICE.to_owned()),
            ("address_removed", second),
            ("address_removed", ALICE.to_owned()),
        ]
    );
    assert!(
        letters
            .iter()
            .all(|letter| letter.person_id == alice.person_id)
    );
}

#[tokio::test]
async fn addresses_are_hidden_and_closed_without_a_recent_sign_in() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;
    let bob = "bob@example.test";
    env.member(tenant, bob, Some(PASSWORD), None, false).await;
    let alice = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let bob = sign_in(&env.app, tenant, bob, PASSWORD).await;
    let hers = [(AUTHORIZATION.as_str(), alice.bearer.as_str())];
    let his = [(AUTHORIZATION.as_str(), bob.bearer.as_str())];
    let (_, _, contacts) = send_get(&env.app, PATH, &hers).await;
    assert_eq!(contacts[0]["in_full"], true);
    let path = format!("{PATH}/{}", contacts[0]["id"].as_str().unwrap());
    let (st, _, _) = send_json(&env.app, "DELETE", &path, &his, Value::Null).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    env.clock
        .advance(env.state.sign_in_rules().confirmation() + Duration::seconds(1));
    let (st, _, seen) = send_get(&env.app, PATH, &hers).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        (&seen[0]["value"], &seen[0]["in_full"]),
        (&json!("a***@***.test"), &json!(false))
    );
    let add = json!({ "email": SECOND });
    for (method, path, body) in [("POST", ADD, add), ("DELETE", path.as_str(), Value::Null)] {
        let (st, _, _) = send_json(&env.app, method, path, &hers, body).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{method}");
    }
    let (st, _, _) = send_get(&env.app, PATH, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn people_change_nothing_where_only_an_employee_may() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let bearer = [(AUTHORIZATION.as_str(), session.bearer.as_str())];
    let contact = Email::parse(SECOND).unwrap().into();
    let now = env.clock.now();
    let added = env.pg.add_contact(alice.person_id, &contact, now).await;
    let id = added.unwrap().id;
    let app = env.app_with(|b| {
        b.people_rules(PeopleRules {
            addresses_by_employee_only: true,
            ..PeopleRules::default()
        })
    });
    let prove = json!({
        "tenant_id": tenant, "contact_id": id, "purpose": "address_validation"
    });
    for (method, path, body) in [
        (
            "POST",
            ADD.to_owned(),
            json!({ "email": "third@example.test" }),
        ),
        ("POST", format!("{PATH}/{id}/primary"), Value::Null),
        ("POST", format!("{PATH}/{id}/cancel-removal"), Value::Null),
        ("DELETE", format!("{PATH}/{id}"), Value::Null),
        ("POST", "/v1/auth/email-otp/start".to_owned(), prove),
    ] {
        let (st, _, answer) = send_json(&app, method, &path, &bearer, body).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(answer["error"], "addresses_by_employee_only");
    }
    let (st, _, seen) = send_get(&app, PATH, &bearer).await;
    assert_eq!((st, seen.as_array().unwrap().len()), (StatusCode::OK, 2));
}

#[tokio::test]
async fn leaving_contact_cannot_become_primary_and_cancel_removal_is_rate_limited() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let first = env.pg.contacts_of(alice.person_id).await.unwrap()[0].id;

    // Make the first address mature, then add a fresh second address and schedule removal of first.
    env.clock.advance(Duration::days(10));
    let now = env.clock.now();
    let second = env
        .pg
        .add_contact(alice.person_id, &Email::parse(SECOND).unwrap().into(), now)
        .await
        .unwrap();
    env.pg
        .confirm_contact(
            alice.person_id,
            second.id,
            &oxi_auth_core::letters::Occasion::at(now),
        )
        .await
        .unwrap();
    env.pg
        .make_primary(alice.person_id, second.id)
        .await
        .unwrap();

    let tight = env.app_with(|b| {
        b.mfa_rate_limit(oxi_auth_core::rate_limit::RateLimitPolicy::new(4, 60).unwrap())
    });
    let session = sign_in(&tight, tenant, ALICE, PASSWORD).await;
    let bearer = [(AUTHORIZATION.as_str(), session.bearer.as_str())];

    // 1. Schedule removal of the mature `first` contact -> 202 Accepted (consumes 1 of 4 quota).
    let (st, _, body) = send_json(
        &tight,
        "DELETE",
        &format!("{PATH}/{first}"),
        &bearer,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");

    // 2. Trying to promote a leaving contact to primary -> 409 Conflict (consumes 2 of 4 quota).
    let (st, _, err) = send_json(
        &tight,
        "POST",
        &format!("{PATH}/{first}/primary"),
        &bearer,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{err}");

    // 3. Cancel removal succeeds (3 of 4), repeating hits 404 (4 of 4), and 5th hits 429 rate_limited!
    let (st, _, _) = send_json(
        &tight,
        "POST",
        &format!("{PATH}/{first}/cancel-removal"),
        &bearer,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, _, _) = send_json(
        &tight,
        "POST",
        &format!("{PATH}/{first}/cancel-removal"),
        &bearer,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    let (st, _, limited) = send_json(
        &tight,
        "POST",
        &format!("{PATH}/{first}/cancel-removal"),
        &bearer,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{limited}");
    assert_eq!(limited["error"], "rate_limited");
}
