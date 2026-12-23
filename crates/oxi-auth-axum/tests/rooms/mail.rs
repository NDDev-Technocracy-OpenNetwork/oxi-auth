//! One-time email codes: who gets a letter, what a code proves, and how often it may be tried.

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST};
use axum::http::{Request, StatusCode};
use chrono::Duration;
use http_body_util::BodyExt;
use oxi_auth_axum::{DEVICE_COOKIE, Site, Sites};
use oxi_auth_core::AuthError;
use oxi_auth_core::address_code::{
    StartAddressCodeRequest, VerifiedAddressCode, VerifyAddressCodeRequest,
};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::dto::EmailOtpStartResponse;
use oxi_auth_core::factors::generate_email_otp;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::one_time::{
    CODE_ATTEMPTS, CodeChannel, CodePurpose, OneTimeCode, check_code, hash_code_id,
};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson, PeopleRules};
use oxi_auth_core::ports::{
    AttemptStore, ByServer, ContactStore, MembershipStore, OneTimeStore, TrustedPlaceStore,
};
use oxi_auth_core::rate_limit::{CountKey, RateLimitPolicy};
use oxi_auth_core::recovery::{RemovalOutcome, RemovalProof};
use oxi_auth_core::secret::domain_hash_hex;
use oxi_auth_core::sign_in::{SignInRules, TrustedPlaceRule};
use oxi_auth_pg::store::{
    create_member, redeem_address_proof, start_address_validation, verify_address_validation,
};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{
    ALICE, PASSWORD, PSEUDONYM_SALT, TestEnv, code_in, extract_named_cookie_pair, letter_to,
    letters_to, mail_over_resend, send_json, send_json_from, sign_in,
};

const BOB: &str = "bob@example.test";

async fn start(app: &Router, headers: &[(&str, &str)], body: Value) -> (StatusCode, Value) {
    let (st, _, answer) = send_json(app, "POST", "/v1/auth/email-otp/start", headers, body).await;
    (st, answer)
}

async fn ask(app: &Router, tenant: Uuid, email: &str, purpose: &str) -> (StatusCode, Value) {
    let body = json!({ "tenant_id": tenant, "email": email, "purpose": purpose });
    start(app, &[], body).await
}

async fn verify(app: &Router, id: &Value, purpose: &str, code: &str) -> (StatusCode, Value) {
    let body = json!({ "challenge_id": id, "purpose": purpose, "code": code });
    let (st, _, answer) = send_json(app, "POST", "/v1/auth/email-otp/verify", &[], body).await;
    (st, answer)
}

fn address(email: &str) -> Contact {
    Email::parse(email).unwrap().into()
}

#[tokio::test]
async fn code_is_sent_without_mfa_credit_and_needs_a_sender() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let (st, answer) = ask(&env.app, tenant, ALICE, "address_validation").await;
    assert_eq!(st, StatusCode::OK);
    let typed: EmailOtpStartResponse = serde_json::from_value(answer).unwrap();
    assert!(!typed.challenge_id.is_empty());
    assert!(!typed.mfa_credit);
    assert_eq!(typed.expires_in_secs, 600);

    let no_mail = env.app_with(|b| b.without_mail_sender());
    let (st, _) = ask(&no_mail, tenant, ALICE, "address_validation").await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn letter_is_in_the_requested_language_and_its_code_works() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    for (purpose, language, subject) in [
        (
            "sign_in",
            Some("ru-KZ"),
            crate::test_text::get("sign_in_subject"),
        ),
        ("account_recovery", Some("en"), "Operator: password reset"),
        (
            "address_validation",
            None,
            crate::test_text::get("alternate_sign_in_subject"),
        ),
    ] {
        let email = format!("{purpose}@example.test");
        if purpose != "address_validation" {
            env.member(tenant, &email, None, None, false).await;
        }
        let body = json!({
            "tenant_id": tenant, "email": email, "purpose": purpose, "language": language
        });
        let (st, started) = start(&env.app, &[], body).await;
        assert_eq!(st, StatusCode::OK);
        let letter = letter_to(&env, &email).await;
        assert_eq!(letter["subject"], subject);
        let (st, answer) = verify(
            &env.app,
            &started["challenge_id"],
            purpose,
            &code_in(&letter),
        )
        .await;
        if purpose == "sign_in" {
            assert_eq!(st, StatusCode::BAD_REQUEST, "the sign-in checks it itself");
            assert_eq!(answer["error"], "purpose_not_allowed");
            continue;
        }
        assert_eq!(st, StatusCode::OK, "{purpose}");
        assert_eq!(answer["verified"], true);
        assert_eq!(answer["satisfies_mfa"], false);
    }
}

/// an address somebody only typed receives nothing, and nobody learns it is there.
#[tokio::test]
async fn only_a_proved_address_of_a_member_gets_a_letter_and_the_answer_does_not_tell() {
    let env = TestEnv::start().await;
    let (tenant, other) = (env.tenant("tenant-a").await, env.tenant("tenant-b").await);
    let alice = env.alice(tenant).await;
    env.member(other, BOB, None, None, false).await;
    env.pg
        .add_contact(
            alice.person_id,
            &address("typed@example.test"),
            env.clock.now(),
        )
        .await
        .unwrap();
    for purpose in ["sign_in", "account_recovery", "device_confirmation"] {
        let mut answers = Vec::new();
        for email in [BOB, "typed@example.test", "nobody@example.test", ALICE] {
            let (st, mut answer) = ask(&env.app, tenant, email, purpose).await;
            assert!(answer["challenge_id"].take().is_string());
            answers.push((st, answer));
        }
        assert!(answers.iter().all(|answer| *answer == answers[0]));
        assert_eq!(answers[0].0, StatusCode::OK);
        // She asked last, so a letter to one of the others would be here before hers.
        letter_to(&env, ALICE).await;
    }
    assert_eq!(letters_to(&env, ALICE).await.len(), 3);
    for email in [BOB, "typed@example.test", "nobody@example.test"] {
        assert!(letters_to(&env, email).await.is_empty(), "{email}");
    }
}

#[tokio::test]
async fn the_letter_goes_to_the_stored_address_however_it_was_typed() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let typed = format!("  {} ", ALICE.to_uppercase());
    let (st, _) = ask(&env.app, tenant, &typed, "sign_in").await;
    assert_eq!(st, StatusCode::OK);
    letter_to(&env, ALICE).await;

    let (st, answer) = ask(&env.app, tenant, "no address", "sign_in").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(answer["error"], "contact_email_missing_at");
}

/// People of a branch hear from the branch, also from a room inside it that has no name of its own.
#[tokio::test]
async fn a_letter_comes_from_the_place_of_the_site() {
    let env = TestEnv::start().await;
    let (tenant, other) = (env.tenant("theatres").await, env.tenant("other").await);
    let branch = env.place(tenant, tenant, "branch").await;
    let room = env.place(tenant, branch, "room").await;
    let sites = Sites::new(vec![
        Site::new("https://room.example")
            .unwrap()
            .of_place(tenant, room),
        Site::new("https://all.example").unwrap(),
    ]);
    let mail = mail_over_resend(&env.ext_server.uri(), &[(branch, "Branch")]);
    let app = env.app_with(|b| b.sites(sites.unwrap()).mail_sender(mail));
    let ask_at = async |host: &str, tenant: Uuid| {
        let body = json!({
            "tenant_id": tenant, "email": BOB, "purpose": "address_validation", "language": "en"
        });
        start(&app, &[(HOST.as_str(), host)], body).await.0
    };
    for (host, name) in [("room.example", "Branch"), ("all.example", "Operator")] {
        assert_eq!(ask_at(host, tenant).await, StatusCode::OK);
        let letter = letter_to(&env, BOB).await;
        assert!(letter["from"].as_str().unwrap().contains(name), "{letter}");
        assert!(letter["subject"].as_str().unwrap().starts_with(name));
    }
    let elsewhere = ask_at("room.example", other).await;
    assert_eq!(elsewhere, StatusCode::UNAUTHORIZED);
    let unknown = ask_at("unknown.example", tenant).await;
    assert_eq!(unknown, StatusCode::MISDIRECTED_REQUEST);
}

/// A visitor signs up in a project: proves the address, and the project creates the person with it.
#[tokio::test]
async fn a_new_person_proves_the_address_before_there_is_an_account() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("shop").await;
    let prove = async || {
        let (st, started) = ask(&env.app, tenant, BOB, "address_validation").await;
        assert_eq!(st, StatusCode::OK);
        let code = code_in(&letter_to(&env, BOB).await);
        let id = &started["challenge_id"];
        let (st, answer) = verify(&env.app, id, "address_validation", &code).await;
        assert_eq!(st, StatusCode::OK);
        answer
    };
    let answer = prove().await;
    assert_eq!(answer["existing_account"], false);
    let token = answer["address_proof"].as_str().unwrap();

    let now = env.clock.now();
    let mut tx = env.pg.db().identity_write().await.unwrap();
    let proved = redeem_address_proof(&mut tx, tenant, token, now)
        .await
        .unwrap();
    let customer = NewPerson {
        contacts: vec![NewContact::proved(proved)],
        ..NewPerson::default()
    };
    let membership = NewMembership {
        tenant_id: tenant,
        requires_second_factor: false,
        role: None,
    };
    let bob = create_member(&mut tx, customer, membership, now)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let owner = env.pg.find_by_contact(&address(BOB)).await.unwrap();
    assert_eq!(owner.map(|contact| contact.person_id), Some(bob.person_id));

    // Later somebody forgets the account and signs up again.
    let answer = prove().await;
    assert_eq!(answer["existing_account"], true);
    assert_eq!(answer.get("address_proof"), None);
}

#[tokio::test]
async fn a_signed_in_person_proves_a_new_contact() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let alice = env.alice(tenant).await;
    let bob = env.member(tenant, BOB, None, None, false).await;
    let new = address("new@example.test");
    let now = env.clock.now();
    let hers = env
        .pg
        .add_contact(alice.person_id, &new, now)
        .await
        .unwrap();
    let his = env.pg.add_contact(bob.person_id, &new, now).await.unwrap();
    let signed_in = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let bearer = [(AUTHORIZATION.as_str(), signed_in.bearer.as_str())];
    let body = |contact_id: Uuid, purpose: &str| json!({ "tenant_id": tenant, "contact_id": contact_id, "purpose": purpose });

    let (st, _) = start(&env.app, &[], body(hers.id, "address_validation")).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "not signed in");
    let (st, _) = start(&env.app, &bearer, body(his.id, "address_validation")).await;
    assert_eq!(st, StatusCode::NOT_FOUND, "a contact of somebody else");
    let (st, _) = start(&env.app, &bearer, body(hers.id, "sign_in")).await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "another purpose");
    assert!(letters_to(&env, "new@example.test").await.is_empty());

    let mut codes = Vec::new();
    for _ in 0..2 {
        let (st, started) = start(&env.app, &bearer, body(hers.id, "address_validation")).await;
        assert_eq!(st, StatusCode::OK);
        let letter = letter_to(&env, "new@example.test").await;
        codes.push((started["challenge_id"].clone(), code_in(&letter)));
    }
    let (id, code) = &codes[0];
    let (st, answer) = verify(&env.app, id, "address_validation", code).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(answer["contact_id"], json!(hers.id));
    assert_eq!(answer.get("address_proof"), None);
    let owner = env.pg.find_by_contact(&new).await.unwrap().unwrap();
    assert_eq!(owner.person_id, alice.person_id);

    // Somebody else has proved the address before the second code was used.
    let removed = env
        .pg
        .remove_contact(
            alice.person_id,
            hers.id,
            RemovalProof::default(),
            &Occasion::at(now),
        )
        .await
        .unwrap();
    assert_eq!(removed, RemovalOutcome::Removed);
    let again = env
        .pg
        .add_contact(alice.person_id, &new, now)
        .await
        .unwrap();
    env.pg
        .confirm_contact(bob.person_id, his.id, &Occasion::at(now))
        .await
        .unwrap();
    let (st, started) = start(&env.app, &bearer, body(again.id, "address_validation")).await;
    assert_eq!(st, StatusCode::OK);
    let code = code_in(&letter_to(&env, "new@example.test").await);
    let id = &started["challenge_id"];
    let (st, answer) = verify(&env.app, id, "address_validation", &code).await;
    assert_eq!(st, StatusCode::CONFLICT);
    assert_eq!(answer["error"], "contact_taken");
    let (id, code) = &codes[1];
    let (st, _) = verify(&env.app, id, "address_validation", code).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "removing the contact cancelled the unfinished validation code"
    );
}

/// Every code has its own attempts. Somebody who asks for a code to the same address and guesses it
/// away spends their own code, not the owner's.
#[tokio::test]
async fn a_stranger_cannot_spoil_the_code_of_the_owner() {
    let env = TestEnv::start().await;
    let first = env.app.clone();
    let second = env.second_replica().await.app;
    let tenant = env.tenant("tenant-a").await;
    let strangers = put_code(&env, tenant, "strangers-code").await;
    let owners = put_code(&env, tenant, "owners-code").await;

    for app in [&first, &second, &first, &second, &first] {
        assert_eq!(
            recover(app, "strangers-code", "00000000").await,
            StatusCode::UNAUTHORIZED
        );
    }
    // The stranger has no attempts left on either copy of the server, not even for the right code.
    for app in [&first, &second] {
        let st = recover(app, "strangers-code", &strangers).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        recover(&second, "owners-code", &owners).await,
        StatusCode::OK
    );
}

/// A code for account recovery with a known id. Returns the code itself.
async fn put_code(env: &TestEnv, tenant_id: Uuid, id: &str) -> String {
    let target_hash = domain_hash_hex("oxi-auth.email-hash.v1", b"owner@example.test");
    let (code, code_hash) = generate_email_otp(
        tenant_id,
        &target_hash,
        CodePurpose::AccountRecovery,
        PSEUDONYM_SALT.as_bytes(),
    );
    let now = env.clock.now();
    let record = OneTimeCode {
        id_hash: hash_code_id(id),
        tenant_id,
        person_id: None,
        channel: CodeChannel::Email,
        purpose: CodePurpose::AccountRecovery,
        claim: None,
        target_hash,
        code_hash,
        attempts_left: CODE_ATTEMPTS,
        expires_at: now + Duration::minutes(10),
    };
    env.pg.put_code(record, now).await.unwrap();
    code.expose_secret().to_owned()
}

async fn recover(app: &Router, id: &str, code: &str) -> StatusCode {
    verify(app, &json!(id), "account_recovery", code).await.0
}

#[tokio::test]
async fn one_address_is_capped_across_tenants() {
    let env = TestEnv::start().await;
    let (a, b) = (env.tenant("tenant-a").await, env.tenant("tenant-b").await);
    for (tenant, expected) in [
        (a, StatusCode::OK),
        (a, StatusCode::OK),
        (b, StatusCode::OK),
        (b, StatusCode::TOO_MANY_REQUESTS),
    ] {
        let (st, _) = ask(&env.app, tenant, "one@example.test", "address_validation").await;
        assert_eq!(st, expected);
    }
}

#[tokio::test]
async fn a_code_works_once_and_not_after_ten_minutes() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let code = put_code(&env, tenant, "once").await;
    for (code, expected) in [
        ("00000000", StatusCode::UNAUTHORIZED),
        (code.as_str(), StatusCode::OK),
        (code.as_str(), StatusCode::UNAUTHORIZED),
    ] {
        assert_eq!(recover(&env.app, "once", code).await, expected);
    }
    let late = put_code(&env, tenant, "late").await;
    env.clock.advance(Duration::minutes(10));
    assert_eq!(
        recover(&env.app, "late", &late).await,
        StatusCode::UNAUTHORIZED
    );
}

/// The room of sign-in checks its codes itself. Here they are neither begun nor used up.
#[tokio::test]
async fn codes_of_a_sign_in_are_not_spent_here() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let (st, answer) = ask(&env.app, tenant, ALICE, "second_step").await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(answer["error"], "purpose_not_allowed");
    assert!(letters_to(&env, ALICE).await.is_empty());

    let (_, started) = ask(&env.app, tenant, ALICE, "sign_in").await;
    let code = code_in(&letter_to(&env, ALICE).await);
    for _ in 0..=CODE_ATTEMPTS {
        let (st, _) = verify(&env.app, &started["challenge_id"], "sign_in", &code).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
    let checked = check_code(
        &env.pg,
        started["challenge_id"].as_str().unwrap(),
        CodeChannel::Email,
        CodePurpose::SignIn,
        &code,
        PSEUDONYM_SALT.as_bytes(),
        env.clock.now(),
    );
    checked.await.unwrap();
}

#[tokio::test]
async fn removing_email_invalidates_recovery_and_device_confirmation_codes() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let old_email = "old-recovery@example.test";
    let member = env.member(tenant, old_email, None, None, false).await;
    let now = env.clock.now();

    let (st, rec_start) = ask(&env.app, tenant, old_email, "account_recovery").await;
    assert_eq!(st, StatusCode::OK, "{rec_start}");
    let rec_code = code_in(&letter_to(&env, old_email).await);

    let (st, dev_start) = ask(&env.app, tenant, old_email, "device_confirmation").await;
    assert_eq!(st, StatusCode::OK, "{dev_start}");
    let dev_code = code_in(&letter_to(&env, old_email).await);

    let contacts = env.pg.contacts_of(member.person_id).await.unwrap();
    let old_id = contacts[0].id;
    let replacement = env
        .pg
        .add_contact(member.person_id, &address("new-recovery@example.test"), now)
        .await
        .unwrap();
    env.pg
        .confirm_contact(member.person_id, replacement.id, &Occasion::at(now))
        .await
        .unwrap();
    env.pg
        .remove_contact(
            member.person_id,
            old_id,
            oxi_auth_core::recovery::RemovalProof::default(),
            &Occasion::at(now),
        )
        .await
        .unwrap();

    let (st, rec_err) = verify(
        &env.app,
        &rec_start["challenge_id"],
        "account_recovery",
        &rec_code,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{rec_err}");
    assert_eq!(rec_err["error"], "invalid_email_otp");

    let (st, dev_err) = verify(
        &env.app,
        &dev_start["challenge_id"],
        "device_confirmation",
        &dev_code,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{dev_err}");
    assert_eq!(dev_err["error"], "invalid_email_otp");
}

#[tokio::test]
async fn email_otp_verify_refuses_codes_on_another_tenants_site_without_spending_them() {
    let env = TestEnv::start().await;
    let (tenant_a, tenant_b) = (env.tenant("site-a").await, env.tenant("site-b").await);
    env.member(tenant_a, ALICE, None, None, false).await;

    let sites = Sites::new(vec![
        Site::new("https://a.example")
            .unwrap()
            .of_place(tenant_a, tenant_a),
        Site::new("https://b.example")
            .unwrap()
            .of_place(tenant_b, tenant_b),
    ])
    .unwrap();
    let app = env.app_with(|b| b.sites(sites));

    for (purpose, email) in [
        ("account_recovery", ALICE),
        ("device_confirmation", ALICE),
        ("address_validation", "fresh@example.test"),
    ] {
        let (st, started) = start(
            &app,
            &[(HOST.as_str(), "a.example")],
            json!({ "tenant_id": tenant_a, "email": email, "purpose": purpose }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "start {purpose}: {started}");
        let code = code_in(&letter_to(&env, email).await);

        // Verifying tenant A's code on tenant B's site MUST fail with 401 and NOT spend the code.
        let (st, _, err) = send_json(
            &app,
            "POST",
            "/v1/auth/email-otp/verify",
            &[(HOST.as_str(), "b.example")],
            json!({
                "challenge_id": started["challenge_id"],
                "purpose": purpose,
                "code": code
            }),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "wrong site {purpose}: {err}");
        assert_eq!(err["error"], "invalid_credentials", "{purpose}");

        // The code still verifies on tenant A's own site!
        let (st, _, ok) = send_json(
            &app,
            "POST",
            "/v1/auth/email-otp/verify",
            &[(HOST.as_str(), "a.example")],
            json!({
                "challenge_id": started["challenge_id"],
                "purpose": purpose,
                "code": code
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "own site {purpose}: {ok}");
        assert_eq!(ok["verified"], true, "{purpose}");
    }
}

/// Anonymous attackers exhausting the daily per-email limit via raw `email` MUST NOT block an
/// authenticated owner from proving their own `contact_id` (both with a known device cookie and
/// without a device cookie).
#[tokio::test]
async fn anonymous_email_flood_cannot_exhaust_authenticated_owners_contact_verification() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("mail-isolation-org").await;
    let alice = env.alice(tenant).await;
    let target_email = "owner-new@example.test";
    let added = env
        .pg
        .add_contact(alice.person_id, &address(target_email), env.clock.now())
        .await
        .unwrap();

    let app = env.app_with(|b| b.trusted_proxies(vec!["10.0.0.1/32".parse().unwrap()]));
    let proxy: SocketAddr = "10.0.0.1:44321".parse().unwrap();

    // Anonymous attackers across distinct client IPs exhaust the 50/day anonymous per-email bucket.
    for i in 0..50u8 {
        let mut req = Request::builder()
            .method("POST")
            .uri("/v1/auth/email-otp/start")
            .header(CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", format!("198.51.100.{}", i + 1))
            .body(Body::from(
                json!({
                    "tenant_id": tenant,
                    "email": target_email,
                    "purpose": "address_validation"
                })
                .to_string(),
            ))
            .unwrap();
        req.extensions_mut().insert(ConnectInfo(proxy));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "anon attempt {}", i + 1);
    }

    // 51st anonymous request from a fresh IP is rejected with 429 (anonymous daily quota full).
    let mut anon_51 = Request::builder()
        .method("POST")
        .uri("/v1/auth/email-otp/start")
        .header(CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", "198.51.100.250")
        .body(Body::from(
            json!({
                "tenant_id": tenant,
                "email": target_email,
                "purpose": "address_validation"
            })
            .to_string(),
        ))
        .unwrap();
    anon_51.extensions_mut().insert(ConnectInfo(proxy));
    let resp_51 = app.clone().oneshot(anon_51).await.unwrap();
    assert_eq!(resp_51.status(), StatusCode::TOO_MANY_REQUESTS);

    // Sign in as Alice and obtain both her Bearer token and her recognized device cookie.
    let (login_st, login_hdrs, login_body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(login_st, StatusCode::OK, "{login_body}");
    let bearer = format!("Bearer {}", login_body["access_token"].as_str().unwrap());
    let device_cookie = extract_named_cookie_pair(&login_hdrs, DEVICE_COOKIE);

    let owner_body = json!({
        "tenant_id": tenant,
        "contact_id": added.id,
        "purpose": "address_validation"
    });

    // 1. Authenticated owner WITHOUT device cookie still gets 200 OK (isolated owner quota).
    let (st_no_dev, body_no_dev) = start(
        &app,
        &[(AUTHORIZATION.as_str(), bearer.as_str())],
        owner_body.clone(),
    )
    .await;
    assert_eq!(
        st_no_dev,
        StatusCode::OK,
        "authenticated owner without device cookie must bypass anonymous email flood: {body_no_dev}"
    );

    // 2. Authenticated owner WITH recognized device cookie also gets 200 OK (known-device quota).
    let mut req_with_dev = Request::builder()
        .method("POST")
        .uri("/v1/auth/email-otp/start")
        .header(CONTENT_TYPE, "application/json")
        .header(AUTHORIZATION, bearer.as_str())
        .header(COOKIE, device_cookie.as_str())
        .body(Body::from(owner_body.to_string()))
        .unwrap();
    req_with_dev.extensions_mut().insert(ConnectInfo(proxy));
    let resp_with_dev = app.clone().oneshot(req_with_dev).await.unwrap();
    let st_with_dev = resp_with_dev.status();
    let bytes = resp_with_dev
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(
        st_with_dev,
        StatusCode::OK,
        "authenticated owner with device cookie must bypass anonymous email flood: {}",
        String::from_utf8_lossy(&bytes)
    );
}

/// one network gets at most 5 letters a day for one address, while all strangers
/// together get 50 a day (so one attacker cannot lock the owner out of a new device).
#[tokio::test]
async fn one_network_cannot_exhaust_an_address_for_the_day() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;

    let ask_from = |ip: u8| {
        let app = &env.app;
        async move {
            let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, ip));
            let body = json!({
                "tenant_id": tenant, "email": ALICE, "purpose": "sign_in"
            });
            send_json_from(app, "POST", "/v1/auth/email-otp/start", peer, &[], body)
                .await
                .0
        }
    };

    let email_hash = domain_hash_hex("oxi-auth.email-hash.v1", ALICE.as_bytes());
    let net1_hash = domain_hash_hex("oxi-auth.rl-bucket.v1", b"198.51.100.1");
    let net1_recent = format!("email_code_network:{email_hash}:{net1_hash}");

    // Network 1 uses its first 15-minute burst of 3.
    for _ in 0..3 {
        assert_eq!(ask_from(1).await, StatusCode::OK);
    }
    assert_eq!(ask_from(1).await, StatusCode::TOO_MANY_REQUESTS);

    // After the 15-minute burst window expires, network 1 gets only 2 more for the day (5 total).
    env.state
        .attempts()
        .clear(CountKey::recent(&net1_recent))
        .await
        .unwrap();
    for _ in 0..2 {
        assert_eq!(ask_from(1).await, StatusCode::OK);
    }
    assert_eq!(
        ask_from(1).await,
        StatusCode::TOO_MANY_REQUESTS,
        "one network must be capped at 5 letters per day per address"
    );

    // Even after another 15-minute window, network 1 stays blocked for the rest of the day, and
    // its refused attempts do not eat into the 50/day address budget.
    env.state
        .attempts()
        .clear(CountKey::recent(&net1_recent))
        .await
        .unwrap();
    for _ in 0..10 {
        assert_eq!(ask_from(1).await, StatusCode::TOO_MANY_REQUESTS);
    }

    // Other networks (e.g. the owner on a new device elsewhere) still have the remaining 45 of 50.
    for ip in 2..=16_u8 {
        for attempt in 0..3 {
            assert_eq!(
                ask_from(ip).await,
                StatusCode::OK,
                "ip 198.51.100.{ip} attempt {attempt} must succeed within 50/day cap"
            );
        }
    }
    // 5 + 15*3 = 50 total unknown letters sent today; the 51st from a fresh network is refused.
    assert_eq!(
        ask_from(17).await,
        StatusCode::TOO_MANY_REQUESTS,
        "51st unknown letter to one address in a day must be refused"
    );
}

/// known devices also share a daily cap per address, so rotating known device marks
/// cannot multiply letters without end (and strangers cannot exhaust the known-device cap).
#[tokio::test]
async fn known_devices_share_a_daily_cap_for_email_codes() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;

    // First let strangers exhaust their 50/day unknown cap across 17 networks.
    let mut unknown_sent = 0;
    for ip in 1..=17_u8 {
        let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, ip));
        for _ in 0..3 {
            if unknown_sent == 50 {
                break;
            }
            let body = json!({ "tenant_id": tenant, "email": ALICE, "purpose": "sign_in" });
            let (st, _, _) = send_json_from(
                &env.app,
                "POST",
                "/v1/auth/email-otp/start",
                peer,
                &[],
                body,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "unknown letter #{unknown_sent}");
            unknown_sent += 1;
        }
    }

    // Mint 11 distinct known-device cookies for Alice.
    let mut devices = Vec::new();
    for _ in 0..11 {
        let (st, hdrs, body) = send_json(
            &env.app,
            "POST",
            "/v1/auth/login",
            &[],
            json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        devices.push(extract_named_cookie_pair(&hdrs, DEVICE_COOKIE));
    }

    // Even with strangers maxed out, Alice's known devices get up to 50 letters total today
    // (5 per device across 10 devices), and an 11th known device is capped at 429.
    for (idx, cookie) in devices[..10].iter().enumerate() {
        let hdr = [(COOKIE.as_str(), cookie.as_str())];
        for n in 0..5 {
            let body = json!({ "tenant_id": tenant, "email": ALICE, "purpose": "sign_in" });
            let (st, _, answer) =
                send_json(&env.app, "POST", "/v1/auth/email-otp/start", &hdr, body).await;
            assert_eq!(
                st,
                StatusCode::OK,
                "known device {idx} letter {n} must succeed: {answer}"
            );
        }
    }
    let hdr_11 = [(COOKIE.as_str(), devices[10].as_str())];
    let body = json!({ "tenant_id": tenant, "email": ALICE, "purpose": "sign_in" });
    let (st, _, answer) =
        send_json(&env.app, "POST", "/v1/auth/email-otp/start", &hdr_11, body).await;
    assert_eq!(
        st,
        StatusCode::TOO_MANY_REQUESTS,
        "known devices must share a daily cap: {answer}"
    );
}

/// When `people_rules.tells_unknown_address == false`, `POST /v1/auth/email-otp/start` with
/// `purpose: "sign_in"` must not expose account existence via `403 not_from_trusted_place` for
/// members with `only_from_trusted = true`: it answers `200 OK` (dummy challenge, 0 emails),
/// identical to an unknown email. When `tells_unknown_address == true`, it returns
/// `403 not_from_trusted_place` and 0 emails.
#[tokio::test]
async fn email_otp_sign_in_trusted_place_hides_account_existence_unless_configured() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("trusted-oracle").await;
    let alice = env.alice(tenant).await;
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
        .set_member_only_from_trusted(tenant, alice.person_id, true, now)
        .await
        .unwrap();

    // 1. Default (`tells_unknown_address = false`): restricted member outside trusted place and
    //    unknown email produce indistinguishable 200 OK dummy responses and ZERO emails.
    let silent_app = env.app_with(|b| {
        b.sign_in_rules(SignInRules {
            trusted_place: TrustedPlaceRule::Either,
            ..SignInRules::default()
        })
        .people_rules(PeopleRules {
            tells_unknown_address: false,
            ..PeopleRules::default()
        })
    });
    let (st_alice, body_alice) = ask(&silent_app, tenant, ALICE, "sign_in").await;
    let (st_unknown, body_unknown) =
        ask(&silent_app, tenant, "nobody@example.test", "sign_in").await;
    assert_eq!(st_alice, StatusCode::OK, "{body_alice}");
    assert_eq!(st_unknown, StatusCode::OK, "{body_unknown}");
    let parsed_alice: EmailOtpStartResponse = serde_json::from_value(body_alice).unwrap();
    let parsed_unknown: EmailOtpStartResponse = serde_json::from_value(body_unknown).unwrap();
    assert_eq!(parsed_alice.mfa_credit, parsed_unknown.mfa_credit);
    assert_eq!(parsed_alice.expires_in_secs, parsed_unknown.expires_in_secs);
    assert!(!parsed_alice.challenge_id.is_empty());
    assert!(
        letters_to(&env, ALICE).await.is_empty(),
        "no email may be sent to an untrusted location"
    );

    // 2. Explicit (`tells_unknown_address = true`): returns 403 `not_from_trusted_place` and ZERO emails.
    let explicit_app = env.app_with(|b| {
        b.sign_in_rules(SignInRules {
            trusted_place: TrustedPlaceRule::Either,
            ..SignInRules::default()
        })
        .people_rules(PeopleRules {
            tells_unknown_address: true,
            ..PeopleRules::default()
        })
    });
    let (st_explicit, body_explicit) = ask(&explicit_app, tenant, ALICE, "sign_in").await;
    assert_eq!(st_explicit, StatusCode::FORBIDDEN, "{body_explicit}");
    assert_eq!(body_explicit["error"], "not_from_trusted_place");
    assert!(
        letters_to(&env, ALICE).await.is_empty(),
        "no email may be sent when refused by trusted place"
    );
}

/// For `purpose == address_validation`:
/// - when `people_rules.tells_unknown_address == false` (default), `POST /v1/auth/email-otp/start`
///   never reveals an existing account and still sends the verification letter;
/// - when `people_rules.tells_unknown_address == true`, an email belonging to an active member of
///   the same organization fails before sending any mail with `409 existing_account`, counted under
///   the shared `network_failures` limit; brand-new addresses, unverified contacts, suspended
///   members, and members of other organizations proceed without leaking cross-tenant data.
#[tokio::test]
async fn address_validation_reports_existing_account_only_when_tells_unknown_address_is_enabled() {
    let env = TestEnv::start().await;
    let tenant_a = env.tenant("northwind-a").await;
    let tenant_b = env.tenant("northwind-b").await;
    let alice = env.alice(tenant_a).await;
    let suspended_bob = env.member(tenant_a, BOB, Some(PASSWORD), None, false).await;
    env.pg
        .suspend_member(
            ByServer,
            tenant_a,
            suspended_bob.membership_id,
            env.clock.now(),
        )
        .await
        .unwrap();
    let other_org_email = "eve@example.test";
    env.member(tenant_b, other_org_email, Some(PASSWORD), None, false)
        .await;
    // Unverified contact added to Alice's account must not block signup as an active member's address.
    let unverified_email = "unverified-only@example.test";
    env.pg
        .add_contact(alice.person_id, &address(unverified_email), env.clock.now())
        .await
        .unwrap();

    // 1. Default (`tells_unknown_address = false`): sends mail for active member Alice without
    //    revealing account existence at `/email-otp/start`.
    let (st, body) = ask(&env.app, tenant_a, ALICE, "address_validation").await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(letters_to(&env, ALICE).await.len(), 1);

    // 2. Explicit (`tells_unknown_address = true`) with tight network failure limit (3 / 900s).
    let open_app = env.app_with(|b| {
        b.people_rules(PeopleRules {
            tells_unknown_address: true,
            ..PeopleRules::default()
        })
        .network_failures(RateLimitPolicy::new(3, 900).unwrap())
    });

    // Active member Alice in `tenant_a`: immediate `409 existing_account` and ZERO additional mail.
    let peer_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 41));
    let (st, _, body) = send_json_from(
        &open_app,
        "POST",
        "/v1/auth/email-otp/start",
        peer_a,
        &[],
        json!({ "tenant_id": tenant_a, "email": ALICE, "purpose": "address_validation" }),
    )
    .await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::CONFLICT, Some("existing_account")),
        "{body}"
    );
    assert_eq!(
        body["message"].as_str(),
        Some("this address already belongs to an existing account; sign in instead"),
        "{body}"
    );
    assert_eq!(
        letters_to(&env, ALICE).await.len(),
        1,
        "no new email may be sent when 409 existing_account is returned"
    );

    // Non-active / foreign / brand-new addresses proceed and send verification letters without
    // leaking accounts of other organizations.
    for allowed_email in [other_org_email, BOB, unverified_email, "fresh@example.test"] {
        let peer_ok = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
        let (st, _, body) = send_json_from(
            &open_app,
            "POST",
            "/v1/auth/email-otp/start",
            peer_ok,
            &[],
            json!({
                "tenant_id": tenant_a,
                "email": allowed_email,
                "purpose": "address_validation"
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "email={allowed_email}: {body}");
        assert!(
            !letters_to(&env, allowed_email).await.is_empty(),
            "expected verification mail for {allowed_email}"
        );
    }

    // Repeated `409 existing_account` refusals share the `unknown_address` `network_failures` cap
    // (1 already counted above for `peer_a`, 2 more exhaust the 3-failure budget).
    for attempt in 2..=3 {
        let (st, _, body) = send_json_from(
            &open_app,
            "POST",
            "/v1/auth/email-otp/start",
            peer_a,
            &[],
            json!({ "tenant_id": tenant_a, "email": ALICE, "purpose": "address_validation" }),
        )
        .await;
        assert_eq!(
            (st, body["error"].as_str()),
            (StatusCode::CONFLICT, Some("existing_account")),
            "attempt {attempt}: {body}"
        );
    }
    let (st, _, body) = send_json_from(
        &open_app,
        "POST",
        "/v1/auth/email-otp/start",
        peer_a,
        &[],
        json!({ "tenant_id": tenant_a, "email": ALICE, "purpose": "address_validation" }),
    )
    .await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")),
        "4th probe from same IP must hit rate_limited: {body}"
    );
    // And the budget is shared with `sign_in` unknown-address probes from the same IP.
    let (st, _, body) = send_json_from(
        &open_app,
        "POST",
        "/v1/auth/email-otp/start",
        peer_a,
        &[],
        json!({ "tenant_id": tenant_a, "email": "nobody@example.test", "purpose": "sign_in" }),
    )
    .await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited")),
        "shared unknown_address budget must also block sign_in probes: {body}"
    );
}

/// transactional server-side `start_address_validation` / `verify_address_validation`
/// share the exact same HMAC keys, rate-limit buckets, `tells_unknown_address` semantics, and
/// error codes as HTTP `POST /v1/auth/email-otp/{start,verify}`, and interoperate across both paths.
#[tokio::test]
async fn transactional_address_validation_matches_http_limits_errors_and_interoperates() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    env.alice(tenant).await;
    let now = env.clock.now();

    let open_state = env.state_with(|b| {
        b.people_rules(PeopleRules {
            tells_unknown_address: true,
            ..PeopleRules::default()
        })
        .network_failures(RateLimitPolicy::new(3, 900).unwrap())
    });
    assert!(open_state.people_rules().tells_unknown_address);
    let open_app = oxi_auth_axum::build_router(open_state.clone());
    let policy = open_state.address_code_policy();
    let sender = open_state.mail_sender().expect("mail sender configured");

    // 1. Cross-path A: start inside AuthTx -> commit -> send_mail -> verify via HTTP!
    let email_a = Email::parse("tx-to-http@example.test").unwrap();
    let mut tx = env.pg.db().identity_write().await.unwrap();
    let started = start_address_validation(
        &mut tx,
        open_state.attempts(),
        &policy,
        &StartAddressCodeRequest {
            tenant_id: tenant,
            place_id: None,
            email: &email_a,
            language: Some("en".parse().unwrap()),
            client_ip: "198.51.100.60",
            idempotency_key: Some("tx-a"),
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(
        started
            .send_mail(
                sender.as_ref(),
                open_state.attempts(),
                open_state.one_time()
            )
            .await
            .unwrap()
    );
    let letter_a = letter_to(&env, email_a.key()).await;
    let code_a = code_in(&letter_a);
    let (st, answer) = verify(
        &open_app,
        &json!(started.challenge_id),
        "address_validation",
        &code_a,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{answer}");
    assert_eq!(answer["verified"], true);
    assert_eq!(answer["existing_account"], false);
    assert!(answer["address_proof"].as_str().is_some());

    // 2. Cross-path B: start via HTTP -> verify inside AuthTx -> redeem_address_proof!
    let email_b = Email::parse("http-to-tx@example.test").unwrap();
    let (st, started_http) = ask(&open_app, tenant, email_b.key(), "address_validation").await;
    assert_eq!(st, StatusCode::OK, "{started_http}");
    let code_b = code_in(&letter_to(&env, email_b.key()).await);
    let mut tx = env.pg.db().identity_write().await.unwrap();
    let verified = verify_address_validation(
        &mut tx,
        open_state.attempts(),
        &policy,
        &VerifyAddressCodeRequest {
            tenant_id: tenant,
            challenge_id: started_http["challenge_id"].as_str().unwrap(),
            code: &code_b,
            email: &email_b,
            client_ip: "198.51.100.61",
            now,
        },
    )
    .await
    .unwrap();
    let proof_token = verified.address_proof().unwrap().to_owned();
    let proved = redeem_address_proof(&mut tx, tenant, &proof_token, now)
        .await
        .unwrap();
    assert_eq!(proved.contact().key(), email_b.key());
    tx.commit().await.unwrap();

    // 3. Shared per-IP email-send limit (`email_code_network` = 3/15m): 2 via tx + 1 via HTTP
    //    exhaust the bucket, so the 4th fails identically on BOTH HTTP (429) and tx (RateLimited).
    let shared_email = Email::parse("shared-cap@example.test").unwrap();
    let peer_cap = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 62));
    for _ in 0..2 {
        let mut tx = env.pg.db().identity_write().await.unwrap();
        let res = start_address_validation(
            &mut tx,
            open_state.attempts(),
            &policy,
            &StartAddressCodeRequest {
                tenant_id: tenant,
                place_id: None,
                email: &shared_email,
                language: None,
                client_ip: "198.51.100.62",
                idempotency_key: None,
                now,
            },
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert!(
            res.send_mail(
                sender.as_ref(),
                open_state.attempts(),
                open_state.one_time()
            )
            .await
            .unwrap()
        );
    }
    let (st, _, body) = send_json_from(
        &open_app,
        "POST",
        "/v1/auth/email-otp/start",
        peer_cap,
        &[],
        json!({
            "tenant_id": tenant,
            "email": shared_email.key(),
            "purpose": "address_validation"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "3rd send via HTTP must succeed: {body}");

    let (st_http, _, body_http) = send_json_from(
        &open_app,
        "POST",
        "/v1/auth/email-otp/start",
        peer_cap,
        &[],
        json!({
            "tenant_id": tenant,
            "email": shared_email.key(),
            "purpose": "address_validation"
        }),
    )
    .await;
    assert_eq!(
        (st_http, body_http["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited"))
    );

    let mut tx = env.pg.db().identity_write().await.unwrap();
    let tx_capped = start_address_validation(
        &mut tx,
        open_state.attempts(),
        &policy,
        &StartAddressCodeRequest {
            tenant_id: tenant,
            place_id: None,
            email: &shared_email,
            language: None,
            client_ip: "198.51.100.62",
            idempotency_key: None,
            now,
        },
    )
    .await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(tx_capped, Err(AuthError::RateLimited { .. })),
        "tx path must share email_code_network limit with HTTP: {tx_capped:?}"
    );

    // 4. Shared `unknown_address` failure budget for `ExistingAccount` when `tells_unknown_address = true`:
    //    1 probe via tx + 2 probes via HTTP exhaust the 3-failure budget -> both paths return rate_limited.
    let alice_email = Email::parse(ALICE).unwrap();
    let peer_probe = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 63));
    let mut tx = env.pg.db().identity_write().await.unwrap();
    let tx_existing = start_address_validation(
        &mut tx,
        open_state.attempts(),
        &policy,
        &StartAddressCodeRequest {
            tenant_id: tenant,
            place_id: None,
            email: &alice_email,
            language: None,
            client_ip: "198.51.100.63",
            idempotency_key: None,
            now,
        },
    )
    .await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(tx_existing, Err(AuthError::ExistingAccount)),
        "{tx_existing:?}"
    );
    assert_eq!(
        oxi_auth_axum::HttpAuthError::from(tx_existing.unwrap_err()).code,
        "existing_account"
    );

    for _ in 0..2 {
        let (st, _, body) = send_json_from(
            &open_app,
            "POST",
            "/v1/auth/email-otp/start",
            peer_probe,
            &[],
            json!({ "tenant_id": tenant, "email": ALICE, "purpose": "address_validation" }),
        )
        .await;
        assert_eq!(
            (st, body["error"].as_str()),
            (StatusCode::CONFLICT, Some("existing_account"))
        );
    }

    let mut tx = env.pg.db().identity_write().await.unwrap();
    let tx_probe_limited = start_address_validation(
        &mut tx,
        open_state.attempts(),
        &policy,
        &StartAddressCodeRequest {
            tenant_id: tenant,
            place_id: None,
            email: &alice_email,
            language: None,
            client_ip: "198.51.100.63",
            idempotency_key: None,
            now,
        },
    )
    .await;
    tx.rollback().await.unwrap();
    assert!(matches!(
        tx_probe_limited,
        Err(AuthError::RateLimited { .. })
    ));

    let (st_http_limited, _, body_http_limited) = send_json_from(
        &open_app,
        "POST",
        "/v1/auth/email-otp/start",
        peer_probe,
        &[],
        json!({ "tenant_id": tenant, "email": ALICE, "purpose": "address_validation" }),
    )
    .await;
    assert_eq!(
        (st_http_limited, body_http_limited["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("rate_limited"))
    );

    // 5. Shared `email_code` verification failure budget and identical error codes on wrong/expired OTP.
    let peer_verify = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 64));
    let mut tx = env.pg.db().identity_write().await.unwrap();
    let err_tx_1 = verify_address_validation(
        &mut tx,
        open_state.attempts(),
        &policy,
        &VerifyAddressCodeRequest {
            tenant_id: tenant,
            challenge_id: "eotp_nonexistent",
            code: "12345678",
            email: &email_a,
            client_ip: "198.51.100.64",
            now,
        },
    )
    .await;
    tx.rollback().await.unwrap();
    let http_equiv = oxi_auth_axum::HttpAuthError::from(err_tx_1.unwrap_err());
    assert_eq!(
        (http_equiv.status, http_equiv.code),
        (StatusCode::UNAUTHORIZED, "invalid_email_otp")
    );

    for _ in 0..2 {
        let (st, _, body) = send_json_from(
            &open_app,
            "POST",
            "/v1/auth/email-otp/verify",
            peer_verify,
            &[],
            json!({
                "challenge_id": "eotp_nonexistent",
                "purpose": "address_validation",
                "code": "12345678"
            }),
        )
        .await;
        assert_eq!(
            (st, body["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some("invalid_email_otp"))
        );
    }

    let mut tx = env.pg.db().identity_write().await.unwrap();
    let verify_limited = verify_address_validation(
        &mut tx,
        open_state.attempts(),
        &policy,
        &VerifyAddressCodeRequest {
            tenant_id: tenant,
            challenge_id: "eotp_nonexistent",
            code: "12345678",
            email: &email_a,
            client_ip: "198.51.100.64",
            now,
        },
    )
    .await;
    tx.rollback().await.unwrap();
    assert!(
        matches!(verify_limited, Err(AuthError::RateLimited { .. })),
        "verify failure budget must be shared with HTTP: {verify_limited:?}"
    );

    // 6. Existing-account parity on verify when `tells_unknown_address = false`:
    //    HTTP start for active member Alice -> tx verify returns VerifiedAddressCode::ExistingAccount.
    let default_policy = env.state.address_code_policy();
    let (st, started_alice) = ask(&env.app, tenant, ALICE, "address_validation").await;
    assert_eq!(st, StatusCode::OK, "{started_alice}");
    let code_alice = code_in(&letter_to(&env, ALICE).await);
    let mut tx = env.pg.db().identity_write().await.unwrap();
    let verified_alice = verify_address_validation(
        &mut tx,
        env.state.attempts(),
        &default_policy,
        &VerifyAddressCodeRequest {
            tenant_id: tenant,
            challenge_id: started_alice["challenge_id"].as_str().unwrap(),
            code: &code_alice,
            email: &alice_email,
            client_ip: "198.51.100.65",
            now,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(verified_alice, VerifiedAddressCode::ExistingAccount);
}
