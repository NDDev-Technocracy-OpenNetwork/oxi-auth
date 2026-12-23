//! Getting an account back over HTTP.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, SET_COOKIE};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_axum::{DEVICE_COOKIE, start_replacement};
use oxi_auth_core::audit::AuditActor;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::guessing::GuessLimits;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::password::PasswordGate;
use oxi_auth_core::people::{NewMembership, PeopleRules, StartingRole};
use oxi_auth_core::ports::{
    BreachChecker, BreachListKind, BreachLookup, ContactStore, CredentialStore, DynBreachChecker,
    LetterStore, MembershipStore, RecoveryStore,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::recovery::{ContactReplacement, Helper};
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_core::{AuthError, AuthResult};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::support::{
    ALICE, PASSWORD, TestEnv, code_in, enrolled_owner, letter_to, letters_to, send_get, send_json,
    send_json_from, sign_in, totp_code,
};

const NEW_PASSWORD: &str = "quiet orange river at midnight";
/// In the test list of breached passwords.
const LEAKED: &str = "every good boy deserves fudge";

async fn login(app: &Router, tenant: Uuid, email: &str, password: &str) -> (StatusCode, Value) {
    let body = json!({ "tenant_id": tenant, "identifier": email, "password": password });
    let (st, _, answer) = send_json(app, "POST", "/v1/auth/login", &[], body).await;
    (st, answer)
}

async fn verify(app: &Router, challenge: &Value, code: &str) -> (StatusCode, Value) {
    let body = json!({
        "challenge_id": challenge, "purpose": "account_recovery", "code": code
    });
    let (st, _, answer) = send_json(app, "POST", "/v1/auth/email-otp/verify", &[], body).await;
    (st, answer)
}

async fn ask(app: &Router, tenant: Uuid, email: &str) -> Value {
    let body = json!({ "tenant_id": tenant, "email": email, "purpose": "account_recovery" });
    let (st, _, answer) = send_json(app, "POST", "/v1/auth/email-otp/start", &[], body).await;
    assert_eq!(st, StatusCode::OK, "{answer}");
    answer
}

/// Read the letter and exchange its code for the token.
async fn token(env: &TestEnv, tenant: Uuid, email: &str) -> String {
    let started = ask(&env.app, tenant, email).await;
    let code = code_in(&letter_to(env, email).await);
    let (st, answer) = verify(&env.app, &started["challenge_id"], &code).await;
    assert_eq!(st, StatusCode::OK, "{answer}");
    answer["recovery_token"].as_str().unwrap().to_owned()
}

async fn set_password(app: &Router, token: &str, password: &str) -> (StatusCode, Value) {
    let body = json!({ "recovery_token": token, "new_password": password });
    let (st, _, answer) = send_json(app, "POST", "/v1/auth/recovery/password", &[], body).await;
    (st, answer)
}

/// The list of breached passwords cannot be read.
struct NoList;

impl BreachChecker for NoList {
    async fn lookup(&self, _: &SecretString) -> AuthResult<BreachLookup> {
        Err(AuthError::StoreUnavailable("the disk is gone".to_owned()))
    }

    fn list_kind(&self) -> BreachListKind {
        BreachListKind::Test
    }
}

#[tokio::test]
async fn a_forgotten_password_is_replaced_and_the_second_factor_stays() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let owner = enrolled_owner(&env, tenant, ALICE, PASSWORD).await;
    let bearer = [(AUTHORIZATION.as_str(), owner.bearer.as_str())];
    let (st, _, _) = send_get(&env.app, "/v1/auth/me", &bearer).await;
    assert_eq!(st, StatusCode::OK);

    let token = token(&env, tenant, ALICE).await;
    let no_list = env.app_with(|b| {
        let list = Arc::from(DynBreachChecker::new_box(NoList));
        b.password_gate(PasswordGate::new(list, WeakPasswordList::builtin()))
    });
    for (app, password, status, code) in [
        (
            &env.app,
            LEAKED,
            StatusCode::BAD_REQUEST,
            "password_breached",
        ),
        (
            &env.app,
            "qwertyuiopasdfghjkl",
            StatusCode::BAD_REQUEST,
            "password_too_simple_keyboard",
        ),
        (
            &no_list,
            NEW_PASSWORD,
            StatusCode::SERVICE_UNAVAILABLE,
            "password_check_unavailable",
        ),
    ] {
        let (st, answer) = set_password(app, &token, password).await;
        assert_eq!((st, answer["error"].as_str()), (status, Some(code)));
    }
    let (st, _, _) = send_get(&env.app, "/v1/auth/me", &bearer).await;
    assert_eq!(st, StatusCode::OK, "nothing has changed yet");

    let body = json!({ "recovery_token": token, "new_password": NEW_PASSWORD });
    let (st, headers, _) =
        send_json(&env.app, "POST", "/v1/auth/recovery/password", &[], body).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let cookies: Vec<_> = headers.get_all(SET_COOKIE).iter().collect();
    assert_eq!(cookies.len(), 1, "only the mark of the device");
    assert!(cookies[0].to_str().unwrap().starts_with(DEVICE_COOKIE));

    let (st, _, _) = send_get(&env.app, "/v1/auth/me", &bearer).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = login(&env.app, tenant, ALICE, PASSWORD).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, answer) = login(&env.app, tenant, ALICE, NEW_PASSWORD).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{answer}");
    env.clock.advance(Duration::seconds(30));
    let body = json!({
        "mfa_challenge_id": answer["mfa_challenge_id"], "code": totp_code(&env, &owner.secret)
    });
    let (st, _, _) = send_json(&env.app, "POST", "/v1/auth/mfa/complete", &[], body).await;
    assert_eq!(st, StatusCode::OK);

    let (st, answer) = set_password(&env.app, &token, "another quiet orange river").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(answer["error"], "invalid_recovery_token");
}

#[tokio::test]
async fn nobody_learns_who_has_an_account() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;
    let mut answers = Vec::new();
    for email in [ALICE, "nobody@example.test"] {
        let mut started = ask(&env.app, tenant, email).await;
        let challenge = started["challenge_id"].take();
        let wrong = verify(&env.app, &challenge, "00000000").await;
        answers.push((started, wrong));
    }
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0].1.0, StatusCode::UNAUTHORIZED);
}

/// The password must not be made of the name or the address of the person.
#[tokio::test]
async fn the_check_knows_whose_password_it_is() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let email = "zarina.akhmetova@example.test";
    env.member(tenant, email, None, None, false).await;
    let token = token(&env, tenant, email).await;
    let (st, answer) = set_password(&env.app, &token, "zarina.akhmetova").await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{answer}");
}

/// A stranger has locked out new devices. Whoever reads the mail gets in without one more code.
#[tokio::test]
async fn a_new_password_also_opens_the_door_a_stranger_has_closed() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;
    let attempts = RateLimitPolicy::new(50, 900).unwrap();
    let limits = GuessLimits::new(attempts, attempts, attempts, 3).unwrap();
    let app = env.app_with(|b| b.password_limits(limits));
    for _ in 0..3 {
        login(&app, tenant, ALICE, "wrong-password-1").await;
    }
    let (st, _) = login(&app, tenant, ALICE, PASSWORD).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let token = token(&env, tenant, ALICE).await;
    let (st, _) = set_password(&app, &token, NEW_PASSWORD).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _) = login(&app, tenant, ALICE, NEW_PASSWORD).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn an_organization_that_waits_answers_with_its_own_code() {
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
    env.pg.ask_for_confirmation(acme, true).await.unwrap();
    // Asked for at the theatre, which does not wait.
    let token = token(&env, theatre, ALICE).await;
    let (st, _) = set_password(&env.app, &token, NEW_PASSWORD).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, answer) = login(&env.app, acme, ALICE, NEW_PASSWORD).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(answer["error"], "recovery_pending");
    let (st, answer) = login(&env.app, acme, ALICE, PASSWORD).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "a stranger learns nothing");
    assert_eq!(answer["error"], "invalid_credentials");
    let (st, _) = login(&env.app, theatre, ALICE, NEW_PASSWORD).await;
    assert_eq!(st, StatusCode::OK);

    let now = env.clock.now();
    env.pg
        .confirm_recovery(acme, alice.person_id, AuditActor::System, now)
        .await
        .unwrap();
    let (st, _) = login(&env.app, acme, ALICE, NEW_PASSWORD).await;
    assert_eq!(st, StatusCode::OK);
}

struct Lost {
    acme: Uuid,
    alice: Uuid,
    replacement: ContactReplacement,
    env: TestEnv,
}

/// Alice has lost her mail, and an employee of the workspace helps her to a new address.
async fn lost_mail(new: &str) -> Lost {
    let env = TestEnv::start().await;
    let acme = env.tenant("acme").await;
    let alice = env.alice(acme).await.person_id;
    let employee = env
        .member(
            acme,
            "employee@example.test",
            None,
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let lost = env.pg.contacts_of(alice).await.unwrap()[0].id;
    let new: Contact = Email::parse(new).unwrap().into();
    let helper = Helper::Employee {
        tenant_id: acme,
        person_id: employee.person_id,
    };
    Lost {
        replacement: ContactReplacement::new(alice, lost, &new, helper),
        acme,
        alice,
        env,
    }
}

impl Lost {
    async fn start(&self) -> Result<String, &'static str> {
        let site = oxi_auth_axum::Site::new("https://auth.example.test").unwrap();
        start_replacement(&self.env.state, self.acme, &site, self.replacement.clone())
            .await
            .map_err(|err| err.code)
    }
}

#[tokio::test]
async fn a_lost_address_is_replaced_after_the_person_has_proved_the_new_one() {
    let new = "alice.new@example.test";
    let lost = lost_mail(new).await;
    let (env, acme) = (&lost.env, lost.acme);
    env.pg.ask_for_confirmation(acme, true).await.unwrap();
    let old = sign_in(&env.app, acme, ALICE, PASSWORD).await;
    let bearer = [(AUTHORIZATION.as_str(), old.bearer.as_str())];

    let challenge = json!(lost.start().await.unwrap());
    let (st, _, _) = send_get(&env.app, "/v1/auth/me", &bearer).await;
    assert_eq!(st, StatusCode::OK, "nothing changes before the proof");
    let code = code_in(&letter_to(env, new).await);
    let (st, answer) = verify(&env.app, &challenge, &code).await;
    assert_eq!(st, StatusCode::OK, "{answer}");
    let token = answer["recovery_token"].as_str().unwrap();

    let (st, _, _) = send_get(&env.app, "/v1/auth/me", &bearer).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = login(&env.app, acme, ALICE, PASSWORD).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let before = letters_to(env, ALICE).await.len();
    ask(&env.app, acme, ALICE).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(letters_to(env, ALICE).await.len(), before, "no more codes");

    // The employee has just made sure who it is, so the workspace does not wait once more.
    let (st, answer) = set_password(&env.app, token, NEW_PASSWORD).await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{answer}");
    let (st, answer) = login(&env.app, acme, new, NEW_PASSWORD).await;
    assert_eq!(st, StatusCode::OK, "{answer}");
}

#[tokio::test]
async fn an_employee_is_refused_before_a_letter_goes_out_and_again_after_it() {
    let new = "alice.new@example.test";
    let lost = lost_mail(new).await;
    let (env, acme) = (&lost.env, lost.acme);
    let challenge = json!(lost.start().await.unwrap());
    let code = code_in(&letter_to(env, new).await);

    let theatre = env.tenant("theatre").await;
    let both = NewMembership {
        tenant_id: theatre,
        requires_second_factor: false,
        role: None,
    };
    env.pg
        .add_member(lost.alice, both, env.clock.now())
        .await
        .unwrap();
    let (st, answer) = verify(&env.app, &challenge, &code).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(answer["error"], "takes_part_elsewhere");
    assert!(!answer.to_string().contains(&theatre.to_string()));
    let (st, _) = login(&env.app, acme, ALICE, PASSWORD).await;
    assert_eq!(st, StatusCode::OK);

    let sent = letters_to(env, new).await.len();
    assert_eq!(lost.start().await, Err("takes_part_elsewhere"));
    assert_eq!(letters_to(env, new).await.len(), sent);
}

/// A project may choose to say openly who has no account. Then a network cannot ask for ever.
#[tokio::test]
async fn an_unknown_address_is_told_only_when_the_project_wants_it_and_not_without_end() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;
    let app = env.app_with(|b| {
        b.people_rules(PeopleRules {
            tells_unknown_address: true,
            ..PeopleRules::default()
        })
        .network_failures(RateLimitPolicy::new(3, 900).unwrap())
    });
    let start = async |email: String, purpose: &str| {
        let body = json!({ "tenant_id": tenant, "email": email, "purpose": purpose });
        let (st, _, answer) = send_json(&app, "POST", "/v1/auth/email-otp/start", &[], body).await;
        (st, answer["error"].as_str().map(str::to_owned))
    };
    for _ in 0..5 {
        let known = start(ALICE.to_owned(), "account_recovery").await;
        assert_ne!(known.0, StatusCode::NOT_FOUND, "{known:?}");
    }
    for (guess, purpose) in ["account_recovery", "sign_in", "device_confirmation"]
        .into_iter()
        .enumerate()
    {
        let unknown = start(format!("nobody-{guess}@example.test"), purpose).await;
        let expected = Some("address_unknown".to_owned());
        assert_eq!(unknown, (StatusCode::NOT_FOUND, expected));
    }
    let (st, _) = start("nobody-3@example.test".to_owned(), "account_recovery").await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
}

/// signing out everywhere, changing/resetting password, and removing/replacing a
/// contact must cancel all unfinished codes and recovery tokens of the person in the same
/// transaction.
#[tokio::test]
async fn sign_out_password_change_and_contact_changes_cancel_unfinished_codes_and_tokens() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let mut ip_octet: u8 = 10;

    let ask_code = |email: String, ip: u8| {
        let app = &env.app;
        let env_ref = &env;
        async move {
            let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, ip));
            let body = json!({
                "tenant_id": tenant, "email": email, "purpose": "account_recovery"
            });
            let (st, _, started) =
                send_json_from(app, "POST", "/v1/auth/email-otp/start", peer, &[], body).await;
            assert_eq!(st, StatusCode::OK, "{started}");
            let code = code_in(&letter_to(env_ref, &email).await);
            (started["challenge_id"].clone(), code)
        }
    };
    let get_token = |email: String, ip: u8| {
        let app = &env.app;
        async move {
            let (id, code) = ask_code(email, ip).await;
            let (st, answer) = verify(app, &id, &code).await;
            assert_eq!(st, StatusCode::OK, "{answer}");
            answer["recovery_token"].as_str().unwrap().to_owned()
        }
    };

    // 1. "Sign out everywhere" cancels pending recovery code and recovery token.
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let (code_id, code_val) = ask_code(ALICE.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    let rec_tok = get_token(ALICE.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/logout",
        &[(AUTHORIZATION.as_str(), &session.bearer)],
        json!({ "revoke_all_sessions": true }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, answer) = verify(&env.app, &code_id, &code_val).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "sign out everywhere must cancel pending codes: {answer}"
    );
    let (st, answer) = set_password(&env.app, &rec_tok, NEW_PASSWORD).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "sign out everywhere must cancel pending recovery tokens: {answer}"
    );

    // 2. Password reset cancels other pending codes and recovery tokens.
    let (code_id, code_val) = ask_code(ALICE.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    let winner_tok = get_token(ALICE.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    let other_tok = get_token(ALICE.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    let (st, answer) = set_password(&env.app, &winner_tok, NEW_PASSWORD).await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{answer}");
    let (st, answer) = verify(&env.app, &code_id, &code_val).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "password reset must cancel pending codes: {answer}"
    );
    let (st, answer) = set_password(&env.app, &other_tok, "another quiet orange river").await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "password reset must cancel other recovery tokens: {answer}"
    );

    // 2b. Direct `set_password` also cancels pending codes and recovery tokens.
    let (code_id, code_val) = ask_code(ALICE.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    let rec_tok = get_token(ALICE.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    let pw2 = "bright copper lantern on hill";
    let pw2_hash = env.hash(pw2).await;
    env.pg
        .set_password(
            alice.person_id,
            SecretString::new(pw2_hash),
            false,
            &Occasion::at(env.clock.now()),
        )
        .await
        .unwrap();
    let (st, answer) = verify(&env.app, &code_id, &code_val).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "set_password must cancel pending codes: {answer}"
    );
    let (st, answer) = set_password(&env.app, &rec_tok, NEW_PASSWORD).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "set_password must cancel pending tokens: {answer}"
    );

    // 3a. Immediate removal of a fresh contact (204 No Content) cancels pending codes and
    // recovery tokens right away.
    let second_email = "alice.second@example.test";
    let second_contact: Contact = Email::parse(second_email).unwrap().into();
    let added = env
        .pg
        .add_contact(alice.person_id, &second_contact, env.clock.now())
        .await
        .unwrap();
    env.pg
        .confirm_contact(alice.person_id, added.id, &Occasion::at(env.clock.now()))
        .await
        .unwrap();
    let third_email = "alice.third@example.test";
    let third_contact: Contact = Email::parse(third_email).unwrap().into();
    let fresh_third = env
        .pg
        .add_contact(alice.person_id, &third_contact, env.clock.now())
        .await
        .unwrap();
    env.pg
        .confirm_contact(
            alice.person_id,
            fresh_third.id,
            &Occasion::at(env.clock.now()),
        )
        .await
        .unwrap();
    let (code_id, code_val) = ask_code(ALICE.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    let rec_tok = get_token(ALICE.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    let session = sign_in(&env.app, tenant, second_email, pw2).await;
    let (st, _, answer) = send_json(
        &env.app,
        "DELETE",
        &format!("/v1/auth/contacts/{}", fresh_third.id),
        &[(AUTHORIZATION.as_str(), &session.bearer)],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{answer}");
    let (st, answer) = verify(&env.app, &code_id, &code_val).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "immediate remove_contact must cancel pending codes: {answer}"
    );
    let (st, answer) = set_password(&env.app, &rec_tok, NEW_PASSWORD).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "immediate remove_contact must cancel pending recovery tokens: {answer}"
    );

    // 3b. Removing an older contact (>7 days) with a password-only session is scheduled under
    // "older wins over newer" (202 Accepted with `leaves_at`), and completing the scheduled
    // removal at `leaves_at` cancels pending codes and recovery tokens.
    env.clock.advance(Duration::days(8));
    let contacts = env.pg.contacts_of(alice.person_id).await.unwrap();
    let first_id = contacts
        .iter()
        .find(|c| c.contact.key() == ALICE)
        .unwrap()
        .id;
    let session = sign_in(&env.app, tenant, second_email, pw2).await;
    let (st, _, answer) = send_json(
        &env.app,
        "DELETE",
        &format!("/v1/auth/contacts/{first_id}"),
        &[(AUTHORIZATION.as_str(), &session.bearer)],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{answer}");
    let leaves_at: DateTime<Utc> = answer["leaves_at"]
        .as_str()
        .expect("scheduled removal must return leaves_at")
        .parse()
        .unwrap();
    env.clock
        .advance((leaves_at - env.clock.now()) - Duration::minutes(1));
    let (sched_code_id, sched_code_val) = ask_code(ALICE.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    let sched_rec_tok = get_token(ALICE.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    env.clock.advance(Duration::minutes(1));
    assert_eq!(
        env.pg
            .finish_leaving_entrances(env.clock.now())
            .await
            .unwrap(),
        1
    );
    let (st, answer) = verify(&env.app, &sched_code_id, &sched_code_val).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "completing scheduled contact removal must cancel pending codes: {answer}"
    );
    let (st, answer) = set_password(&env.app, &sched_rec_tok, NEW_PASSWORD).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "completing scheduled contact removal must cancel pending recovery tokens: {answer}"
    );

    // 4. Replacing a lost contact cancels older codes & tokens while the freshly issued
    // replacement recovery token still works.
    let employee = env
        .member(
            tenant,
            "employee@example.test",
            None,
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let (code_lost_id, code_lost_val) = ask_code(second_email.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    let tok_lost = get_token(second_email.to_owned(), {
        ip_octet += 1;
        ip_octet
    })
    .await;
    let replaced_email = "alice.replaced@example.test";
    let replacement = ContactReplacement::new(
        alice.person_id,
        added.id,
        &Email::parse(replaced_email).unwrap().into(),
        Helper::Employee {
            tenant_id: tenant,
            person_id: employee.person_id,
        },
    );
    let site = oxi_auth_axum::Site::new("https://auth.example.test").unwrap();
    let repl_challenge = json!(
        start_replacement(&env.state, tenant, &site, replacement)
            .await
            .unwrap()
    );
    let repl_code = code_in(&letter_to(&env, replaced_email).await);
    let (st, answer) = verify(&env.app, &repl_challenge, &repl_code).await;
    assert_eq!(st, StatusCode::OK, "{answer}");
    let fresh_tok = answer["recovery_token"].as_str().unwrap();

    let (st, answer) = verify(&env.app, &code_lost_id, &code_lost_val).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "replace_contact must cancel older pending codes: {answer}"
    );
    let (st, answer) = set_password(&env.app, &tok_lost, NEW_PASSWORD).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "replace_contact must cancel older pending tokens: {answer}"
    );
    let (st, answer) = set_password(&env.app, fresh_tok, NEW_PASSWORD).await;
    assert_eq!(
        st,
        StatusCode::NO_CONTENT,
        "new recovery token issued after replace_contact must work: {answer}"
    );
}

/// (defense in depth): even if a recovery code or recovery token is still present,
/// using it must verify that the address is still a confirmed sign-in contact of the person.
#[tokio::test]
async fn recovery_refuses_an_address_that_is_no_longer_a_proved_contact_of_the_person() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let backup: Contact = Email::parse("backup@example.test").unwrap().into();
    let added = env
        .pg
        .add_contact(alice.person_id, &backup, env.clock.now())
        .await
        .unwrap();
    env.pg
        .confirm_contact(alice.person_id, added.id, &Occasion::at(env.clock.now()))
        .await
        .unwrap();

    // Obtain both a pending code and a recovery token for ALICE.
    let started = ask(&env.app, tenant, ALICE).await;
    let code = code_in(&letter_to(&env, ALICE).await);
    let rec_token = token(&env, tenant, ALICE).await;

    // Remove ALICE directly from `contact` (testing the ownership check itself, independent of
    // `remove_contact` cancellation) and re-add it unverified.
    env.execute_as_identity(
        sqlx::query("DELETE FROM contact WHERE person_id = $1 AND value_key = $2")
            .bind(alice.person_id)
            .bind(ALICE),
    )
    .await
    .unwrap();
    env.pg
        .add_contact(
            alice.person_id,
            &Email::parse(ALICE).unwrap().into(),
            env.clock.now(),
        )
        .await
        .unwrap();

    let (st, answer) = verify(&env.app, &started["challenge_id"], &code).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "unverified/removed email must not exchange a recovery code: {answer}"
    );
    assert!(answer.get("recovery_token").is_none());

    let (st, answer) = set_password(&env.app, &rec_token, NEW_PASSWORD).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "unverified/removed email must not reset password with recovery token: {answer}"
    );
    assert_eq!(answer["error"], "invalid_recovery_token");
}

#[tokio::test]
async fn another_site_cannot_recognize_or_spend_a_recovery_token() {
    let env = TestEnv::start().await;
    let a = env.tenant("a").await;
    let b = env.tenant("b").await;
    env.alice(a).await;
    let app = env.app_with(|builder| builder.sites(super::sites::two_sites(a, b)));
    let pass = token(&env, a, ALICE).await;
    let reset = async |host: &str, token: &str| {
        send_json(
            &app,
            "POST",
            "/v1/auth/recovery/password",
            &[("host", host)],
            json!({"recovery_token": token, "new_password": NEW_PASSWORD}),
        )
        .await
    };
    let (status, _, body) = reset("b.example", &pass).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_recovery_token");
    assert_eq!(body, reset("b.example", "missing").await.2);
    assert_eq!(reset("a.example", &pass).await.0, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn replacement_refuses_before_membership_lookup_and_keeps_operator_notes_private() {
    let lost = lost_mail("new@example.org").await;
    let other = lost.env.tenant("other").await;
    let site = oxi_auth_axum::Site::new("https://a.example")
        .unwrap()
        .of_place(lost.acme, lost.acme);
    let phone = Contact::parse("+12025550100", "KZ".parse().unwrap()).unwrap();
    let replacement = ContactReplacement::new(
        lost.alice,
        lost.replacement.lost,
        &phone,
        lost.replacement.helper,
    );
    let err = start_replacement(&lost.env.state, lost.acme, &site, replacement)
        .await
        .unwrap_err();
    assert_eq!(err.code, "invalid_request");
    assert_eq!(err.message, "an email address is required");
    let mut missing = lost.replacement.clone();
    missing.person_id = Uuid::now_v7();
    let err = start_replacement(&lost.env.state, other, &site, missing.clone())
        .await
        .unwrap_err();
    assert_eq!(err.code, "invalid_credentials");
    let err = start_replacement(&lost.env.state, lost.acme, &site, missing)
        .await
        .unwrap_err();
    assert_eq!(err.code, "not_found");
    assert_eq!(err.message, "not found");
}
