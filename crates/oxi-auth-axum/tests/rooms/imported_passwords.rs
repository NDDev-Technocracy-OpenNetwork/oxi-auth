//! Sign-in of people whose password came from an older project. The hashes were made by pwdlib and
//! argon2-cffi from invented passwords.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use oxi_auth_axum::{AuthRouterState, DEVICE_COOKIE, build_router};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::Email;
use oxi_auth_core::import::{
    ImportKey, ImportedContact, ImportedMembership, ImportedPassword, ImportedPerson,
    ImportedState, Standing,
};
use oxi_auth_core::imported_password::mark_imported_hash;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::password::{Argon2Policy, PasswordGate};
use oxi_auth_core::people::{EntranceUse, NewContact, NewMembership, NewPerson, StartingRole};
use oxi_auth_core::ports::{
    BreachChecker, BreachListKind, BreachLookup, ContactStore, CredentialStore, DynBreachChecker,
    ImportStore, PeopleStore, SessionStore,
};
use oxi_auth_core::sign_in::SignInRules;
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_core::{AuthError, SecretString};
use oxi_auth_pg::store::{create_member, redeem_address_proof};
use oxi_auth_providers::TokioPasswordHasher;
use oxi_auth_providers::password_pool::DEFAULT_MAX_WAIT;
use serde_json::{Value, json};
use tokio::sync::OnceCell;
use uuid::Uuid;

use crate::support::{
    ALICE, TestAuthBuilder, TestEnv, code_in, enroll_totp, extract_named_cookie_pair, letter_to,
    letters_to, send_json, sign_in,
};

const OLD: &str = "synthetic-old-pass";
const ARGON_64M: &str = "$argon2id$v=19$m=65536,t=3,p=4$hzpeG1ewfhotWhnfvkohJg$Mo200aFVMaeY0hOLNLOAT70nC9j6fIPLVFgNE/m7lh8";
const ARGON_19M: &str = "$argon2id$v=19$m=19456,t=2,p=1$LWfeXXu26gQG/y2ZWsYNeg$+PXkRzltWAcIGoncixdl0zZsKlGQsc0byUh21eggsoY";
/// Nobody has such hashes any more, and they are not accepted.
const BCRYPT: &str = "$2b$12$OqeR8ZRZm6P4mGBKXIM1XuZOgpS0nwfDCeXfI7XT.f4Vsuwcpb5K6";
/// 8 characters, shorter than a new password may be here.
const SHORT: (&str, &str) = (
    "old8char",
    "$argon2id$v=19$m=1024,t=1,p=1$KDgS4bu9aBzpeYh5Stw9Pg$nxfl4b9iWmVZQdXLXDBTLT5kghesSur3/YuO/Cx/aio",
);
/// In the test list of breached passwords.
const LEAKED: (&str, &str) = (
    "every good boy deserves fudge",
    "$argon2id$v=19$m=1024,t=1,p=1$u1R49cNS/c40s/HCyoh/XQ$70cQcE9ZvuZcEhlACMu0kue5IRE50Ybv+sl2YiLi0ys",
);
/// One for all tests: it measures the time of an answer when it is made.
static HASHER: OnceCell<TokioPasswordHasher> = OnceCell::const_new();

/// The server of a project that has moved: imported passwords are on.
async fn moved_state_with(
    env: &TestEnv,
    tune: impl FnOnce(TestAuthBuilder) -> TestAuthBuilder,
) -> Arc<AuthRouterState> {
    let hasher = HASHER
        .get_or_init(|| async {
            TokioPasswordHasher::new(Argon2Policy::owasp_default(), 4, DEFAULT_MAX_WAIT)
                .unwrap()
                .with_imported_passwords()
                .await
                .unwrap()
        })
        .await;
    env.state_with(|b| tune(b.password_hasher(hasher.clone())))
}

async fn moved_with(
    env: &TestEnv,
    tune: impl FnOnce(TestAuthBuilder) -> TestAuthBuilder,
) -> Router {
    build_router(moved_state_with(env, tune).await)
}

async fn moved(env: &TestEnv) -> Router {
    moved_with(env, |b| b).await
}

async fn person(
    env: &TestEnv,
    tenant: Uuid,
    email: &str,
    stored: Option<String>,
    requires_second_factor: bool,
) -> Uuid {
    let person = NewPerson {
        contacts: vec![NewContact::imported(
            Email::parse(email).unwrap().into(),
            env.clock.now(),
        )],
        password_hash: stored.map(SecretString::new),
        ..NewPerson::default()
    };
    let membership = NewMembership {
        tenant_id: tenant,
        requires_second_factor,
        role: Some(StartingRole::OwnerByServer),
    };
    env.pg
        .create_member(person, membership, env.clock.now())
        .await
        .unwrap()
        .person_id
}

fn waiting_person(tenant: Uuid, addr: &str, now: chrono::DateTime<chrono::Utc>) -> ImportedPerson {
    ImportedPerson {
        id: Uuid::now_v7(),
        state: ImportedState::Active,
        display_name: None,
        locale: Some("en".to_owned()),
        created_at: now,
        contacts: vec![ImportedContact {
            contact: Email::parse(addr).unwrap().into(),
            standing: Standing::Typed,
        }],
        password: ImportedPassword::from_hash(ARGON_64M),
        password_version: Some(1),
        memberships: vec![ImportedMembership {
            tenant_id: tenant,
            suspended: false,
            requires_second_factor: false,
            roles: Vec::new(),
        }],
        consents: Vec::new(),
        left_out: Vec::new(),
    }
}

/// The stored hash and the version of the password.
async fn stored(env: &TestEnv, tenant: Uuid, email: &str) -> (String, u64) {
    let password = env
        .pg
        .find_for_password(tenant, &Email::parse(email).unwrap().into())
        .await
        .unwrap()
        .and_then(|subject| subject.password)
        .unwrap();
    (password.hash.expose_secret().to_owned(), password.version)
}

fn imported(hash: &str) -> String {
    mark_imported_hash(hash).expect("the hash is accepted")
}

async fn login(app: &Router, tenant: Uuid, login: &str, password: &str) -> (StatusCode, Value) {
    let (status, _, body) = send_json(
        app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({ "tenant_id": tenant, "identifier": login, "password": password }),
    )
    .await;
    (status, body)
}

#[tokio::test]
async fn a_person_signs_in_after_the_move_and_notices_nothing() {
    let env = TestEnv::start().await;
    let app = moved(&env).await;
    let tenant = env.tenant("tenant-a").await;
    for (name, password, hash) in [
        ("argon@example.test", OLD, ARGON_64M),
        ("argon19m@example.test", OLD, ARGON_19M),
        ("short@example.test", SHORT.0, SHORT.1),
    ] {
        person(&env, tenant, name, mark_imported_hash(hash), false).await;
        let (status, _) = login(&app, tenant, name, "a wrong password").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(stored(&env, tenant, name).await, (imported(hash), 1));

        let (status, body) = login(&app, tenant, name, password).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.get("password_change_advised").is_none(), "{body}");
        // It is the same password, so its version stays.
        let (own, version) = stored(&env, tenant, name).await;
        assert_eq!(version, 1);
        assert!(own.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{own}");

        // From now on the person needs nothing imported: the ordinary server knows them.
        sign_in(&env.app, tenant, name, password).await;
        assert_eq!(stored(&env, tenant, name).await, (own, 1));
    }
}

#[tokio::test]
async fn what_is_not_a_password_refuses_like_an_unknown_login() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let marks = [
        "!erased:4f2c1a",
        "",
        "imported:",
        "imported:!erased:4f2c1a",
        BCRYPT,
        "imported:$2b$12$OqeR8ZRZm6P4mGBKXIM1XuZOgpS0nwfDCeXfI7XT.f4Vsuwcpb5K6",
        "\u{fffd}$$",
    ];
    // Persistence itself rejects empty password hashes with `WeakPasswordHash`.
    let empty_reject = env
        .pg
        .create_member(
            NewPerson {
                contacts: vec![NewContact::imported(
                    Email::parse("empty-reject@example.test").unwrap().into(),
                    env.clock.now(),
                )],
                password_hash: Some(SecretString::new("")),
                ..NewPerson::default()
            },
            NewMembership {
                tenant_id: tenant,
                requires_second_factor: false,
                role: Some(StartingRole::OwnerByServer),
            },
            env.clock.now(),
        )
        .await;
    assert!(
        matches!(empty_reject, Err(AuthError::WeakPasswordHash(_))),
        "empty stored hash must be refused on create_member: {empty_reject:?}"
    );

    // Even if a corrupt or non-password string already sits in `password_credential`, login
    // refuses identically to an unknown account.
    for (i, text) in marks.iter().enumerate() {
        let name = format!("person{i}@example.test");
        let user_id = person(&env, tenant, &name, None, false).await;
        env.execute_as_identity(
            sqlx::query(
                "INSERT INTO password_credential (person_id, hash, changed_at) VALUES ($1, $2, $3)",
            )
            .bind(user_id)
            .bind(*text)
            .bind(env.clock.now()),
        )
        .await
        .unwrap();
    }
    // Typing the stored text itself opens nothing either. Without imported passwords that is quick.
    for (app, typed_text) in [(moved(&env).await, false), (env.app.clone(), true)] {
        let unknown = login(&app, tenant, "nobody@example.test", OLD).await;
        assert_eq!(unknown.0, StatusCode::UNAUTHORIZED);
        for (i, text) in marks.iter().enumerate() {
            let name = format!("person{i}@example.test");
            assert_eq!(login(&app, tenant, &name, OLD).await, unknown, "{text}");
            if typed_text {
                assert_eq!(login(&app, tenant, &name, text).await, unknown, "{text}");
            }
        }
    }
}

/// The new password is saved while the old one is still being checked.
#[tokio::test]
async fn a_password_changed_during_the_sign_in_is_not_lost() {
    let env = TestEnv::start().await;
    let app = moved(&env).await;
    let tenant = env.tenant("tenant-a").await;
    let user = person(&env, tenant, ALICE, mark_imported_hash(ARGON_64M), false).await;
    let new = env.hash("copper lantern quiet river").await;

    let old_sign_in = login(&app, tenant, ALICE, OLD);
    let change = async {
        // The answer waits for a good part of a second, and the hash is read at its beginning.
        tokio::time::sleep(Duration::from_millis(60)).await;
        let hash = SecretString::new(new.clone());
        env.pg
            .set_password(user, hash, false, &Occasion::at(env.clock.now()))
            .await
            .unwrap();
    };
    let ((status, _), ()) = tokio::join!(old_sign_in, change);
    // Either answer is fine here. What counts is the password that stays.
    assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(stored(&env, tenant, ALICE).await, (new, 2));
    let (status, _) = login(&app, tenant, ALICE, OLD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    sign_in(&app, tenant, ALICE, "copper lantern quiet river").await;
}

#[tokio::test]
async fn a_leaked_password_signs_in_with_the_advice_to_change_it() {
    let env = TestEnv::start().await;
    let app = moved(&env).await;
    let tenant = env.tenant("tenant-a").await;

    person(&env, tenant, ALICE, mark_imported_hash(LEAKED.1), false).await;
    // The advice stays after the hash has become our own.
    for _ in 0..2 {
        let (status, body) = login(&app, tenant, ALICE, LEAKED.0).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["password_change_advised"], true);
    }
    // A wrong password gets no advice.
    let (_, body) = login(&app, tenant, ALICE, "another wrong password").await;
    assert!(!body.to_string().contains("advised"), "{body}");

    // With a second factor the advice comes in the answer to the password.
    let signed = sign_in(&app, tenant, ALICE, LEAKED.0).await;
    enroll_totp(&env, &signed.bearer).await;
    let (status, body) = login(&app, tenant, ALICE, LEAKED.0).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["mfa_required"], true);
    assert_eq!(body["password_change_advised"], true);
    assert!(
        stored(&env, tenant, ALICE)
            .await
            .0
            .starts_with("$argon2id$")
    );

    let enforced = "enforced@example.test";
    person(&env, tenant, enforced, mark_imported_hash(LEAKED.1), true).await;
    // With default SignInRules (email_code_counts = true), a verified email counts as a second
    // step, so the server asks for an email code with the advice attached.
    let (status, body) = login(&app, tenant, enforced, LEAKED.0).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["mfa_required"], true, "{body}");
    assert!(
        body["methods"]
            .as_array()
            .is_some_and(|methods| methods.iter().any(|method| method == "email_code")),
        "{body}"
    );
    assert_eq!(body["password_change_advised"], true, "{body}");

    // When email codes do not count as a second step, the same person must enroll a second factor
    // first, and the advice still accompanies the enrollment challenge.
    let strict_app = moved_with(&env, |b| {
        b.sign_in_rules(SignInRules {
            email_code_counts: false,
            ..SignInRules::default()
        })
    })
    .await;
    let (status, body) = login(&strict_app, tenant, enforced, LEAKED.0).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["mfa_enrollment_required"], true, "{body}");
    assert_eq!(body["password_change_advised"], true, "{body}");
}

#[tokio::test]
async fn a_breach_list_that_does_not_answer_never_blocks_a_sign_in() {
    /// A project's own checker whose backend is down.
    struct Unreachable;
    impl BreachChecker for Unreachable {
        async fn lookup(&self, _password: &SecretString) -> Result<BreachLookup, AuthError> {
            Err(AuthError::StoreUnavailable("connection refused".to_owned()))
        }
        fn list_kind(&self) -> BreachListKind {
            BreachListKind::Production
        }
    }
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let app = env.app_with(|b| {
        b.password_gate(PasswordGate::new(
            Arc::from(DynBreachChecker::new_box(Unreachable)),
            WeakPasswordList::builtin(),
        ))
    });
    let (status, body) = login(&app, tenant, ALICE, crate::support::PASSWORD).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.get("password_change_advised").is_none(), "{body}");
}

/// A closed account answers like an unknown login and keeps its old hash.
#[tokio::test]
async fn a_closed_account_stays_closed_for_the_right_old_password() {
    let env = TestEnv::start().await;
    let app = moved(&env).await;
    let tenant = env.tenant("tenant-a").await;
    let user = person(&env, tenant, ALICE, mark_imported_hash(ARGON_64M), false).await;
    env.execute_as_tenant(
        tenant,
        sqlx::query("UPDATE membership SET status = 'suspended' WHERE person_id = $1").bind(user),
    )
    .await
    .unwrap();
    let unknown = login(&app, tenant, "nobody@example.test", OLD).await;
    assert_eq!(unknown.0, StatusCode::UNAUTHORIZED);
    assert_eq!(login(&app, tenant, ALICE, OLD).await, unknown);
    assert_eq!(stored(&env, tenant, ALICE).await, (imported(ARGON_64M), 1));
}

/// People moved from an older system with an unproved email (`awaits_proof`) must prove the
/// mailbox together with their old password before a session opens, and signup address validation
/// signals `older_account: true` so the UI can offer either signing in or creating a new account.
#[tokio::test]
async fn an_unproved_imported_address_requires_old_password_and_code_together() {
    let env = TestEnv::start().await;
    let app = moved(&env).await;
    let tenant = env.tenant("acme").await;
    let now = env.clock.now();
    let import_key = ImportKey::new(&SecretString::new("import-salt-test")).unwrap();

    let unproved_email = "unproved@example.test";
    let waiting_email = "waiting@example.test";
    let first = waiting_person(tenant, unproved_email, now);
    let second = waiting_person(tenant, waiting_email, now);
    env.pg
        .import_people(&import_key, &[first.clone(), second], now)
        .await
        .unwrap();

    // 1. Wrong password answers 401 invalid_credentials without sending any mail.
    let (status, body) = login(&app, tenant, unproved_email, "wrong-password").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_credentials");
    assert!(letters_to(&env, unproved_email).await.is_empty());

    // 2. Right old password opens no session yet: sends a verification code and returns 403
    // `address_proof_required` with `challenge_id`.
    let (status, headers, body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": unproved_email, "password": OLD }),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "address_proof_required");
    assert!(headers.get(SET_COOKIE).is_none());
    assert!(body.get("access_token").is_none());
    let challenge_id = body["challenge_id"].as_str().expect("challenge_id");
    assert!(body["expires_in_secs"].as_u64().unwrap_or(0) > 0);
    // Hash is not upgraded before the address is proved.
    assert_eq!(
        stored(&env, tenant, unproved_email).await,
        (imported(ARGON_64M), 1)
    );

    // 3. Verify the code via the regular `/v1/auth/email-otp/verify` endpoint (`address_validation`).
    let code = code_in(&letter_to(&env, unproved_email).await);
    let (st, _, wrong_code) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": challenge_id,
            "purpose": "address_validation",
            "code": "00000000",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{wrong_code}");

    let (st, _, verified) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": challenge_id,
            "purpose": "address_validation",
            "code": code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{verified}");
    assert_eq!(verified["verified"], true);
    assert!(verified["contact_id"].is_string());

    let contacts = env.pg.contacts_of(first.id).await.unwrap();
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].used_for, EntranceUse::SignIn);
    assert!(contacts[0].verified_at.is_some() && contacts[0].is_primary);

    // 4. Repeating the login with the same password opens a session and upgrades the old hash.
    let (status, headers, body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": unproved_email, "password": OLD }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["access_token"].is_string());
    assert!(headers.get(SET_COOKIE).is_some());
    let (upgraded, version) = stored(&env, tenant, unproved_email).await;
    assert_eq!(version, 1);
    assert!(upgraded.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));

    // 5. Signup address validation on `waiting_email` reports `older_account: true` alongside
    // `address_proof`, whereas a brand-new address omits `older_account`.
    let prove_via_signup = async |addr: &str| {
        let (st, _, started) = send_json(
            &app,
            "POST",
            "/v1/auth/email-otp/start",
            &[],
            json!({
                "tenant_id": tenant,
                "email": addr,
                "purpose": "address_validation",
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let code = code_in(&letter_to(&env, addr).await);
        let (st, _, answer) = send_json(
            &app,
            "POST",
            "/v1/auth/email-otp/verify",
            &[],
            json!({
                "challenge_id": started["challenge_id"],
                "purpose": "address_validation",
                "code": code,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{answer}");
        answer
    };
    let brand_new = prove_via_signup("brandnew@example.test").await;
    assert_eq!(brand_new["existing_account"], false);
    assert!(brand_new.get("older_account").is_none(), "{brand_new}");
    assert!(brand_new["address_proof"].is_string());

    let waiting_ans = prove_via_signup(waiting_email).await;
    assert_eq!(waiting_ans["existing_account"], false);
    assert_eq!(waiting_ans["older_account"], true, "{waiting_ans}");
    let proof_token = waiting_ans["address_proof"]
        .as_str()
        .expect("address_proof");

    // 6. If the mailbox owner chooses "new account" instead of the older password, creating the
    // new verified person claims the address so the older `awaits_proof` account can no longer
    // sign in via that email.
    let mut tx = env.pg.db().identity_write().await.unwrap();
    let proved = redeem_address_proof(&mut tx, tenant, proof_token, now)
        .await
        .unwrap();
    let newcomer = NewPerson {
        contacts: vec![NewContact::proved(proved)],
        ..NewPerson::default()
    };
    let membership = NewMembership {
        tenant_id: tenant,
        requires_second_factor: false,
        role: None,
    };
    create_member(&mut tx, newcomer, membership, now)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let (status, body) = login(&app, tenant, waiting_email, OLD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_credentials");
}

#[tokio::test]
async fn staff_admin_requires_separate_email_mfa_after_imported_address_proof() {
    let env = TestEnv::start().await;
    let app = moved_with(&env, |b| b.sign_in_rules(SignInRules::staff_admin())).await;
    let tenant = env.tenant("staff").await;
    let now = env.clock.now();
    let waiting = waiting_person(tenant, ALICE, now);
    let person_id = waiting.id;
    let import_key = ImportKey::new(&SecretString::new("import-salt-test")).unwrap();
    env.pg
        .import_people(&import_key, &[waiting], now)
        .await
        .unwrap();

    let contacts = env.pg.contacts_of(person_id).await.unwrap();
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].used_for, EntranceUse::AwaitsProof);
    assert!(contacts[0].verified_at.is_none());
    let original = stored(&env, tenant, ALICE).await;
    assert!(original == (imported(ARGON_64M), 1));
    let sessions = async || {
        env.pg
            .sessions_of(person_id, env.clock.now())
            .await
            .unwrap()
    };
    assert!(sessions().await.is_empty());
    let pending = async |headers: &HeaderMap, body: &Value, existing: usize| {
        assert!(!headers.contains_key(SET_COOKIE));
        for field in ["access_token", "refresh_token", "session_id"] {
            assert!(body.get(field).is_none(), "unexpected {field}");
        }
        assert_eq!(sessions().await.len(), existing);
    };

    let password = json!({ "tenant_id": tenant, "identifier": ALICE, "password": OLD });
    let (status, headers, proof) =
        send_json(&app, "POST", "/v1/auth/login", &[], password.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(proof["error"] == "address_proof_required");
    pending(&headers, &proof, 0).await;
    let awaiting = env.pg.contacts_of(person_id).await.unwrap();
    assert!(awaiting[0].verified_at.is_none());
    assert!(stored(&env, tenant, ALICE).await == original);
    let letters = letters_to(&env, ALICE).await;
    assert_eq!(letters.len(), 1);
    let proof_id = proof["challenge_id"].as_str().unwrap();
    let (status, headers, verified) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": proof_id,
            "purpose": "address_validation",
            "code": code_in(&letters[0]),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(verified["verified"] == true);
    assert!(verified["contact_id"] == json!(contacts[0].id));
    pending(&headers, &verified, 0).await;
    let proved = env.pg.contacts_of(person_id).await.unwrap();
    assert_eq!(proved.len(), 1);
    assert!(proved[0].id == contacts[0].id);
    assert_eq!(proved[0].used_for, EntranceUse::SignIn);
    assert!(proved[0].verified_at.is_some() && proved[0].is_primary);
    assert!(stored(&env, tenant, ALICE).await == original);

    // Repeat the full sign-in with the device cookie from the first session.
    let mut device = None;
    let mut previous_email_id = proof_id.to_owned();
    for existing in 0..2 {
        let cookies = device.as_deref().map(|pair| (COOKIE.as_str(), pair));
        let (status, headers, step) = send_json(
            &app,
            "POST",
            "/v1/auth/login",
            cookies.as_slice(),
            password.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(step["mfa_required"] == true);
        assert!(step["methods"] == json!(["email_code"]));
        pending(&headers, &step, existing).await;
        let (hash, version) = stored(&env, tenant, ALICE).await;
        assert!(hash.starts_with("$argon2id$"));
        assert_eq!(version, 1);
        assert_eq!(letters_to(&env, ALICE).await.len(), existing + 1);

        let mfa_id = step["mfa_challenge_id"].as_str().unwrap();
        let (status, headers, started) = send_json(
            &app,
            "POST",
            "/v1/auth/mfa/email/start",
            cookies.as_slice(),
            json!({ "mfa_challenge_id": mfa_id }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        pending(&headers, &started, existing).await;
        let email_id = started["email_challenge_id"].as_str().unwrap();
        assert!(email_id != previous_email_id);
        previous_email_id = email_id.to_owned();
        let letters = letters_to(&env, ALICE).await;
        assert_eq!(letters.len(), existing + 2);

        let (status, headers, signed) = send_json(
            &app,
            "POST",
            "/v1/auth/mfa/complete",
            cookies.as_slice(),
            json!({
                "mfa_challenge_id": mfa_id,
                "email_challenge_id": email_id,
                "email_code": code_in(letters.last().unwrap()),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(signed["access_token"].is_string());
        assert!(signed["person_id"] == json!(person_id));
        extract_named_cookie_pair(&headers, "__Host-oxi_refresh");
        device = Some(extract_named_cookie_pair(&headers, DEVICE_COOKIE));
        let active = sessions().await;
        assert_eq!(active.len(), existing + 1);
        assert!(active.iter().any(|s| signed["session_id"] == json!(s.id)));
        assert!(stored(&env, tenant, ALICE).await == (hash, version));
        assert_eq!(letters_to(&env, ALICE).await.len(), existing + 2);
    }
}

#[tokio::test]
async fn staff_admin_address_resend_limit_preserves_the_code_and_leaves_mfa_available() {
    use crate::support::{EnvOptions, LimitStore};

    let env = TestEnv::start_with(EnvOptions {
        limits: LimitStore::PostgresOnly,
        ..EnvOptions::default()
    })
    .await;
    let tenant = env.tenant("staff").await;
    let app = moved_with(&env, |b| b.sign_in_rules(SignInRules::staff_admin())).await;
    let now = env.clock.now();
    let waiting = waiting_person(tenant, ALICE, now);
    let person = waiting.id;
    let key = ImportKey::new(&SecretString::new(Uuid::now_v7().to_string())).unwrap();
    env.pg.import_people(&key, &[waiting], now).await.unwrap();
    let login = async || {
        send_json(
            &app,
            "POST",
            "/v1/auth/login",
            &[],
            json!({"tenant_id": tenant, "identifier": ALICE, "password": OLD}),
        )
        .await
    };
    let mut last = Value::Null;
    for _ in 0..5 {
        let (status, _, body) = login().await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body["error"] == "address_proof_required");
        last = body["challenge_id"].clone();
    }
    let (status, headers, body) = login().await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(body["error"] == "rate_limited");
    assert!(body.get("challenge_id").is_none());
    let wait: u64 = headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=900).contains(&wait));
    let letters = letters_to(&env, ALICE).await;
    assert_eq!(letters.len(), 5);
    let proof = json!({
        "challenge_id": last, "purpose": "address_validation",
        "code": code_in(letters.last().unwrap())
    });
    for expected in [StatusCode::OK, StatusCode::UNAUTHORIZED] {
        let (status, _, _) = send_json(
            &app,
            "POST",
            "/v1/auth/email-otp/verify",
            &[],
            proof.clone(),
        )
        .await;
        assert_eq!(status, expected);
    }
    assert!(env.pg.sessions_of(person, now).await.unwrap().is_empty());
    let (status, _, step) = login().await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({"mfa_challenge_id": step["mfa_challenge_id"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(letters_to(&env, ALICE).await.len(), 6);
}

#[tokio::test]
async fn staff_admin_can_sign_in_twice_on_each_of_six_sites_after_address_proof() {
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv4Addr};

    use oxi_auth_axum::{Site, Sites};

    use crate::support::{EnvOptions, LimitStore, send_json_from};

    let env = TestEnv::start_with(EnvOptions {
        limits: LimitStore::PostgresOnly,
        ..EnvOptions::default()
    })
    .await;
    let tenant = env.tenant("staff").await;
    let mut sites = Vec::new();
    let mut hosts = Vec::new();
    for index in 0..6 {
        let place = env.place(tenant, tenant, "office").await;
        let host = format!("office-{index}.example.test");
        let site = Site::new(&format!("https://{host}")).unwrap();
        sites.push(site.of_place(tenant, place));
        hosts.push((host, place, None::<String>));
    }
    let state = moved_state_with(&env, |b| {
        b.sites(Sites::new(sites).unwrap())
            .sign_in_rules(SignInRules::staff_admin())
    })
    .await;
    let background = state.background();
    let app = build_router(state);
    // Inspect the whole mailbox before selecting the code. A misaddressed copy must fail.
    let deliveries = async || {
        let requests = env.ext_server.received_requests().await.unwrap();
        requests
            .iter()
            .filter(|request| request.url.path() == "/emails")
            .map(|request| {
                let letter = request.body_json::<Value>().unwrap();
                assert!(letter["to"] == json!([ALICE]));
                assert!(letter["cc"].is_null() && letter["bcc"].is_null());
                letter
            })
            .collect::<Vec<_>>()
    };
    let now = env.clock.now();
    let waiting = waiting_person(tenant, ALICE, now);
    let person_id = waiting.id;
    let key = ImportKey::new(&SecretString::new(Uuid::now_v7().to_string())).unwrap();
    env.pg.import_people(&key, &[waiting], now).await.unwrap();

    let peer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let post = async |path: &str, headers: &[(&str, &str)], body: Value| {
        send_json_from(&app, "POST", path, peer, headers, body).await
    };
    let password = json!({ "tenant_id": tenant, "identifier": ALICE, "password": OLD });
    let first = [("host", hosts[0].0.as_str())];
    let (status, _, proof) = post("/v1/auth/login", &first, password.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(proof["error"] == "address_proof_required");
    let letters = deliveries().await;
    assert_eq!(letters.len(), 1);
    let proof_id = proof["challenge_id"].as_str().unwrap();
    let (status, _, verified) = post(
        "/v1/auth/email-otp/verify",
        &first,
        json!({
            "challenge_id": proof_id,
            "purpose": "address_validation",
            "code": code_in(&letters[0]),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(verified["verified"] == true);
    assert!(env.pg.sessions_of(person_id, now).await.unwrap().is_empty());

    let mut challenges = HashSet::new();
    let mut emails = HashSet::from([proof_id.to_owned()]);
    let mut sessions = HashMap::new();
    for _ in 0..2 {
        for (host, place, device) in &mut hosts {
            let mut headers = vec![("host", host.as_str())];
            if let Some(pair) = device.as_deref() {
                headers.push((COOKIE.as_str(), pair));
            }
            let (status, _, step) = post("/v1/auth/login", &headers, password.clone()).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            assert!(step["mfa_required"] == true);
            assert!(step["methods"] == json!(["email_code"]));
            let mfa_id = step["mfa_challenge_id"].as_str().unwrap();
            assert!(challenges.insert(mfa_id.to_owned()));

            let (status, _, started) = post(
                "/v1/auth/mfa/email/start",
                &headers,
                json!({ "mfa_challenge_id": mfa_id }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let email_id = started["email_challenge_id"].as_str().unwrap();
            assert!(emails.insert(email_id.to_owned()));
            let letters = deliveries().await;
            assert_eq!(letters.len(), emails.len());

            let (status, response, signed) = post(
                "/v1/auth/mfa/complete",
                &headers,
                json!({
                    "mfa_challenge_id": mfa_id,
                    "email_challenge_id": email_id,
                    "email_code": code_in(letters.last().unwrap()),
                }),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let pair = extract_named_cookie_pair(&response, DEVICE_COOKIE);
            let bearer = format!("Bearer {}", signed["access_token"].as_str().unwrap());
            let headers = [
                ("host", host.as_str()),
                (COOKIE.as_str(), pair.as_str()),
                ("authorization", bearer.as_str()),
            ];
            let (status, _, me) =
                send_json_from(&app, "GET", "/v1/auth/me", peer, &headers, Value::Null).await;
            assert_eq!(status, StatusCode::OK);
            assert!(me["subject"] == json!(person_id));
            assert!(me["tenant_id"] == json!(tenant));
            assert!(me["person"]["place_id"] == json!(*place));
            assert!(me["session_id"] == signed["session_id"]);
            let sid = signed["session_id"]
                .as_str()
                .unwrap()
                .parse::<Uuid>()
                .unwrap();
            assert!(
                sessions
                    .insert(sid, (*place, format!("https://{host}")))
                    .is_none()
            );
            *device = Some(pair);
        }
    }

    background.finish().await;
    assert_eq!(background.dropped(), 0);
    assert_eq!(deliveries().await.len(), 13);
    // This isolated database must also contain no pending security letters or extra
    // session rows, including revoked sessions omitted from sessions_of.
    for (query, expected) in [
        ("SELECT id FROM security_letter", 0),
        ("SELECT id FROM session", 12),
    ] {
        let rows = env.execute_as_identity(sqlx::query(query)).await.unwrap();
        assert_eq!(rows.rows_affected(), expected);
    }
    assert_eq!(sessions.len(), 12);
    let active = env
        .pg
        .sessions_of(person_id, env.clock.now())
        .await
        .unwrap();
    assert_eq!(active.len(), 12);
    for session in active {
        assert_eq!(session.tenant_id, tenant);
        assert!(sessions.remove(&session.id) == Some((session.place_id, session.origin)));
    }
    assert!(sessions.is_empty());
}

#[tokio::test]
async fn another_site_cannot_upgrade_an_imported_password() {
    let env = TestEnv::start().await;
    let a = env.tenant("a").await;
    let b = env.tenant("b").await;
    let app = moved_with(&env, |builder| builder.sites(super::sites::two_sites(a, b))).await;
    person(&env, a, ALICE, Some(imported(SHORT.1)), false).await;
    let attempt = async |host: &str| {
        send_json(
            &app,
            "POST",
            "/v1/auth/login",
            &[("host", host)],
            serde_json::json!({"tenant_id": a, "identifier": ALICE, "password": SHORT.0}),
        )
        .await
        .0
    };
    assert_eq!(attempt("b.example").await, StatusCode::UNAUTHORIZED);
    assert!(stored(&env, a, ALICE).await.0 == imported(SHORT.1));
    assert_eq!(attempt("a.example").await, StatusCode::OK);
    assert!(stored(&env, a, ALICE).await.0 != imported(SHORT.1));
}
