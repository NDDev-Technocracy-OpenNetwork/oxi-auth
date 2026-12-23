//! A way the project has turned off is refused on every route, whoever has it.

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, SET_COOKIE};
use axum::http::{Request, StatusCode};
use chrono::Duration;
use oxi_auth_axum::DEVICE_COOKIE;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::ContactKind;
use oxi_auth_core::factors::{StoredPasskeyChallenge, generate_email_otp};
use oxi_auth_core::oauth::{OAuthFlowIntent, OAuthStateRecord};
use oxi_auth_core::one_time::{
    self, CODE_ATTEMPTS, CodeChannel, CodePurpose, OneTimeCode, hash_code_id,
};
use oxi_auth_core::ports::{
    AuditStore, ByServer, MembershipStore, OneTimeStore, PersonFinder, TypedName,
};
use oxi_auth_core::secret::domain_hash_hex;
use oxi_auth_core::sign_in::{FirstStep, SignInRules};
use oxi_auth_providers::phone::{FallbackPhoneConfig, FallbackPhoneSender, ScriptedPhoneChannel};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{
    ALICE, PASSWORD, PSEUDONYM_SALT, TestEnv, code_in, enroll_totp, extract_named_cookie_pair,
    letter_to, letters_to, send_get, send_json, sign_in, totp_code,
};

struct StubFinder;

impl PersonFinder for StubFinder {
    async fn find(
        &self,
        _tenant_id: Uuid,
        _name: &TypedName,
    ) -> oxi_auth_core::AuthResult<Option<Uuid>> {
        Ok(None)
    }
}

fn with_rules(env: &TestEnv, rules: SignInRules) -> Router {
    rules.validate().unwrap();
    env.app_with(|b| b.sign_in_rules(rules))
}

/// A first request of every way to sign in, covering all six `FirstStep` variants.
fn first_requests(tenant: Uuid) -> [(FirstStep, &'static str, Value); 11] {
    [
        (
            FirstStep::EmailCode,
            "/v1/auth/email-otp/start",
            json!({"tenant_id": tenant, "email": ALICE, "purpose": "sign_in"}),
        ),
        (
            FirstStep::EmailCode,
            "/v1/auth/login/code",
            json!({"challenge_id": "x", "code": "000000"}),
        ),
        (
            FirstStep::PhoneCode,
            "/v1/auth/phone-code/start",
            json!({"tenant_id": tenant, "phone": "+12025550100", "purpose": "sign_in"}),
        ),
        (
            FirstStep::PhoneCode,
            "/v1/auth/phone-code/verify",
            json!({"challenge_id": "x", "purpose": "sign_in", "code": "00000000"}),
        ),
        (
            FirstStep::Password,
            "/v1/auth/login",
            json!({"tenant_id": tenant, "identifier": ALICE, "password": PASSWORD}),
        ),
        (
            FirstStep::Passkey,
            "/v1/auth/passkeys/auth/start",
            json!({"tenant_id": tenant, "identifier": ALICE}),
        ),
        (
            FirstStep::Passkey,
            "/v1/auth/passkeys/auth/finish",
            json!({"challenge_id": "x", "credential": {
                "id": "eA", "rawId": "eA", "type": "public-key",
                "response": {"authenticatorData": "eA", "clientDataJSON": "eA", "signature": "eA"}
            }}),
        ),
        (
            FirstStep::External,
            "/v1/auth/oauth/start",
            json!({
                "tenant_id": tenant, "provider_id": "ext_oidc", "scopes": ["openid"],
                "redirect_uri": "https://app.example.test/cb"
            }),
        ),
        (
            FirstStep::External,
            "/v1/auth/oauth/callback",
            json!({"state": "x", "code": "x", "redirect_uri": "https://app.example.test/cb"}),
        ),
        (
            FirstStep::External,
            "/v1/auth/oauth/telegram",
            json!({"tenant_id": tenant, "bot_id": "888888", "mini_app_init_data": "x"}),
        ),
        (
            FirstStep::Own,
            "/v1/auth/own/card/start",
            json!({"tenant_id": tenant, "name": "CARD-1"}),
        ),
    ]
}

#[tokio::test]
async fn a_way_that_is_turned_off_is_refused_on_every_route() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;

    let phone_sender = FallbackPhoneSender::new(
        ScriptedPhoneChannel::always_deliver(),
        ScriptedPhoneChannel::always_deliver(),
        FallbackPhoneConfig::default(),
    )
    .unwrap();
    let all = [
        FirstStep::EmailCode,
        FirstStep::PhoneCode,
        FirstStep::Password,
        FirstStep::Passkey,
        FirstStep::External,
        FirstStep::Own,
    ];
    let all_on_rules = SignInRules {
        ways: all.to_vec(),
        ..SignInRules::default()
    };
    all_on_rules.validate().unwrap();
    let all_on = env.app_with(|b| {
        b.sign_in_rules(all_on_rules)
            .phone_sender(phone_sender.clone())
            .person_finder("card", StubFinder)
    });

    for (way, path, body) in first_requests(tenant) {
        // `FirstStep::Own` requires `FirstStep::EmailCode` in `AuthBuilder`.
        let ways: Vec<FirstStep> = all
            .iter()
            .copied()
            .filter(|other| {
                *other != way && !(way == FirstStep::EmailCode && *other == FirstStep::Own)
            })
            .collect();
        let off_rules = SignInRules {
            ways,
            ..SignInRules::default()
        };
        off_rules.validate().unwrap();
        let own_open = off_rules.is_open(FirstStep::Own);
        let off = env.app_with(|b| {
            let b = b
                .sign_in_rules(off_rules)
                .phone_sender(phone_sender.clone());
            if own_open {
                b.person_finder("card", StubFinder)
            } else {
                b
            }
        });
        let (status, _, answer) = send_json(&off, "POST", path, &[], body.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {answer}");
        assert_eq!(answer["error"], "way_turned_off", "{path}");
        let (_, _, answer) = send_json(&all_on, "POST", path, &[], body).await;
        assert_ne!(answer["error"], "way_turned_off", "{path}");
    }
}

/// Some projects have no phones: nobody signs in with a phone number, and the answer is the same for every number.
#[tokio::test]
async fn a_phone_names_nobody_where_phones_are_turned_off() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;
    let app = with_rules(
        &env,
        SignInRules {
            addresses: vec![ContactKind::Email],
            ..SignInRules::default()
        },
    );
    for path in [
        "/v1/auth/login",
        "/v1/auth/passkeys/auth/start",
        "/v1/auth/phone-code/start",
    ] {
        let body = if path == "/v1/auth/phone-code/start" {
            json!({
                "tenant_id": tenant,
                "phone": "+1 202 555 0100",
                "purpose": "address_validation"
            })
        } else {
            json!({
                "tenant_id": tenant, "identifier": "+1 202 555 0100", "password": PASSWORD
            })
        };
        let (status, _, answer) = send_json(&app, "POST", path, &[], body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {answer}");
        assert_eq!(answer["error"], "way_turned_off", "{path}");
    }
    sign_in(&app, tenant, ALICE, PASSWORD).await;
}

#[tokio::test]
async fn nobody_adds_a_passkey_that_would_not_work() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;
    let app = with_rules(
        &env,
        SignInRules {
            ways: vec![FirstStep::Password],
            ..SignInRules::default()
        },
    );
    let session = sign_in(&app, tenant, ALICE, PASSWORD).await;
    let bearer = [(AUTHORIZATION.as_str(), session.bearer.as_str())];
    let path = "/v1/auth/passkeys/register/start";
    let (status, _, answer) = send_json(&app, "POST", path, &bearer, json!({})).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["error"], "way_turned_off");
}

#[tokio::test]
async fn turned_off_email_address_refuses_all_email_otp_routes_without_sending() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let now = env.clock.now();

    // Seed a valid recovery code before turning Email off to verify verify() does not spend it.
    let target_hash = domain_hash_hex("oxi-auth.email-hash.v1", ALICE.as_bytes());
    let (code, code_hash) = generate_email_otp(
        tenant,
        &target_hash,
        CodePurpose::AccountRecovery,
        PSEUDONYM_SALT.as_bytes(),
    );
    env.pg
        .put_code(
            OneTimeCode {
                id_hash: hash_code_id("kept-code"),
                tenant_id: tenant,
                person_id: Some(alice.person_id),
                channel: CodeChannel::Email,
                purpose: CodePurpose::AccountRecovery,
                claim: None,
                target_hash,
                code_hash,
                attempts_left: CODE_ATTEMPTS,
                expires_at: now + chrono::Duration::minutes(10),
            },
            now,
        )
        .await
        .unwrap();

    let no_email = with_rules(
        &env,
        SignInRules {
            ways: vec![FirstStep::Password],
            addresses: vec![ContactKind::Phone],
            email_code_counts: false,
            ..SignInRules::default()
        },
    );
    for purpose in [
        "sign_in",
        "account_recovery",
        "address_validation",
        "device_confirmation",
    ] {
        let (st, _, answer) = send_json(
            &no_email,
            "POST",
            "/v1/auth/email-otp/start",
            &[],
            json!({ "tenant_id": tenant, "email": ALICE, "purpose": purpose }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "start {purpose}: {answer}");
        assert_eq!(answer["error"], "way_turned_off", "start {purpose}");
    }
    assert!(letters_to(&env, ALICE).await.is_empty());

    let (st, _, answer) = send_json(
        &no_email,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": "kept-code",
            "purpose": "account_recovery",
            "code": code.expose_secret()
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["error"], "way_turned_off");

    // The code was never spent and still verifies when Email is enabled.
    let (st, _, ok) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": "kept-code",
            "purpose": "account_recovery",
            "code": code.expose_secret()
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ok}");
}

#[tokio::test]
async fn turned_off_passkey_refuses_register_finish_without_consuming_challenge() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let bearer = [(AUTHORIZATION.as_str(), session.bearer.as_str())];

    let (st, _, started) = send_json(
        &env.app,
        "POST",
        "/v1/auth/passkeys/register/start",
        &bearer,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let challenge_id = started["challenge_id"].as_str().unwrap();

    let off = with_rules(
        &env,
        SignInRules {
            ways: vec![FirstStep::Password],
            ..SignInRules::default()
        },
    );
    let (st, _, answer) = send_json(
        &off,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &bearer,
        json!({ "challenge_id": challenge_id, "label": "Key", "credential": {} }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{answer}");
    assert_eq!(answer["error"], "way_turned_off");

    let kept = one_time::read::<_, StoredPasskeyChallenge>(&env.pg, challenge_id, env.clock.now())
        .await
        .unwrap();
    assert!(
        kept.is_some(),
        "turned-off route must not consume challenge"
    );
}

#[tokio::test]
async fn turned_off_external_refuses_form_post_without_consuming_state() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.put_oauth_state(tenant, "kept-apple-state", "bind", OAuthFlowIntent::Login)
        .await;

    let off = with_rules(
        &env,
        SignInRules {
            ways: vec![FirstStep::Password],
            ..SignInRules::default()
        },
    );
    let req = Request::builder()
        .method("POST")
        .uri("/v1/auth/oauth/callback/form")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("state=kept-apple-state&code=abc"))
        .unwrap();
    let resp = off.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let answer: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(answer["error"], "way_turned_off");

    let kept = one_time::read::<_, OAuthStateRecord>(&env.pg, "kept-apple-state", env.clock.now())
        .await
        .unwrap();
    assert!(
        kept.is_some(),
        "turned-off form_post must not consume OAuth state"
    );
}

#[tokio::test]
async fn sign_in_methods_returns_order_from_rules_and_reveals_nothing_about_people() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;

    // Custom Northwind-like rules: email only, specific order, no external providers, no remember.
    let northwind_rules = SignInRules {
        ways: vec![FirstStep::Own, FirstStep::EmailCode, FirstStep::Password],
        addresses: vec![ContactKind::Email],
        remember_days: None,
        remember_by_default: false,
        ..SignInRules::default()
    };
    northwind_rules.validate().unwrap();
    let northwind = env.app_with(|b| {
        b.sign_in_rules(northwind_rules)
            .person_finder("card", StubFinder)
    });

    let (st, _, bare) = send_get(&northwind, "/v1/auth/sign-in/methods", &[]).await;
    assert_eq!(st, StatusCode::OK, "{bare}");
    assert_eq!(bare["ways"], json!(["own", "email_code", "password"]));
    assert_eq!(bare["addresses"], json!(["email"]));
    assert!(bare.get("remember_days").is_none());
    assert_eq!(bare["remember_by_default"], false);
    assert_eq!(bare["oauth_providers"], json!([]));
    assert_eq!(bare["telegram_bots"], json!([]));

    // Passing a known email or an unknown email in query parameters changes nothing at all.
    let (st_known, _, with_alice) = send_get(
        &northwind,
        &format!("/v1/auth/sign-in/methods?email={ALICE}&tenant_id={tenant}"),
        &[],
    )
    .await;
    let (st_unknown, _, with_stranger) = send_get(
        &northwind,
        &format!("/v1/auth/sign-in/methods?email=nobody@example.test&tenant_id={tenant}"),
        &[],
    )
    .await;
    assert_eq!(st_known, StatusCode::OK);
    assert_eq!(st_unknown, StatusCode::OK);
    assert_eq!(with_alice, bare);
    assert_eq!(with_stranger, bare);

    // When External is enabled, configured providers and bots are listed.
    let (st, _, default_methods) = send_get(&env.app, "/v1/auth/sign-in/methods", &[]).await;
    assert_eq!(st, StatusCode::OK, "{default_methods}");
    assert_eq!(
        default_methods["ways"],
        json!(["email_code", "password", "passkey", "external"])
    );
    assert_eq!(default_methods["addresses"], json!(["email", "phone"]));
    assert_eq!(default_methods["remember_days"], json!(30));
    assert_eq!(default_methods["oauth_providers"], json!(["ext_oidc"]));
    assert_eq!(default_methods["telegram_bots"], json!(["888888"]));
}

/// A suspended member presenting a previously issued sign-in email OTP must fail with 401 and
/// MUST NOT write a misleading `auth.email_otp_verified` success entry to the audit log.
#[tokio::test]
async fn suspended_member_code_login_does_not_record_email_otp_verified_audit_entry() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("suspended-code-org").await;
    env.alice(tenant).await;
    let bob_email = "bob@example.test";
    let bob = env.member(tenant, bob_email, None, None, false).await;

    let (st, _, started) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({
            "tenant_id": tenant,
            "email": bob_email,
            "purpose": "sign_in"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let code = code_in(&letter_to(&env, bob_email).await);

    // Suspend Bob after the code was issued.
    env.pg
        .suspend_member(ByServer, tenant, bob.membership_id, env.clock.now())
        .await
        .unwrap();

    let (st, _, err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({
            "challenge_id": started["challenge_id"],
            "code": code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_credentials");

    let events = env
        .pg
        .read_audit(tenant, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    let verified_entries: Vec<_> = events
        .iter()
        .filter(|e| e.action == "auth.email_otp_verified")
        .collect();
    assert!(
        verified_entries.is_empty(),
        "suspended member must not record EmailOtpVerified success: {verified_entries:?}"
    );
}

#[tokio::test]
async fn general_preset_admits_password_and_email_code_over_http() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("general-preset-org").await;
    let alice = env.alice(tenant).await;
    let app = with_rules(&env, SignInRules::general());

    let (st, _, methods) = send_get(&app, "/v1/auth/sign-in/methods", &[]).await;
    assert_eq!(st, StatusCode::OK, "{methods}");
    assert_eq!(
        methods["ways"],
        json!(["email_code", "password", "passkey", "external"])
    );
    assert_eq!(methods["remember_days"], json!(30));

    // Password-only sign-in succeeds for a standard member.
    let (st, _, pwd_login) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{pwd_login}");
    assert_eq!(pwd_login["person_id"], json!(alice.person_id));

    // Email-code sign-in also succeeds for a standard member.
    let (st, _, started) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({ "tenant_id": tenant, "email": ALICE, "purpose": "sign_in" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let code = code_in(&letter_to(&env, ALICE).await);
    let (st, _, code_login) = send_json(
        &app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({ "challenge_id": started["challenge_id"], "code": code }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{code_login}");
    assert_eq!(code_login["person_id"], json!(alice.person_id));
}

#[tokio::test]
async fn staff_admin_preset_requires_password_plus_email_code_and_blocks_bare_login() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("staff-admin-org").await;
    // Note: `env.alice` creates a membership with `requires_second_factor = false`;
    // `SignInRules::staff_admin()` MUST still enforce password + email code on every sign-in.
    let alice = env.alice(tenant).await;
    assert!(!alice.requires_second_factor);
    let app = with_rules(&env, SignInRules::staff_admin());

    // Public sign-in methods reflect the preset accurately.
    let (st, _, methods) = send_get(&app, "/v1/auth/sign-in/methods", &[]).await;
    assert_eq!(st, StatusCode::OK, "{methods}");
    assert_eq!(methods["ways"], json!(["password", "passkey"]));
    assert_eq!(methods["addresses"], json!(["email"]));
    assert_eq!(methods["remember_days"], Value::Null);
    assert_eq!(methods["oauth_providers"], json!([]));
    assert_eq!(methods["telegram_bots"], json!([]));

    // Bare email-code sign-in and external OAuth are refused with 403 `way_turned_off`.
    let (st, _, err) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({ "tenant_id": tenant, "email": ALICE, "purpose": "sign_in" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "way_turned_off");
    assert!(letters_to(&env, ALICE).await.is_empty());

    let (st, _, err) = send_json(
        &app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({ "challenge_id": "x", "code": "00000000" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "way_turned_off");

    let (st, _, err) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/start",
        &[],
        json!({
            "tenant_id": tenant,
            "provider_id": "ext_oidc",
            "scopes": ["openid"],
            "redirect_uri": "https://app.example.test/cb"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "way_turned_off");

    // Step 1: password alone does NOT open a session; returns 202 asking for `email_code`.
    let (st, hdrs, step1) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{step1}");
    assert_eq!(step1["mfa_required"], true);
    assert_eq!(step1["methods"], json!(["email_code"]));
    assert!(step1.get("access_token").is_none());
    assert!(hdrs.get(SET_COOKIE).is_none());
    let challenge_id = step1["mfa_challenge_id"].as_str().unwrap().to_owned();

    // Step 2: request second-step email code and complete sign-in.
    let (st, _, email_started) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": challenge_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{email_started}");
    let email_code = code_in(&letter_to(&env, ALICE).await);

    let (st, login_hdrs, signed_in) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": challenge_id,
            "email_challenge_id": email_started["email_challenge_id"],
            "email_code": email_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{signed_in}");
    assert_eq!(signed_in["person_id"], json!(alice.person_id));
    let bearer = format!("Bearer {}", signed_in["access_token"].as_str().unwrap());
    let device_cookie = extract_named_cookie_pair(&login_hdrs, DEVICE_COOKIE);

    let (st, _, me) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), bearer.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{me}");
    assert_eq!(me["amr"], json!(["pwd", "email_code"]));

    // Repeating password login even WITH the remembered device cookie still demands step 2.
    let (st, _, repeat_step1) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[(COOKIE.as_str(), device_cookie.as_str())],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{repeat_step1}");
    assert_eq!(repeat_step1["mfa_required"], true);
    assert_eq!(repeat_step1["methods"], json!(["email_code"]));

    // Optional strong upgrade: once TOTP is enrolled, step 2 upgrades to TOTP and cannot downgrade
    // back to email code.
    let (totp_secret, _) = enroll_totp(&env, &bearer).await;
    env.clock.advance(Duration::seconds(31));

    let (st, _, totp_step1) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{totp_step1}");
    assert_eq!(totp_step1["methods"], json!(["totp", "recovery_code"]));
    let totp_challenge_id = totp_step1["mfa_challenge_id"].as_str().unwrap().to_owned();

    let (st, _, downgrade_refused) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": totp_challenge_id }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{downgrade_refused}");
    assert_eq!(downgrade_refused["error"], "email_otp_not_mfa");

    let (st, _, totp_done) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": totp_challenge_id,
            "code": totp_code(&env, &totp_secret),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{totp_done}");
    let totp_bearer = format!("Bearer {}", totp_done["access_token"].as_str().unwrap());
    let (st, _, totp_me) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), totp_bearer.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{totp_me}");
    assert_eq!(totp_me["amr"], json!(["pwd", "totp"]));
}

#[tokio::test]
async fn a_second_step_without_a_main_address_does_not_disclose_the_contact_state() {
    use oxi_auth_core::contact::Email;
    use oxi_auth_core::people::{NewContact, NewMembership, NewPerson};
    use oxi_auth_core::ports::PeopleStore;
    use oxi_auth_core::secret::SecretString;

    let env = TestEnv::start().await;
    let tenant = env.tenant("staff").await;
    let app = with_rules(&env, SignInRules::staff_admin());
    let now = env.clock.now();
    let email = NewContact::imported(Email::parse(ALICE).unwrap().into(), now).secondary();
    let person = NewPerson {
        contacts: vec![email],
        password_hash: Some(SecretString::new(env.hash(PASSWORD).await)),
        ..NewPerson::default()
    };
    let membership = NewMembership {
        tenant_id: tenant,
        requires_second_factor: true,
        role: None,
    };
    env.pg.create_member(person, membership, now).await.unwrap();
    let (status, _, login) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({"tenant_id": tenant, "identifier": ALICE, "password": PASSWORD}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let start = async |challenge: &str| {
        send_json(
            &app,
            "POST",
            "/v1/auth/mfa/email/start",
            &[],
            json!({"mfa_challenge_id": challenge}),
        )
        .await
    };
    let (status, _, body) = start(login["mfa_challenge_id"].as_str().unwrap()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, start("missing").await.2);
    assert!(letters_to(&env, ALICE).await.is_empty());
}
