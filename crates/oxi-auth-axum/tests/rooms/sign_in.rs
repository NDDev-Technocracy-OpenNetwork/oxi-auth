//! Password sign-in, sender proofs, and unknown tenants.

use std::sync::Arc;

use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, SET_COOKIE};
use oxi_auth_axum::{BFF_PROOF_HEADER, HttpAuthError};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::Email;
use oxi_auth_core::factors::generate_email_otp;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::one_time::{
    CODE_ATTEMPTS, CodeChannel, CodeClaim, CodePurpose, OneTimeCode, hash_code_id,
};
use oxi_auth_core::password::{Argon2Policy, PasswordEnrollmentContext, PasswordGate};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson, StartingRole};
use oxi_auth_core::ports::{
    AsyncPasswordHasher, BreachListKind, ContactStore, CredentialStore, DynBreachChecker,
    OneTimeStore, PeopleStore, PersonFinder, TypedName,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::secret::domain_hash_hex;
use oxi_auth_core::session::sign_bff_sender_proof;
use oxi_auth_core::sign_in::{FirstStep, SignInRules};
use oxi_auth_core::weak_password::{SimplePasswordReason, WeakPasswordList};
use oxi_auth_core::{AuthError, SecretString};
use oxi_auth_providers::breached::{ListSource, write_breached_password_file};
use oxi_auth_providers::password_pool::DEFAULT_MAX_WAIT;
use oxi_auth_providers::{BreachedPasswordFile, TokioPasswordHasher};
use serde_json::json;
use uuid::Uuid;

use crate::support::{
    ALICE, PASSWORD, PSEUDONYM_SALT, TestEnv, code_in, enrolled_owner, letter_to, letters_to,
    send_get, send_json, sign_in,
};

/// A gate from before a password leaked: its list does not have it yet.
fn earlier_gate() -> PasswordGate {
    let path = std::env::temp_dir().join(format!("earlier-{}.bin", Uuid::now_v7().simple()));
    let source = ListSource {
        kind: BreachListKind::Test,
        source: "earlier list".to_owned(),
        collected_at: chrono::DateTime::UNIX_EPOCH,
        threshold: 1,
        ranges: 0,
    };
    write_breached_password_file(&path, &source, vec![1]).unwrap();
    let file = BreachedPasswordFile::open(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    PasswordGate::new(
        Arc::from(DynBreachChecker::new_box(file)),
        WeakPasswordList::builtin(),
    )
}

#[tokio::test]
async fn a_password_that_leaked_later_still_signs_in_and_is_rehashed() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    // In the test list, so nobody can choose it now.
    let leaked = "every good boy deserves fudge";
    let ctx = PasswordEnrollmentContext {
        mfa_enforced: false,
        contextual_terms: vec![ALICE],
    };
    assert!(matches!(
        env.state
            .password_gate()
            .admit(&SecretString::new(leaked), &ctx)
            .await,
        Err(AuthError::PasswordBreached)
    ));

    let admitted = env.admit(&earlier_gate(), leaked).await;
    let old_hash = env
        .password_hasher
        .hash_new_password(admitted)
        .await
        .unwrap();
    let person = NewPerson {
        contacts: vec![NewContact::imported(
            Email::parse(ALICE).unwrap().into(),
            env.clock.now(),
        )],
        password_hash: Some(SecretString::new(old_hash.clone())),
        ..NewPerson::default()
    };
    let membership = NewMembership {
        tenant_id: tenant,
        requires_second_factor: false,
        role: Some(StartingRole::OwnerByServer),
    };
    env.pg
        .create_member(person, membership, env.clock.now())
        .await
        .unwrap();
    sign_in(&env.app, tenant, ALICE, leaked).await;

    // Stronger parameters: the sign-in upgrades the hash without a breach check.
    let stronger = TokioPasswordHasher::new(Argon2Policy::hardened(), 2, DEFAULT_MAX_WAIT).unwrap();
    let app = env.app_with(|b| b.password_hasher(stronger));
    sign_in(&app, tenant, ALICE, leaked).await;
    let stored = env
        .pg
        .find_for_password(tenant, &Email::parse(ALICE).unwrap().into())
        .await
        .unwrap()
        .and_then(|subject| subject.password)
        .unwrap();
    assert_eq!(stored.version, 1, "it is the same password");
    let stored = stored.hash.expose_secret();
    assert_ne!(stored, old_hash);
    assert!(stored.contains("m=65536,t=3"), "hash was not upgraded");
    sign_in(&app, tenant, ALICE, leaked).await;
}

#[test]
fn password_refusals_have_their_own_status_and_code() {
    let http = |err: AuthError| {
        let err = HttpAuthError::from(err);
        (err.status, err.code, err.message)
    };
    let (status, code, _) = http(AuthError::PasswordBreached);
    assert_eq!(
        (status, code),
        (StatusCode::BAD_REQUEST, "password_breached")
    );
    let (status, code, _) = http(AuthError::PasswordTooSimple(
        SimplePasswordReason::KeyboardRow,
    ));
    assert_eq!(
        (status, code),
        (StatusCode::BAD_REQUEST, "password_too_simple_keyboard")
    );
    let (status, code, message) = http(AuthError::PasswordCheckUnavailable(
        "connection to 10.0.0.7 refused".to_owned(),
    ));
    assert_eq!(
        (status, code),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "password_check_unavailable"
        )
    );
    assert!(message.contains("was not saved") && !message.contains("10.0.0.7"));
}

#[tokio::test]
async fn unverified_sender_proof_headers_are_rejected() {
    let env = TestEnv::start().await;
    let replica_a = env.app.clone();
    let tenant_a = env.tenant("tenant-a").await;
    env.alice(tenant_a).await;

    // legacy self-asserted `X-Oxi-Sender-Proof` MUST be rejected!
    let (st, _, legacy_err) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/login",
        &[("x-oxi-sender-proof", "self-asserted-header")],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": "alice@example.test",
            "password": PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(legacy_err["error"], "invalid_token");

    // forged BFF proof header MUST be rejected!
    let (st, _, forged_err) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/login",
        &[(BFF_PROOF_HEADER, "v1.bff-alpha.1700000000.n1.forgedsig")],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": "alice@example.test",
            "password": PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(forged_err["error"], "invalid_token");
}

#[tokio::test]
async fn bff_sign_in_blocks_replay_and_id_token_as_bearer() {
    let env = TestEnv::start().await;
    let clock = env.clock.clone();
    let replica_a = env.app.clone();
    let replica_b = env.second_replica().await.app;
    let tenant_a = env.tenant("tenant-a").await;
    env.alice(tenant_a).await;

    let login_htu = "https://auth.example.test/v1/auth/login";

    // Login with a verified BFF proof (and prove its exact replay is blocked!).
    let proof =
        sign_bff_sender_proof(&env.bff_key, "POST", login_htu, "once", clock.now()).unwrap();
    let (st, login_hdrs, login_body) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/login",
        &[(BFF_PROOF_HEADER, &proof)],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": "alice@example.test",
            "password": PASSWORD,
            "issue_id_token": true,
            "nonce": "login-nonce-1"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "login failed: {login_body}");
    assert!(login_hdrs.get(SET_COOKIE).is_some());
    let access_tok_1 = login_body["access_token"].as_str().unwrap().to_owned();
    let id_tok = login_body["id_token_jwt"].as_str().unwrap().to_owned();

    // Exact replay of the same proof (same nonce) MUST be rejected by the replay guard!
    let (st, _, replay_err) = send_json(
        &replica_b,
        "POST",
        "/v1/auth/login",
        &[(BFF_PROOF_HEADER, &proof)],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": "alice@example.test",
            "password": PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(replay_err["error"], "invalid_token");

    // ID token (`typ="JWT"`) MUST be rejected as Bearer on /v1/auth/me!
    let (st, _, err_body) = send_get(
        &replica_b,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {id_tok}"))],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(err_body["error"], "invalid_token");

    // Valid `at+jwt` verifies on Replica B!
    let (st, _, me_body) = send_get(
        &replica_b,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {access_tok_1}"))],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me_body["principal_kind"], "interactive");
}

#[tokio::test]
async fn unknown_tenant_is_rejected_before_any_work() {
    let env = TestEnv::start().await;
    let app = env.app_with(|b| b.network_failures(RateLimitPolicy::new(10, 60).unwrap()));
    let tenant_a = env.tenant("tenant-a").await;
    env.alice(tenant_a).await;
    let ext_server = &env.ext_server;
    sign_in(&app, tenant_a, ALICE, PASSWORD).await;

    // Invalid `tenant_id` rejected BEFORE rate-limit buckets, Argon2id, or Resend OTP,
    //     and throttled by IP-level global bucket!
    let resend_before = ext_server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/emails")
        .count();

    // Send 10 requests with 10 distinct random non-existent tenant UUIDs -> 401; 11th -> 429!
    for i in 1..=11 {
        let fake_tenant = Uuid::now_v7();
        let (st, _, _) = if i % 2 == 0 {
            send_json(
                &app,
                "POST",
                "/v1/auth/email-otp/start",
                &[],
                serde_json::json!({
                    "tenant_id": fake_tenant,
                    "email": "victim@example.test",
                    "purpose": "address_validation"
                }),
            )
            .await
        } else {
            send_json(
                &app,
                "POST",
                "/v1/auth/login",
                &[],
                serde_json::json!({
                    "tenant_id": fake_tenant,
                    "identifier": "anyone@example.test",
                    "password": "short"
                }),
            )
            .await
        };
        if i <= 10 {
            assert_eq!(st, StatusCode::UNAUTHORIZED, "probe {i} should fail closed");
        } else {
            assert_eq!(
                st,
                StatusCode::TOO_MANY_REQUESTS,
                "11th invalid-tenant probe must hit IP-level global bucket"
            );
        }
    }

    // ZERO Resend emails may have been sent for fake tenants!
    let resend_after_fake = ext_server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/emails")
        .count();
    assert_eq!(
        resend_after_fake, resend_before,
        "unknown tenant_id MUST NEVER trigger Resend Email OTP delivery"
    );
}

#[tokio::test]
async fn oversized_passwords_are_rejected_before_argon2id_on_login_and_recovery() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let oversized = "P".repeat(oxi_auth_core::password::MAX_PASSWORD_BYTES + 1);

    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant,
            "identifier": ALICE,
            "password": oversized
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["error"], "invalid_password_input");

    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/recovery/password",
        &[],
        serde_json::json!({
            "recovery_token": "not-even-read",
            "new_password": oversized
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "body: {body}");
    assert_eq!(body["error"], "invalid_password_input");
}

#[tokio::test]
async fn email_code_sign_in_opens_session_for_reader_and_requires_password_for_staff() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let reader = "reader@example.test";
    let staff = "staff@example.test";
    env.member(tenant, reader, None, None, false).await;
    env.member(tenant, staff, Some(PASSWORD), None, true).await;

    // Reader signs in with an email code directly -> 200 OK, amr = ["email_code"].
    let (st, _, started) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({ "tenant_id": tenant, "email": reader, "purpose": "sign_in" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let code = code_in(&letter_to(&env, reader).await);
    let challenge_id = started["challenge_id"].as_str().unwrap();

    let (st, hdrs, login) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({ "challenge_id": challenge_id, "code": code, "client": "app" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{login}");
    assert!(login["refresh_token"].as_str().is_some());
    assert!(
        hdrs.get_all(SET_COOKIE)
            .iter()
            .all(|v| !v.to_str().unwrap_or("").contains("refresh")),
        "app client must not receive a refresh cookie"
    );
    let bearer = format!("Bearer {}", login["access_token"].as_str().unwrap());
    let (st, _, me) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["amr"], json!(["email_code"]));

    // Code is single-use.
    let (st, _, replay) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({ "challenge_id": challenge_id, "code": code }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(replay["error"], "invalid_email_otp");

    // Staff starts with email code -> 202 asking for password -> completes with password.
    let (st, _, started) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({ "tenant_id": tenant, "email": staff, "purpose": "sign_in" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let code = code_in(&letter_to(&env, staff).await);
    let (st, hdrs, step) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({ "challenge_id": started["challenge_id"], "code": code }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{step}");
    assert_eq!(step["mfa_required"], true);
    assert_eq!(step["methods"], json!(["pwd"]));
    assert!(step.get("access_token").is_none());
    assert!(hdrs.get(SET_COOKIE).is_none());

    let mfa_id = step["mfa_challenge_id"].as_str().unwrap();

    // A second email code cannot satisfy the second step after starting with an email code.
    let (st, _, err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": mfa_id }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "email_otp_not_mfa");

    // Wrong password fails with 401 and keeps the challenge alive for retry.
    let (st, _, err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({ "mfa_challenge_id": mfa_id, "password": "wrong-password-123" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_credentials");

    // Right password completes the sign-in with both proofs recorded.
    let (st, hdrs, done) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({ "mfa_challenge_id": mfa_id, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{done}");
    assert!(hdrs.get(SET_COOKIE).is_some());
    let bearer = format!("Bearer {}", done["access_token"].as_str().unwrap());
    let (st, _, me) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["amr"], json!(["email_code", "pwd"]));

    // Challenge cannot be replayed once completed.
    let (st, _, replay) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({ "mfa_challenge_id": mfa_id, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{replay}");
    assert_eq!(replay["error"], "invalid_mfa_challenge");
}

#[tokio::test]
async fn password_sign_in_for_staff_completes_with_second_step_email_code() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let staff = "staff@example.test";
    let bob = "bob@example.test";
    env.member(tenant, staff, Some(PASSWORD), None, true).await;
    env.member(tenant, bob, Some(PASSWORD), None, true).await;

    // Staff logs in with password -> 202 asking for email_code.
    let (st, hdrs, step) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": staff, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{step}");
    assert_eq!(step["mfa_required"], true);
    assert_eq!(step["methods"], json!(["email_code"]));
    assert!(step.get("access_token").is_none());
    assert!(hdrs.get(SET_COOKIE).is_none());
    let mfa_id = step["mfa_challenge_id"].as_str().unwrap();

    // Without a mail sender, Letter::BeforeTheAnswer reports 503 directly.
    let no_mail = env.app_with(|b| b.without_mail_sender());
    let (st, _, err) = send_json(
        &no_mail,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": mfa_id }),
    )
    .await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{err}");

    // Request second-step email code via MemberCode.
    let (st, _, sent) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": mfa_id, "language": "ru" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sent}");
    let email_challenge_id = sent["email_challenge_id"].as_str().unwrap();
    let letter = letter_to(&env, staff).await;
    let email_code = code_in(&letter);

    // Wrong code is rejected without consuming the MFA challenge.
    let (st, _, err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": mfa_id,
            "email_challenge_id": email_challenge_id,
            "email_code": "000000"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_email_otp");

    // Cross-user substitution: Bob's valid second-step code cannot complete staff's challenge.
    let (_, _, bob_step) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": bob, "password": PASSWORD }),
    )
    .await;
    let (st, _, bob_sent) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": bob_step["mfa_challenge_id"] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bob_sent}");
    let bob_code = code_in(&letter_to(&env, bob).await);
    let (st, _, err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": mfa_id,
            "email_challenge_id": bob_sent["email_challenge_id"],
            "email_code": bob_code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_email_otp");

    // Bob's code was NOT consumed by staff's cross-user substitution attempt and still works for Bob!
    let (st, _, bob_done) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": bob_step["mfa_challenge_id"],
            "email_challenge_id": bob_sent["email_challenge_id"],
            "email_code": bob_code
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "Bob's own code must still work: {bob_done}"
    );

    // Staff's own email code completes the sign-in.
    let (st, hdrs, done) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": mfa_id,
            "email_challenge_id": email_challenge_id,
            "email_code": email_code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{done}");
    assert!(hdrs.get(SET_COOKIE).is_some());
    let bearer = format!("Bearer {}", done["access_token"].as_str().unwrap());
    let (st, _, me) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["amr"], json!(["pwd", "email_code"]));

    // Once a user has active TOTP, email code is never offered or accepted as a second step.
    let totp_owner = "totp-staff@example.test";
    enrolled_owner(&env, tenant, totp_owner, PASSWORD).await;
    let (st, _, totp_step) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": totp_owner, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{totp_step}");
    assert_eq!(totp_step["methods"], json!(["totp", "recovery_code"]));
    let (st, _, err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": totp_step["mfa_challenge_id"] }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "email_otp_not_mfa");
    assert!(letters_to(&env, totp_owner).await.is_empty());
}

#[tokio::test]
async fn own_way_code_is_recorded_in_amr_and_never_closes_second_step() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let reader = env
        .member(tenant, "card-reader@example.test", None, None, false)
        .await;
    let staff = env
        .member(
            tenant,
            "card-staff@example.test",
            Some(PASSWORD),
            None,
            true,
        )
        .await;

    let issue_ticket_code = async |person_id: Uuid, email: &str, id: &str| -> String {
        let target_hash = domain_hash_hex("oxi-auth.email-hash.v1", email.as_bytes());
        let (code, code_hash) = generate_email_otp(
            tenant,
            &target_hash,
            CodePurpose::SignIn,
            PSEUDONYM_SALT.as_bytes(),
        );
        let now = env.clock.now();
        env.pg
            .put_code(
                OneTimeCode {
                    id_hash: hash_code_id(id),
                    tenant_id: tenant,
                    person_id: Some(person_id),
                    channel: CodeChannel::Email,
                    purpose: CodePurpose::SignIn,
                    claim: Some(CodeClaim::OwnWay("ticket".to_owned())),
                    target_hash,
                    code_hash,
                    attempts_left: CODE_ATTEMPTS,
                    expires_at: now + chrono::Duration::minutes(10),
                },
                now,
            )
            .await
            .unwrap();
        code.expose_secret().to_owned()
    };

    // When FirstStep::Own is turned off (default), an OwnWay code is refused with 403 way_turned_off
    // without spending the code.
    let reader_code =
        issue_ticket_code(reader.person_id, "card-reader@example.test", "ticket-r").await;
    let (st, _, off_err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({ "challenge_id": "ticket-r", "code": reader_code }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{off_err}");
    assert_eq!(off_err["error"], "way_turned_off");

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

    // Once FirstStep::Own is enabled, the unspent reader code enters with ["email_code", "own:ticket"].
    let own_app = env.app_with(|b| {
        b.sign_in_rules(SignInRules {
            ways: vec![FirstStep::Own, FirstStep::EmailCode, FirstStep::Password],
            ..SignInRules::default()
        })
        .person_finder("ticket", StubFinder)
    });
    let (st, _, login) = send_json(
        &own_app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({ "challenge_id": "ticket-r", "code": reader_code }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{login}");
    let bearer = format!("Bearer {}", login["access_token"].as_str().unwrap());
    let (st, _, me) = send_get(
        &own_app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["amr"], json!(["email_code", "own:ticket"]));

    // Staff with own:ticket STILL has to prove password: own:ticket NEVER closes the second step!
    let staff_code =
        issue_ticket_code(staff.person_id, "card-staff@example.test", "ticket-s").await;
    let (st, hdrs, step) = send_json(
        &own_app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({ "challenge_id": "ticket-s", "code": staff_code }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{step}");
    assert_eq!(step["mfa_required"], true);
    assert_eq!(step["methods"], json!(["pwd"]));
    assert!(step.get("access_token").is_none());
    assert!(hdrs.get(SET_COOKIE).is_none());

    let (st, _, done) = send_json(
        &own_app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({ "mfa_challenge_id": step["mfa_challenge_id"], "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{done}");
    let bearer = format!("Bearer {}", done["access_token"].as_str().unwrap());
    let (st, _, me) = send_get(
        &own_app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me["amr"], json!(["email_code", "own:ticket", "pwd"]));
}

#[tokio::test]
async fn removing_email_invalidates_pending_sign_in_and_second_step_codes() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let now = env.clock.now();

    // 1. Reader requests sign-in code, adds a second email, and removes the first email -> old code fails!
    let reader_old = "reader-old@example.test";
    let reader = env.member(tenant, reader_old, None, None, false).await;
    let (st, _, started) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({ "tenant_id": tenant, "email": reader_old, "purpose": "sign_in" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let sign_in_code = code_in(&letter_to(&env, reader_old).await);

    let reader_contacts = env.pg.contacts_of(reader.person_id).await.unwrap();
    let reader_old_id = reader_contacts[0].id;
    let reader_new = env
        .pg
        .add_contact(
            reader.person_id,
            &Email::parse("reader-new@example.test").unwrap().into(),
            now,
        )
        .await
        .unwrap();
    env.pg
        .confirm_contact(reader.person_id, reader_new.id, &Occasion::at(now))
        .await
        .unwrap();
    env.pg
        .remove_contact(
            reader.person_id,
            reader_old_id,
            oxi_auth_core::recovery::RemovalProof::default(),
            &Occasion::at(now),
        )
        .await
        .unwrap();

    let (st, _, err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({ "challenge_id": started["challenge_id"], "code": sign_in_code }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_email_otp");

    // 2. Staff requests second-step email code, adds a second email, and removes the first -> old code fails!
    let staff_old = "staff-old@example.test";
    let staff = env
        .member(tenant, staff_old, Some(PASSWORD), None, true)
        .await;
    let (st, _, step) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": staff_old, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{step}");
    let mfa_id = step["mfa_challenge_id"].as_str().unwrap();

    let (st, _, sent) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": mfa_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sent}");
    let second_code = code_in(&letter_to(&env, staff_old).await);

    let staff_contacts = env.pg.contacts_of(staff.person_id).await.unwrap();
    let staff_old_id = staff_contacts[0].id;
    let staff_new = env
        .pg
        .add_contact(
            staff.person_id,
            &Email::parse("staff-new@example.test").unwrap().into(),
            now,
        )
        .await
        .unwrap();
    env.pg
        .confirm_contact(staff.person_id, staff_new.id, &Occasion::at(now))
        .await
        .unwrap();
    env.pg
        .remove_contact(
            staff.person_id,
            staff_old_id,
            oxi_auth_core::recovery::RemovalProof::default(),
            &Occasion::at(now),
        )
        .await
        .unwrap();

    let (st, _, err) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": mfa_id,
            "email_challenge_id": sent["email_challenge_id"],
            "email_code": second_code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_mfa_challenge");
}

#[tokio::test]
async fn login_with_code_enforces_128_byte_client_id_limit_without_spending_code() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("code-client-id").await;
    env.member(
        tenant,
        "code-user@example.test",
        Some(PASSWORD),
        None,
        false,
    )
    .await;

    let (st, _, started) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({
            "tenant_id": tenant,
            "email": "code-user@example.test",
            "purpose": "sign_in"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let code = code_in(&letter_to(&env, "code-user@example.test").await);

    // 129-byte client_id and control characters are rejected with 400 before spending the code.
    for bad_client_id in ["c".repeat(129), "bad\nclient".to_owned()] {
        let (st, _, err) = send_json(
            &env.app,
            "POST",
            "/v1/auth/login/code",
            &[],
            json!({
                "challenge_id": started["challenge_id"],
                "code": code,
                "client_id": bad_client_id
            }),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
        assert_eq!(err["error"], "invalid_request");
    }

    // Exact 128-byte client_id succeeds with the same unspent code.
    let (st, _, ok_body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({
            "challenge_id": started["challenge_id"],
            "code": code,
            "client_id": "c".repeat(128)
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ok_body}");
}
