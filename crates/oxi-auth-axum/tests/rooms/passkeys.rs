//! WebAuthn registration, authentication, and anti-enumeration.

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oxi_auth_axum::OAUTH_BROWSER_BINDING_COOKIE;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::external::{ExternalAccount, PersonHere};
use oxi_auth_core::factors::StoredPasskeyChallenge;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::oauth::{OAuthFlowIntent, OAuthProviderKind};
use oxi_auth_core::one_time;
use oxi_auth_core::people::StartingRole;
use oxi_auth_core::ports::{
    ByServer, CredentialStore, FactorStore, MembershipStore, PeopleStore, TrustedPlaceStore,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::sign_in::{FirstStep, SignInRules};
use uuid::Uuid;

use crate::support::{
    EXT_ISSUER, EXT_SUBJECT, RP_ID, RP_ORIGIN, TestEnv, build_es256_assertion_credential,
    build_es256_registration_credential, enrolled_owner, send_get, send_json,
};

const PK_OWNER: &str = "pk-owner@example.test";
const PK_OWNER_PASSWORD: &str = "passkey-owner-strong-passphrase-2026!";
const PK_CRED_ID: &[u8] = b"pk-owner-cred-id-9876543210";

/// Owner with mandatory MFA whose only factor is a passkey.
struct PasskeyOwner {
    signing_key: p256::ecdsa::SigningKey,
    credential_id: String,
    /// Enrollment token minted before the passkey existed and never used.
    stale_enrollment_bearer: String,
}

/// Register a REAL WebAuthn Level 3 ES256 passkey through mandatory enrollment.
async fn passkey_owner(env: &TestEnv, tenant_a: Uuid) -> PasskeyOwner {
    let app = env.app_with(|b| {
        b.sign_in_rules(SignInRules {
            email_code_counts: false,
            ..SignInRules::default()
        })
    });
    let pk_owner = env
        .member(
            tenant_a,
            PK_OWNER,
            Some(PK_OWNER_PASSWORD),
            Some(StartingRole::OwnerByServer),
            true,
        )
        .await;
    env.pg
        .link_external(
            PersonHere {
                person_id: pk_owner.person_id,
                tenant_id: tenant_a,
                session: None,
            },
            &ExternalAccount {
                provider_kind: OAuthProviderKind::GenericOidc,
                issuer: EXT_ISSUER.to_owned(),
                subject: EXT_SUBJECT.to_owned(),
            },
            &Occasion::at(env.clock.now()),
        )
        .await
        .unwrap();

    // Before enrolling any factor, two logins mint two distinct `mfa-enroll+jwt` tokens.
    let (st, _, enroll_1) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": PK_OWNER,
            "password": PK_OWNER_PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(enroll_1["mfa_enrollment_required"], true);
    let enroll_bearer_1 = format!("Bearer {}", enroll_1["enrollment_token"].as_str().unwrap());

    let (st, _, enroll_2) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": PK_OWNER,
            "password": PK_OWNER_PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    let stale_enroll_bearer_2 =
        format!("Bearer {}", enroll_2["enrollment_token"].as_str().unwrap());

    // Complete a REAL WebAuthn Level 3 ES256 passkey registration using enroll_bearer_1.
    let (st, _, reg_start) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/register/start",
        &[(AUTHORIZATION.as_str(), &enroll_bearer_1)],
        serde_json::json!({ "username": PK_OWNER, "display_name": "PK Owner" }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "passkey register start failed: {reg_start}"
    );
    let pk_signing_key = p256::ecdsa::SigningKey::from_bytes(&[0x33u8; 32].into()).unwrap();
    let reg_challenge = reg_start["options"]["publicKey"]["challenge"]
        .as_str()
        .unwrap();
    let reg_cred = build_es256_registration_credential(
        RP_ID,
        RP_ORIGIN,
        reg_challenge,
        PK_CRED_ID,
        &pk_signing_key,
    );
    let (st, reg_hdrs, reg_finish) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &[(AUTHORIZATION.as_str(), &enroll_bearer_1)],
        serde_json::json!({
            "challenge_id": reg_start["challenge_id"].as_str().unwrap(),
            "label": "Hardware Passkey",
            "credential": reg_cred
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "passkey register finish failed: {reg_finish}"
    );
    assert_eq!(reg_finish["registered"], true);
    assert!(reg_hdrs.get(SET_COOKIE).is_some());
    assert!(reg_finish["session"]["access_token"].as_str().is_some());
    PasskeyOwner {
        signing_key: pk_signing_key,
        credential_id: reg_finish["credential_id"].as_str().unwrap().to_owned(),
        stale_enrollment_bearer: stale_enroll_bearer_2,
    }
}

/// Authenticate with a passkey assertion signed by `signing_key`.
async fn assert_passkey(
    app: &Router,
    tenant_id: Uuid,
    signing_key: &p256::ecdsa::SigningKey,
) -> (StatusCode, serde_json::Value) {
    let (st, _, start) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &[],
        serde_json::json!({ "tenant_id": tenant_id, "identifier": PK_OWNER }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let assertion = build_es256_assertion_credential(
        RP_ID,
        RP_ORIGIN,
        start["options"]["publicKey"]["challenge"].as_str().unwrap(),
        PK_CRED_ID,
        signing_key,
        0,
    );
    let (st, _, body) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/auth/finish",
        &[],
        serde_json::json!({
            "challenge_id": start["challenge_id"].as_str().unwrap(),
            "credential": assertion
        }),
    )
    .await;
    (st, body)
}

#[tokio::test]
async fn registration_starts_after_fresh_mfa() {
    let env = TestEnv::start().await;
    let replica_a = env.app.clone();
    let tenant_a = env.tenant("tenant-a").await;
    let owner_pw = "owner-bootstrap-secure-passphrase-2026!";
    let email = "bootstrap-owner@example.test";
    let owner = enrolled_owner(&env, tenant_a, email, owner_pw).await;

    let (st, _, pk_start) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/passkeys/register/start",
        &[(AUTHORIZATION.as_str(), &owner.bearer)],
        serde_json::json!({ "username": "alice", "display_name": "Alice" }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "passkey register start failed: {pk_start}"
    );
    assert!(pk_start["challenge_id"].as_str().is_some());
    let shown = &pk_start["options"]["publicKey"]["user"];
    assert_eq!(
        (&shown["name"], &shown["displayName"]),
        (&"alice".into(), &"Alice".into())
    );

    // Without names the device shows the main contact, and the name once the person has one.
    for name in [None, Some("Aigerim")] {
        if let Some(name) = name {
            env.pg
                .rename(owner.person_id, name, env.clock.now())
                .await
                .unwrap();
        }
        let (st, _, started) = send_json(
            &replica_a,
            "POST",
            "/v1/auth/passkeys/register/start",
            &[(AUTHORIZATION.as_str(), &owner.bearer)],
            serde_json::json!({ "display_name": " " }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let shown = &started["options"]["publicKey"]["user"];
        assert_eq!(shown["name"], email);
        assert_eq!(shown["displayName"], name.unwrap_or(email));
    }
}

#[tokio::test]
async fn authentication_start_hides_accounts_and_is_rate_limited() {
    let env = TestEnv::start().await;
    let app = env.app.clone();
    let tenant_a = env.tenant("tenant-a").await;
    env.member(
        tenant_a,
        "bootstrap-owner@example.test",
        None,
        Some(StartingRole::OwnerByServer),
        false,
    )
    .await;

    let (st_unk, _, body_unk) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &[],
        serde_json::json!({ "tenant_id": tenant_a, "identifier": "nonexistent@example.test" }),
    )
    .await;
    let (st_nopk, _, body_nopk) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &[],
        serde_json::json!({ "tenant_id": tenant_a, "identifier": "bootstrap-owner@example.test" }),
    )
    .await;
    let (st_empty, _, body_empty) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &[],
        serde_json::json!({ "tenant_id": tenant_a, "identifier": "" }),
    )
    .await;
    assert_eq!(st_unk, StatusCode::OK);
    assert_eq!(st_nopk, StatusCode::OK);
    assert_eq!(st_empty, StatusCode::OK);
    for (label, body) in [
        ("unknown", &body_unk),
        ("no_passkeys", &body_nopk),
        ("empty", &body_empty),
    ] {
        let pk = body["options"]["publicKey"]
            .as_object()
            .expect("publicKey object present");
        assert!(
            !pk.contains_key("allowCredentials"),
            "{label}: allowCredentials MUST NEVER be disclosed on unauthenticated start"
        );
        assert!(pk.contains_key("challenge"));
        assert_eq!(pk["rpId"], "localhost");
        assert_eq!(pk["userVerification"], "required");
    }

    // Submitting a decoy challenge_id to `/passkeys/auth/finish` returns uniform 401 invalid_credentials.
    let (st_fin, _, body_fin) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/auth/finish",
        &[],
        serde_json::json!({
            "challenge_id": body_unk["challenge_id"].as_str().unwrap(),
            "credential": {}
        }),
    )
    .await;
    assert_eq!(st_fin, StatusCode::UNAUTHORIZED);
    assert_eq!(body_fin["error"], "invalid_credentials");

    // Starting a ceremony is limited for a network as a whole.
    let tight_app = env.app_with(|b| b.network_requests(RateLimitPolicy::new(5, 60).unwrap()));
    let mut answers = Vec::new();
    for _ in 0..3 {
        let body = serde_json::json!({ "tenant_id": tenant_a, "identifier": "probe@example.test" });
        let route = "/v1/auth/passkeys/auth/start";
        answers.push(send_json(&tight_app, "POST", route, &[], body).await.0);
    }
    // Three starts above came from the same network.
    assert_eq!(
        answers,
        [
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::TOO_MANY_REQUESTS
        ]
    );
}

#[tokio::test]
async fn passkey_only_owner_cannot_bypass_the_passkey() {
    let env = TestEnv::start().await;
    let app = env.app.clone();
    let tenant_a = env.tenant("tenant-a").await;
    let owner = passkey_owner(&env, tenant_a).await;

    // Attack 1: Password login for `mfa_enforced=true` user WITH an active passkey (and NO TOTP)
    // MUST NOT return `mfa-enroll+jwt` or a session — MUST ask to prove the passkey!
    let (st, pw_hdrs, pw_body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": PK_OWNER,
            "password": PK_OWNER_PASSWORD
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "passkey-only mfa_enforced password login MUST ask for passkey: {pw_body}"
    );
    assert_eq!(pw_body["mfa_required"], true);
    assert_eq!(pw_body["methods"], serde_json::json!(["passkey"]));
    assert!(pw_body.get("enrollment_token").is_none());
    assert!(pw_body.get("access_token").is_none());
    assert!(pw_hdrs.get(SET_COOKIE).is_none());

    // Email code cannot bypass an enrolled passkey.
    let (st, _, mail_err) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        serde_json::json!({ "mfa_challenge_id": pw_body["mfa_challenge_id"] }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{mail_err}");
    assert_eq!(mail_err["error"], "email_otp_not_mfa");

    // Password or TOTP cannot complete a Prove(["passkey"]) challenge via /v1/auth/mfa/complete.
    let (st, _, complete_err) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({
            "mfa_challenge_id": pw_body["mfa_challenge_id"],
            "password": PK_OWNER_PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{complete_err}");
    assert_eq!(complete_err["error"], "step_up_required");

    // Expected completion flow for Prove(["passkey"]): authenticate via /v1/auth/passkeys/auth/*,
    // which satisfies both steps by itself and issues a full session with amr = ["passkey"].
    let (st_pk, pk_ok) = assert_passkey(&app, tenant_a, &owner.signing_key).await;
    assert_eq!(st_pk, StatusCode::OK, "{pk_ok}");
    let pk_bearer = format!("Bearer {}", pk_ok["access_token"].as_str().unwrap());
    let (st_me, _, pk_me) =
        send_get(&app, "/v1/auth/me", &[(AUTHORIZATION.as_str(), &pk_bearer)]).await;
    assert_eq!(st_me, StatusCode::OK);
    assert_eq!(pk_me["amr"], serde_json::json!(["passkey"]));

    // Attack 2: OAuth login for the same passkey-only `mfa_enforced=true` user MUST ALSO ask for passkey!
    let bind_tok = "p1-oauth-bind-tok";
    let bind_cookie = format!("{OAUTH_BROWSER_BINDING_COOKIE}={bind_tok}");
    env.put_oauth_state(
        tenant_a,
        "p1_oauth_pk_only_state",
        bind_tok,
        OAuthFlowIntent::Login,
    )
    .await;
    let (st, oauth_hdrs, oauth_pk_body) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/callback",
        &[(COOKIE.as_str(), &bind_cookie)],
        serde_json::json!({
            "state": "p1_oauth_pk_only_state",
            "code": "ext-code-pk",
            "redirect_uri": "https://app.example.test/cb"
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "OAuth login for passkey-only mfa_enforced user MUST ask for passkey: {oauth_pk_body}"
    );
    assert_eq!(oauth_pk_body["mfa_required"], true);
    assert_eq!(oauth_pk_body["methods"], serde_json::json!(["passkey"]));
    assert!(oauth_pk_body.get("enrollment_token").is_none());
    assert!(oauth_pk_body.get("access_token").is_none());
    assert!(
        oauth_hdrs.get(SET_COOKIE).is_none()
            || oauth_hdrs
                .get_all(SET_COOKIE)
                .iter()
                .all(|v| !v.to_str().unwrap_or("").contains("refresh"))
    );

    // Attack 3: Stale unconsumed `mfa-enroll+jwt` token minted BEFORE passkey registration
    // MUST be rejected by `RequireFreshOrMfaEnrollment` now that an active passkey exists!
    let (st, _, stale_totp_err) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), &owner.stale_enrollment_bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "stale mfa-enroll+jwt MUST NOT enroll TOTP once active passkey exists: {stale_totp_err}"
    );
    assert_eq!(stale_totp_err["error"], "step_up_required");

    let (st, _, stale_pk_err) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/register/start",
        &[(AUTHORIZATION.as_str(), &owner.stale_enrollment_bearer)],
        serde_json::json!({ "username": "attacker", "display_name": "Attacker" }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "stale mfa-enroll+jwt MUST NOT register another passkey once active passkey exists: {stale_pk_err}"
    );
    assert_eq!(stale_pk_err["error"], "step_up_required");
}

#[tokio::test]
async fn decoy_authentication_matches_the_real_one() {
    let env = TestEnv::start().await;
    let app = env.app.clone();
    let tenant_a = env.tenant("tenant-a").await;
    let owner = passkey_owner(&env, tenant_a).await;
    env.member(tenant_a, "no-pk-user@example.test", None, None, false)
        .await;

    let (st_unk, _, start_unk) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &[],
        serde_json::json!({ "tenant_id": tenant_a, "identifier": "ghost@example.test" }),
    )
    .await;
    let (st_nopk, _, start_nopk) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &[],
        serde_json::json!({ "tenant_id": tenant_a, "identifier": "no-pk-user@example.test" }),
    )
    .await;
    let (st_real, _, start_real) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &[],
        serde_json::json!({ "tenant_id": tenant_a, "identifier": PK_OWNER }),
    )
    .await;
    assert_eq!(st_unk, StatusCode::OK);
    assert_eq!(st_nopk, StatusCode::OK);
    assert_eq!(st_real, StatusCode::OK);

    let real_pk_obj = start_real["options"]["publicKey"].as_object().unwrap();
    let real_keys: Vec<&str> = real_pk_obj.keys().map(String::as_str).collect();
    assert!(
        !real_pk_obj.contains_key("allowCredentials"),
        "real passkey start MUST strip allowCredentials"
    );
    assert!(
        !serde_json::to_string(&start_real)
            .unwrap()
            .contains(&owner.credential_id),
        "real passkey start MUST NEVER disclose registered credential_id"
    );

    for (label, resp_body) in [("unknown", &start_unk), ("no_passkeys", &start_nopk)] {
        let decoy_pk_obj = resp_body["options"]["publicKey"].as_object().unwrap();
        let decoy_keys: Vec<&str> = decoy_pk_obj.keys().map(String::as_str).collect();
        assert_eq!(
            decoy_keys, real_keys,
            "{label} publicKey keys differ from real"
        );
        assert_eq!(
            decoy_pk_obj["timeout"], real_pk_obj["timeout"],
            "{label} timeout differs from real start_authentication"
        );
        assert_eq!(decoy_pk_obj["timeout"], serde_json::json!(300_000));
        assert_eq!(decoy_pk_obj["rpId"], real_pk_obj["rpId"]);
        assert_eq!(
            decoy_pk_obj["userVerification"],
            real_pk_obj["userVerification"]
        );
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(decoy_pk_obj["challenge"].as_str().unwrap())
                .unwrap()
                .len(),
            32
        );
    }

    // Compare `/passkeys/auth/finish` failure envelopes across decoy vs real bad assertion!
    let (st_decoy_fin, _, body_decoy_fin) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/auth/finish",
        &[],
        serde_json::json!({
            "challenge_id": start_unk["challenge_id"].as_str().unwrap(),
            "credential": {}
        }),
    )
    .await;
    let (st_real_bad_fin, _, body_real_bad_fin) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/auth/finish",
        &[],
        serde_json::json!({
            "challenge_id": start_real["challenge_id"].as_str().unwrap(),
            "credential": {}
        }),
    )
    .await;
    assert_eq!(st_decoy_fin, StatusCode::UNAUTHORIZED);
    assert_eq!(st_real_bad_fin, StatusCode::UNAUTHORIZED);
    assert_eq!(body_decoy_fin, body_real_bad_fin);
    assert_eq!(body_real_bad_fin["error"], "invalid_credentials");

    // Also test a structurally valid assertion signed with a WRONG key against a real challenge.
    let wrong_key = p256::ecdsa::SigningKey::from_bytes(&[0x99u8; 32].into()).unwrap();
    let (st_wrong_sig, body_wrong_sig) = assert_passkey(&app, tenant_a, &wrong_key).await;
    assert_eq!(st_wrong_sig, StatusCode::UNAUTHORIZED);
    assert_eq!(body_wrong_sig, body_decoy_fin);
}

#[tokio::test]
async fn proven_passkey_unlocks_totp_enrollment() {
    let env = TestEnv::start().await;
    let app = env.app.clone();
    let tenant_a = env.tenant("tenant-a").await;
    let owner = passkey_owner(&env, tenant_a).await;

    // Legitimate passkey authentication proves the existing passkey and unlocks TOTP enrollment!
    let (st_auth_ok, auth_ok_body) = assert_passkey(&app, tenant_a, &owner.signing_key).await;
    assert_eq!(
        st_auth_ok,
        StatusCode::OK,
        "valid passkey authentication failed: {auth_ok_body}"
    );
    let passkey_session_bearer =
        format!("Bearer {}", auth_ok_body["access_token"].as_str().unwrap());
    let (st_me, _, pk_me) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &passkey_session_bearer)],
    )
    .await;
    assert_eq!(st_me, StatusCode::OK);
    assert_eq!(pk_me["amr"], serde_json::json!(["passkey"]));

    // After proving the existing passkey, enrolling TOTP succeeds via RequireFreshAuth!
    let (st_enr_after_pk, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), &passkey_session_bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st_enr_after_pk, StatusCode::OK);
}

#[tokio::test]
async fn registration_is_rate_limited_per_user() {
    let env = TestEnv::start().await;
    let app = env.app.clone();
    let tenant_a = env.tenant("tenant-a").await;
    let owner = passkey_owner(&env, tenant_a).await;
    let (st, pk_rl_auth) = assert_passkey(&app, tenant_a, &owner.signing_key).await;
    assert_eq!(st, StatusCode::OK);
    let fresh_pk_bearer = format!("Bearer {}", pk_rl_auth["access_token"].as_str().unwrap());
    // Enrolling the owner has just used one request of each kind, so two of three are left.
    let tight_app = env.app_with(|b| b.mfa_rate_limit(RateLimitPolicy::new(3, 60).unwrap()));

    // `/v1/auth/passkeys/register/start`: the request after them -> 429!
    for i in 1..=3 {
        let (st, hdrs, body) = send_json(
            &tight_app,
            "POST",
            "/v1/auth/passkeys/register/start",
            &[(AUTHORIZATION.as_str(), &fresh_pk_bearer)],
            serde_json::json!({ "username": PK_OWNER, "display_name": "PK Owner" }),
        )
        .await;
        if i <= 2 {
            assert_eq!(st, StatusCode::OK, "attempt {i} failed: {body}");
        } else {
            assert_eq!(
                st,
                StatusCode::TOO_MANY_REQUESTS,
                "3rd start must hit 429: {body}"
            );
            assert_eq!(body["error"], "rate_limited");
            assert!(hdrs.get("retry-after").is_some());
        }
    }

    // `/v1/auth/passkeys/register/finish`: the request after them -> 429!
    for i in 1..=3 {
        let (st, hdrs, body) = send_json(
            &tight_app,
            "POST",
            "/v1/auth/passkeys/register/finish",
            &[(AUTHORIZATION.as_str(), &fresh_pk_bearer)],
            serde_json::json!({
                "challenge_id": "pk_reg_nonexistent",
                "label": "Test Key",
                "credential": {}
            }),
        )
        .await;
        if i <= 2 {
            assert_eq!(st, StatusCode::UNAUTHORIZED, "attempt {i}: {body}");
        } else {
            assert_eq!(
                st,
                StatusCode::TOO_MANY_REQUESTS,
                "3rd finish must hit 429: {body}"
            );
            assert_eq!(body["error"], "rate_limited");
            assert!(hdrs.get("retry-after").is_some());
        }
    }
}

#[tokio::test]
async fn passkey_enrollment_finish_enforces_decide_rules_trusted_places_and_membership_epoch() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;
    let staff = env
        .member(
            tenant,
            "pk-enroll-staff@example.test",
            Some(PK_OWNER_PASSWORD),
            None,
            true,
        )
        .await;
    let enroll_app = env.app_with(|b| {
        b.sign_in_rules(SignInRules {
            email_code_counts: false,
            ..SignInRules::default()
        })
    });

    // Start mandatory MFA enrollment via password login.
    let (st, _, enroll_body) = send_json(
        &enroll_app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant,
            "identifier": "pk-enroll-staff@example.test",
            "password": PK_OWNER_PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{enroll_body}");
    assert_eq!(enroll_body["mfa_enrollment_required"], true);
    let enroll_bearer = format!(
        "Bearer {}",
        enroll_body["enrollment_token"].as_str().unwrap()
    );

    let (st, _, reg_start) = send_json(
        &enroll_app,
        "POST",
        "/v1/auth/passkeys/register/start",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({ "username": "pk-enroll-staff@example.test", "display_name": "Staff" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reg_start}");
    let reg_challenge_id = reg_start["challenge_id"].as_str().unwrap().to_owned();
    let signing_key = p256::ecdsa::SigningKey::from_bytes(&[0x44u8; 32].into()).unwrap();
    let reg_cred = build_es256_registration_credential(
        RP_ID,
        RP_ORIGIN,
        reg_start["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap(),
        b"pk-enroll-guard-cred-1234",
        &signing_key,
    );

    // 1. Turning off Password (while keeping Passkey on!) MUST refuse /register/finish via decide()
    //    WITHOUT consuming the registration challenge or persisting the passkey!
    let passkey_only_app = env.app_with(|b| {
        b.sign_in_rules(SignInRules {
            ways: vec![FirstStep::Passkey],
            email_code_counts: false,
            ..SignInRules::default()
        })
    });
    let (st, _, err) = send_json(
        &passkey_only_app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({
            "challenge_id": reg_challenge_id,
            "label": "Blocked Key",
            "credential": reg_cred
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "way_turned_off");
    assert!(
        env.pg
            .list_passkeys(staff.person_id)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        one_time::read::<_, StoredPasskeyChallenge>(&env.pg, &reg_challenge_id, env.clock.now())
            .await
            .unwrap()
            .is_some(),
        "refused enrollment finish must not consume passkey challenge"
    );

    // 2. Enabling only_from_trusted MUST refuse /register/finish from outside WITHOUT persisting!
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
        .set_member_only_from_trusted(tenant, staff.person_id, true, now)
        .await
        .unwrap();
    let (st, _, err) = send_json(
        &enroll_app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({
            "challenge_id": reg_challenge_id,
            "label": "Untrusted Key",
            "credential": reg_cred
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "not_from_trusted_place");
    assert!(
        env.pg
            .list_passkeys(staff.person_id)
            .await
            .unwrap()
            .is_empty()
    );

    // 3. Membership epoch bump (suspend + resume) MUST revoke the enrollment token!
    env.pg
        .set_member_only_from_trusted(tenant, staff.person_id, false, now)
        .await
        .unwrap();
    env.pg
        .suspend_member(ByServer, tenant, staff.membership_id, now)
        .await
        .unwrap();
    env.pg
        .resume_member(ByServer, tenant, staff.membership_id, now)
        .await
        .unwrap();

    let (st, _, err) = send_json(
        &enroll_app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &[(AUTHORIZATION.as_str(), &enroll_bearer)],
        serde_json::json!({
            "challenge_id": reg_challenge_id,
            "label": "Stale Epoch Key",
            "credential": reg_cred
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "session_revoked");
    assert!(
        env.pg
            .list_passkeys(staff.person_id)
            .await
            .unwrap()
            .is_empty()
    );
}
