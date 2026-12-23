//! Sign-in methods screen: listing and removing external accounts, passkeys, and TOTP.

use std::collections::BTreeSet;

use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, RETRY_AFTER, USER_AGENT};
use chrono::Duration;
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::external::{ExternalAccount, PersonHere};
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::letters::{Occasion, SecurityEvent};
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::one_time;
use oxi_auth_core::people::NewMembership;
use oxi_auth_core::ports::{
    AccessKeyStore, AuditStore, CredentialStore, FactorStore, KeyActor, LetterStore,
    MembershipStore, NewKeyRequest, NewService, ServiceStore,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::recovery::OLDER_WINS_GRACE;
use oxi_auth_core::sign_in::SignInRules;
use oxi_auth_core::totp::{MfaChallengeRecord, TotpSecret};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::support::{
    ALICE, PASSWORD, SignedIn, TestEnv, code_in, enroll_totp, letter_to, send_get, send_json,
    sign_in, totp_code,
};

const METHODS_PATH: &str = "/v1/auth/sign-in-methods";
const EXTERNAL_BASE: &str = "/v1/auth/sign-in-methods/external";
const PASSKEYS_BASE: &str = "/v1/auth/sign-in-methods/passkeys";
const TOTP_PATH: &str = "/v1/auth/sign-in-methods/totp";

fn passkey(
    person_id: Uuid,
    cred_id: &str,
    label: &str,
    created_at: chrono::DateTime<chrono::Utc>,
    last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    revoked_at: Option<chrono::DateTime<chrono::Utc>>,
) -> PasskeyRecord {
    PasskeyRecord {
        id: Uuid::now_v7(),
        person_id,
        rp_id: "auth.example.test".to_owned(),
        credential_id: cred_id.to_owned(),
        credential_json: json!({ "cose": "super-secret-cose-key" }),
        sign_count: 7,
        backup_eligible: true,
        backup_state: last_used_at.is_some(),
        label: label.to_owned(),
        created_at,
        last_used_at,
        revoked_at,
    }
}

async fn sign_in_with_totp(
    env: &TestEnv,
    tenant_id: Uuid,
    identifier: &str,
    password: &str,
    secret: &TotpSecret,
) -> SignedIn {
    env.clock.advance(Duration::seconds(30));
    let (st, _, challenge) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant_id,
            "identifier": identifier,
            "password": password
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "expected MFA challenge: {challenge}"
    );
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": challenge["mfa_challenge_id"],
            "code": totp_code(env, secret)
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "mfa complete failed: {body}");
    SignedIn {
        bearer: format!("Bearer {}", body["access_token"].as_str().unwrap()),
        session_id: body["session_id"].as_str().unwrap().to_owned(),
    }
}

fn here(person_id: Uuid, tenant_id: Uuid) -> PersonHere {
    PersonHere {
        person_id,
        tenant_id,
        session: None,
    }
}

async fn m2m_token(env: &TestEnv, tenant_id: Uuid) -> String {
    let service_id = Uuid::now_v7();
    env.pg
        .add_service(
            tenant_id,
            KeyActor::System,
            NewService {
                id: service_id,
                client_id: "methods-worker".to_owned(),
                name: "Methods Worker".to_owned(),
                audiences: BTreeSet::from(["oxi-api".to_owned()]),
            },
            &env.clock,
        )
        .await
        .unwrap();
    let issued = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Service {
                    organization: tenant_id,
                    service: service_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let key_bearer = format!("Bearer {}", issued.key.text.expose_secret());
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), key_bearer.as_str())],
        json!({ "audience": "oxi-api" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    format!("Bearer {}", body["access_token"].as_str().unwrap())
}

#[tokio::test]
async fn sign_in_methods_lists_external_passkeys_and_totp_with_dates_and_no_secrets() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let bearer = [(AUTHORIZATION.as_str(), session.bearer.as_str())];

    let t1 = env.clock.now();
    let google = ExternalAccount {
        provider_kind: OAuthProviderKind::Google,
        issuer: "https://accounts.google.com".to_owned(),
        subject: "secret-google-sub".to_owned(),
    };
    env.pg
        .link_external(here(alice.person_id, tenant), &google, &Occasion::at(t1))
        .await
        .unwrap();

    env.clock.advance(Duration::seconds(30));
    let t2 = env.clock.now();
    let oidc = ExternalAccount {
        provider_kind: OAuthProviderKind::GenericOidc,
        issuer: "https://id.company.example".to_owned(),
        subject: "secret-oidc-sub".to_owned(),
    };
    env.pg
        .link_external(here(alice.person_id, tenant), &oidc, &Occasion::at(t2))
        .await
        .unwrap();

    let former_apple = ExternalAccount {
        provider_kind: OAuthProviderKind::Apple,
        issuer: "https://appleid.apple.com".to_owned(),
        subject: "secret-former-sub".to_owned(),
    };
    env.pg
        .link_external(
            here(alice.person_id, tenant),
            &former_apple,
            &Occasion::at(t2),
        )
        .await
        .unwrap();
    env.execute_as_identity(
        sqlx::query("UPDATE external_identity SET use = 'former' WHERE subject = $1")
            .bind("secret-former-sub"),
    )
    .await
    .unwrap();

    // Enroll TOTP before adding passkeys (while password-only session satisfies step-up), then
    // burn one recovery code so we verify `recovery_codes_remaining == 9`.
    let (st, _, staged) =
        send_json(&env.app, "POST", "/v1/auth/totp/enroll", &bearer, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{staged}");
    let secret = TotpSecret::from_base32(staged["secret_base32"].as_str().unwrap()).unwrap();
    let recovery_code = staged["recovery_codes"][0].as_str().unwrap().to_owned();
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        "/v1/auth/totp/confirm",
        &bearer,
        json!({
            "enrollment_id": staged["enrollment_id"],
            "code": totp_code(&env, &secret)
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let totp_activated = env.clock.now();
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/totp/recovery",
        &bearer,
        json!({ "recovery_code": recovery_code }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");

    let t3 = t2 + Duration::seconds(15);
    let key_mac = passkey(
        alice.person_id,
        "secret-cred-1",
        "MacBook Touch ID",
        t1,
        Some(t3),
        None,
    );
    let key_yubi = passkey(alice.person_id, "secret-cred-2", "YubiKey", t2, None, None);
    let key_revoked = passkey(
        alice.person_id,
        "secret-cred-revoked",
        "Lost Phone",
        t1,
        None,
        Some(t2),
    );
    for key in [&key_mac, &key_yubi, &key_revoked] {
        env.pg
            .add_passkey(key.clone(), &Occasion::at(t2))
            .await
            .unwrap();
    }

    let (st, headers, body) = send_get(&env.app, METHODS_PATH, &bearer).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");

    let same_time = |raw: &Value, expected: chrono::DateTime<chrono::Utc>| {
        let parsed = chrono::DateTime::parse_from_rfc3339(raw.as_str().unwrap()).unwrap();
        assert_eq!(parsed.timestamp_micros(), expected.timestamp_micros());
    };

    let ext = body["external_accounts"].as_array().unwrap();
    assert_eq!(ext.len(), 2, "former merged account must stay hidden");
    assert_eq!(ext[0]["provider"], "google");
    assert_eq!(ext[0]["issuer"], "https://accounts.google.com");
    same_time(&ext[0]["linked_at"], t1);
    assert_eq!(ext[1]["provider"], "generic_oidc");
    assert_eq!(ext[1]["issuer"], "https://id.company.example");
    same_time(&ext[1]["linked_at"], t2);

    let keys = body["passkeys"].as_array().unwrap();
    assert_eq!(keys.len(), 2, "revoked passkey must stay hidden");
    assert_eq!(keys[0]["id"], json!(key_mac.id));
    assert_eq!(keys[0]["label"], "MacBook Touch ID");
    assert_eq!(keys[0]["backup_eligible"], true);
    assert_eq!(keys[0]["backup_state"], true);
    same_time(&keys[0]["created_at"], t1);
    same_time(&keys[0]["last_used_at"], t3);
    assert_eq!(keys[1]["id"], json!(key_yubi.id));
    assert_eq!(keys[1]["label"], "YubiKey");
    assert!(keys[1].get("last_used_at").is_none());

    assert_eq!(body["totp"]["recovery_codes_remaining"], 9);
    same_time(&body["totp"]["activated_at"], totp_activated);

    let raw = body.to_string();
    for forbidden in [
        "secret-google-sub",
        "secret-oidc-sub",
        "secret-former-sub",
        "secret-cred-1",
        "secret-cred-2",
        "super-secret-cose-key",
        "encrypted_seed",
        "recovery_code_hashes",
        "sign_count",
        "credential_id",
        "subject",
    ] {
        assert!(!raw.contains(forbidden), "leaked {forbidden} in {raw}");
    }
}

#[tokio::test]
async fn removing_methods_requires_fresh_auth_enforces_isolation_and_keeps_last_way_in() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let bob_email = "bob@example.test";
    env.member(tenant, bob_email, Some(PASSWORD), None, false)
        .await;

    let pwd_only = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let bob_session = sign_in(&env.app, tenant, bob_email, PASSWORD).await;
    let pwd_only_headers = [(AUTHORIZATION.as_str(), pwd_only.bearer.as_str())];
    let his = [(AUTHORIZATION.as_str(), bob_session.bearer.as_str())];

    let (secret, _) = enroll_totp(&env, &pwd_only.bearer).await;
    let now = env.clock.now();
    env.pg
        .link_external(
            here(alice.person_id, tenant),
            &ExternalAccount {
                provider_kind: OAuthProviderKind::Google,
                issuer: "https://accounts.google.com".to_owned(),
                subject: "alice-google".to_owned(),
            },
            &Occasion::at(now),
        )
        .await
        .unwrap();
    let alice_key = passkey(alice.person_id, "cred-alice", "Alice Key", now, None, None);
    env.pg
        .add_passkey(alice_key.clone(), &Occasion::at(now))
        .await
        .unwrap();

    let alice_session = sign_in_with_totp(&env, tenant, ALICE, PASSWORD, &secret).await;
    let locked_session = sign_in_with_totp(&env, tenant, ALICE, PASSWORD, &secret).await;
    let hers = [(AUTHORIZATION.as_str(), alice_session.bearer.as_str())];
    let locked_headers = [(AUTHORIZATION.as_str(), locked_session.bearer.as_str())];

    let (_, _, listed) = send_get(&env.app, METHODS_PATH, &hers).await;
    let ext_id = listed["external_accounts"][0]["id"].as_str().unwrap();
    let ext_path = format!("{EXTERNAL_BASE}/{ext_id}");
    let key_path = format!("{PASSKEYS_BASE}/{}", alice_key.id);

    // Unauthenticated callers get 401.
    let (st, _, _) = send_get(&env.app, METHODS_PATH, &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    for path in [&ext_path, &key_path, &TOTP_PATH.to_owned()] {
        let (st, _, _) = send_json(&env.app, "DELETE", path, &[], Value::Null).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{path}");
    }

    // Service principals (M2M) cannot read or remove human sign-in methods.
    let service_bearer = m2m_token(&env, tenant).await;
    let service = [(AUTHORIZATION.as_str(), service_bearer.as_str())];
    let (st, _, _) = send_get(&env.app, METHODS_PATH, &service).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    for path in [&ext_path, &key_path, &TOTP_PATH.to_owned()] {
        let (st, _, _) = send_json(&env.app, "DELETE", path, &service, Value::Null).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{path}");
    }

    // Password-only session without second-factor proof can list, but cannot remove any method.
    let (st, _, _) = send_get(&env.app, METHODS_PATH, &pwd_only_headers).await;
    assert_eq!(st, StatusCode::OK);
    for path in [&ext_path, &key_path, &TOTP_PATH.to_owned()] {
        let (st, _, body) =
            send_json(&env.app, "DELETE", path, &pwd_only_headers, Value::Null).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{path}: {body}");
        assert_eq!(body["error"], "step_up_required");
    }

    // Cross-user isolation: Bob cannot remove Alice's external account or passkey.
    for path in [&ext_path, &key_path] {
        let (st, _, _) = send_json(&env.app, "DELETE", path, &his, Value::Null).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{path}");
    }

    // Locked screen blocks both listing and removals with 423 screen_locked.
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        "/v1/auth/screen-pin/set",
        &hers,
        json!({ "pin": "274913" }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        "/v1/auth/lock",
        &locked_headers,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, body) = send_get(&env.app, METHODS_PATH, &locked_headers).await;
    assert_eq!(st, StatusCode::LOCKED);
    assert_eq!(body["error"], "session_locked");
    for path in [&ext_path, &key_path, &TOTP_PATH.to_owned()] {
        let (st, _, body) = send_json(&env.app, "DELETE", path, &locked_headers, Value::Null).await;
        assert_eq!(st, StatusCode::LOCKED, "{path}");
        assert_eq!(body["error"], "session_locked");
    }

    // Advance past the 7-day cooling-off window so removing the only verified email happens
    // immediately and leaves Google as the sole way in -> 409 last_auth_method_guard.
    env.clock.advance(Duration::days(8));
    let mature_session = sign_in_with_totp(&env, tenant, ALICE, PASSWORD, &secret).await;
    let mature = [(AUTHORIZATION.as_str(), mature_session.bearer.as_str())];
    let (_, _, contacts) = send_get(&env.app, "/v1/auth/contacts", &mature).await;
    let contact_id = contacts[0]["id"].as_str().unwrap();
    let (st, _, _) = send_json(
        &env.app,
        "DELETE",
        &format!("/v1/auth/contacts/{contact_id}"),
        &mature,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, _, body) = send_json(&env.app, "DELETE", &ext_path, &mature, Value::Null).await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "last_auth_method_guard");

    // Stale auth_time: listing still works, all three DELETE routes demand fresh step-up.
    env.clock
        .advance(SignInRules::default().confirmation() + Duration::seconds(1));
    let (st, _, still_there) = send_get(&env.app, METHODS_PATH, &mature).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        still_there["external_accounts"].as_array().unwrap().len(),
        1
    );
    assert_eq!(still_there["passkeys"].as_array().unwrap().len(), 1);
    assert!(still_there["totp"].is_object());
    for path in [&ext_path, &key_path, &TOTP_PATH.to_owned()] {
        let (st, _, body) = send_json(&env.app, "DELETE", path, &mature, Value::Null).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{path}: {body}");
        assert_eq!(body["error"], "step_up_required");
    }
}

#[tokio::test]
async fn removing_external_passkey_and_totp_writes_audit_and_security_letters() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let second_tenant = env.tenant("archive").await;
    let alice = env.alice(tenant).await;
    env.pg
        .add_member(
            alice.person_id,
            NewMembership {
                tenant_id: second_tenant,
                requires_second_factor: false,
                role: None,
            },
            env.clock.now(),
        )
        .await
        .unwrap();
    let app = env.app_with(|b| b.mfa_rate_limit(RateLimitPolicy::new(10, 60).unwrap()));
    let initial = sign_in(&app, tenant, ALICE, PASSWORD).await;
    let (secret, _) = enroll_totp(&env, &initial.bearer).await;

    let now = env.clock.now();
    env.pg
        .link_external(
            here(alice.person_id, tenant),
            &ExternalAccount {
                provider_kind: OAuthProviderKind::Google,
                issuer: "https://accounts.google.com".to_owned(),
                subject: "alice-google".to_owned(),
            },
            &Occasion::at(now),
        )
        .await
        .unwrap();
    let key = passkey(alice.person_id, "cred-1", "Phone Key", now, None, None);
    env.pg
        .add_passkey(key.clone(), &Occasion::at(now))
        .await
        .unwrap();

    // Advance past the 7-day cooling-off window so unlinking Google happens immediately.
    env.clock.advance(Duration::days(8));
    let session = sign_in_with_totp(&env, tenant, ALICE, PASSWORD, &secret).await;
    let headers = [
        (AUTHORIZATION.as_str(), session.bearer.as_str()),
        (USER_AGENT.as_str(), "Firefox/145.0 (Linux)"),
    ];

    // Stage a pending TOTP replacement before removing TOTP: removal must cancel it too.
    let (st, _, pending) =
        send_json(&app, "POST", "/v1/auth/totp/enroll", &headers, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{pending}");
    let pending_secret =
        TotpSecret::from_base32(pending["secret_base32"].as_str().unwrap()).unwrap();
    // Drain setup letters so we inspect only removal letters.
    let _ = env.pg.take_letters(env.clock.now(), 20).await.unwrap();

    let (_, _, listed) = send_get(&app, METHODS_PATH, &headers).await;
    let ext_id = listed["external_accounts"][0]["id"].as_str().unwrap();
    let ext_path = format!("{EXTERNAL_BASE}/{ext_id}");
    let key_path = format!("{PASSKEYS_BASE}/{}", key.id);

    for path in [&ext_path, &key_path, &TOTP_PATH.to_owned()] {
        let (st, _, body) = send_json(&app, "DELETE", path, &headers, Value::Null).await;
        assert_eq!(st, StatusCode::NO_CONTENT, "{path}: {body}");
        let (st_again, _, _) = send_json(&app, "DELETE", path, &headers, Value::Null).await;
        assert_eq!(st_again, StatusCode::NOT_FOUND, "repeat {path}");
    }

    // The staged replacement cannot be confirmed after TOTP removal.
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/confirm",
        &headers,
        json!({
            "enrollment_id": pending["enrollment_id"],
            "code": totp_code(&env, &pending_secret)
        }),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"], "pending_factor_expired");

    let (st, _, after) = send_get(&app, METHODS_PATH, &headers).await;
    assert_eq!(st, StatusCode::OK);
    assert!(after["external_accounts"].as_array().unwrap().is_empty());
    assert!(after["passkeys"].as_array().unwrap().is_empty());
    assert!(after["totp"].is_null());

    // Security letters written atomically with event, detail, site, and sanitized device name.
    let letters = env.pg.take_letters(env.clock.now(), 20).await.unwrap();
    let mut got: Vec<_> = letters
        .iter()
        .map(|letter| {
            (
                letter.event,
                letter.detail.clone(),
                letter.device.as_ref().map(|d| d.as_str().to_owned()),
            )
        })
        .collect();
    got.sort_by_key(|(event, detail, _)| (event.as_str(), detail.clone()));
    assert_eq!(
        got,
        vec![
            (
                SecurityEvent::AccountUnlinked,
                Some("Google".to_owned()),
                Some("Firefox, Linux".to_owned()),
            ),
            (
                SecurityEvent::SecondFactorRemoved,
                Some("passkey".to_owned()),
                Some("Firefox, Linux".to_owned()),
            ),
            (
                SecurityEvent::SecondFactorRemoved,
                Some("totp".to_owned()),
                Some("Firefox, Linux".to_owned()),
            ),
        ]
    );

    // Audit entries recorded once per removal in the primary tenant (with actor and session ID),
    // and person-global passkey/TOTP removals are also recorded in Alice's second active tenant
    // without leaking the primary tenant's session ID.
    let sid: Uuid = session.session_id.parse().unwrap();
    let page = AuditQuery::new(AuditAbout::DoneBy(alice.person_id), 50);
    let events = env.pg.read_audit(tenant, page).await.unwrap();
    let removed_actions: Vec<&str> = events
        .iter()
        .filter(|entry| {
            entry.actor_kind == "person"
                && entry.actor_id == Some(alice.person_id)
                && entry.result == "done"
                && entry.session_id == Some(sid)
                && matches!(
                    entry.action.as_str(),
                    "auth.external_identity_unlinked"
                        | "auth.passkey_removed"
                        | "auth.totp_removed"
                )
        })
        .map(|entry| entry.action.as_str())
        .collect();
    assert_eq!(removed_actions.len(), 3, "{removed_actions:?}");
    for expected in [
        "auth.external_identity_unlinked",
        "auth.passkey_removed",
        "auth.totp_removed",
    ] {
        assert!(
            removed_actions.contains(&expected),
            "missing {expected} in {removed_actions:?}"
        );
    }

    let second_events = env
        .pg
        .read_audit(
            second_tenant,
            AuditQuery::new(AuditAbout::DoneBy(alice.person_id), 50),
        )
        .await
        .unwrap();
    let mut second_actions: Vec<&str> = second_events
        .iter()
        .filter(|entry| {
            entry.actor_kind == "person"
                && entry.actor_id == Some(alice.person_id)
                && entry.result == "done"
                && entry.session_id.is_none()
                && matches!(
                    entry.action.as_str(),
                    "auth.passkey_removed" | "auth.totp_removed"
                )
        })
        .map(|entry| entry.action.as_str())
        .collect();
    second_actions.sort_unstable();
    assert_eq!(
        second_actions,
        vec!["auth.passkey_removed", "auth.totp_removed"],
        "second active tenant must record passkey and TOTP removals atomically: {second_events:?}"
    );
}

#[tokio::test]
async fn fresh_entrance_cannot_immediately_unlink_older_external_account_and_owner_cancels() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let bob_email = "bob@example.test";
    env.member(tenant, bob_email, Some(PASSWORD), None, false)
        .await;

    // Owner links Google on day 0.
    let t0 = env.clock.now();
    env.pg
        .link_external(
            here(alice.person_id, tenant),
            &ExternalAccount {
                provider_kind: OAuthProviderKind::Google,
                issuer: "https://accounts.google.com".to_owned(),
                subject: "owner-google".to_owned(),
            },
            &Occasion::at(t0),
        )
        .await
        .unwrap();

    // Day 8 (compromised session): attacker signs in without mature 2FA and adds & proves a fresh
    // email (`thief@example.test`). Under "older wins over newer", neither old email nor old Google
    // can be removed immediately without mature 2FA.
    env.clock.advance(Duration::days(8));
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let auth = [(AUTHORIZATION.as_str(), session.bearer.as_str())];
    let thief = "thief@example.test";
    let (st, _, added) = send_json(
        &env.app,
        "POST",
        "/v1/auth/contacts/email",
        &auth,
        json!({ "email": thief }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{added}");
    let thief_contact_id = added["id"].as_str().unwrap();
    let (st, _, started) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &auth,
        json!({
            "tenant_id": tenant,
            "contact_id": thief_contact_id,
            "purpose": "address_validation"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let verify_code = code_in(&letter_to(&env, thief).await);
    let (st, _, verified) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": started["challenge_id"],
            "purpose": "address_validation",
            "code": verify_code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{verified}");
    // Drain earlier letters so only the scheduled-unlink warning is inspected.
    let _ = env.pg.take_letters(env.clock.now(), 20).await.unwrap();

    let (_, _, listed) = send_get(&env.app, METHODS_PATH, &auth).await;
    let google_id = listed["external_accounts"][0]["id"].as_str().unwrap();
    let ext_path = format!("{EXTERNAL_BASE}/{google_id}");
    let cancel_path = format!("{ext_path}/cancel-removal");

    // Attacker tries to unlink the owner's 8-day-old Google account -> deferred (202 + leaves_at).
    let expected_leaves = env.clock.now() + OLDER_WINS_GRACE;
    let (st, _, scheduled) = send_json(&env.app, "DELETE", &ext_path, &auth, Value::Null).await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "removing an older external account with only a fresh entrance must defer: {scheduled}"
    );
    let parsed_leaves =
        chrono::DateTime::parse_from_rfc3339(scheduled["leaves_at"].as_str().unwrap())
            .unwrap()
            .to_utc();
    assert_eq!(
        parsed_leaves.timestamp_micros(),
        expected_leaves.timestamp_micros()
    );

    // GET /v1/auth/sign-in-methods surfaces `leaves_at`.
    let (st, _, after_schedule) = send_get(&env.app, METHODS_PATH, &auth).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        after_schedule["external_accounts"][0]["leaves_at"],
        scheduled["leaves_at"]
    );

    // Security letters `account_leaving` were written to both proved addresses with brand detail
    // and `until = leaves_at`.
    let letters = env.pg.take_letters(env.clock.now(), 20).await.unwrap();
    assert_eq!(letters.len(), 2, "{letters:?}");
    let mut recipients: Vec<&str> = letters.iter().map(|l| l.recipient.entered()).collect();
    recipients.sort_unstable();
    assert_eq!(recipients, vec![ALICE, thief]);
    for letter in &letters {
        assert_eq!(letter.event, SecurityEvent::AccountLeaving);
        assert_eq!(letter.detail.as_deref(), Some("Google"));
        assert_eq!(letter.until, Some(parsed_leaves));
    }

    // Repeating DELETE while already scheduled is idempotent and writes no duplicate letter.
    let (st, _, again) = send_json(&env.app, "DELETE", &ext_path, &auth, Value::Null).await;
    assert_eq!(st, StatusCode::ACCEPTED, "{again}");
    assert_eq!(again["leaves_at"], scheduled["leaves_at"]);
    assert!(
        env.pg
            .take_letters(env.clock.now(), 20)
            .await
            .unwrap()
            .is_empty()
    );

    // Another user (Bob) cannot cancel Alice's scheduled unlink.
    let bob_session = sign_in(&env.app, tenant, bob_email, PASSWORD).await;
    let bob_auth = [(AUTHORIZATION.as_str(), bob_session.bearer.as_str())];
    let (st, _, _) = send_json(&env.app, "POST", &cancel_path, &bob_auth, Value::Null).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Stale auth_time cannot cancel removal.
    env.clock
        .advance(SignInRules::default().confirmation() + Duration::seconds(1));
    let (st, _, stale_body) = send_json(&env.app, "POST", &cancel_path, &auth, Value::Null).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{stale_body}");
    assert_eq!(stale_body["error"], "step_up_required");

    // Owner cancels with fresh authentication -> 204, leaves_at cleared, repeat returns 404.
    let fresh = sign_in(&env.app, tenant, thief, PASSWORD).await;
    let fresh_auth = [(AUTHORIZATION.as_str(), fresh.bearer.as_str())];
    let (st, _, cancel_body) =
        send_json(&env.app, "POST", &cancel_path, &fresh_auth, Value::Null).await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{cancel_body}");

    let (st, _, after_cancel) = send_get(&env.app, METHODS_PATH, &fresh_auth).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        after_cancel["external_accounts"][0]
            .get("leaves_at")
            .is_none(),
        "{after_cancel}"
    );
    let (st, _, _) = send_json(&env.app, "POST", &cancel_path, &fresh_auth, Value::Null).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Audit log recorded both scheduling and cancellation.
    let events = env
        .pg
        .read_audit(
            tenant,
            AuditQuery::new(AuditAbout::DoneBy(alice.person_id), 50),
        )
        .await
        .unwrap();
    let actions: Vec<&str> = events.iter().map(|e| e.action.as_str()).collect();
    assert!(
        actions.contains(&"auth.external_identity_unlink_scheduled"),
        "{actions:?}"
    );
    assert!(
        actions.contains(&"auth.external_identity_unlink_cancelled"),
        "{actions:?}"
    );
}

#[tokio::test]
async fn removing_totp_or_passkey_cancels_pending_mfa_challenge_and_codes() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let initial = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let (secret, _) = enroll_totp(&env, &initial.bearer).await;
    let key = passkey(
        alice.person_id,
        "cred-mfa-cancel",
        "YubiKey",
        env.clock.now(),
        None,
        None,
    );
    env.pg
        .add_passkey(key.clone(), &Occasion::at(env.clock.now()))
        .await
        .unwrap();

    let session = sign_in_with_totp(&env, tenant, ALICE, PASSWORD, &secret).await;
    let auth = [(AUTHORIZATION.as_str(), session.bearer.as_str())];

    let start_pending = async || {
        let (st, _, login) = send_json(
            &env.app,
            "POST",
            "/v1/auth/login",
            &[],
            json!({
                "tenant_id": tenant,
                "identifier": ALICE,
                "password": PASSWORD
            }),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED, "{login}");
        let mfa_id = login["mfa_challenge_id"].as_str().unwrap().to_owned();

        let (st, _, otp) = send_json(
            &env.app,
            "POST",
            "/v1/auth/email-otp/start",
            &[],
            json!({
                "tenant_id": tenant,
                "email": ALICE,
                "purpose": "account_recovery"
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{otp}");
        let code = code_in(&letter_to(&env, ALICE).await);
        (
            mfa_id,
            otp["challenge_id"].as_str().unwrap().to_owned(),
            code,
        )
    };

    // 1. Removing a passkey atomically cancels both pending MFA challenge and email OTP code.
    let (mfa_1, otp_1, code_1) = start_pending().await;
    assert!(
        one_time::read::<_, MfaChallengeRecord>(&env.pg, &mfa_1, env.clock.now())
            .await
            .unwrap()
            .is_some()
    );
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("{PASSKEYS_BASE}/{}", key.id),
        &auth,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");
    assert!(
        one_time::read::<_, MfaChallengeRecord>(&env.pg, &mfa_1, env.clock.now())
            .await
            .unwrap()
            .is_none(),
        "passkey removal must delete pending MfaChallengeRecord"
    );
    env.clock.advance(Duration::seconds(30));
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({ "mfa_challenge_id": mfa_1, "code": totp_code(&env, &secret) }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({ "challenge_id": otp_1, "purpose": "account_recovery", "code": code_1 }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    // 2. Removing TOTP atomically cancels both pending MFA challenge and email OTP code.
    let (mfa_2, otp_2, code_2) = start_pending().await;
    assert!(
        one_time::read::<_, MfaChallengeRecord>(&env.pg, &mfa_2, env.clock.now())
            .await
            .unwrap()
            .is_some()
    );
    let (st, _, body) = send_json(&env.app, "DELETE", TOTP_PATH, &auth, Value::Null).await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");
    assert!(
        one_time::read::<_, MfaChallengeRecord>(&env.pg, &mfa_2, env.clock.now())
            .await
            .unwrap()
            .is_none(),
        "TOTP removal must delete pending MfaChallengeRecord"
    );
    env.clock.advance(Duration::seconds(30));
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({ "mfa_challenge_id": mfa_2, "code": totp_code(&env, &secret) }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({ "challenge_id": otp_2, "purpose": "account_recovery", "code": code_2 }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
}

/// All four mutating routes in `sign_in_methods` enforce per-person `mfa_rate_limit`
/// so spamming `remove_external`, `cancel_external_removal`, `remove_passkey`, or `remove_totp`
/// hits `429 rate_limited` without affecting other people.
#[tokio::test]
async fn mutating_sign_in_methods_endpoints_enforce_per_person_rate_limit() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("methods-rl").await;
    env.alice(tenant).await;
    let bob_email = "bob-rl@example.test";
    env.member(tenant, bob_email, Some(PASSWORD), None, false)
        .await;

    let tight = env.app_with(|b| b.mfa_rate_limit(RateLimitPolicy::new(4, 60).unwrap()));
    let alice_session = sign_in(&tight, tenant, ALICE, PASSWORD).await;
    let bob_session = sign_in(&tight, tenant, bob_email, PASSWORD).await;
    let alice_auth = [(AUTHORIZATION.as_str(), alice_session.bearer.as_str())];
    let bob_auth = [(AUTHORIZATION.as_str(), bob_session.bearer.as_str())];

    let bogus_id = Uuid::now_v7();
    let ext_path = format!("{EXTERNAL_BASE}/{bogus_id}");
    let cancel_path = format!("{ext_path}/cancel-removal");
    let passkey_path = format!("{PASSKEYS_BASE}/{bogus_id}");

    // 4 calls across the 4 mutating routes spend Alice's entire 4/60s quota (each returns 404).
    for (method, path) in [
        ("DELETE", ext_path.as_str()),
        ("POST", cancel_path.as_str()),
        ("DELETE", passkey_path.as_str()),
        ("DELETE", TOTP_PATH),
    ] {
        let (st, _, body) = send_json(&tight, method, path, &alice_auth, Value::Null).await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{method} {path}: {body}");
    }

    // 5th and 6th calls on `remove_external` / `cancel_external_removal` (and passkey/totp) hit 429!
    for (method, path) in [
        ("DELETE", ext_path.as_str()),
        ("POST", cancel_path.as_str()),
        ("DELETE", passkey_path.as_str()),
        ("DELETE", TOTP_PATH),
    ] {
        let (st, headers, body) = send_json(&tight, method, path, &alice_auth, Value::Null).await;
        assert_eq!(
            st,
            StatusCode::TOO_MANY_REQUESTS,
            "{method} {path} must be rate-limited: {body}"
        );
        assert_eq!(body["error"], "rate_limited");
        assert!(headers.contains_key(RETRY_AFTER), "{method} {path}");
    }

    // Listing remains readable, and Bob's separate per-person bucket is completely unaffected.
    assert_eq!(
        send_get(&tight, METHODS_PATH, &alice_auth).await.0,
        StatusCode::OK
    );
    assert_eq!(
        send_json(&tight, "DELETE", &ext_path, &bob_auth, Value::Null)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
}
