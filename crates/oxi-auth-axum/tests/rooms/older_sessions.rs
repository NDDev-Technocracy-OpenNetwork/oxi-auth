//! Exchanging phone sessions from an older system over HTTP (`POST /v1/auth/sessions/exchange`).

use std::collections::HashMap;

use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, SET_COOKIE};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::Email;
use oxi_auth_core::import::{
    ImportKey, ImportedContact, ImportedMembership, ImportedPassword, ImportedPerson,
    ImportedState, Standing,
};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::older_session::{EXCHANGED_METHOD, OlderSession};
use oxi_auth_core::ports::{FactorStore, ImportStore, OlderSessionVerifier, PeopleStore};
use oxi_auth_core::secret::SealingKey;
use oxi_auth_core::totp::{PendingTotpEnrollment, TotpAlgorithm, TotpSecret};
use oxi_auth_core::{AuthResult, SecretString};
use serde_json::json;
use uuid::Uuid;

use crate::support::{TestEnv, send_get, send_json};

const EXCHANGE_PATH: &str = "/v1/auth/sessions/exchange";
// Synthetic ARGON_SHORT fixture from the core imported_passwords tests.
const HASH: &str = "$argon2id$v=19$m=1024,t=1,p=1$KDgS4bu9aBzpeYh5Stw9Pg$nxfl4b9iWmVZQdXLXDBTLT5kghesSur3/YuO/Cx/aio";

#[derive(Clone)]
struct MapVerifier(HashMap<String, OlderSession>);

impl OlderSessionVerifier for MapVerifier {
    async fn verify_older_token(
        &self,
        _tenant_id: Uuid,
        token: &SecretString,
        _now: DateTime<Utc>,
    ) -> AuthResult<Option<OlderSession>> {
        Ok(self.0.get(token.expose_secret()).cloned())
    }
}

async fn import_reader(
    env: &TestEnv,
    tenant: Uuid,
    email_addr: &str,
    requires_second_factor: bool,
) -> Uuid {
    let key = ImportKey::new(&SecretString::new("http-import-salt")).unwrap();
    let now = env.clock.now();
    let id = Uuid::now_v7();
    let record = ImportedPerson {
        id,
        state: ImportedState::Active,
        display_name: None,
        locale: Some("en".to_owned()),
        created_at: now - Duration::days(60),
        contacts: vec![ImportedContact {
            contact: Email::parse(email_addr).unwrap().into(),
            standing: Standing::Proved {
                at: now - Duration::days(60),
            },
        }],
        password: ImportedPassword::from_hash(HASH),
        password_version: Some(1),
        memberships: vec![ImportedMembership {
            tenant_id: tenant,
            suspended: false,
            requires_second_factor,
            roles: Vec::new(),
        }],
        consents: Vec::new(),
        left_out: Vec::new(),
    };
    env.pg.import_people(&key, &[record], now).await.unwrap();
    id
}

#[tokio::test]
async fn exchange_requires_the_original_proof_key_even_on_a_retry() {
    use super::dpop_and_challenge::{BASE_ORIGIN, make_ed25519_dpop_proof};
    use ed25519_dalek::SigningKey;
    use oxi_auth_axum::DPOP_HEADER;
    use oxi_auth_core::dpop::DpopMode;

    let env = TestEnv::start().await;
    let tenant = env.tenant("mobile").await;
    let now = env.clock.now();
    let older = OlderSession {
        person_id: import_reader(&env, tenant, "mobile@example.test", false).await,
        fingerprint: "mobile-exchange".to_owned(),
        authenticated_at: now - Duration::hours(2),
        expires_at: now + Duration::days(2),
    };
    let browser = OlderSession {
        fingerprint: "browser-exchange".to_owned(),
        ..older.clone()
    };
    let verifier = MapVerifier(HashMap::from([
        ("old-mobile".to_owned(), older),
        ("old-browser".to_owned(), browser),
    ]));
    let app = env.app_with(|b| {
        b.older_session_verifier(verifier)
            .dpop_mode(DpopMode::Required)
            .access_token_cookie("__Host-oxi_access")
    });
    let request = json!({ "tenant_id": tenant, "older_token": "old-mobile", "client": "app" });
    let (status, _, body) = send_json(&app, "POST", EXCHANGE_PATH, &[], request.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_dpop_proof");

    let exchange = async |key: u8, jti: &str| {
        let proof = make_ed25519_dpop_proof(
            &SigningKey::from_bytes(&[key; 32]),
            "POST",
            &format!("{BASE_ORIGIN}{EXCHANGE_PATH}"),
            jti,
            now,
            None,
        );
        send_json(
            &app,
            "POST",
            EXCHANGE_PATH,
            &[(DPOP_HEADER, proof.as_str())],
            request.clone(),
        )
        .await
    };
    let (status, headers, first) = exchange(1, "mobile-exchange-first").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["token_type"], "DPoP");
    assert!(first["refresh_token"].is_string());
    assert!(!headers.contains_key(SET_COOKIE));
    let (status, _, denied) = exchange(2, "mobile-exchange-foreign").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(denied["error"], "invalid_session");
    let (status, _, repeat) = exchange(1, "mobile-exchange-repeat").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(repeat["session_id"], first["session_id"]);
    assert_eq!(repeat["token_type"], "DPoP");

    let proof = make_ed25519_dpop_proof(
        &SigningKey::from_bytes(&[3; 32]),
        "POST",
        &format!("{BASE_ORIGIN}{EXCHANGE_PATH}"),
        "browser-exchange",
        now,
        None,
    );
    let (status, headers, body) = send_json(
        &app,
        "POST",
        EXCHANGE_PATH,
        &[(DPOP_HEADER, proof.as_str())],
        json!({ "tenant_id": tenant, "older_token": "old-browser", "client": "browser" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    super::dpop_and_challenge::assert_dpop_browser_response(
        &headers,
        &body,
        env.state.refresh_cookie().name(),
    );
}

#[tokio::test]
async fn phone_session_exchange_issues_tokens_repeats_idempotently_and_preserves_auth_time() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let now = env.clock.now();
    let reader = import_reader(&env, tenant, "reader@example.test", false).await;
    let orig_auth = now - Duration::days(20);
    let old_token = "old-mobile-token-1";
    let older = OlderSession {
        person_id: reader,
        fingerprint: "sha256:fp-http-1".to_owned(),
        authenticated_at: orig_auth,
        expires_at: now + Duration::days(365),
    };

    // Without a verifier configured on the router, exchange is closed (`401 invalid_session`).
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        EXCHANGE_PATH,
        &[],
        json!({ "tenant_id": tenant, "older_token": old_token, "client": "app" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_session");

    let verifier = MapVerifier(HashMap::from([(old_token.to_owned(), older)]));
    let app = env.app_with(|b| b.older_session_verifier(verifier));

    // Unknown token -> 401 invalid_session.
    let (st, _, body) = send_json(
        &app,
        "POST",
        EXCHANGE_PATH,
        &[],
        json!({ "tenant_id": tenant, "older_token": "bogus", "client": "app" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_session");

    // Valid token -> 200 OK with access_token + refresh_token, preserving `auth_time` and
    // honest method `"exchanged"`.
    let (st, headers, first) = send_json(
        &app,
        "POST",
        EXCHANGE_PATH,
        &[],
        json!({
            "tenant_id": tenant,
            "older_token": old_token,
            "client": "app",
            "client_id": "northwind-ios"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{first}");
    assert!(headers.get(SET_COOKIE).is_none());
    let sid = first["session_id"].as_str().unwrap();
    let access_1 = first["access_token"].as_str().unwrap();
    let refresh_1 = first["refresh_token"].as_str().unwrap();

    let bearer = format!("Bearer {access_1}");
    let (st, _, me) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), bearer.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{me}");
    assert_eq!(me["amr"], json!([EXCHANGED_METHOD]));

    // Exchanged session from 20 days ago must NOT satisfy fresh step-up auth (`logout` all).
    let (st, _, step_up) = send_json(
        &app,
        "POST",
        "/v1/auth/logout",
        &[(AUTHORIZATION.as_str(), bearer.as_str())],
        json!({ "revoke_all_sessions": true }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{step_up}");
    assert_eq!(step_up["error"], "step_up_required");

    // Rotate refresh signing key, then repeat within 5 minutes -> same session, both tokens work!
    env.clock.advance(Duration::minutes(3));
    {
        let refresh = env.refresh_key_ring();
        let mut ring = refresh.write().unwrap();
        ring.rotate(SealingKey::generate("k-next").unwrap())
            .unwrap();
    }
    let (st, _, second) = send_json(
        &app,
        "POST",
        EXCHANGE_PATH,
        &[],
        json!({
            "tenant_id": tenant,
            "older_token": old_token,
            "client": "app",
            "client_id": "northwind-ios"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{second}");
    assert_eq!(second["session_id"].as_str(), Some(sid));
    let refresh_2 = second["refresh_token"].as_str().unwrap();
    assert_ne!(refresh_1, refresh_2);

    // Refresh using refresh_1 advances counter to 2; repeating exchange now returns 401 and
    // leaves the live session open!
    let (st, _, refreshed) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[],
        json!({ "refresh_token": refresh_1 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{refreshed}");
    let next_refresh = refreshed["refresh_token"].as_str().unwrap();

    let (st, _, after_rotate) = send_json(
        &app,
        "POST",
        EXCHANGE_PATH,
        &[],
        json!({ "tenant_id": tenant, "older_token": old_token, "client": "app" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{after_rotate}");
    assert_eq!(after_rotate["error"], "invalid_session");

    // Live session still works on `/v1/auth/me` AND `/v1/auth/refresh`!
    let (st, _, _) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), bearer.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[],
        json!({ "refresh_token": next_refresh }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn phone_session_exchange_refuses_mfa_sign_out_late_repeat_and_finish_import() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let now = env.clock.now();

    let staff = import_reader(&env, tenant, "staff@example.test", true).await;
    let totp_user = import_reader(&env, tenant, "totp@example.test", false).await;
    let signed_out = import_reader(&env, tenant, "out@example.test", false).await;
    let browser_user = import_reader(&env, tenant, "web@example.test", false).await;
    let after_finish = import_reader(&env, tenant, "after@example.test", false).await;

    // Enroll active TOTP on `totp_user` WITHOUT bumping security_epoch, so we prove active 2FA
    // alone refuses exchange even when `Written::is_still_signed_in` is true.
    let sealing = env.sealing_keys();
    let ring = sealing.read().unwrap().clone();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    let pending = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: totp_user,
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: secret
            .seal_at_rest(&ring, "axum-test-realm", totp_user, 1)
            .unwrap(),
        recovery_code_hashes: vec!["h1".to_owned()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    env.pg.stage_pending_totp(pending.clone()).await.unwrap();
    env.pg
        .confirm_pending_totp(totp_user, pending.enrollment_id, 1, &Occasion::at(now))
        .await
        .unwrap();

    env.pg.sign_out_everywhere(signed_out, now).await.unwrap();

    let mk = |person_id: Uuid, fp: &str| OlderSession {
        person_id,
        fingerprint: fp.to_owned(),
        authenticated_at: now - Duration::days(10),
        expires_at: now + Duration::days(365),
    };
    let verifier = MapVerifier(HashMap::from([
        ("tok-staff".to_owned(), mk(staff, "fp-staff")),
        ("tok-totp".to_owned(), mk(totp_user, "fp-totp")),
        ("tok-out".to_owned(), mk(signed_out, "fp-out")),
        ("tok-web".to_owned(), mk(browser_user, "fp-web")),
        ("tok-after".to_owned(), mk(after_finish, "fp-after")),
    ]));
    let app = env.app_with(|b| b.older_session_verifier(verifier));

    for tok in ["tok-staff", "tok-totp", "tok-out"] {
        let (st, _, body) = send_json(
            &app,
            "POST",
            EXCHANGE_PATH,
            &[],
            json!({ "tenant_id": tenant, "older_token": tok, "client": "app" }),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{tok}: {body}");
        assert_eq!(body["error"], "invalid_session");
    }

    // Browser client sets cookie and omits refresh_token in body; late repeat after 5 min fails
    // without closing the session.
    let (st, headers, web) = send_json(
        &app,
        "POST",
        EXCHANGE_PATH,
        &[],
        json!({ "tenant_id": tenant, "older_token": "tok-web", "client": "browser" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{web}");
    assert!(headers.get(SET_COOKIE).is_some());
    assert!(web.get("refresh_token").is_none());
    let web_bearer = format!("Bearer {}", web["access_token"].as_str().unwrap());

    env.clock.advance(Duration::minutes(6));
    let (st, _, late) = send_json(
        &app,
        "POST",
        EXCHANGE_PATH,
        &[],
        json!({ "tenant_id": tenant, "older_token": "tok-web", "client": "browser" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{late}");
    let (st, _, _) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), web_bearer.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "late repeat must not close the session");

    // `finish_import` closes exchange for everyone.
    env.pg.finish_import().await.unwrap();
    let (st, _, closed) = send_json(
        &app,
        "POST",
        EXCHANGE_PATH,
        &[],
        json!({ "tenant_id": tenant, "older_token": "tok-after", "client": "app" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{closed}");
    assert_eq!(closed["error"], "invalid_session");
}
