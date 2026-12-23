//! End-to-end HTTP integration tests for opt-in `ChallengeGate` (`X-Auth-Challenge`)
//! and RFC 9449 DPoP (`DpopMode::{Disabled, Optional, Required}`) against PostgreSQL 19 and Valkey.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use axum::body::Body;
use axum::extract::FromRef;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, SET_COOKIE, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use http_body_util::BodyExt;
use oxi_auth_axum::{CHALLENGE_HEADER, DPOP_HEADER, LocalJwksPrincipal};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::{Contact, DefaultCountry, Phone};
use oxi_auth_core::dpop::{DpopMode, compute_ath, ed25519_jwk_thumbprint, p256_jwk_thumbprint};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson};
use oxi_auth_core::ports::{
    ChallengeAction, ChallengeContext, ChallengeGate, ContactStore, MembershipStore, PeopleStore,
    PersonFinder, TypedName,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::sign_in::{FirstStep, SignInRules};
use oxi_auth_core::{AuthError, AuthResult};
use oxi_auth_providers::phone::{FallbackPhoneConfig, FallbackPhoneSender, ScriptedPhoneChannel};
use oxi_auth_verify::{TokenVerifier, VerifyError};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{
    ALICE, PASSWORD, TestEnv, code_in, extract_named_cookie_pair, letter_to, letters_to, send_get,
    send_json, sign_in,
};

const EXPECTED_CHALLENGE_TOKEN: &str = "valid-challenge-assertion-2026";
pub(super) const BASE_ORIGIN: &str = "https://auth.example.test";
const EXPECTED_DPOP_WWW_AUTH: &str = "DPoP error=\"invalid_dpop_proof\"";

fn assert_dpop_www_authenticate(headers: &HeaderMap) {
    assert_eq!(
        headers.get(WWW_AUTHENTICATE).and_then(|v| v.to_str().ok()),
        Some(EXPECTED_DPOP_WWW_AUTH),
        "401 invalid_dpop_proof must carry RFC 9449 §7.1 WWW-Authenticate header"
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedChallenge {
    action: ChallengeAction,
    host: String,
    token: Option<String>,
}

#[derive(Clone, Default)]
struct RecordingChallengeGate {
    calls: Arc<Mutex<Vec<RecordedChallenge>>>,
}

impl RecordingChallengeGate {
    fn calls(&self) -> Vec<RecordedChallenge> {
        self.calls.lock().expect("lock").clone()
    }
}

impl ChallengeGate for RecordingChallengeGate {
    async fn verify(&self, ctx: ChallengeContext<'_>) -> AuthResult<()> {
        self.calls.lock().expect("lock").push(RecordedChallenge {
            action: ctx.action,
            host: ctx.host.to_owned(),
            token: ctx.token.map(ToOwned::to_owned),
        });
        if ctx.token == Some(EXPECTED_CHALLENGE_TOKEN) {
            Ok(())
        } else {
            Err(AuthError::ChallengeRequired)
        }
    }
}

fn decode_jwt_payload(jwt: &str) -> Value {
    let payload_b64 = jwt.split('.').nth(1).expect("jwt payload segment");
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .expect("decode jwt payload");
    serde_json::from_slice(&bytes).expect("parse jwt payload json")
}

pub(super) fn make_ed25519_dpop_proof(
    key: &SigningKey,
    htm: &str,
    htu: &str,
    jti: &str,
    iat: DateTime<Utc>,
    access_token: Option<&str>,
) -> String {
    let x = URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes());
    let header = json!({
        "typ": "dpop+jwt",
        "alg": "EdDSA",
        "jwk": {
            "kty": "OKP",
            "crv": "Ed25519",
            "x": x,
        }
    });
    let mut payload = json!({
        "htm": htm,
        "htu": htu,
        "jti": jti,
        "iat": iat.timestamp(),
    });
    if let Some(tok) = access_token {
        payload["ath"] = json!(compute_ath(tok));
    }
    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload"));
    let input = format!("{h}.{p}");
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

struct Es256Key {
    kp: EcdsaKeyPair,
    x: String,
    y: String,
    jkt: String,
}

impl Es256Key {
    fn generate() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .expect("generate p256");
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref())
            .expect("load p256");
        let pub_bytes = kp.public_key().as_ref();
        assert_eq!(pub_bytes.len(), 65);
        assert_eq!(pub_bytes[0], 0x04);
        let x_bytes: [u8; 32] = pub_bytes[1..33].try_into().expect("x bytes");
        let y_bytes: [u8; 32] = pub_bytes[33..65].try_into().expect("y bytes");
        let x = URL_SAFE_NO_PAD.encode(x_bytes);
        let y = URL_SAFE_NO_PAD.encode(y_bytes);
        let jkt = p256_jwk_thumbprint(&x_bytes, &y_bytes);
        Self { kp, x, y, jkt }
    }

    fn sign_proof(
        &self,
        htm: &str,
        htu: &str,
        jti: &str,
        iat: DateTime<Utc>,
        access_token: Option<&str>,
    ) -> String {
        let header = json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": self.x,
                "y": self.y,
            }
        });
        let mut payload = json!({
            "htm": htm,
            "htu": htu,
            "jti": jti,
            "iat": iat.timestamp(),
        });
        if let Some(tok) = access_token {
            payload["ath"] = json!(compute_ath(tok));
        }
        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload"));
        let input = format!("{h}.{p}");
        let rng = SystemRandom::new();
        let sig = self.kp.sign(&rng, input.as_bytes()).expect("sign es256");
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }
}

#[tokio::test]
async fn challenge_gate_blocks_anonymous_entry_points_before_argon2_and_mail_and_accepts_valid_token()
 {
    let env = TestEnv::start().await;
    let tenant_id = env.tenant("challenge-org").await;
    env.alice(tenant_id).await;

    let gate = RecordingChallengeGate::default();
    let state = env.state_with(|b| {
        b.challenge_gate(gate.clone())
            .network_failures(RateLimitPolicy::new(2, 60).expect("policy"))
    });
    // Host registration routes can read the configured gate directly from `AuthRouterState`.
    let host_refusal = state
        .challenge_gate()
        .verify(ChallengeContext {
            action: ChallengeAction::Register,
            client_ip: "198.51.100.1",
            host: "auth.example.test",
            token: None,
        })
        .await;
    assert!(matches!(host_refusal, Err(AuthError::ChallengeRequired)));

    let app = oxi_auth_axum::build_router(state);

    // 1. Login without challenge header fails BEFORE Argon2id or rate-limit counting.
    // Repeat 4 times with a wrong password: none should burn the 2-failure network budget.
    for _ in 0..4 {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/login",
            &[],
            json!({
                "tenant_id": tenant_id,
                "identifier": ALICE,
                "password": "wrong-password-for-bot",
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "challenge_required");
    }

    // 2. Email OTP start (sign_in, address_validation/register, account_recovery) all refuse
    // BEFORE sending any email.
    for (purpose, email) in [
        ("sign_in", ALICE),
        ("address_validation", "newcomer@example.test"),
        ("account_recovery", ALICE),
    ] {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/email-otp/start",
            &[],
            json!({
                "tenant_id": tenant_id,
                "email": email,
                "purpose": purpose,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "purpose={purpose}: {body}");
        assert_eq!(body["error"], "challenge_required");
    }
    assert!(
        letters_to(&env, ALICE).await.is_empty(),
        "blocked email-otp/start must not send mail to existing user"
    );
    assert!(
        letters_to(&env, "newcomer@example.test").await.is_empty(),
        "blocked address_validation must not send mail"
    );

    // 3. Recovery password reset refuses without challenge before touching one-time store / Argon2id.
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/recovery/password",
        &[],
        json!({
            "recovery_token": "not-even-read",
            "new_password": "another-strong-password-2026!",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "challenge_required");

    // 4. Anonymous OAuth start refuses without challenge — including when an unauthenticated
    // caller spoofs `link_current_user: true` (with or without a bogus Authorization header) and
    // an unknown tenant_id, proving ChallengeGate runs BEFORE tenant lookup, DB, and rate limits.
    for (label, extra_headers, req_tenant, link_current_user) in [
        ("plain anonymous", &[][..], tenant_id, false),
        (
            "spoofed link_current_user without auth",
            &[][..],
            Uuid::now_v7(),
            true,
        ),
        (
            "spoofed link_current_user with forged bearer",
            &[(AUTHORIZATION.as_str(), "Bearer forged.jwt.token")][..],
            Uuid::now_v7(),
            true,
        ),
    ] {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/oauth/start",
            extra_headers,
            json!({
                "tenant_id": req_tenant,
                "provider_id": "ext_oidc",
                "redirect_uri": "https://app.example.test/cb",
                "scopes": ["openid"],
                "link_current_user": link_current_user,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{label}: {body}");
        assert_eq!(body["error"], "challenge_required", "{label}: {body}");
    }

    // 4b. Anonymous email-otp/start spoofing `contact_id` (with no auth or forged auth) also runs
    // ChallengeGate BEFORE `require_known_tenant`, DB, and rate limits.
    for (label, extra_headers) in [
        ("spoofed contact_id without auth", &[][..]),
        (
            "spoofed contact_id with forged bearer",
            &[(AUTHORIZATION.as_str(), "Bearer forged.jwt.token")][..],
        ),
    ] {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/email-otp/start",
            extra_headers,
            json!({
                "tenant_id": Uuid::now_v7(),
                "contact_id": Uuid::now_v7(),
                "purpose": "address_validation",
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{label}: {body}");
        assert_eq!(body["error"], "challenge_required", "{label}: {body}");
    }

    // 5. Passkey auth start refuses without challenge.
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &[],
        json!({
            "tenant_id": tenant_id,
            "identifier": ALICE,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "challenge_required");

    // Verify all expected ChallengeAction variants and host reached the gate.
    let recorded = gate.calls();
    assert!(
        recorded
            .iter()
            .all(|call| call.host == "auth.example.test" && call.token.is_none())
    );
    let actions: Vec<ChallengeAction> = recorded.iter().map(|c| c.action).collect();
    assert!(actions.contains(&ChallengeAction::Login));
    assert!(actions.contains(&ChallengeAction::EmailOtpStart));
    assert!(actions.contains(&ChallengeAction::Register));
    assert!(actions.contains(&ChallengeAction::RecoveryStart));
    assert!(actions.contains(&ChallengeAction::OAuthStart));
    assert!(actions.contains(&ChallengeAction::PasskeyAuthStart));

    // 6. Presenting a valid X-Auth-Challenge header lets anonymous entry points succeed.
    let challenge_hdr = [(CHALLENGE_HEADER, EXPECTED_CHALLENGE_TOKEN)];
    let (st, _, login_body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &challenge_hdr,
        json!({
            "tenant_id": tenant_id,
            "identifier": ALICE,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "login with valid challenge: {login_body}"
    );
    let bearer = format!(
        "Bearer {}",
        login_body["access_token"].as_str().expect("access_token")
    );

    let (st, _, otp_body) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/start",
        &challenge_hdr,
        json!({
            "tenant_id": tenant_id,
            "email": "newcomer@example.test",
            "purpose": "address_validation",
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "email-otp/start with valid challenge: {otp_body}"
    );

    let (st, _, oauth_body) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/start",
        &challenge_hdr,
        json!({
            "tenant_id": tenant_id,
            "provider_id": "ext_oidc",
            "redirect_uri": "https://app.example.test/cb",
            "scopes": ["openid"],
            "link_current_user": false,
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "oauth/start with valid challenge: {oauth_body}"
    );

    let (st, _, pk_body) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &challenge_hdr,
        json!({
            "tenant_id": tenant_id,
            "identifier": ALICE,
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "passkey auth/start with valid challenge: {pk_body}"
    );

    // 7. Authenticated link_current_user OAuth start bypasses anonymous ChallengeGate.
    let calls_before_auth = gate.calls().len();
    let (st, _, link_body) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/start",
        &[(AUTHORIZATION.as_str(), bearer.as_str())],
        json!({
            "tenant_id": tenant_id,
            "provider_id": "ext_oidc",
            "redirect_uri": "https://app.example.test/cb",
            "scopes": ["openid"],
            "link_current_user": true,
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "authenticated oauth link start: {link_body}"
    );
    assert_eq!(
        gate.calls().len(),
        calls_before_auth,
        "authenticated oauth link start should not invoke anonymous ChallengeGate"
    );

    // 7b. Authenticated email-otp/start proving caller's own contact_id also bypasses ChallengeGate.
    let (st, _, added_contact) = send_json(
        &app,
        "POST",
        "/v1/auth/contacts/email",
        &[(AUTHORIZATION.as_str(), bearer.as_str())],
        json!({ "email": "alice-second@example.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "add contact: {added_contact}");
    let contact_id = added_contact["id"].as_str().expect("contact id");
    let calls_before_contact = gate.calls().len();
    let (st, _, contact_otp) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/start",
        &[(AUTHORIZATION.as_str(), bearer.as_str())],
        json!({
            "tenant_id": tenant_id,
            "contact_id": contact_id,
            "purpose": "address_validation",
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "authenticated contact_id email-otp/start: {contact_otp}"
    );
    assert_eq!(
        gate.calls().len(),
        calls_before_contact,
        "authenticated own contact_id email-otp/start should bypass anonymous ChallengeGate"
    );

    // 7c. /v1/auth/mfa/email/start enforces ChallengeGate BEFORE sending mail.
    let mfa_tenant = env.tenant("challenge-mfa-email").await;
    let mfa_email = "mfa-email-user@example.test";
    env.member(mfa_tenant, mfa_email, Some(PASSWORD), None, true)
        .await;
    let mfa_rules = SignInRules {
        email_code_counts: true,
        ..SignInRules::default()
    };
    mfa_rules.validate().expect("valid rules");
    let mfa_app = env.app_with(|b| b.sign_in_rules(mfa_rules).challenge_gate(gate.clone()));
    let (st, _, mfa_login) = send_json(
        &mfa_app,
        "POST",
        "/v1/auth/login",
        &challenge_hdr,
        json!({
            "tenant_id": mfa_tenant,
            "identifier": mfa_email,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "mfa challenge: {mfa_login}");
    let mfa_challenge_id = mfa_login["mfa_challenge_id"]
        .as_str()
        .expect("mfa_challenge_id");

    let (st, _, mfa_blocked) = send_json(
        &mfa_app,
        "POST",
        "/v1/auth/mfa/email/start",
        &[],
        json!({ "mfa_challenge_id": mfa_challenge_id }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{mfa_blocked}");
    assert_eq!(mfa_blocked["error"], "challenge_required");
    assert!(
        letters_to(&env, mfa_email).await.is_empty(),
        "blocked /v1/auth/mfa/email/start must not send email"
    );

    let (st, _, mfa_sent) = send_json(
        &mfa_app,
        "POST",
        "/v1/auth/mfa/email/start",
        &challenge_hdr,
        json!({ "mfa_challenge_id": mfa_challenge_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "mfa email start: {mfa_sent}");
    assert!(
        !letters_to(&env, mfa_email).await.is_empty(),
        "admitted /v1/auth/mfa/email/start must deliver email"
    );

    // 8. Default router (`NoopChallengeGate`) accepts anonymous login with no X-Auth-Challenge header.
    let default_session = sign_in(&env.app, tenant_id, ALICE, PASSWORD).await;
    assert!(!default_session.bearer.is_empty());
}

#[tokio::test]
async fn dpop_disabled_preserves_legacy_bearer_without_cnf_and_rejects_dpop_scheme() {
    let env = TestEnv::start().await;
    let tenant_id = env.tenant("dpop-disabled").await;
    env.alice(tenant_id).await;
    assert_eq!(env.state.dpop_mode(), DpopMode::Disabled);

    let key = SigningKey::from_bytes(&[0x41; 32]);
    let now = env.clock.now();
    let proof = make_ed25519_dpop_proof(
        &key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/login"),
        "jti-disabled-1",
        now,
        None,
    );

    // Even if a client sends a DPoP header when DpopMode::Disabled, v0.2.1 behavior stays intact:
    // plain Bearer token with NO `cnf` claim in the JWT payload.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[(DPOP_HEADER, proof.as_str())],
        json!({
            "tenant_id": tenant_id,
            "identifier": ALICE,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    let access_token = body["access_token"].as_str().expect("access_token");
    let claims = decode_jwt_payload(access_token);
    assert!(
        claims.get("cnf").is_none(),
        "DpopMode::Disabled must emit zero cnf claim: {claims}"
    );

    // Plain Bearer works on /v1/auth/me.
    let (st, _, me) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {access_token}"))],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{me}");

    // Authorization: DPoP scheme is rejected when DpopMode::Disabled.
    let (st, _, err) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &format!("DPoP {access_token}"))],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
}

pub(super) fn assert_dpop_browser_response(headers: &HeaderMap, body: &Value, refresh_name: &str) {
    assert_eq!(body["token_type"], "DPoP");
    assert!(body["access_token"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(body.get("refresh_token").is_none());
    let refresh = extract_named_cookie_pair(headers, refresh_name);
    assert!(
        refresh
            .split_once('=')
            .is_some_and(|(_, token)| !token.is_empty())
    );
    let mut access = headers
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .filter(|v| v.starts_with("__Host-oxi_access="));
    let removal = access.next().expect("clear the old access cookie");
    assert!(removal.starts_with("__Host-oxi_access=;"));
    assert!(removal.split("; ").any(|part| part == "Max-Age=0"));
    assert!(access.next().is_none());
}

#[tokio::test]
async fn browser_refresh_clears_the_bearer_cookie_when_the_session_binds_to_dpop() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("browser-refresh").await;
    env.alice(tenant).await;
    let app = env.app_with(|b| {
        b.dpop_mode(DpopMode::Optional)
            .access_token_cookie("__Host-oxi_access")
    });
    let (status, headers, body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let refresh_name = env.state.refresh_cookie().name();
    let cookies = |headers: &HeaderMap, body: &Value| {
        assert_eq!(body["token_type"], "Bearer");
        let access = extract_named_cookie_pair(headers, "__Host-oxi_access");
        let token = body["access_token"].as_str().unwrap();
        assert!(access == format!("__Host-oxi_access={token}"));
        let refresh = extract_named_cookie_pair(headers, refresh_name);
        format!("{refresh}; {access}")
    };
    let path = "/v1/auth/refresh";
    let (status, headers, body) = send_json(
        &app,
        "POST",
        path,
        &[("cookie", &cookies(&headers, &body))],
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let previous = extract_named_cookie_pair(&headers, refresh_name);
    let key = SigningKey::from_bytes(&[0x37; 32]);
    let now = env.clock.now();
    let proof = make_ed25519_dpop_proof(
        &key,
        "POST",
        &format!("{BASE_ORIGIN}{path}"),
        "browser-bind",
        now,
        None,
    );
    let (status, headers, body) = send_json(
        &app,
        "POST",
        path,
        &[("cookie", &cookies(&headers, &body)), (DPOP_HEADER, &proof)],
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_dpop_browser_response(&headers, &body, refresh_name);
    assert!(extract_named_cookie_pair(&headers, refresh_name) != previous);
    let access = body["access_token"].as_str().unwrap();
    let claims = env.state.jwt().verify_access_token(access, now).unwrap();
    assert_eq!(
        claims.cnf_jkt,
        Some(ed25519_jwk_thumbprint(key.verifying_key().as_bytes()))
    );
}

#[tokio::test]
async fn dpop_optional_binds_eddsa_and_es256_tokens_and_blocks_downgrade_replay_and_mismatch() {
    let env = TestEnv::start().await;
    let tenant_id = env.tenant("dpop-optional").await;
    env.alice(tenant_id).await;

    let app = env.app_with(|b| b.dpop_mode(DpopMode::Optional));
    let now = env.clock.now();

    // Part A: Unbound Bearer login still works in Optional mode.
    let (st, _, unbound_login) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant_id,
            "identifier": ALICE,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{unbound_login}");
    assert_eq!(unbound_login["token_type"], "Bearer");
    let unbound_tok = unbound_login["access_token"].as_str().expect("token");
    assert!(decode_jwt_payload(unbound_tok).get("cnf").is_none());

    let (st, _, _) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {unbound_tok}"))],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // An unbound token must not be accepted under the DPoP scheme.
    let ed_key = SigningKey::from_bytes(&[0x51; 32]);
    let unbound_dpop = make_ed25519_dpop_proof(
        &ed_key,
        "GET",
        &format!("{BASE_ORIGIN}/v1/auth/me"),
        "jti-unbound-me",
        now,
        Some(unbound_tok),
    );
    let (st, hdrs, err) = send_get(
        &app,
        "/v1/auth/me",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {unbound_tok}")),
            (DPOP_HEADER, unbound_dpop.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    // Part B: EdDSA-bound token issuance and resource verification.
    let expected_ed_jkt = ed25519_jwk_thumbprint(ed_key.verifying_key().as_bytes());
    let login_proof = make_ed25519_dpop_proof(
        &ed_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/login"),
        "jti-ed-login-1",
        now,
        None,
    );
    let (st, _, bound_login) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[(DPOP_HEADER, login_proof.as_str())],
        json!({
            "tenant_id": tenant_id,
            "identifier": ALICE,
            "password": PASSWORD,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bound_login}");
    assert_eq!(bound_login["token_type"], "DPoP");
    let bound_tok = bound_login["access_token"].as_str().expect("access_token");
    let bound_refresh = bound_login["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();
    assert_eq!(decode_jwt_payload(bound_tok)["cnf"]["jkt"], expected_ed_jkt);

    // Valid resource request to GET /v1/auth/me succeeds.
    let me_proof = make_ed25519_dpop_proof(
        &ed_key,
        "GET",
        &format!("{BASE_ORIGIN}/v1/auth/me"),
        "jti-ed-me-1",
        now,
        Some(bound_tok),
    );
    let (st, _, me_body) = send_get(
        &app,
        "/v1/auth/me",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {bound_tok}")),
            (DPOP_HEADER, me_proof.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{me_body}");

    // Replaying the exact same DPoP proof (same jti) fails via AttemptStore replay guard.
    let (st, hdrs, err) = send_get(
        &app,
        "/v1/auth/me",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {bound_tok}")),
            (DPOP_HEADER, me_proof.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    // Downgrade attack: presenting a DPoP-bound token under Authorization: Bearer is refused.
    let fresh_proof = make_ed25519_dpop_proof(
        &ed_key,
        "GET",
        &format!("{BASE_ORIGIN}/v1/auth/me"),
        "jti-ed-downgrade",
        now,
        Some(bound_tok),
    );
    let (st, hdrs, err) = send_get(
        &app,
        "/v1/auth/me",
        &[
            (AUTHORIZATION.as_str(), &format!("Bearer {bound_tok}")),
            (DPOP_HEADER, fresh_proof.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    // Missing DPoP header on Authorization: DPoP is refused.
    let (st, hdrs, err) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &format!("DPoP {bound_tok}"))],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    // Refresh binding in Optional mode: DPoP-bound session MUST reject Bearer downgrade (missing
    // DPoP header) AND key rebind (different key) without rotating, and accept the bound key.
    let (st, hdrs, err) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[],
        json!({ "refresh_token": bound_refresh }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "downgrade refresh: {err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    let attacker_key = SigningKey::from_bytes(&[0x53; 32]);
    let rebind_proof = make_ed25519_dpop_proof(
        &attacker_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/refresh"),
        "jti-opt-rebind-1",
        now,
        None,
    );
    let (st, hdrs, err) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[(DPOP_HEADER, rebind_proof.as_str())],
        json!({ "refresh_token": bound_refresh }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "rebind refresh: {err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    let bound_refresh_proof = make_ed25519_dpop_proof(
        &ed_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/refresh"),
        "jti-opt-refresh-ok",
        now,
        None,
    );
    let (st, _, refreshed_opt) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[(DPOP_HEADER, bound_refresh_proof.as_str())],
        json!({ "refresh_token": bound_refresh }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "bound refresh: {refreshed_opt}");
    assert_eq!(refreshed_opt["token_type"], "DPoP");
    let refreshed_opt_tok = refreshed_opt["access_token"]
        .as_str()
        .expect("refreshed access_token");
    assert_eq!(
        decode_jwt_payload(refreshed_opt_tok)["cnf"]["jkt"],
        expected_ed_jkt
    );

    // Browser cookie session opened with DPoP rejects missing DPoP on refresh WITHOUT clearing the
    // refresh cookie (Max-Age=0), so a retry with the bound key succeeds.
    let browser_login_proof = make_ed25519_dpop_proof(
        &ed_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/login"),
        "jti-opt-browser-login",
        now,
        None,
    );
    let (st, browser_hdrs, browser_login) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[(DPOP_HEADER, browser_login_proof.as_str())],
        json!({
            "tenant_id": tenant_id,
            "identifier": ALICE,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{browser_login}");
    let refresh_cookie = browser_hdrs
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|raw| raw.split(';').next().filter(|p| p.contains("refresh=")))
        .expect("refresh cookie")
        .to_owned();
    let (st, bad_cookie_hdrs, err) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[("cookie", refresh_cookie.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&bad_cookie_hdrs);
    assert!(
        bad_cookie_hdrs
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .all(|v| !v.contains("Max-Age=0")),
        "invalid_dpop_proof must not wipe the browser's live refresh cookie"
    );
    let browser_refresh_proof = make_ed25519_dpop_proof(
        &ed_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/refresh"),
        "jti-opt-browser-refresh-ok",
        now,
        None,
    );
    let (st, _, browser_refreshed) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[
            ("cookie", refresh_cookie.as_str()),
            (DPOP_HEADER, browser_refresh_proof.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{browser_refreshed}");
    assert_eq!(browser_refreshed["token_type"], "DPoP");

    // Screen-pin lock and unlock enforce DPoP binding on locked sessions too.
    let set_pin_proof = make_ed25519_dpop_proof(
        &ed_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/screen-pin/set"),
        "jti-opt-pin-set",
        now,
        Some(refreshed_opt_tok),
    );
    let (st, _, pin_body) = send_json(
        &app,
        "POST",
        "/v1/auth/screen-pin/set",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {refreshed_opt_tok}")),
            (DPOP_HEADER, set_pin_proof.as_str()),
        ],
        json!({ "pin": "482917" }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "set screen pin: {pin_body}");

    let lock_proof = make_ed25519_dpop_proof(
        &ed_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/screen-pin/lock"),
        "jti-opt-pin-lock",
        now,
        Some(refreshed_opt_tok),
    );
    let (st, _, lock_body) = send_json(
        &app,
        "POST",
        "/v1/auth/screen-pin/lock",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {refreshed_opt_tok}")),
            (DPOP_HEADER, lock_proof.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "lock screen: {lock_body}");

    // Unlock without DPoP / Bearer downgrade fails with 401 invalid_dpop_proof + WWW-Authenticate.
    let (st, hdrs, err) = send_json(
        &app,
        "POST",
        "/v1/auth/screen-pin/unlock",
        &[(
            AUTHORIZATION.as_str(),
            &format!("Bearer {refreshed_opt_tok}"),
        )],
        json!({ "pin": "482917" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "unlock bearer: {err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    // Unlock with wrong DPoP key fails with 401 invalid_dpop_proof + WWW-Authenticate.
    let wrong_unlock_proof = make_ed25519_dpop_proof(
        &attacker_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/screen-pin/unlock"),
        "jti-opt-pin-unlock-wrong",
        now,
        Some(refreshed_opt_tok),
    );
    let (st, hdrs, err) = send_json(
        &app,
        "POST",
        "/v1/auth/screen-pin/unlock",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {refreshed_opt_tok}")),
            (DPOP_HEADER, wrong_unlock_proof.as_str()),
        ],
        json!({ "pin": "482917" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "unlock wrong key: {err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    // Unlock with matching bound key succeeds.
    let good_unlock_proof = make_ed25519_dpop_proof(
        &ed_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/screen-pin/unlock"),
        "jti-opt-pin-unlock-ok",
        now,
        Some(refreshed_opt_tok),
    );
    let (st, _, unlock_body) = send_json(
        &app,
        "POST",
        "/v1/auth/screen-pin/unlock",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {refreshed_opt_tok}")),
            (DPOP_HEADER, good_unlock_proof.as_str()),
        ],
        json!({ "pin": "482917" }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "unlock ok: {unlock_body}");

    // Duplicate DPoP headers are refused fail-closed.
    let dup_a = make_ed25519_dpop_proof(
        &ed_key,
        "GET",
        &format!("{BASE_ORIGIN}/v1/auth/me"),
        "jti-ed-dup-a",
        now,
        Some(bound_tok),
    );
    let dup_b = make_ed25519_dpop_proof(
        &ed_key,
        "GET",
        &format!("{BASE_ORIGIN}/v1/auth/me"),
        "jti-ed-dup-b",
        now,
        Some(bound_tok),
    );
    let dup_req = Request::builder()
        .method(Method::GET)
        .uri("/v1/auth/me")
        .header(AUTHORIZATION, format!("DPoP {bound_tok}"))
        .header(DPOP_HEADER, dup_a)
        .header(DPOP_HEADER, dup_b)
        .body(Body::empty())
        .expect("dup req");
    let dup_resp = app.clone().oneshot(dup_req).await.expect("oneshot");
    assert_eq!(dup_resp.status(), StatusCode::UNAUTHORIZED);
    let dup_json: Value = serde_json::from_slice(
        &dup_resp
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes(),
    )
    .expect("json");
    assert_eq!(dup_json["error"], "invalid_dpop_proof");

    // Wrong key (thumbprint mismatch), wrong htm, wrong htu, wrong ath, and stale iat all fail.
    let wrong_key = SigningKey::from_bytes(&[0x52; 32]);
    let bad_cases = [
        (
            "wrong key",
            make_ed25519_dpop_proof(
                &wrong_key,
                "GET",
                &format!("{BASE_ORIGIN}/v1/auth/me"),
                "jti-bad-key",
                now,
                Some(bound_tok),
            ),
        ),
        (
            "wrong htm",
            make_ed25519_dpop_proof(
                &ed_key,
                "POST",
                &format!("{BASE_ORIGIN}/v1/auth/me"),
                "jti-bad-htm",
                now,
                Some(bound_tok),
            ),
        ),
        (
            "wrong htu",
            make_ed25519_dpop_proof(
                &ed_key,
                "GET",
                &format!("{BASE_ORIGIN}/v1/auth/rights"),
                "jti-bad-htu",
                now,
                Some(bound_tok),
            ),
        ),
        (
            "wrong ath",
            make_ed25519_dpop_proof(
                &ed_key,
                "GET",
                &format!("{BASE_ORIGIN}/v1/auth/me"),
                "jti-bad-ath",
                now,
                Some(unbound_tok),
            ),
        ),
        (
            "stale iat",
            make_ed25519_dpop_proof(
                &ed_key,
                "GET",
                &format!("{BASE_ORIGIN}/v1/auth/me"),
                "jti-bad-iat",
                now - Duration::seconds(61),
                Some(bound_tok),
            ),
        ),
    ];
    for (label, bad_proof) in bad_cases {
        let (st, _, err) = send_get(
            &app,
            "/v1/auth/me",
            &[
                (AUTHORIZATION.as_str(), &format!("DPoP {bound_tok}")),
                (DPOP_HEADER, bad_proof.as_str()),
            ],
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{label}: {err}");
        assert_eq!(err["error"], "invalid_dpop_proof", "{label}: {err}");
    }

    // Fresh step-up route (`POST /v1/auth/totp/enroll` via RequireFreshOrMfaEnrollment) works with DPoP.
    let enroll_proof = make_ed25519_dpop_proof(
        &ed_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/totp/enroll"),
        "jti-ed-enroll-1",
        now,
        Some(bound_tok),
    );
    let enroll_req = Request::builder()
        .method(Method::POST)
        .uri("/v1/auth/totp/enroll")
        .header(AUTHORIZATION, format!("DPoP {bound_tok}"))
        .header(DPOP_HEADER, enroll_proof)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::empty())
        .expect("enroll req");
    let enroll_resp = app.clone().oneshot(enroll_req).await.expect("oneshot");
    assert_eq!(enroll_resp.status(), StatusCode::OK);

    // Part C: ES256 (P-256) bound token issuance and resource access.
    let es = Es256Key::generate();
    let es_login_proof = es.sign_proof(
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/login"),
        "jti-es-login-1",
        now,
        None,
    );
    let (st, _, es_login) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[(DPOP_HEADER, es_login_proof.as_str())],
        json!({
            "tenant_id": tenant_id,
            "identifier": ALICE,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{es_login}");
    assert_eq!(es_login["token_type"], "DPoP");
    let es_tok = es_login["access_token"]
        .as_str()
        .expect("es256 access_token");
    assert_eq!(decode_jwt_payload(es_tok)["cnf"]["jkt"], es.jkt);

    let es_me_proof = es.sign_proof(
        "GET",
        &format!("{BASE_ORIGIN}/v1/auth/me"),
        "jti-es-me-1",
        now,
        Some(es_tok),
    );
    let (st, _, es_me) = send_get(
        &app,
        "/v1/auth/me",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {es_tok}")),
            (DPOP_HEADER, es_me_proof.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{es_me}");

    // Part D: Bearer-only `LocalJwksPrincipal` rejects live DPoP-bound tokens (no downgrade on
    // downstream APIs) while accepting unbound Bearer tokens.
    let state = env.state_with(|b| b.dpop_mode(DpopMode::Optional));
    let verifier = TokenVerifier::from_ref(&state);
    assert_eq!(
        verifier.verify(bound_tok).await.unwrap().cnf_jkt.as_deref(),
        Some(expected_ed_jkt.as_str())
    );
    assert!(matches!(
        verifier.verify_bearer(bound_tok).await,
        Err(VerifyError::DpopBound)
    ));
    assert!(
        verifier
            .verify_bearer(unbound_tok)
            .await
            .unwrap()
            .cnf_jkt
            .is_none()
    );

    let downstream = axum::Router::new()
        .route(
            "/downstream/whoami",
            get(
                |LocalJwksPrincipal { claims }: LocalJwksPrincipal| async move {
                    axum::Json(json!({ "sub": claims.sub }))
                },
            ),
        )
        .with_state(state);
    let (st, hdrs, err) = send_get(
        &downstream,
        "/downstream/whoami",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {bound_tok}"))],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    let (st, _, ok_body) = send_get(
        &downstream,
        "/downstream/whoami",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {unbound_tok}"))],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ok_body}");
}

async fn create_rights_checker(env: &TestEnv, tenant_id: Uuid, owner_bearer: &str) -> String {
    let service_id = Uuid::now_v7();
    let (st, _, body) = send_json(
        &env.app,
        "PUT",
        &format!("/v1/auth/services/{service_id}"),
        &[(AUTHORIZATION.as_str(), owner_bearer)],
        json!({
            "client_id": "dpop-svc",
            "name": "DPoP Service",
            "audiences": [],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let (st, _, key_body) = send_json(
        &env.app,
        "POST",
        &format!("/v1/auth/services/{service_id}/keys"),
        &[(AUTHORIZATION.as_str(), owner_bearer)],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let service_key = key_body["key"].as_str().expect("service key").to_owned();
    let (st, _, role_body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[(AUTHORIZATION.as_str(), owner_bearer)],
        json!({ "name": "DPoP Rights Checker", "permissions": ["auth.rights.ask"] }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{role_body}");
    let checker_role_id = role_body["id"].as_str().expect("role id");
    let (st, _, assign_body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[(AUTHORIZATION.as_str(), owner_bearer)],
        json!({
            "service_client_id": "dpop-svc",
            "role_id": checker_role_id,
            "place_id": tenant_id,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{assign_body}");
    format!("Bearer {service_key}")
}

#[tokio::test]
async fn dpop_required_enforces_proofs_across_login_refresh_and_service_token_without_rotating_on_failure()
 {
    let env = TestEnv::start().await;
    let tenant_id = env.tenant("dpop-required").await;
    env.alice(tenant_id).await;

    // Create a service + service access key using Alice's default session first.
    let owner_session = sign_in(&env.app, tenant_id, ALICE, PASSWORD).await;
    let svc_key_auth = create_rights_checker(&env, tenant_id, &owner_session.bearer).await;

    // Create a legacy (unbound) app session BEFORE switching to DpopMode::Required so we can
    // verify legacy-session upgrade under DpopMode::Required.
    let (st, _, legacy_login) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant_id,
            "identifier": ALICE,
            "password": PASSWORD,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{legacy_login}");
    let legacy_refresh = legacy_login["refresh_token"]
        .as_str()
        .expect("legacy refresh_token")
        .to_owned();

    // Switch to a router enforcing DpopMode::Required.
    let app = env.app_with(|b| b.dpop_mode(DpopMode::Required));
    let now = env.clock.now();

    // 1. Login without DPoP proof fails with 401 invalid_dpop_proof + WWW-Authenticate.
    let (st, hdrs, err) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant_id,
            "identifier": ALICE,
            "password": PASSWORD,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    // 2. Login WITH EdDSA DPoP proof succeeds (app client returns refresh_token in body).
    let key_a = SigningKey::from_bytes(&[0x61; 32]);
    let key_a_jkt = ed25519_jwk_thumbprint(key_a.verifying_key().as_bytes());
    let login_proof = make_ed25519_dpop_proof(
        &key_a,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/login"),
        "jti-req-login-1",
        now,
        None,
    );
    let (st, _, login_body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[(DPOP_HEADER, login_proof.as_str())],
        json!({
            "tenant_id": tenant_id,
            "identifier": ALICE,
            "password": PASSWORD,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{login_body}");
    assert_eq!(login_body["token_type"], "DPoP");
    let refresh_token = login_body["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();

    // 3. Refresh without DPoP proof fails with 401 invalid_dpop_proof and MUST NOT rotate the session.
    let (st, hdrs, err) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[],
        json!({ "refresh_token": refresh_token }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    // 3b. Refresh with a DIFFERENT client key B MUST ALSO fail with 401 invalid_dpop_proof and
    // MUST NOT rebind or rotate the session.
    let key_b = SigningKey::from_bytes(&[0x62; 32]);
    let key_b_jkt = ed25519_jwk_thumbprint(key_b.verifying_key().as_bytes());
    let wrong_key_refresh_proof = make_ed25519_dpop_proof(
        &key_b,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/refresh"),
        "jti-req-refresh-wrong-key",
        now,
        None,
    );
    let (st, hdrs, err) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[(DPOP_HEADER, wrong_key_refresh_proof.as_str())],
        json!({ "refresh_token": refresh_token }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "wrong key refresh: {err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    // 4. Refresh WITH the bound client key A still accepts the unrotated token and keeps key A.
    let refresh_proof = make_ed25519_dpop_proof(
        &key_a,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/refresh"),
        "jti-req-refresh-1",
        now,
        None,
    );
    let (st, _, refresh_body) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[(DPOP_HEADER, refresh_proof.as_str())],
        json!({ "refresh_token": refresh_token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{refresh_body}");
    assert_eq!(refresh_body["token_type"], "DPoP");
    let refreshed_access = refresh_body["access_token"]
        .as_str()
        .expect("refreshed access_token");
    assert_eq!(
        decode_jwt_payload(refreshed_access)["cnf"]["jkt"],
        key_a_jkt
    );

    // Key A works on /v1/auth/me; unrelated key B is rejected.
    let me_with_a = make_ed25519_dpop_proof(
        &key_a,
        "GET",
        &format!("{BASE_ORIGIN}/v1/auth/me"),
        "jti-req-me-a",
        now,
        Some(refreshed_access),
    );
    let (st, _, me_body) = send_get(
        &app,
        "/v1/auth/me",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {refreshed_access}")),
            (DPOP_HEADER, me_with_a.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{me_body}");

    let me_with_b = make_ed25519_dpop_proof(
        &key_b,
        "GET",
        &format!("{BASE_ORIGIN}/v1/auth/me"),
        "jti-req-me-b",
        now,
        Some(refreshed_access),
    );
    let (st, hdrs, err) = send_get(
        &app,
        "/v1/auth/me",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {refreshed_access}")),
            (DPOP_HEADER, me_with_b.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    // 4b. Legacy session without dpop_jkt MUST require DPoP under Required mode and then stays
    // pinned to the key it upgraded with.
    let (st, hdrs, err) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[],
        json!({ "refresh_token": legacy_refresh }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "legacy without DPoP: {err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    let legacy_bind_proof = make_ed25519_dpop_proof(
        &key_b,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/refresh"),
        "jti-req-legacy-bind-b",
        now,
        None,
    );
    let (st, _, legacy_refreshed) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[(DPOP_HEADER, legacy_bind_proof.as_str())],
        json!({ "refresh_token": legacy_refresh }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "legacy bind: {legacy_refreshed}");
    assert_eq!(legacy_refreshed["token_type"], "DPoP");
    let legacy_access = legacy_refreshed["access_token"]
        .as_str()
        .expect("legacy access_token");
    assert_eq!(decode_jwt_payload(legacy_access)["cnf"]["jkt"], key_b_jkt);
    let legacy_next_refresh = legacy_refreshed["refresh_token"]
        .as_str()
        .expect("legacy next refresh");
    // Now pinned to key_b: trying to switch to key_a is refused.
    let legacy_rebind_proof = make_ed25519_dpop_proof(
        &key_a,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/refresh"),
        "jti-req-legacy-rebind-a",
        now,
        None,
    );
    let (st, hdrs, err) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[(DPOP_HEADER, legacy_rebind_proof.as_str())],
        json!({ "refresh_token": legacy_next_refresh }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "legacy rebind: {err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    // Unbound legacy Bearer token (issued earlier before Required mode) is rejected under Required mode.
    let (st, _, err) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), owner_session.bearer.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");

    // 5. Service token issuance (/v1/auth/oauth/token) also requires DPoP under Required mode.
    let (st, _, err) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), svc_key_auth.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");

    let svc_dpop_key = SigningKey::from_bytes(&[0x63; 32]);
    let svc_jkt = ed25519_jwk_thumbprint(svc_dpop_key.verifying_key().as_bytes());
    let svc_issue_proof = make_ed25519_dpop_proof(
        &svc_dpop_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/oauth/token"),
        "jti-svc-token-1",
        now,
        None,
    );
    let (st, _, svc_tok_body) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/token",
        &[
            (AUTHORIZATION.as_str(), svc_key_auth.as_str()),
            (DPOP_HEADER, svc_issue_proof.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{svc_tok_body}");
    assert_eq!(svc_tok_body["token_type"], "DPoP");
    let svc_access = svc_tok_body["access_token"]
        .as_str()
        .expect("service access_token");
    assert_eq!(decode_jwt_payload(svc_access)["cnf"]["jkt"], svc_jkt);

    // Service uses its DPoP-bound access token on /v1/auth/me and rejects Bearer downgrade.
    let svc_me_proof = make_ed25519_dpop_proof(
        &svc_dpop_key,
        "GET",
        &format!("{BASE_ORIGIN}/v1/auth/me"),
        "jti-svc-me-1",
        now,
        Some(svc_access),
    );
    let (st, _, svc_me_body) = send_get(
        &app,
        "/v1/auth/me",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {svc_access}")),
            (DPOP_HEADER, svc_me_proof.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{svc_me_body}");
    let (st, _, err) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {svc_access}"))],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");

    // Service uses its DPoP-bound access token to ask `/v1/auth/can` about Alice's DPoP-bound `subject_token`.
    let can_proof = make_ed25519_dpop_proof(
        &svc_dpop_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/can"),
        "jti-svc-can-1",
        now,
        Some(svc_access),
    );
    let (st, _, can_body) = send_json(
        &app,
        "POST",
        "/v1/auth/can",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {svc_access}")),
            (DPOP_HEADER, can_proof.as_str()),
        ],
        json!({
            "subject_token": refreshed_access,
            "questions": [{ "permission": "auth.members.view", "place_id": tenant_id }],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{can_body}");
    assert_eq!(can_body["answers"][0]["allowed"], true);
}

#[derive(Clone)]
struct CountingCardFinder {
    person_id: Uuid,
    calls: Arc<AtomicUsize>,
}

impl PersonFinder for CountingCardFinder {
    async fn find(&self, _tenant_id: Uuid, name: &TypedName) -> AuthResult<Option<Uuid>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok((name.as_str() == "CARD-42").then_some(self.person_id))
    }
}

#[tokio::test]
async fn phone_and_own_name_enforce_challenge_gate_and_dpop_issuance() {
    let env = TestEnv::start().await;
    let tenant_id = env.tenant("phone-own-dpop").await;
    let alice = env.alice(tenant_id).await;

    let kz: DefaultCountry = "KZ".parse().expect("KZ");
    let bob_phone_e164 = "+12025550100";
    let bob_phone = Phone::parse(bob_phone_e164, kz).expect("phone");
    let _bob = env
        .pg
        .create_member(
            NewPerson {
                contacts: vec![NewContact::imported(bob_phone.into(), env.clock.now())],
                ..NewPerson::default()
            },
            NewMembership {
                tenant_id,
                requires_second_factor: false,
                role: None,
            },
            env.clock.now(),
        )
        .await
        .expect("phone member");

    let gate = RecordingChallengeGate::default();
    let voice = ScriptedPhoneChannel::always_deliver();
    let sms = ScriptedPhoneChannel::always_deliver();
    let phone_sender =
        FallbackPhoneSender::new(voice.clone(), sms.clone(), FallbackPhoneConfig::default())
            .expect("phone sender");
    let finder_calls = Arc::new(AtomicUsize::new(0));
    let finder = CountingCardFinder {
        person_id: alice.person_id,
        calls: Arc::clone(&finder_calls),
    };

    let mut rules = SignInRules::default();
    rules.ways.push(FirstStep::PhoneCode);
    rules.ways.push(FirstStep::Own);
    rules.validate().expect("valid sign-in rules");

    let app = env.app_with(|b| {
        b.sign_in_rules(rules)
            .phone_sender(phone_sender)
            .person_finder("card", finder)
            .challenge_gate(gate.clone())
            .dpop_mode(DpopMode::Required)
    });
    let now = env.clock.now();
    let challenge_hdr = [(CHALLENGE_HEADER, EXPECTED_CHALLENGE_TOKEN)];

    // 1. Anonymous phone-code/start refuses BEFORE telephony across sign_in, register, recovery.
    for (purpose, phone) in [
        ("sign_in", bob_phone_e164),
        ("address_validation", "+12025550101"),
        ("account_recovery", bob_phone_e164),
    ] {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/phone-code/start",
            &[],
            json!({
                "tenant_id": tenant_id,
                "phone": phone,
                "purpose": purpose,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "phone purpose={purpose}: {body}");
        assert_eq!(body["error"], "challenge_required");
    }
    // 1b. Anonymous phone-code/start spoofing `contact_id` (no auth or forged auth) also runs
    // ChallengeGate BEFORE `require_known_tenant`, DB, and telephony.
    for (label, extra_headers) in [
        ("phone spoofed contact_id without auth", &[][..]),
        (
            "phone spoofed contact_id with forged bearer",
            &[(AUTHORIZATION.as_str(), "Bearer forged.jwt.token")][..],
        ),
    ] {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/phone-code/start",
            extra_headers,
            json!({
                "tenant_id": Uuid::now_v7(),
                "contact_id": Uuid::now_v7(),
                "purpose": "address_validation",
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{label}: {body}");
        assert_eq!(body["error"], "challenge_required", "{label}: {body}");
    }
    assert!(
        voice.attempts().is_empty(),
        "blocked phone-code/start must never place a voice call"
    );

    // 2. Anonymous own/{way}/start refuses BEFORE invoking the project's PersonFinder or sending mail.
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/own/card/start",
        &[],
        json!({
            "tenant_id": tenant_id,
            "name": "CARD-42",
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "own start without challenge: {body}"
    );
    assert_eq!(body["error"], "challenge_required");
    assert_eq!(
        finder_calls.load(Ordering::SeqCst),
        0,
        "blocked own/card/start must not call PersonFinder"
    );

    let recorded_actions: Vec<ChallengeAction> = gate.calls().iter().map(|c| c.action).collect();
    assert!(recorded_actions.contains(&ChallengeAction::PhoneCodeStart));
    assert!(recorded_actions.contains(&ChallengeAction::Register));
    assert!(recorded_actions.contains(&ChallengeAction::RecoveryStart));
    assert!(recorded_actions.contains(&ChallengeAction::OwnNameStart));

    // 3. With a valid challenge token, own/{way}/start delivers the email code, and login/code
    // binds the issued access token via DPoP without spending the code on missing DPoP.
    let (st, _, own_started) = send_json(
        &app,
        "POST",
        "/v1/auth/own/card/start",
        &challenge_hdr,
        json!({
            "tenant_id": tenant_id,
            "name": "CARD-42",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{own_started}");
    let own_challenge_id = own_started["challenge_id"].as_str().expect("challenge_id");
    let email_letter = letter_to(&env, ALICE).await;
    let email_code = code_in(&email_letter);

    // Missing X-Auth-Challenge on /v1/auth/login/code fails with 403 challenge_required BEFORE
    // checking DPoP or spending the email code.
    let (st, _, err) = send_json(
        &app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({
            "challenge_id": own_challenge_id,
            "code": email_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "challenge_required");

    // With valid challenge but missing DPoP proof, fails with 401 invalid_dpop_proof without spending code.
    let (st, hdrs, err) = send_json(
        &app,
        "POST",
        "/v1/auth/login/code",
        &challenge_hdr,
        json!({
            "challenge_id": own_challenge_id,
            "code": email_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    let own_key = SigningKey::from_bytes(&[0x71; 32]);
    let own_jkt = ed25519_jwk_thumbprint(own_key.verifying_key().as_bytes());
    let own_login_proof = make_ed25519_dpop_proof(
        &own_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/login/code"),
        "jti-own-login-code-1",
        now,
        None,
    );
    let (st, _, own_login) = send_json(
        &app,
        "POST",
        "/v1/auth/login/code",
        &[
            (CHALLENGE_HEADER, EXPECTED_CHALLENGE_TOKEN),
            (DPOP_HEADER, own_login_proof.as_str()),
        ],
        json!({
            "challenge_id": own_challenge_id,
            "code": email_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{own_login}");
    assert_eq!(own_login["token_type"], "DPoP");
    let own_tok = own_login["access_token"].as_str().expect("access_token");
    assert_eq!(decode_jwt_payload(own_tok)["cnf"]["jkt"], own_jkt);

    // 4. With a valid challenge token, phone-code/start sends the code, and phone-code/verify
    // (purpose=sign_in) enforces ChallengeGate and DPoP before spending the code.
    let (st, _, phone_started) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/start",
        &challenge_hdr,
        json!({
            "tenant_id": tenant_id,
            "phone": bob_phone_e164,
            "purpose": "sign_in",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{phone_started}");
    let phone_challenge_id = phone_started["challenge_id"]
        .as_str()
        .expect("phone challenge_id");
    let delivered = voice
        .wait_for_delivered(1, StdDuration::from_secs(3))
        .await
        .expect("voice delivery");
    let phone_code = delivered[0].code.clone();

    // Missing X-Auth-Challenge fails with 403 challenge_required without spending the phone code.
    let (st, _, err) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/verify",
        &[],
        json!({
            "challenge_id": phone_challenge_id,
            "purpose": "sign_in",
            "code": phone_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "challenge_required");

    // With challenge but missing DPoP proof fails with 401 invalid_dpop_proof without spending code.
    let (st, hdrs, err) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/verify",
        &challenge_hdr,
        json!({
            "challenge_id": phone_challenge_id,
            "purpose": "sign_in",
            "code": phone_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    let phone_key = SigningKey::from_bytes(&[0x72; 32]);
    let phone_jkt = ed25519_jwk_thumbprint(phone_key.verifying_key().as_bytes());
    let phone_verify_proof = make_ed25519_dpop_proof(
        &phone_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/phone-code/verify"),
        "jti-phone-verify-1",
        now,
        None,
    );
    let (st, _, phone_login) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/verify",
        &[
            (CHALLENGE_HEADER, EXPECTED_CHALLENGE_TOKEN),
            (DPOP_HEADER, phone_verify_proof.as_str()),
        ],
        json!({
            "challenge_id": phone_challenge_id,
            "purpose": "sign_in",
            "code": phone_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{phone_login}");
    assert_eq!(phone_login["token_type"], "DPoP");
    let phone_tok = phone_login["access_token"].as_str().expect("access_token");
    assert_eq!(decode_jwt_payload(phone_tok)["cnf"]["jkt"], phone_jkt);

    let phone_me_proof = make_ed25519_dpop_proof(
        &phone_key,
        "GET",
        &format!("{BASE_ORIGIN}/v1/auth/me"),
        "jti-phone-me-1",
        now,
        Some(phone_tok),
    );
    let (st, _, me_body) = send_get(
        &app,
        "/v1/auth/me",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {phone_tok}")),
            (DPOP_HEADER, phone_me_proof.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{me_body}");

    let (st, hdrs, err) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &format!("Bearer {phone_tok}"))],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_dpop_proof");
    assert_dpop_www_authenticate(&hdrs);

    // 5. Anonymous non-issuing phone-code/verify (`address_validation`) enforces ChallengeGate
    // without requiring DPoP under Required mode.
    let (st, _, addr_started) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/start",
        &challenge_hdr,
        json!({
            "tenant_id": tenant_id,
            "phone": "+12025550101",
            "purpose": "address_validation",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{addr_started}");
    let addr_challenge_id = addr_started["challenge_id"]
        .as_str()
        .expect("addr challenge_id");
    let delivered_addr = voice
        .wait_for_delivered(2, StdDuration::from_secs(3))
        .await
        .expect("second voice delivery");
    let (st, _, addr_blocked) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/verify",
        &[],
        json!({
            "challenge_id": addr_challenge_id,
            "purpose": "address_validation",
            "code": delivered_addr[1].code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{addr_blocked}");
    assert_eq!(addr_blocked["error"], "challenge_required");

    let (st, _, addr_verified) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/verify",
        &challenge_hdr,
        json!({
            "challenge_id": addr_challenge_id,
            "purpose": "address_validation",
            "code": delivered_addr[1].code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{addr_verified}");
    assert_eq!(addr_verified["verified"], true);
    assert!(addr_verified["address_proof"].as_str().is_some());

    // 6. Authenticated owner confirming their own phone contact_id bypasses ChallengeGate on both
    // phone-code/start and phone-code/verify.
    let owner_phone = Contact::from(Phone::parse("+12025550102", kz).expect("phone"));
    let added_phone = env
        .pg
        .add_contact(alice.person_id, &owner_phone, now)
        .await
        .expect("add phone contact");
    let phone_contact_id = added_phone.id.to_string();

    let calls_before_owner_phone = gate.calls().len();
    let owner_start_proof = make_ed25519_dpop_proof(
        &own_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/phone-code/start"),
        "jti-own-phone-start",
        now,
        Some(own_tok),
    );
    let (st, _, owner_started) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/start",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {own_tok}")),
            (DPOP_HEADER, owner_start_proof.as_str()),
        ],
        json!({
            "tenant_id": tenant_id,
            "contact_id": phone_contact_id,
            "purpose": "address_validation",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "owner phone start: {owner_started}");
    let owner_challenge_id = owner_started["challenge_id"]
        .as_str()
        .expect("owner challenge_id");
    let delivered_owner = voice
        .wait_for_delivered(3, StdDuration::from_secs(3))
        .await
        .expect("third voice delivery");

    let owner_verify_proof = make_ed25519_dpop_proof(
        &own_key,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/phone-code/verify"),
        "jti-own-phone-verify",
        now,
        Some(own_tok),
    );
    let (st, _, owner_verified) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/verify",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {own_tok}")),
            (DPOP_HEADER, owner_verify_proof.as_str()),
        ],
        json!({
            "challenge_id": owner_challenge_id,
            "purpose": "address_validation",
            "code": delivered_owner[2].code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "owner phone verify: {owner_verified}");
    assert_eq!(owner_verified["verified"], true);
    assert_eq!(
        gate.calls().len(),
        calls_before_owner_phone,
        "authenticated own-contact phone start and verify should bypass anonymous ChallengeGate"
    );
}

#[tokio::test]
async fn dpop_optional_immediately_rejects_legacy_unbound_bearer_after_session_binds_on_refresh() {
    let env = TestEnv::start().await;
    let tenant_id = env.tenant("dpop-optional-session-upgrade").await;
    env.alice(tenant_id).await;

    let app = env.app_with(|b| b.dpop_mode(DpopMode::Optional));
    let now = env.clock.now();

    // 1. Legacy Bearer login (no DPoP header): unbound access token works on `/v1/auth/me`.
    let (st, _, login_body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant_id,
            "identifier": ALICE,
            "password": PASSWORD,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(login_body["token_type"], "Bearer");
    let legacy_access = login_body["access_token"]
        .as_str()
        .expect("legacy access_token");
    assert!(decode_jwt_payload(legacy_access).get("cnf").is_none());
    let refresh_token = login_body["refresh_token"].as_str().expect("refresh_token");

    let legacy_bearer = format!("Bearer {legacy_access}");
    // The service must see this token as active before the session is bound.
    let checker = create_rights_checker(&env, tenant_id, &legacy_bearer).await;
    let can = async |subject_token: &str| {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/can",
            &[(AUTHORIZATION.as_str(), checker.as_str())],
            json!({
                "subject_token": subject_token,
                "questions": [{ "permission": "auth.members.view", "place_id": tenant_id }],
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        body
    };
    assert_eq!(can(legacy_access).await["active"], true);

    let (st, _, me_before) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), legacy_bearer.as_str())],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "legacy Bearer before refresh: {me_before}"
    );

    // 2. Bind the existing session, then keep the same key on every rotation.
    let sid = login_body["session_id"].as_str().expect("login session");
    let jwt = env.state.jwt();
    let key_a = SigningKey::from_bytes(&[0x91; 32]);
    let jkt_a = ed25519_jwk_thumbprint(key_a.verifying_key().as_bytes());
    let refresh = async |token: &str, jti: &str| {
        let proof = make_ed25519_dpop_proof(
            &key_a,
            "POST",
            &format!("{BASE_ORIGIN}/v1/auth/refresh"),
            jti,
            now,
            None,
        );
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/refresh",
            &[(DPOP_HEADER, proof.as_str())],
            json!({ "refresh_token": token }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["token_type"], "DPoP");
        let access = body["access_token"].as_str().expect("bound access_token");
        let claims = jwt.verify_access_token(access, now).expect("bound claims");
        assert_eq!(claims.sid.as_deref(), Some(sid));
        assert_eq!(claims.cnf_jkt.as_deref(), Some(jkt_a.as_str()));
        let rotated = body["refresh_token"]
            .as_str()
            .expect("rotated refresh_token");
        assert!(rotated != token);
        (access.to_owned(), rotated.to_owned())
    };
    let (bound_access, rotated) = refresh(refresh_token, "jti-opt-upgrade-refresh").await;

    // 3. Previously issued unbound Bearer access token is IMMEDIATELY rejected on `/v1/auth/me`
    //    (EvenLockedPrincipal) and `/v1/auth/rights` (AuthPrincipal) with 401 `invalid_dpop_proof`
    //    and RFC 9449 §7.1 `WWW-Authenticate: DPoP`.
    for path in ["/v1/auth/me", "/v1/auth/rights"] {
        let (st, hdrs, err) = send_get(
            &app,
            path,
            &[(AUTHORIZATION.as_str(), legacy_bearer.as_str())],
        )
        .await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "stale unbound Bearer on {path} must fail after session binds to DPoP: {err}"
        );
        assert_eq!(err["error"], "invalid_dpop_proof", "{path}: {err}");
        assert_dpop_www_authenticate(&hdrs);
    }

    // 4. A service can ask about the bound token only, even after another refresh.
    let check_subjects = async |bound: &str| {
        assert_eq!(
            can(legacy_access).await,
            json!({ "active": false, "answers": [] })
        );
        let current = can(bound).await;
        assert_eq!(current["active"], true);
        assert_eq!(current["answers"][0]["allowed"], true);
    };
    check_subjects(&bound_access).await;
    let me = async |access: &str, jti: &str| {
        let proof = make_ed25519_dpop_proof(
            &key_a,
            "GET",
            &format!("{BASE_ORIGIN}/v1/auth/me"),
            jti,
            now,
            Some(access),
        );
        send_get(
            &app,
            "/v1/auth/me",
            &[
                (AUTHORIZATION.as_str(), &format!("DPoP {access}")),
                (DPOP_HEADER, proof.as_str()),
            ],
        )
        .await
    };
    assert_eq!(
        me(&bound_access, "jti-opt-upgrade-me").await.0,
        StatusCode::OK
    );
    let (renewed, _) = refresh(&rotated, "jti-opt-upgrade-refresh-again").await;
    check_subjects(&renewed).await;
    assert_eq!(me(&renewed, "jti-opt-renewed-me").await.0, StatusCode::OK);

    // 5. Fresh proofs keep replay protection from masking a session left open by logout.
    let logout_proof = make_ed25519_dpop_proof(
        &key_a,
        "POST",
        &format!("{BASE_ORIGIN}/v1/auth/logout"),
        "jti-opt-upgrade-logout",
        now,
        Some(&renewed),
    );
    let (st, _, _) = send_json(
        &app,
        "POST",
        "/v1/auth/logout",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {renewed}")),
            (DPOP_HEADER, logout_proof.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, err) = me(&renewed, "jti-opt-upgrade-me-after-logout").await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"], "invalid_session");
}

#[tokio::test]
async fn phone_code_verify_does_not_bypass_challenge_gate_for_other_user_or_other_tenant() {
    let env = TestEnv::start().await;
    let tenant_a = env.tenant("phone-cg-tenant-a").await;
    let tenant_b = env.tenant("phone-cg-tenant-b").await;
    let alice = env.alice(tenant_a).await;
    let bob_same_tenant = env
        .member(
            tenant_a,
            "bob-same@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    let carol_other_tenant = env
        .member(
            tenant_b,
            "carol-other@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;

    // Also give Alice a membership in tenant_b so we can verify cross-tenant isolation for the
    // same person_id.
    env.pg
        .add_member(
            alice.person_id,
            NewMembership {
                tenant_id: tenant_b,
                requires_second_factor: false,
                role: None,
            },
            env.clock.now(),
        )
        .await
        .expect("join tenant_b");

    let gate = RecordingChallengeGate::default();
    let voice = ScriptedPhoneChannel::always_deliver();
    let sms = ScriptedPhoneChannel::always_deliver();
    let phone_sender =
        FallbackPhoneSender::new(voice.clone(), sms.clone(), FallbackPhoneConfig::default())
            .expect("phone sender");

    let mut rules = SignInRules::default();
    rules.ways.push(FirstStep::PhoneCode);
    rules.validate().expect("valid sign-in rules");

    let app = env.app_with(|b| {
        b.sign_in_rules(rules)
            .phone_sender(phone_sender)
            .challenge_gate(gate.clone())
    });
    let now = env.clock.now();
    let challenge_hdr = [(CHALLENGE_HEADER, EXPECTED_CHALLENGE_TOKEN)];

    let login_bearer = |tenant: Uuid, email: &str| {
        let app = app.clone();
        let email = email.to_owned();
        async move {
            let (st, _, body) = send_json(
                &app,
                "POST",
                "/v1/auth/login",
                &[(CHALLENGE_HEADER, EXPECTED_CHALLENGE_TOKEN)],
                json!({
                    "tenant_id": tenant,
                    "identifier": email,
                    "password": PASSWORD,
                }),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "login {email}: {body}");
            format!(
                "Bearer {}",
                body["access_token"].as_str().expect("access_token")
            )
        }
    };

    let alice_a_bearer = login_bearer(tenant_a, ALICE).await;
    let alice_b_bearer = login_bearer(tenant_b, ALICE).await;
    let bob_a_bearer = login_bearer(tenant_a, "bob-same@example.test").await;
    let carol_b_bearer = login_bearer(tenant_b, "carol-other@example.test").await;
    let _ = (bob_same_tenant, carol_other_tenant);

    // 1. Anonymous phone registration code (claim = CodeClaim::Address, person_id = None):
    //    NO authenticated user (same tenant or other tenant) may bypass ChallengeGate on verify!
    let (st, _, anon_started) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/start",
        &challenge_hdr,
        json!({
            "tenant_id": tenant_a,
            "phone": "+12025550103",
            "purpose": "address_validation",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{anon_started}");
    let anon_challenge_id = anon_started["challenge_id"]
        .as_str()
        .expect("anon challenge_id");
    let delivered = voice
        .wait_for_delivered(1, StdDuration::from_secs(3))
        .await
        .expect("delivery 1");
    let anon_code = delivered[0].code.clone();

    for (label, bearer) in [
        ("alice in same tenant", alice_a_bearer.as_str()),
        ("bob in same tenant", bob_a_bearer.as_str()),
        ("carol in other tenant", carol_b_bearer.as_str()),
    ] {
        let (st, _, err) = send_json(
            &app,
            "POST",
            "/v1/auth/phone-code/verify",
            &[(AUTHORIZATION.as_str(), bearer)],
            json!({
                "challenge_id": anon_challenge_id,
                "purpose": "address_validation",
                "code": anon_code,
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "{label} must not bypass ChallengeGate on anonymous address_validation verify: {err}"
        );
        assert_eq!(err["error"], "challenge_required", "{label}: {err}");
    }

    // 2. Alice's own-contact phone verification code in tenant_a:
    let kz: DefaultCountry = "KZ".parse().expect("KZ");
    let alice_phone = Contact::from(Phone::parse("+12025550104", kz).expect("phone"));
    let added = env
        .pg
        .add_contact(alice.person_id, &alice_phone, now)
        .await
        .expect("add alice phone");

    let (st, _, own_started) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/start",
        &[(AUTHORIZATION.as_str(), alice_a_bearer.as_str())],
        json!({
            "tenant_id": tenant_a,
            "contact_id": added.id,
            "purpose": "address_validation",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{own_started}");
    let own_challenge_id = own_started["challenge_id"]
        .as_str()
        .expect("own challenge_id");
    let delivered = voice
        .wait_for_delivered(2, StdDuration::from_secs(3))
        .await
        .expect("delivery 2");
    let own_code = delivered[1].code.clone();

    // Neither Bob (same tenant), Carol (other tenant), nor Alice authenticated in tenant_b
    // may bypass ChallengeGate on Alice's tenant_a contact verification code!
    for (label, bearer) in [
        ("bob same tenant", bob_a_bearer.as_str()),
        ("carol other tenant", carol_b_bearer.as_str()),
        ("alice in other tenant_b", alice_b_bearer.as_str()),
    ] {
        let (st, _, err) = send_json(
            &app,
            "POST",
            "/v1/auth/phone-code/verify",
            &[(AUTHORIZATION.as_str(), bearer)],
            json!({
                "challenge_id": own_challenge_id,
                "purpose": "address_validation",
                "code": "000000",
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "{label} must not bypass ChallengeGate on Alice's contact challenge: {err}"
        );
        assert_eq!(err["error"], "challenge_required", "{label}: {err}");
    }

    // Nonexistent challenge_id also cannot bypass ChallengeGate even for Alice in tenant_a.
    let (st, _, err) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/verify",
        &[(AUTHORIZATION.as_str(), alice_a_bearer.as_str())],
        json!({
            "challenge_id": "potp_nonexistent_challenge_id",
            "purpose": "address_validation",
            "code": "000000",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "challenge_required");

    // 3. Alice herself in tenant_a still bypasses ChallengeGate and confirms her untouched code!
    let calls_before = gate.calls().len();
    let (st, _, verified) = send_json(
        &app,
        "POST",
        "/v1/auth/phone-code/verify",
        &[(AUTHORIZATION.as_str(), alice_a_bearer.as_str())],
        json!({
            "challenge_id": own_challenge_id,
            "purpose": "address_validation",
            "code": own_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "alice own verify: {verified}");
    assert_eq!(verified["verified"], true);
    assert_eq!(
        gate.calls().len(),
        calls_before,
        "owner in matching tenant should bypass ChallengeGate"
    );
}
