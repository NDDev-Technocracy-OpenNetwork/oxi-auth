//! Sign-in steps that several rooms start from.

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::people::StartingRole;
use oxi_auth_core::sign_in::SignInRules;
use oxi_auth_core::totp::TotpSecret;
use uuid::Uuid;

use super::env::TestEnv;
use super::http::send_json;

/// Live interactive session.
pub struct SignedIn {
    pub bearer: String,
    pub session_id: String,
}

/// Password sign-in without a second factor.
pub async fn sign_in(app: &Router, tenant_id: Uuid, identifier: &str, password: &str) -> SignedIn {
    let (st, _, body) = send_json(
        app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_id,
            "identifier": identifier,
            "password": password
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "login failed: {body}");
    SignedIn {
        bearer: format!("Bearer {}", body["access_token"].as_str().unwrap()),
        session_id: body["session_id"].as_str().unwrap().to_owned(),
    }
}

/// Enroll and confirm TOTP. Returns the secret and the confirmation response.
pub async fn enroll_totp(env: &TestEnv, bearer: &str) -> (TotpSecret, serde_json::Value) {
    let (st, _, staged) = send_json(
        &env.app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "totp enroll failed: {staged}");
    let secret = TotpSecret::from_base32(staged["secret_base32"].as_str().unwrap()).unwrap();
    let (st, _, confirmed) = send_json(
        &env.app,
        "POST",
        "/v1/auth/totp/confirm",
        &[(AUTHORIZATION.as_str(), bearer)],
        serde_json::json!({
            "enrollment_id": staged["enrollment_id"].as_str().unwrap(),
            "code": totp_code(env, &secret)
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "totp confirm failed: {confirmed}");
    (secret, confirmed)
}

pub fn totp_code(env: &TestEnv, secret: &TotpSecret) -> String {
    env.state
        .totp()
        .generate_code(secret, env.clock.now())
        .unwrap()
}

/// Owner with mandatory MFA who has just finished TOTP enrollment.
pub struct EnrolledOwner {
    pub person_id: Uuid,
    pub bearer: String,
    pub secret: TotpSecret,
}

pub async fn enrolled_owner(
    env: &TestEnv,
    tenant_id: Uuid,
    identifier: &str,
    password: &str,
) -> EnrolledOwner {
    let owner = env
        .member(
            tenant_id,
            identifier,
            Some(password),
            Some(StartingRole::OwnerByServer),
            true,
        )
        .await;
    // Without email codes as a second step, the first sign-in asks to enroll a strong factor.
    let strict = env.app_with(|b| {
        b.sign_in_rules(SignInRules {
            email_code_counts: false,
            ..SignInRules::default()
        })
    });
    let (st, _, body) = send_json(
        &strict,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_id,
            "identifier": identifier,
            "password": password
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{body}");
    let enrollment = format!("Bearer {}", body["enrollment_token"].as_str().unwrap());
    let (secret, confirmed) = enroll_totp(env, &enrollment).await;
    EnrolledOwner {
        person_id: owner.person_id,
        bearer: format!(
            "Bearer {}",
            confirmed["session"]["access_token"].as_str().unwrap()
        ),
        secret,
    }
}
