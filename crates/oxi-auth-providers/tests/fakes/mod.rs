use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signer, SigningKey};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// External OIDC Identity Provider HTTP protocol fixture (runs on local `wiremock` server).
/// Explicitly represents an uncontrollable third-party IdP boundary ONLY.
pub async fn mount_external_oidc_idp(
    signing_key: &SigningKey,
    kid: &str,
    issuer: &str,
    client_id: &str,
    subject: &str,
    nonce: &str,
    now: DateTime<Utc>,
) -> MockServer {
    let server = MockServer::start().await;

    let jwk_x = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes());
    let jwks_body = serde_json::json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "use": "sig",
            "kid": kid,
            "x": jwk_x
        }]
    });
    Mock::given(method("GET"))
        .and(path("/jwks.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(jwks_body))
        .mount(&server)
        .await;

    let hdr_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({"alg": "EdDSA", "typ": "JWT", "kid": kid}))
            .expect("header json"),
    );
    let claims_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({
            "iss": issuer,
            "sub": subject,
            "aud": client_id,
            "nonce": nonce,
            "iat": now.timestamp(),
            "exp": now.timestamp() + 600,
            "email": "external@example.com",
            "email_verified": true
        }))
        .expect("claims json"),
    );
    let signing_in = format!("{hdr_b64}.{claims_b64}");
    let sig_b64 = URL_SAFE_NO_PAD.encode(signing_key.sign(signing_in.as_bytes()).to_bytes());
    let id_token = format!("{signing_in}.{sig_b64}");

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "ext_oidc_access_token",
            "token_type": "Bearer",
            "id_token": id_token
        })))
        .mount(&server)
        .await;

    server
}

/// External GitHub OAuth HTTP protocol fixture (`/token`, `/user`, `/user/emails`).
pub async fn mount_external_github_oauth(github_numeric_id: u64) -> MockServer {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/login/oauth/access_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "gho_fake_external_token",
            "token_type": "bearer",
            "scope": "read:user user:email"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/user"))
        .and(header("authorization", "Bearer gho_fake_external_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": github_numeric_id,
            "login": "octocat"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/user/emails"))
        .and(header("authorization", "Bearer gho_fake_external_token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            { "email": "octo@example.com", "primary": true, "verified": true }
        ])))
        .mount(&server)
        .await;

    server
}
