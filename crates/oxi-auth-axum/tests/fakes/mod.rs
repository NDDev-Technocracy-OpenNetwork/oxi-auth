pub mod apple;
pub mod telegram;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signer, SigningKey};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// External OIDC IdP + Resend Email HTTP protocol fixture (strictly external third-party HTTP edges ONLY).
pub async fn start_external_http_fakes(
    idp_signing_key: &SigningKey,
    issuer: &str,
    client_id: &str,
    subject: &str,
    nonce_placeholder: &str,
    now: DateTime<Utc>,
) -> MockServer {
    let server = MockServer::start().await;

    let jwk_x = URL_SAFE_NO_PAD.encode(idp_signing_key.verifying_key().as_bytes());
    Mock::given(method("GET"))
        .and(path("/jwks.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "alg": "EdDSA",
                "use": "sig",
                "kid": "ext-oidc-1",
                "x": jwk_x
            }]
        })))
        .mount(&server)
        .await;

    let hdr_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({
            "alg": "EdDSA",
            "typ": "JWT",
            "kid": "ext-oidc-1"
        }))
        .expect("hdr"),
    );
    let claims_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&serde_json::json!({
            "iss": issuer,
            "sub": subject,
            "aud": client_id,
            "nonce": nonce_placeholder,
            "iat": now.timestamp(),
            "exp": now.timestamp() + 600,
            "email": "linked@external.example",
            "email_verified": true
        }))
        .expect("claims"),
    );
    let signing_in = format!("{hdr_b64}.{claims_b64}");
    let sig_b64 = URL_SAFE_NO_PAD.encode(idp_signing_key.sign(signing_in.as_bytes()).to_bytes());
    let id_token = format!("{signing_in}.{sig_b64}");

    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "ext_tok",
            "token_type": "Bearer",
            "id_token": id_token
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/emails"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "id": "resend_msg_1"
        })))
        .mount(&server)
        .await;

    server
}
