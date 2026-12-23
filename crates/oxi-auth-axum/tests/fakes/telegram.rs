//! Fake Telegram: key set and token endpoint of its OIDC provider. Like the living one it returns
//! its own `sub`, the number of the person as a string in `id`, and no nonce.

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use oxi_auth_core::SecretString;
use oxi_auth_core::oauth::{
    IdTokenAlg, OAuthClientAuth, OAuthCodeProtection, OAuthProviderConfig, OAuthProviderKind,
    TELEGRAM_ISSUER,
};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use url::Url;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

pub const PAGE: &str = "https://app.example.test/cb";

pub struct FakeTelegram {
    server: MockServer,
    key: SigningKey,
}

impl FakeTelegram {
    pub async fn start() -> Self {
        let server = MockServer::start().await;
        let key = SigningKey::from_bytes(&[0x44; 32].into()).expect("P-256 key");
        let point = key.verifying_key().to_sec1_point(false);
        let (x, y) = point.as_bytes()[1..].split_at(32);
        Mock::given(method("GET"))
            .and(path("/.well-known/jwks.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "keys": [{
                    "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
                    "kid": "oidc-es256-1",
                    "x": URL_SAFE_NO_PAD.encode(x), "y": URL_SAFE_NO_PAD.encode(y)
                }]
            })))
            .mount(&server)
            .await;
        Self { server, key }
    }

    /// The next exchange returns an ID token of this person. `None` leaves `id` out, as without the
    /// `profile` scope.
    pub async fn sign_in_as(&self, id: Option<&str>) {
        let now = Utc::now().timestamp();
        let header_json = serde_json::json!({"alg": "ES256", "kid": "oidc-es256-1"});
        let mut claims = serde_json::json!({
            "iss": TELEGRAM_ISSUER, "sub": "1234123412341234123", "aud": "888888",
            "iat": now, "exp": now + 30, "name": "Aigerim"
        });
        if let Some(id) = id {
            claims["id"] = serde_json::json!(id);
        }
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header_json.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature: Signature = self.key.sign(input.as_bytes());
        Mock::given(method("POST"))
            .and(path("/token"))
            // base64("888888:web-login-secret")
            .and(header(
                "authorization",
                "Basic ODg4ODg4OndlYi1sb2dpbi1zZWNyZXQ=",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "a", "token_type": "Bearer", "expires_in": 30,
                "id_token": format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
            })))
            .up_to_n_times(1)
            .mount(&self.server)
            .await;
    }

    pub fn config(&self) -> OAuthProviderConfig {
        let url = |suffix: &str| Url::parse(&format!("{}{suffix}", self.server.uri())).unwrap();
        OAuthProviderConfig {
            provider_id: "telegram".to_owned(),
            kind: OAuthProviderKind::Telegram,
            issuer: TELEGRAM_ISSUER.to_owned(),
            authorization_endpoint: Url::parse("https://oauth.telegram.org/auth").unwrap(),
            token_endpoint: url("/token"),
            jwks_uri: Some(url("/.well-known/jwks.json")),
            userinfo_endpoint: None,
            client_id: "888888".to_owned(),
            client_auth: OAuthClientAuth::ClientSecretBasic {
                secret: SecretString::new("web-login-secret"),
            },
            code_protection: OAuthCodeProtection::S256,
            allowed_redirect_uris: BTreeSet::from([PAGE.to_owned()]),
            allowed_scopes: BTreeSet::from(["openid".to_owned(), "profile".to_owned()]),
            allowed_id_token_algs: BTreeSet::from([IdTokenAlg::RS256, IdTokenAlg::ES256]),
        }
    }
}
