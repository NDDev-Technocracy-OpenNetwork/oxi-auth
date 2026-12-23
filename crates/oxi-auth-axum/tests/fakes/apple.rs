//! Fake Apple: key set and token endpoint. Like the real one it puts the nonce of the authorization
//! request into the ID token and knows nothing about the application's page.

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use oxi_auth_core::SecretString;
use oxi_auth_core::oauth::{
    IdTokenAlg, OAuthClientAuth, OAuthCodeProtection, OAuthProviderConfig, OAuthProviderKind,
};
use url::Url;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

pub const ISSUER: &str = "https://appleid.apple.com";
pub const PAGE: &str = "https://app.example.test/cb";
/// All fake Apple accounts share this address.
pub const RELAY: &str = "relay@apple.test";
const CLIENT: &str = "ai.oxi.web";

pub struct FakeApple {
    server: MockServer,
    key: SigningKey,
}

impl FakeApple {
    pub async fn start() -> Self {
        let server = MockServer::start().await;
        let key = SigningKey::from_bytes(&[0x77; 32]);
        Mock::given(method("GET"))
            .and(path("/auth/keys"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "keys": [{
                    "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "apple-1",
                    "x": URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())
                }]
            })))
            .mount(&server)
            .await;
        Self { server, key }
    }

    /// The next exchanges return an ID token of this person for this sign-in.
    pub async fn sign_in_as(&self, subject: &str, nonce: &str) {
        let now = Utc::now().timestamp();
        let header = serde_json::json!({"alg": "EdDSA", "kid": "apple-1"});
        let claims = serde_json::json!({
            "iss": ISSUER, "sub": subject, "aud": CLIENT, "nonce": nonce, "iat": now,
            "exp": now + 600, "email": RELAY, "email_verified": "true"
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = URL_SAFE_NO_PAD.encode(self.key.sign(input.as_bytes()).to_bytes());
        Mock::given(method("POST"))
            .and(path("/auth/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "a", "token_type": "Bearer",
                "id_token": format!("{input}.{signature}")
            })))
            .up_to_n_times(1)
            .mount(&self.server)
            .await;
    }

    /// Form fields of every exchange so far.
    pub async fn exchanges(&self) -> Vec<Vec<(String, String)>> {
        let mut requests = self.server.received_requests().await.expect("recording");
        requests.retain(|request| request.url.path() == "/auth/token");
        requests
            .iter()
            .map(|request| {
                url::form_urlencoded::parse(&request.body)
                    .into_owned()
                    .collect()
            })
            .collect()
    }

    pub fn config(&self) -> OAuthProviderConfig {
        let url = |suffix: &str| Url::parse(&format!("{}{suffix}", self.server.uri())).unwrap();
        OAuthProviderConfig {
            provider_id: "apple".to_owned(),
            kind: OAuthProviderKind::Apple,
            issuer: ISSUER.to_owned(),
            authorization_endpoint: Url::parse("https://appleid.apple.com/auth/authorize").unwrap(),
            token_endpoint: url("/auth/token"),
            jwks_uri: Some(url("/auth/keys")),
            userinfo_endpoint: None,
            client_id: CLIENT.to_owned(),
            client_auth: OAuthClientAuth::ApplePrivateKey {
                team_id: "TEAM123456".to_owned(),
                key_id: "APPLEKEY01".to_owned(),
                private_key_pem: SecretString::new(private_key_pem()),
            },
            code_protection: OAuthCodeProtection::OidcNonce,
            allowed_redirect_uris: BTreeSet::from([PAGE.to_owned()]),
            allowed_scopes: BTreeSet::from(["name".to_owned(), "email".to_owned()]),
            allowed_id_token_algs: BTreeSet::from([IdTokenAlg::EdDSA]),
        }
    }
}

/// PKCS#8 of a P-256 key without the public half, the way Apple writes its `.p8` files.
fn private_key_pem() -> String {
    let mut der = vec![
        0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25,
        0x02, 0x01, 0x01, 0x04, 0x20,
    ];
    der.extend_from_slice(&[0x22; 32]);
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(der)
    )
}
