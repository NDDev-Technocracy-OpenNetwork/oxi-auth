//! Fake OIDC provider. Its token endpoint answers with the ID token named by the code, so one test
//! table holds good and forged answers. Tokens are assembled and signed here with `aws-lc-rs`,
//! not with the workspace under test.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{KeyPair, RSA_PKCS1_SHA256, RsaKeyPair, RsaPublicKeyComponents};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use oxi_auth_core::SecretString;
use oxi_auth_core::oauth::{
    IdTokenAlg, OAuthClientAuth, OAuthCodeProtection, OAuthProviderConfig, OAuthProviderKind,
    compute_s256_challenge,
};
use serde_json::{Value, json};
use url::Url;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

pub const CLIENT: &str = "client-1";
pub const SECRET: &str = "very-long-client-secret-for-the-fake-provider";
pub const NONCE: &str = "nonce-of-this-login";
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const PAGE: &str = "https://app.example/cb";

type TokenFactory = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// RSA key with its number in the published set.
pub struct RsaKey {
    pub kid: String,
    pair: RsaKeyPair,
}

impl RsaKey {
    pub fn generate(kid: &str) -> Self {
        Self {
            kid: kid.to_owned(),
            pair: RsaKeyPair::generate(KeySize::Rsa2048).expect("RSA key"),
        }
    }

    pub fn modulus(&self) -> Vec<u8> {
        RsaPublicKeyComponents::<Vec<u8>>::from(self.pair.public_key()).n
    }

    pub fn jwk(&self) -> Value {
        let public = RsaPublicKeyComponents::<Vec<u8>>::from(self.pair.public_key());
        json!({
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid,
            "n": URL_SAFE_NO_PAD.encode(public.n), "e": URL_SAFE_NO_PAD.encode(public.e)
        })
    }

    /// Sign exactly these bytes, so that a test may send JSON no serializer would produce.
    pub fn sign_raw(&self, header: &Value, claims: &str) -> String {
        let input = signing_input(header, claims);
        let mut signature = vec![0; self.pair.public_modulus_len()];
        self.pair
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut signature,
            )
            .expect("RSA signature");
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    pub fn sign(&self, claims: &Value) -> String {
        self.sign_raw(
            &json!({"alg": "RS256", "kid": self.kid, "typ": "JWT"}),
            &claims.to_string(),
        )
    }
}

pub fn signing_input(header: &Value, claims: &str) -> String {
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims)
    )
}

pub struct FakeIdp {
    pub server: MockServer,
    published: Arc<Mutex<ResponseTemplate>>,
}

impl FakeIdp {
    /// `token` turns a code into an ID token. `None` is an answer without one.
    pub async fn start(token: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Self {
        let server = MockServer::start().await;
        let published = Arc::new(Mutex::new(ResponseTemplate::new(503)));
        Mock::given(method("GET"))
            .and(path("/jwks"))
            .respond_with(Jwks(Arc::clone(&published)))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(TokenEndpoint {
                token: Arc::new(token),
            })
            .mount(&server)
            .await;
        Self { server, published }
    }

    pub fn publish(&self, keys: &[Value]) {
        self.answer_jwks(ResponseTemplate::new(200).set_body_json(json!({"keys": keys})));
    }

    pub fn answer_jwks(&self, answer: ResponseTemplate) {
        *self.published.lock().expect("published keys") = answer;
    }

    pub async fn jwks_requests(&self) -> usize {
        self.requests_to("/jwks").await.len()
    }

    pub async fn requests_to(&self, wanted: &str) -> Vec<Request> {
        let mut requests = self.server.received_requests().await.expect("recording");
        requests.retain(|request| request.url.path() == wanted);
        requests
    }

    pub fn issuer(&self) -> String {
        self.server.uri()
    }

    pub fn config(&self) -> OAuthProviderConfig {
        let url = |suffix: &str| Url::parse(&format!("{}{suffix}", self.server.uri())).unwrap();
        OAuthProviderConfig {
            provider_id: "fake".to_owned(),
            kind: OAuthProviderKind::GenericOidc,
            issuer: self.issuer(),
            authorization_endpoint: url("/auth"),
            token_endpoint: url("/token"),
            jwks_uri: Some(url("/jwks")),
            userinfo_endpoint: None,
            client_id: CLIENT.to_owned(),
            client_auth: OAuthClientAuth::ClientSecretPost {
                secret: SecretString::new(SECRET),
            },
            code_protection: OAuthCodeProtection::S256,
            allowed_redirect_uris: BTreeSet::from([PAGE.to_owned()]),
            allowed_scopes: BTreeSet::from(["openid".to_owned()]),
            allowed_id_token_algs: BTreeSet::from([IdTokenAlg::RS256]),
        }
    }
}

/// Claims of a correct answer for `issuer`.
pub fn good_claims(issuer: &str) -> Value {
    let now = Utc::now().timestamp();
    json!({
        "iss": issuer, "sub": "u-1", "aud": CLIENT, "nonce": NONCE, "iat": now, "exp": now + 600,
        "email": "a@example.com", "email_verified": true
    })
}

pub fn form_of(request: &Request) -> HashMap<String, String> {
    url::form_urlencoded::parse(&request.body)
        .into_owned()
        .collect()
}

pub fn authorization_of(request: &Request) -> Option<String> {
    let value = request.headers.get("authorization")?;
    Some(value.to_str().expect("ascii header").to_owned())
}

struct Jwks(Arc<Mutex<ResponseTemplate>>);

impl Respond for Jwks {
    fn respond(&self, _: &Request) -> ResponseTemplate {
        self.0.lock().expect("published keys").clone()
    }
}

/// Checks what a real provider checks: client credentials and the PKCE verifier.
struct TokenEndpoint {
    token: TokenFactory,
}

impl Respond for TokenEndpoint {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let refuse =
            |error: &str| ResponseTemplate::new(400).set_body_json(json!({"error": error}));
        let form = form_of(request);
        let code = form.get("code").map(String::as_str).unwrap_or_default();

        let basic = authorization_of(request)
            == Some(format!(
                "Basic {}",
                STANDARD.encode(format!("{CLIENT}:{SECRET}"))
            ));
        let in_body = form.get("client_id").map(String::as_str) == Some(CLIENT)
            && form.get("client_secret").map(String::as_str) == Some(SECRET);
        let known = if code.starts_with("basic only") {
            basic && !form.contains_key("client_secret")
        } else {
            in_body
        };
        if !known {
            return refuse("invalid_client");
        }
        let proven = form
            .get("code_verifier")
            .is_some_and(|v| compute_s256_challenge(v) == compute_s256_challenge(VERIFIER));
        if !proven {
            return refuse("invalid_grant");
        }

        let mut answer = json!({"access_token": "a", "token_type": "Bearer", "expires_in": 600});
        if let Some(token) = (self.token)(code) {
            answer["id_token"] = json!(token);
        }
        ResponseTemplate::new(200).set_body_json(answer)
    }
}
