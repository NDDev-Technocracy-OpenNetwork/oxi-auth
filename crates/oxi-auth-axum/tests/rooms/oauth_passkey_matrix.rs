//! Security matrix for OAuth (OIDC/Apple/Telegram) and WebAuthn Passkeys HTTP rooms on
//! real PostgreSQL 19 + Valkey 9:
//! - OAuth: one-time & expiry of `state`/`nonce`/PKCE S256, concurrent dual callbacks, site/org
//!   isolation without premature upstream IdP token exchange, prohibition of hijacking another
//!   person's linked external account, refusal/non-linking on `email_verified = false`, and strict
//!   Cookie/Origin/SameSite enforcement on `/callback` and `/callback/form` + Telegram replay/site.
//! - Passkeys: one-time & expiry of registration/auth challenges, cross-purpose & cross-session
//!   rejection, wrong `origin` / wrong `rp_id` rejection, multi-site isolation without burning
//!   challenges or mutating `sign_count`, hardware `sign_count` regression & cloning protection,
//!   duplicate `(rp_id, credential_id)` hijack prevention, blocked/suspended member rejection,
//!   2FA & `LastAuthMethodGuard` enforcement, and concurrent ceremony completion (`tokio::join!`).

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, COOKIE, HOST, ORIGIN, SET_COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Duration;
use ed25519_dalek::{Signer as EdSigner, SigningKey};
use hmac::{Hmac, KeyInit, Mac};
use http_body_util::BodyExt;
use oxi_auth_axum::{
    APPLE_FORM_RETURN_PATH, BFF_PROOF_HEADER, OAUTH_BROWSER_BINDING_COOKIE, Site, Sites,
};
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::external::{ExternalAccount, PersonHere};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::oauth::{
    IdTokenAlg, OAuthClientAuth, OAuthCodeProtection, OAuthProviderConfig, OAuthProviderKind,
};
use oxi_auth_core::people::NewMembership;
use oxi_auth_core::ports::{
    AuditStore, ByServer, ContactStore, CredentialStore, FactorStore, MembershipStore, PlaceStore,
};
use oxi_auth_core::secret::SecretString;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use url::Url;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request as WireRequest, Respond, ResponseTemplate};

use crate::fakes::apple::{FakeApple, PAGE as APPLE_PAGE};
use crate::support::{
    ALICE, PASSWORD, RP_ID, RP_ORIGIN, TELEGRAM_BOT_ID, TestEnv, build_es256_assertion_credential,
    build_es256_registration_credential, extract_named_cookie_pair, send_form, send_json, sign_in,
};

const BOB: &str = "bob@example.test";
const CALLBACK_PAGE: &str = "https://a.example/cb";
const OIDC_ISSUER: &str = "https://oidc-matrix.example";
const OIDC_CLIENT_ID: &str = "oxi-auth-matrix-client";
const OIDC_PROVIDER_ID: &str = "matrix_oidc";

/// Cross-site Apple `form_post` targeting an explicit `Host` on a multi-site router.
async fn send_form_for_host(
    router: &Router,
    uri: &str,
    host: &str,
    fields: &[(&str, &str)],
) -> (StatusCode, HeaderMap, Value) {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish();
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("content-length", body.len())
        .header(HOST, host)
        .header("origin", "https://appleid.apple.com")
        .header("sec-fetch-site", "cross-site")
        .body(Body::from(body))
        .expect("request");
    let resp = router.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, resp_headers, parsed)
}

/// Configurable fake OIDC IdP (strictly for the uncontrollable external HTTP edge) that captures
/// every `/token` exchange body and signs custom ID tokens on demand.
struct FakeOidc {
    server: MockServer,
    signing_key: SigningKey,
    next_id_token: Arc<Mutex<String>>,
    exchanges: Arc<Mutex<Vec<HashMap<String, String>>>>,
}

struct TokenResponder {
    next_id_token: Arc<Mutex<String>>,
    exchanges: Arc<Mutex<Vec<HashMap<String, String>>>>,
}

impl Respond for TokenResponder {
    fn respond(&self, request: &WireRequest) -> ResponseTemplate {
        let form: HashMap<String, String> = url::form_urlencoded::parse(&request.body)
            .into_owned()
            .collect();
        self.exchanges.lock().unwrap().push(form);
        let id_token = self.next_id_token.lock().unwrap().clone();
        ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "matrix_ext_tok",
            "token_type": "Bearer",
            "id_token": id_token,
        }))
    }
}

impl FakeOidc {
    async fn start() -> Self {
        let server = MockServer::start().await;
        let signing_key = SigningKey::from_bytes(&[0x51; 32]);
        let next_id_token = Arc::new(Mutex::new(String::new()));
        let exchanges = Arc::new(Mutex::new(Vec::new()));

        let jwk_x = URL_SAFE_NO_PAD.encode(signing_key.verifying_key().as_bytes());
        Mock::given(method("GET"))
            .and(path("/jwks.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "keys": [{
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "alg": "EdDSA",
                    "use": "sig",
                    "kid": "matrix-oidc-1",
                    "x": jwk_x,
                }]
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(TokenResponder {
                next_id_token: Arc::clone(&next_id_token),
                exchanges: Arc::clone(&exchanges),
            })
            .mount(&server)
            .await;

        Self {
            server,
            signing_key,
            next_id_token,
            exchanges,
        }
    }

    fn config(&self) -> OAuthProviderConfig {
        let uri = self.server.uri();
        OAuthProviderConfig {
            provider_id: OIDC_PROVIDER_ID.to_owned(),
            kind: OAuthProviderKind::GenericOidc,
            issuer: OIDC_ISSUER.to_owned(),
            authorization_endpoint: Url::parse(&format!("{uri}/authorize")).unwrap(),
            token_endpoint: Url::parse(&format!("{uri}/token")).unwrap(),
            jwks_uri: Some(Url::parse(&format!("{uri}/jwks.json")).unwrap()),
            userinfo_endpoint: None,
            client_id: OIDC_CLIENT_ID.to_owned(),
            client_auth: OAuthClientAuth::ClientSecretBasic {
                secret: SecretString::new("matrix-oidc-secret"),
            },
            code_protection: OAuthCodeProtection::S256,
            allowed_redirect_uris: BTreeSet::from([CALLBACK_PAGE.to_owned()]),
            allowed_scopes: BTreeSet::from(["openid".to_owned(), "email".to_owned()]),
            allowed_id_token_algs: BTreeSet::from([IdTokenAlg::EdDSA]),
        }
    }

    fn arm_id_token(
        &self,
        subject: &str,
        nonce: &str,
        email: Option<&str>,
        email_verified: bool,
        now_ts: i64,
    ) {
        let hdr_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "alg": "EdDSA",
                "typ": "JWT",
                "kid": "matrix-oidc-1",
            }))
            .unwrap(),
        );
        let mut claims = json!({
            "iss": OIDC_ISSUER,
            "sub": subject,
            "aud": OIDC_CLIENT_ID,
            "nonce": nonce,
            "iat": now_ts,
            "exp": now_ts + 600,
            "email_verified": email_verified,
        });
        if let Some(addr) = email {
            claims["email"] = json!(addr);
        }
        let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{hdr_b64}.{claims_b64}");
        let sig_b64 =
            URL_SAFE_NO_PAD.encode(self.signing_key.sign(signing_input.as_bytes()).to_bytes());
        *self.next_id_token.lock().unwrap() = format!("{signing_input}.{sig_b64}");
    }

    fn exchange_count(&self) -> usize {
        self.exchanges.lock().unwrap().len()
    }

    fn last_exchange(&self) -> Option<HashMap<String, String>> {
        self.exchanges.lock().unwrap().last().cloned()
    }
}

/// Keeps `env` last so `TestDatabase` drops after all handles.
struct TwoSiteRig {
    org_a: Uuid,
    org_b: Uuid,
    oidc: FakeOidc,
    app: Router,
    env: TestEnv,
}

impl TwoSiteRig {
    async fn start() -> Self {
        let env = TestEnv::start().await;
        let org_a = env.tenant("site-org-a").await;
        let org_b = env.tenant("site-org-b").await;
        let oidc = FakeOidc::start().await;
        let provider = oidc.config();
        let sites = Sites::new(vec![
            Site::new("https://a.example")
                .unwrap()
                .of_place(org_a, org_a),
            Site::new("https://b.example")
                .unwrap()
                .of_place(org_b, org_b),
        ])
        .unwrap();
        let app = env.app_with(|b| b.oauth_provider(OIDC_PROVIDER_ID, provider).sites(sites));
        Self {
            org_a,
            org_b,
            oidc,
            app,
            env,
        }
    }

    async fn start_oidc(
        &self,
        host: &str,
        tenant_id: Uuid,
        bearer: Option<&str>,
        link_current_user: bool,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let mut headers = vec![(HOST.as_str(), host)];
        if let Some(auth) = bearer {
            headers.push((AUTHORIZATION.as_str(), auth));
        }
        send_json(
            &self.app,
            "POST",
            "/v1/auth/oauth/start",
            &headers,
            json!({
                "tenant_id": tenant_id,
                "provider_id": OIDC_PROVIDER_ID,
                "redirect_uri": CALLBACK_PAGE,
                "scopes": ["openid", "email"],
                "link_current_user": link_current_user,
            }),
        )
        .await
    }
}

fn query_map(url_str: &str) -> HashMap<String, String> {
    Url::parse(url_str)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

/// Hardware (non-backed-up: `BE=0, BS=0`, flags `0x45` on create, `0x05` on get) ES256 credential
/// builders so `sign_count` regression and cloning rules are exercised directly over HTTP.
fn encode_cbor_bstr(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 3);
    let len = bytes.len();
    if len < 24 {
        out.push(0x40 | (len as u8));
    } else if len <= 0xff {
        out.push(0x58);
        out.push(len as u8);
    } else {
        out.push(0x59);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(bytes);
    out
}

fn build_hardware_es256_registration(
    rp_id: &str,
    rp_origin: &str,
    challenge_b64: &str,
    cred_id: &[u8],
    signing_key: &p256::ecdsa::SigningKey,
) -> Value {
    let point = signing_key.verifying_key().to_sec1_point(false);
    let mut cose = Vec::with_capacity(77);
    cose.push(0xa5);
    cose.extend_from_slice(&[0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21]);
    cose.extend_from_slice(&encode_cbor_bstr(point.x().unwrap().as_slice()));
    cose.push(0x22);
    cose.extend_from_slice(&encode_cbor_bstr(point.y().unwrap().as_slice()));

    let mut auth_data = Vec::with_capacity(55 + cred_id.len() + cose.len());
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(0x45); // UP | UV | AT, BE=0, BS=0
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&cose);

    let mut att_obj = Vec::with_capacity(32 + auth_data.len());
    att_obj.push(0xa3);
    att_obj.extend_from_slice(&[0x63, b'f', b'm', b't', 0x64, b'n', b'o', b'n', b'e']);
    att_obj.extend_from_slice(&[0x67, b'a', b't', b't', b'S', b't', b'm', b't', 0xa0]);
    att_obj.extend_from_slice(&[0x68, b'a', b'u', b't', b'h', b'D', b'a', b't', b'a']);
    att_obj.extend_from_slice(&encode_cbor_bstr(&auth_data));

    let client_data_json = json!({
        "type": "webauthn.create",
        "challenge": challenge_b64,
        "origin": rp_origin,
        "crossOrigin": false,
    })
    .to_string();
    let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_id);
    json!({
        "id": cred_id_b64,
        "rawId": cred_id_b64,
        "type": "public-key",
        "response": {
            "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj),
            "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
        }
    })
}

fn build_hardware_es256_assertion(
    rp_id: &str,
    rp_origin: &str,
    challenge_b64: &str,
    cred_id: &[u8],
    signing_key: &p256::ecdsa::SigningKey,
    sign_count: u32,
) -> Value {
    use p256::ecdsa::signature::Signer as P256Signer;

    let client_data_json = json!({
        "type": "webauthn.get",
        "challenge": challenge_b64,
        "origin": rp_origin,
        "crossOrigin": false,
    })
    .to_string();
    let client_data_hash = Sha256::digest(client_data_json.as_bytes());
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(0x05); // UP | UV, BE=0, BS=0
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let mut signed = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&client_data_hash);
    let sig: p256::ecdsa::DerSignature = signing_key.sign(&signed);

    let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_id);
    json!({
        "id": cred_id_b64,
        "rawId": cred_id_b64,
        "type": "public-key",
        "response": {
            "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
            "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
            "signature": URL_SAFE_NO_PAD.encode(sig.as_bytes()),
        }
    })
}

fn sign_telegram_launch(env: &TestEnv, person_id: &str) -> String {
    let date = env.clock.now().timestamp();
    let user = format!(r#"{{"id":{person_id},"first_name":"Aigerim"}}"#);
    let signature = env
        .telegram_key
        .sign(format!("{TELEGRAM_BOT_ID}:WebAppData\nauth_date={date}\nuser={user}").as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    let mac = |key: &[u8], message: &str| {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(message.as_bytes());
        mac.finalize().into_bytes()
    };
    let secret = mac(b"WebAppData", env.telegram_token.expose_secret());
    let hash = hex::encode(mac(
        &secret,
        &format!("auth_date={date}\nsignature={signature}\nuser={user}"),
    ));
    let encoded_user: String = url::form_urlencoded::byte_serialize(user.as_bytes()).collect();
    format!("auth_date={date}&user={encoded_user}&signature={signature}&hash={hash}")
}

#[tokio::test]
async fn oauth_state_nonce_pkce_one_time_expiry_and_concurrent_callback() {
    let rig = TwoSiteRig::start().await;
    rig.env.pg.set_self_signup(rig.org_a, true).await.unwrap();

    // 1. Start OAuth flow: verify PKCE S256 challenge + __Host- HttpOnly Secure SameSite=Lax cookie.
    let (st, hdrs, started) = rig.start_oidc("a.example", rig.org_a, None, false).await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let cookie_raw = hdrs[SET_COOKIE].to_str().unwrap();
    assert!(cookie_raw.starts_with(&format!("{OAUTH_BROWSER_BINDING_COOKIE}=")));
    assert!(cookie_raw.contains("HttpOnly"), "{cookie_raw}");
    assert!(cookie_raw.contains("Secure"), "{cookie_raw}");
    assert!(cookie_raw.contains("SameSite=Lax"), "{cookie_raw}");
    assert!(cookie_raw.contains("Path=/"), "{cookie_raw}");

    let query = query_map(started["authorization_url"].as_str().unwrap());
    assert_eq!(query["code_challenge_method"], "S256");
    let code_challenge = query["code_challenge"].clone();
    let state_1 = started["state"].as_str().unwrap().to_owned();
    let nonce_1 = query["nonce"].clone();
    let cookie_1 = extract_named_cookie_pair(&hdrs, OAUTH_BROWSER_BINDING_COOKIE);

    // 2. Concurrent dual callback with identical `state`: exactly ONE wins, ONE gets 401 invalid_oauth_state,
    //    and the IdP receives strictly ONE `/token` exchange with a matching PKCE S256 verifier.
    rig.oidc.arm_id_token(
        "oidc-sub-concurrent-1",
        &nonce_1,
        Some("conc@oidc.example"),
        true,
        rig.env.clock.now().timestamp(),
    );
    let cb_hdrs = [
        (HOST.as_str(), "a.example"),
        (COOKIE.as_str(), cookie_1.as_str()),
    ];
    let cb_body = json!({
        "state": state_1,
        "code": "auth-code-1",
        "redirect_uri": CALLBACK_PAGE,
    });
    let (r1, r2) = tokio::join!(
        send_json(
            &rig.app,
            "POST",
            "/v1/auth/oauth/callback",
            &cb_hdrs,
            cb_body.clone()
        ),
        send_json(
            &rig.app,
            "POST",
            "/v1/auth/oauth/callback",
            &cb_hdrs,
            cb_body.clone()
        ),
    );
    let mut statuses = [r1.0, r2.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::UNAUTHORIZED]);
    assert_eq!(rig.oidc.exchange_count(), 1);
    let verifier = rig
        .oidc
        .last_exchange()
        .unwrap()
        .remove("code_verifier")
        .expect("PKCE code_verifier sent to token endpoint");
    let derived_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    assert_eq!(derived_challenge, code_challenge);

    // 3. Replaying the already-spent `state` fails with 401 invalid_oauth_state and zero IdP call.
    let (st, _, replay) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &cb_hdrs,
        cb_body,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{replay}");
    assert_eq!(replay["error"], "invalid_oauth_state");
    assert_eq!(rig.oidc.exchange_count(), 1);

    // 4. Expired `state` (>600s) is rejected without calling upstream IdP.
    let (st, hdrs2, started2) = rig.start_oidc("a.example", rig.org_a, None, false).await;
    assert_eq!(st, StatusCode::OK, "{started2}");
    let cookie_2 = extract_named_cookie_pair(&hdrs2, OAUTH_BROWSER_BINDING_COOKIE);
    rig.env.clock.advance(Duration::seconds(601));
    let (st, _, expired) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (HOST.as_str(), "a.example"),
            (COOKIE.as_str(), cookie_2.as_str()),
        ],
        json!({
            "state": started2["state"],
            "code": "expired-code",
            "redirect_uri": CALLBACK_PAGE,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{expired}");
    assert_eq!(expired["error"], "invalid_oauth_state");
    assert_eq!(rig.oidc.exchange_count(), 1);

    // 5. Nonce mismatch in ID token is rejected with 401 oauth_verification_failed.
    let (st, hdrs3, started3) = rig.start_oidc("a.example", rig.org_a, None, false).await;
    assert_eq!(st, StatusCode::OK, "{started3}");
    let cookie_3 = extract_named_cookie_pair(&hdrs3, OAUTH_BROWSER_BINDING_COOKIE);
    rig.oidc.arm_id_token(
        "oidc-sub-wrong-nonce",
        "completely-wrong-nonce",
        None,
        false,
        rig.env.clock.now().timestamp(),
    );
    let (st, _, bad_nonce) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (HOST.as_str(), "a.example"),
            (COOKIE.as_str(), cookie_3.as_str()),
        ],
        json!({
            "state": started3["state"],
            "code": "nonce-code",
            "redirect_uri": CALLBACK_PAGE,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{bad_nonce}");
    assert_eq!(bad_nonce["error"], "oauth_verification_failed");

    // 6. `redirect_uri` mismatch burns `state` and makes ZERO upstream IdP call.
    let before_exchanges = rig.oidc.exchange_count();
    let (st, hdrs4, started4) = rig.start_oidc("a.example", rig.org_a, None, false).await;
    assert_eq!(st, StatusCode::OK, "{started4}");
    let cookie_4 = extract_named_cookie_pair(&hdrs4, OAUTH_BROWSER_BINDING_COOKIE);
    let (st, _, bad_uri) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (HOST.as_str(), "a.example"),
            (COOKIE.as_str(), cookie_4.as_str()),
        ],
        json!({
            "state": started4["state"],
            "code": "uri-code",
            "redirect_uri": "https://evil.example/cb",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{bad_uri}");
    assert_eq!(bad_uri["error"], "invalid_oauth_state");
    assert_eq!(rig.oidc.exchange_count(), before_exchanges);
}

#[tokio::test]
async fn oauth_cross_site_callback_refuses_before_idp_exchange_for_login_and_link() {
    let rig = TwoSiteRig::start().await;
    rig.env.pg.set_self_signup(rig.org_a, true).await.unwrap();
    rig.env.pg.set_self_signup(rig.org_b, true).await.unwrap();
    rig.env.alice(rig.org_a).await;

    // 1. Login `state` issued for org_a submitted to site B (`Host: b.example`) MUST fail
    //    with 401 invalid_credentials BEFORE calling the upstream IdP token endpoint!
    let (st, hdrs, started) = rig.start_oidc("a.example", rig.org_a, None, false).await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let cookie = extract_named_cookie_pair(&hdrs, OAUTH_BROWSER_BINDING_COOKIE);
    let nonce = query_map(started["authorization_url"].as_str().unwrap())["nonce"].clone();
    rig.oidc.arm_id_token(
        "cross-site-login-sub",
        &nonce,
        None,
        false,
        rig.env.clock.now().timestamp(),
    );
    let (st, _, resp) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (HOST.as_str(), "b.example"),
            (COOKIE.as_str(), cookie.as_str()),
        ],
        json!({
            "state": started["state"],
            "code": "cross-site-code",
            "redirect_uri": CALLBACK_PAGE,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    assert_eq!(resp["error"], "invalid_credentials");
    assert_eq!(
        rig.oidc.exchange_count(),
        0,
        "cross-site OAuth login callback MUST NOT contact upstream IdP"
    );

    // 2. LinkAccount `state` issued for org_a submitted to site B (`Host: b.example`) MUST fail
    //    with 401 invalid_credentials BEFORE calling the upstream IdP token endpoint!
    let (st, _, login_a) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/login",
        &[(HOST.as_str(), "a.example")],
        json!({ "tenant_id": rig.org_a, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{login_a}");
    let alice_bearer = format!("Bearer {}", login_a["access_token"].as_str().unwrap());

    let (st, link_hdrs, link_started) = rig
        .start_oidc("a.example", rig.org_a, Some(&alice_bearer), true)
        .await;
    assert_eq!(st, StatusCode::OK, "{link_started}");
    let link_cookie = extract_named_cookie_pair(&link_hdrs, OAUTH_BROWSER_BINDING_COOKIE);
    let (st, _, resp) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (HOST.as_str(), "b.example"),
            (AUTHORIZATION.as_str(), alice_bearer.as_str()),
            (COOKIE.as_str(), link_cookie.as_str()),
        ],
        json!({
            "state": link_started["state"],
            "code": "cross-site-link-code",
            "redirect_uri": CALLBACK_PAGE,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    assert_eq!(resp["error"], "invalid_credentials");
    assert_eq!(
        rig.oidc.exchange_count(),
        0,
        "cross-site OAuth LinkAccount callback MUST NOT contact upstream IdP"
    );

    // 3. Forged BFF sender proof on OAuth login callback MUST fail BEFORE calling upstream IdP.
    let (st, bff_hdrs, bff_started) = rig.start_oidc("a.example", rig.org_a, None, false).await;
    assert_eq!(st, StatusCode::OK, "{bff_started}");
    let bff_cookie = extract_named_cookie_pair(&bff_hdrs, OAUTH_BROWSER_BINDING_COOKIE);
    let (st, _, bff_resp) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (HOST.as_str(), "a.example"),
            (COOKIE.as_str(), bff_cookie.as_str()),
            (BFF_PROOF_HEADER, "forged-proof"),
        ],
        json!({
            "state": bff_started["state"],
            "code": "forged-bff-code",
            "redirect_uri": CALLBACK_PAGE,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{bff_resp}");
    assert_eq!(
        rig.oidc.exchange_count(),
        0,
        "forged BFF proof on OAuth login callback MUST NOT contact upstream IdP"
    );

    // 4. Unknown host (`Host: evil.example`) gets 421 unknown_site with zero IdP call.
    let (st, _, unknown) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (HOST.as_str(), "evil.example"),
            (COOKIE.as_str(), cookie.as_str()),
        ],
        json!({
            "state": "any",
            "code": "any",
            "redirect_uri": CALLBACK_PAGE,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::MISDIRECTED_REQUEST, "{unknown}");
    assert_eq!(unknown["error"], "unknown_site");
    assert_eq!(rig.oidc.exchange_count(), 0);
}

#[tokio::test]
async fn oauth_blocks_account_hijack_and_unverified_email_takeover() {
    let rig = TwoSiteRig::start().await;
    let alice = rig.env.alice(rig.org_a).await;
    let bob = rig
        .env
        .member(rig.org_a, BOB, Some(PASSWORD), None, false)
        .await;

    // Link `(OIDC_ISSUER, "alice-ext-sub")` to Alice.
    rig.env
        .pg
        .link_external(
            PersonHere {
                person_id: alice.person_id,
                tenant_id: rig.org_a,
                session: None,
            },
            &ExternalAccount {
                provider_kind: OAuthProviderKind::GenericOidc,
                issuer: OIDC_ISSUER.to_owned(),
                subject: "alice-ext-sub".to_owned(),
            },
            &Occasion::at(rig.env.clock.now()),
        )
        .await
        .unwrap();

    // 1. Bob tries to link Alice's already-linked `(OIDC_ISSUER, "alice-ext-sub")` -> 409 identity_already_linked!
    let (st, _, bob_login) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/login",
        &[(HOST.as_str(), "a.example")],
        json!({ "tenant_id": rig.org_a, "identifier": BOB, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bob_login}");
    let bob_bearer = format!("Bearer {}", bob_login["access_token"].as_str().unwrap());

    let (st, hdrs, started) = rig
        .start_oidc("a.example", rig.org_a, Some(&bob_bearer), true)
        .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let cookie = extract_named_cookie_pair(&hdrs, OAUTH_BROWSER_BINDING_COOKIE);
    let nonce = query_map(started["authorization_url"].as_str().unwrap())["nonce"].clone();
    rig.oidc.arm_id_token(
        "alice-ext-sub",
        &nonce,
        Some(BOB),
        true,
        rig.env.clock.now().timestamp(),
    );
    let (st, _, hijack) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (HOST.as_str(), "a.example"),
            (AUTHORIZATION.as_str(), bob_bearer.as_str()),
            (COOKIE.as_str(), cookie.as_str()),
        ],
        json!({
            "state": started["state"],
            "code": "hijack-code",
            "redirect_uri": CALLBACK_PAGE,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{hijack}");
    assert_eq!(hijack["error"], "identity_already_linked");
    rig.env.pg.settle_refusals().await;
    let audit = rig
        .env
        .pg
        .read_audit(
            rig.org_a,
            AuditQuery::new(AuditAbout::DoneBy(bob.person_id), 20),
        )
        .await
        .unwrap();
    assert!(
        audit.iter().any(|e| {
            e.action == "auth.external_identity_linked"
                && e.result == "failed"
                && e.reason.as_deref() == Some("identity_already_linked")
        }),
        "{audit:#?}"
    );

    // 2. Bob tries to complete Alice's LinkAccount state using Bob's fresh bearer -> 403 oauth_link_mismatch
    //    and ZERO upstream IdP exchange.
    let (st, _, alice_login) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/login",
        &[(HOST.as_str(), "a.example")],
        json!({ "tenant_id": rig.org_a, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{alice_login}");
    let alice_bearer = format!("Bearer {}", alice_login["access_token"].as_str().unwrap());
    let (st, alice_hdrs, alice_started) = rig
        .start_oidc("a.example", rig.org_a, Some(&alice_bearer), true)
        .await;
    assert_eq!(st, StatusCode::OK, "{alice_started}");
    let alice_cookie = extract_named_cookie_pair(&alice_hdrs, OAUTH_BROWSER_BINDING_COOKIE);
    let exchanges_before = rig.oidc.exchange_count();
    let (st, _, mismatch) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (HOST.as_str(), "a.example"),
            (AUTHORIZATION.as_str(), bob_bearer.as_str()),
            (COOKIE.as_str(), alice_cookie.as_str()),
        ],
        json!({
            "state": alice_started["state"],
            "code": "stolen-state-code",
            "redirect_uri": CALLBACK_PAGE,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{mismatch}");
    assert_eq!(mismatch["error"], "oauth_link_mismatch");
    assert_eq!(rig.oidc.exchange_count(), exchanges_before);

    // 3. Unverified email matching Alice on CLOSED org -> 403 access_denied (never leaks existing_account!).
    let (st, hdrs_u1, started_u1) = rig.start_oidc("a.example", rig.org_a, None, false).await;
    assert_eq!(st, StatusCode::OK, "{started_u1}");
    let cookie_u1 = extract_named_cookie_pair(&hdrs_u1, OAUTH_BROWSER_BINDING_COOKIE);
    let nonce_u1 = query_map(started_u1["authorization_url"].as_str().unwrap())["nonce"].clone();
    rig.oidc.arm_id_token(
        "attacker-unverified-sub-1",
        &nonce_u1,
        Some(ALICE),
        false,
        rig.env.clock.now().timestamp(),
    );
    let (st, _, closed_unverified) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (HOST.as_str(), "a.example"),
            (COOKIE.as_str(), cookie_u1.as_str()),
        ],
        json!({
            "state": started_u1["state"],
            "code": "unverified-closed",
            "redirect_uri": CALLBACK_PAGE,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{closed_unverified}");
    assert_eq!(closed_unverified["error"], "access_denied");

    // 4. Unverified email matching Alice on OPEN org -> creates a separate person, NEVER signs into
    //    Alice's account, and NEVER marks Alice's email as verified for the newcomer!
    rig.env.pg.set_self_signup(rig.org_a, true).await.unwrap();
    let (st, hdrs_u2, started_u2) = rig.start_oidc("a.example", rig.org_a, None, false).await;
    assert_eq!(st, StatusCode::OK, "{started_u2}");
    let cookie_u2 = extract_named_cookie_pair(&hdrs_u2, OAUTH_BROWSER_BINDING_COOKIE);
    let nonce_u2 = query_map(started_u2["authorization_url"].as_str().unwrap())["nonce"].clone();
    rig.oidc.arm_id_token(
        "attacker-unverified-sub-2",
        &nonce_u2,
        Some(ALICE),
        false,
        rig.env.clock.now().timestamp(),
    );
    let (st, _, open_unverified) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (HOST.as_str(), "a.example"),
            (COOKIE.as_str(), cookie_u2.as_str()),
        ],
        json!({
            "state": started_u2["state"],
            "code": "unverified-open",
            "redirect_uri": CALLBACK_PAGE,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{open_unverified}");
    let newcomer_id: Uuid = open_unverified["person_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_ne!(newcomer_id, alice.person_id);
    let newcomer_contacts = rig.env.pg.contacts_of(newcomer_id).await.unwrap();
    assert!(
        newcomer_contacts.iter().all(|c| c.verified_at.is_none()),
        "unverified OIDC email must stay unproved: {newcomer_contacts:?}"
    );
    let alice_contact_owner = rig
        .env
        .pg
        .find_by_contact(&Contact::from(Email::parse(ALICE).unwrap()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice_contact_owner.person_id, alice.person_id);

    // 5. Verified email matching Alice from a brand-new external subject -> 409 existing_account
    //    (refuses automatic takeover!).
    let (st, hdrs_v, started_v) = rig.start_oidc("a.example", rig.org_a, None, false).await;
    assert_eq!(st, StatusCode::OK, "{started_v}");
    let cookie_v = extract_named_cookie_pair(&hdrs_v, OAUTH_BROWSER_BINDING_COOKIE);
    let nonce_v = query_map(started_v["authorization_url"].as_str().unwrap())["nonce"].clone();
    rig.oidc.arm_id_token(
        "other-verified-sub",
        &nonce_v,
        Some(ALICE),
        true,
        rig.env.clock.now().timestamp(),
    );
    let (st, _, verified_conflict) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (HOST.as_str(), "a.example"),
            (COOKIE.as_str(), cookie_v.as_str()),
        ],
        json!({
            "state": started_v["state"],
            "code": "verified-conflict",
            "redirect_uri": CALLBACK_PAGE,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{verified_conflict}");
    assert_eq!(verified_conflict["error"], "existing_account");
}

#[tokio::test]
async fn oauth_cross_site_headers_apple_form_post_and_telegram_concurrency_and_site() {
    let rig = TwoSiteRig::start().await;
    rig.env.pg.set_self_signup(rig.org_a, true).await.unwrap();
    let fake_apple = FakeApple::start().await;
    let apple_cfg = fake_apple.config();
    let oidc_cfg = rig.oidc.config();
    let sites = Sites::new(vec![
        Site::new("https://a.example")
            .unwrap()
            .of_place(rig.org_a, rig.org_a),
        Site::new("https://b.example")
            .unwrap()
            .of_place(rig.org_b, rig.org_b),
    ])
    .unwrap();
    let app = rig.env.app_with(|b| {
        b.oauth_provider(OIDC_PROVIDER_ID, oidc_cfg)
            .oauth_provider("apple", apple_cfg)
            .sites(sites)
    });

    // 1. Cross-site POST to `/v1/auth/oauth/callback` (foreign `Origin` or `Sec-Fetch-Site: cross-site`)
    //    is rejected with 403 cross_site_request BEFORE consuming `state`.
    let (st, hdrs, started) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/start",
        &[(HOST.as_str(), "a.example")],
        json!({
            "tenant_id": rig.org_a,
            "provider_id": "apple",
            "redirect_uri": APPLE_PAGE,
            "scopes": ["name", "email"],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let apple_state = started["state"].as_str().unwrap().to_owned();
    let apple_cookie = extract_named_cookie_pair(&hdrs, OAUTH_BROWSER_BINDING_COOKIE);

    for bad_hdr in [
        ("sec-fetch-site", "cross-site"),
        (ORIGIN.as_str(), "https://evil.example"),
    ] {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/oauth/callback",
            &[
                (HOST.as_str(), "a.example"),
                (COOKIE.as_str(), apple_cookie.as_str()),
                bad_hdr,
            ],
            json!({
                "state": apple_state,
                "code": "apple-code",
                "redirect_uri": APPLE_PAGE,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{bad_hdr:?}: {body}");
        assert_eq!(body["error"], "cross_site_request");
    }

    // Cross-site Apple `form_post` with an unknown Host (`auth.example.test` from `send_form`) is
    // refused by `require_known_site` with 421 unknown_site, sets no cookie, and does NOT spend `apple_state`.
    let (st, bad_host_hdrs, bad_host_body) = send_form(
        &app,
        APPLE_FORM_RETURN_PATH,
        &[("state", &apple_state), ("code", "apple-code")],
    )
    .await;
    assert_eq!(st, StatusCode::MISDIRECTED_REQUEST, "{bad_host_body}");
    assert_eq!(bad_host_body["error"], "unknown_site");
    assert!(!bad_host_hdrs.contains_key(SET_COOKIE));

    let (status, headers, body) = send_form_for_host(
        &app,
        APPLE_FORM_RETURN_PATH,
        "b.example",
        &[("state", &apple_state), ("code", "apple-code")],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_credentials");
    assert!(!headers.contains_key(SET_COOKIE));
    assert!(!headers.contains_key("location"));

    // Apple cross-site `form_post` on the configured site (`a.example`) succeeds once (303, no Set-Cookie)
    // because `apple_state` was NOT spent above, and rejects a repeated `form_post` with 401 invalid_oauth_state.
    let (st, form_hdrs, _) = send_form_for_host(
        &app,
        APPLE_FORM_RETURN_PATH,
        "a.example",
        &[("state", &apple_state), ("code", "apple-code")],
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert!(!form_hdrs.contains_key(SET_COOKIE));
    let (st, _, second_form) = send_form_for_host(
        &app,
        APPLE_FORM_RETURN_PATH,
        "a.example",
        &[("state", &apple_state), ("code", "apple-code")],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{second_form}");
    assert_eq!(second_form["error"], "invalid_oauth_state");

    // 2. Telegram Mini App: wrong site (`Host: b.example` for `org_a`) returns 401 invalid_credentials
    //    WITHOUT consuming the replay guard, then concurrent replay on `a.example` lets strictly ONE win!
    let launch = sign_telegram_launch(&rig.env, "777000111");
    let tg_body = json!({
        "tenant_id": rig.org_a,
        "bot_id": TELEGRAM_BOT_ID,
        "mini_app_init_data": launch,
        "use_ed25519_third_party": false,
    });
    let (st, _, wrong_site) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/telegram",
        &[(HOST.as_str(), "b.example")],
        tg_body.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{wrong_site}");
    assert_eq!(wrong_site["error"], "invalid_credentials");

    let host_a = [(HOST.as_str(), "a.example")];
    let (t1, t2) = tokio::join!(
        send_json(
            &app,
            "POST",
            "/v1/auth/oauth/telegram",
            &host_a,
            tg_body.clone(),
        ),
        send_json(&app, "POST", "/v1/auth/oauth/telegram", &host_a, tg_body),
    );
    let mut tg_statuses = [t1.0, t2.0];
    tg_statuses.sort();
    assert_eq!(tg_statuses, [StatusCode::OK, StatusCode::UNAUTHORIZED]);
    let failed_body = if t1.0 == StatusCode::UNAUTHORIZED {
        t1.2
    } else {
        t2.2
    };
    assert_eq!(failed_body["error"], "telegram_replay_detected");

    // 3. Expired Telegram `auth_date` (>300s) is rejected with 401 telegram_auth_failed.
    let stale_launch = sign_telegram_launch(&rig.env, "777000222");
    rig.env.clock.advance(Duration::seconds(301));
    let (st, _, stale_tg) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/telegram",
        &[(HOST.as_str(), "a.example")],
        json!({
            "tenant_id": rig.org_a,
            "bot_id": TELEGRAM_BOT_ID,
            "mini_app_init_data": stale_launch,
            "use_ed25519_third_party": false,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{stale_tg}");
    assert_eq!(stale_tg["error"], "telegram_auth_failed");
}

#[tokio::test]
async fn passkeys_enforce_one_time_expiry_origin_rp_id_purpose_and_concurrency() {
    let env = TestEnv::start().await;
    let app = &env.app;
    let tenant = env.tenant("pk-matrix").await;
    let alice = env.alice(tenant).await;
    let bob = env.member(tenant, BOB, Some(PASSWORD), None, false).await;

    let alice_s1 = sign_in(app, tenant, ALICE, PASSWORD).await;
    let alice_s2 = sign_in(app, tenant, ALICE, PASSWORD).await;
    let bob_s = sign_in(app, tenant, BOB, PASSWORD).await;
    let alice_h1 = [(AUTHORIZATION.as_str(), alice_s1.bearer.as_str())];
    let alice_h2 = [(AUTHORIZATION.as_str(), alice_s2.bearer.as_str())];
    let bob_h = [(AUTHORIZATION.as_str(), bob_s.bearer.as_str())];

    let start_reg = async |hdr: &[(&str, &str)]| -> (String, String) {
        let (st, _, body) = send_json(
            app,
            "POST",
            "/v1/auth/passkeys/register/start",
            hdr,
            json!({}),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        (
            body["challenge_id"].as_str().unwrap().to_owned(),
            body["options"]["publicKey"]["challenge"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
    };

    let hw_key = p256::ecdsa::SigningKey::from_bytes(&[0x44u8; 32].into()).unwrap();
    let hw_cred_id = b"hw-matrix-cred-0001";

    // 1. Wrong `origin` in `clientDataJSON` -> refused on register/finish, zero passkey stored.
    let (cid, chal) = start_reg(&alice_h1).await;
    let bad_origin = build_hardware_es256_registration(
        RP_ID,
        "https://evil.example",
        &chal,
        hw_cred_id,
        &hw_key,
    );
    let (st, _, resp) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &alice_h1,
        json!({ "challenge_id": cid, "label": "Evil", "credential": bad_origin }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    assert_eq!(resp["error"], "passkey_error");
    assert!(
        env.pg
            .list_passkeys(alice.person_id)
            .await
            .unwrap()
            .is_empty()
    );

    // 2. Wrong `rp_id` in `authenticatorData` -> refused on register/finish, zero passkey stored.
    let (cid, chal) = start_reg(&alice_h1).await;
    let bad_rpid =
        build_hardware_es256_registration("evil.example", RP_ORIGIN, &chal, hw_cred_id, &hw_key);
    let (st, _, resp) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &alice_h1,
        json!({ "challenge_id": cid, "label": "EvilRP", "credential": bad_rpid }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    assert_eq!(resp["error"], "passkey_error");
    assert!(
        env.pg
            .list_passkeys(alice.person_id)
            .await
            .unwrap()
            .is_empty()
    );

    // 3. Cross-user (Bob) & cross-session (Alice's s2) cannot finish Alice's s1 registration challenge.
    let (cid_bob, chal_bob) = start_reg(&alice_h1).await;
    let cred_bob =
        build_hardware_es256_registration(RP_ID, RP_ORIGIN, &chal_bob, hw_cred_id, &hw_key);
    let (st, _, resp) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &bob_h,
        json!({ "challenge_id": cid_bob, "label": "Stolen", "credential": cred_bob }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    assert!(
        env.pg
            .list_passkeys(bob.person_id)
            .await
            .unwrap()
            .is_empty()
    );

    let (cid_s2, chal_s2) = start_reg(&alice_h1).await;
    let cred_s2 =
        build_hardware_es256_registration(RP_ID, RP_ORIGIN, &chal_s2, hw_cred_id, &hw_key);
    let (st, _, resp) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &alice_h2,
        json!({ "challenge_id": cid_s2, "label": "WrongSid", "credential": cred_s2 }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");

    // 4. Cross-purpose confusion: submitting a Registration challenge to `auth/finish` fails with 401.
    let (cid_reg_for_auth, _) = start_reg(&alice_h1).await;
    let (st, _, resp) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/auth/finish",
        &[],
        json!({ "challenge_id": cid_reg_for_auth, "credential": {} }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    assert_eq!(resp["error"], "invalid_credentials");

    // 5. Concurrent `register/finish` with the SAME `challenge_id`: strictly ONE wins, ONE fails,
    //    and exactly ONE passkey row exists in PostgreSQL.
    let (cid_ok, chal_ok) = start_reg(&alice_h1).await;
    let valid_reg =
        build_hardware_es256_registration(RP_ID, RP_ORIGIN, &chal_ok, hw_cred_id, &hw_key);
    let reg_body = json!({
        "challenge_id": cid_ok,
        "label": "Hardware Key",
        "credential": valid_reg,
    });
    let (r1, r2) = tokio::join!(
        send_json(
            app,
            "POST",
            "/v1/auth/passkeys/register/finish",
            &alice_h1,
            reg_body.clone()
        ),
        send_json(
            app,
            "POST",
            "/v1/auth/passkeys/register/finish",
            &alice_h1,
            reg_body.clone()
        ),
    );
    // Either the loser loses the one-time challenge race (401 passkey_error) or the winner commits
    // Alice's first passkey before the loser finishes `RequireFreshOrMfaEnrollment` (403
    // step_up_required). Strictly ONE succeeds and ONE fails.
    let mut results = [r1, r2];
    results.sort_by_key(|(status, _, _)| status.as_u16());
    assert_eq!(
        results[0].0,
        StatusCode::OK,
        "winner must succeed: {:?}",
        results[0].2
    );
    let (loser_status, _, loser_body) = &results[1];
    assert!(
        (*loser_status == StatusCode::UNAUTHORIZED && loser_body["error"] == "passkey_error")
            || (*loser_status == StatusCode::FORBIDDEN
                && loser_body["error"] == "step_up_required"),
        "concurrent loser must fail with 401 passkey_error or 403 step_up_required, got {loser_status} {loser_body}"
    );
    assert_eq!(
        env.pg.list_passkeys(alice.person_id).await.unwrap().len(),
        1
    );

    // Once Alice has an active passkey, her pre-MFA password-only session can no longer pass
    // `RequireFreshOrMfaEnrollment` (403 step_up_required).
    let (st, _, pre_mfa_replay) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &alice_h1,
        reg_body.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{pre_mfa_replay}");
    assert_eq!(pre_mfa_replay["error"], "step_up_required");

    // 6. Duplicate `(rp_id, credential_id)` registration by Bob -> 409 conflict (cannot hijack Alice's key!).
    let (bob_cid, bob_chal) = start_reg(&bob_h).await;
    let dup_key = p256::ecdsa::SigningKey::from_bytes(&[0x55u8; 32].into()).unwrap();
    let dup_reg =
        build_hardware_es256_registration(RP_ID, RP_ORIGIN, &bob_chal, hw_cred_id, &dup_key);
    let (st, _, dup_resp) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &bob_h,
        json!({ "challenge_id": bob_cid, "label": "Dup", "credential": dup_reg }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{dup_resp}");
    assert!(
        env.pg
            .list_passkeys(bob.person_id)
            .await
            .unwrap()
            .is_empty()
    );

    // 7. Authentication edge cases: wrong origin, wrong rp_id, cross-purpose to register/finish,
    //    concurrent `auth/finish`, replay, hardware `sign_count` regression, expiry, and 2FA enforcement.
    let start_auth = async || -> (String, String) {
        let (st, _, body) = send_json(
            app,
            "POST",
            "/v1/auth/passkeys/auth/start",
            &[],
            json!({ "tenant_id": tenant, "identifier": ALICE }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        (
            body["challenge_id"].as_str().unwrap().to_owned(),
            body["options"]["publicKey"]["challenge"]
                .as_str()
                .unwrap()
                .to_owned(),
        )
    };

    // Wrong origin on auth/finish -> 401 invalid_credentials, sign_count stays 0.
    let (aid, achal) = start_auth().await;
    let bad_auth_origin = build_hardware_es256_assertion(
        RP_ID,
        "https://evil.example",
        &achal,
        hw_cred_id,
        &hw_key,
        1,
    );
    let (st, _, resp) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/auth/finish",
        &[],
        json!({ "challenge_id": aid, "credential": bad_auth_origin }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    assert_eq!(resp["error"], "invalid_credentials");
    assert_eq!(
        env.pg.list_passkeys(alice.person_id).await.unwrap()[0].sign_count,
        0
    );

    // Wrong rp_id on auth/finish -> 401 invalid_credentials, sign_count stays 0.
    let (aid, achal) = start_auth().await;
    let bad_auth_rp =
        build_hardware_es256_assertion("evil.example", RP_ORIGIN, &achal, hw_cred_id, &hw_key, 1);
    let (st, _, resp) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/auth/finish",
        &[],
        json!({ "challenge_id": aid, "credential": bad_auth_rp }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    assert_eq!(
        env.pg.list_passkeys(alice.person_id).await.unwrap()[0].sign_count,
        0
    );

    // Submitting an Authentication challenge to `register/finish` -> 401 passkey_error.
    let (aid_for_reg, _) = start_auth().await;
    let (st, _, resp) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &bob_h,
        json!({ "challenge_id": aid_for_reg, "label": "WrongPurpose", "credential": {} }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    assert_eq!(resp["error"], "passkey_error");

    // Concurrent `auth/finish` with the SAME `challenge_id`: strictly ONE wins (sign_count -> 5).
    let (aid_ok, achal_ok) = start_auth().await;
    let valid_assert =
        build_hardware_es256_assertion(RP_ID, RP_ORIGIN, &achal_ok, hw_cred_id, &hw_key, 5);
    let auth_body = json!({ "challenge_id": aid_ok, "credential": valid_assert });
    let (a1, a2) = tokio::join!(
        send_json(
            app,
            "POST",
            "/v1/auth/passkeys/auth/finish",
            &[],
            auth_body.clone()
        ),
        send_json(
            app,
            "POST",
            "/v1/auth/passkeys/auth/finish",
            &[],
            auth_body.clone()
        ),
    );
    let mut auth_statuses = [a1.0, a2.0];
    auth_statuses.sort();
    assert_eq!(auth_statuses, [StatusCode::OK, StatusCode::UNAUTHORIZED]);
    assert_eq!(
        env.pg.list_passkeys(alice.person_id).await.unwrap()[0].sign_count,
        5
    );

    // Using Alice's fresh passkey-authenticated session, replaying the spent registration challenge
    // from step 5 fails cleanly at `one_time::take` with 401 passkey_error.
    let pk_login_body = if a1.0 == StatusCode::OK { &a1.2 } else { &a2.2 };
    let alice_pk_bearer = format!("Bearer {}", pk_login_body["access_token"].as_str().unwrap());
    let (st, _, replay_reg) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &[(AUTHORIZATION.as_str(), alice_pk_bearer.as_str())],
        reg_body,
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{replay_reg}");
    assert_eq!(replay_reg["error"], "passkey_error");

    // Replaying spent auth challenge fails.
    let (st, _, replay_auth) =
        send_json(app, "POST", "/v1/auth/passkeys/auth/finish", &[], auth_body).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{replay_auth}");
    assert_eq!(replay_auth["error"], "invalid_credentials");

    // Cloned hardware authenticator / sign_count regression (5 -> 5 and 5 -> 4) MUST fail!
    for regressed in [5u32, 4u32] {
        let (aid_reg, achal_reg) = start_auth().await;
        let cloned = build_hardware_es256_assertion(
            RP_ID, RP_ORIGIN, &achal_reg, hw_cred_id, &hw_key, regressed,
        );
        let (st, _, resp) = send_json(
            app,
            "POST",
            "/v1/auth/passkeys/auth/finish",
            &[],
            json!({ "challenge_id": aid_reg, "credential": cloned }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "sign_count {regressed} must fail: {resp}"
        );
        assert_eq!(resp["error"], "invalid_credentials");
    }
    assert_eq!(
        env.pg.list_passkeys(alice.person_id).await.unwrap()[0].sign_count,
        5
    );

    // Password-only login CANNOT bypass Alice's enrolled passkey in a tenant that requires 2FA:
    // no session, no `enrollment_token`, and no `Set-Cookie` may be issued.
    let strict_tenant = env.tenant("pk-strict-2fa").await;
    env.pg
        .add_member(
            alice.person_id,
            NewMembership {
                tenant_id: strict_tenant,
                requires_second_factor: true,
                role: None,
            },
            env.clock.now(),
        )
        .await
        .unwrap();
    let (st, pwd_hdrs, pwd_login) = send_json(
        app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": strict_tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{pwd_login}");
    assert_eq!(pwd_login["mfa_required"], true, "{pwd_login}");
    assert_eq!(pwd_login["methods"], json!(["passkey"]), "{pwd_login}");
    assert!(pwd_login.get("access_token").is_none());
    assert!(pwd_login.get("enrollment_token").is_none());
    assert!(pwd_hdrs.get(SET_COOKIE).is_none());
    let (st_complete, _, complete_err) = send_json(
        app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": pwd_login["mfa_challenge_id"],
            "password": PASSWORD
        }),
    )
    .await;
    assert_eq!(st_complete, StatusCode::FORBIDDEN, "{complete_err}");
    assert_eq!(complete_err["error"], "step_up_required");

    // LastAuthMethodGuard: even with password + passkey, removing Alice's sole proved email fails!
    let alice_email_id = env
        .pg
        .contacts_of(alice.person_id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.verified_at.is_some())
        .unwrap()
        .id;
    let err = env
        .pg
        .remove_contact(
            alice.person_id,
            alice_email_id,
            oxi_auth_core::recovery::RemovalProof::default(),
            &Occasion::at(env.clock.now()),
        )
        .await;
    assert!(
        matches!(err, Err(oxi_auth_core::AuthError::LastAuthMethodGuard)),
        "{err:?}"
    );

    // Expired registration & authentication challenges (>300s) fail cleanly.
    let (exp_reg_id, exp_reg_chal) = start_reg(&bob_h).await;
    let (exp_auth_id, exp_auth_chal) = start_auth().await;
    env.clock.advance(Duration::seconds(301));
    let bob_fresh = sign_in(app, tenant, BOB, PASSWORD).await;
    let exp_reg = build_hardware_es256_registration(
        RP_ID,
        RP_ORIGIN,
        &exp_reg_chal,
        b"expired-cred-id",
        &dup_key,
    );
    let (st, _, resp) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &[(AUTHORIZATION.as_str(), bob_fresh.bearer.as_str())],
        json!({ "challenge_id": exp_reg_id, "label": "Late", "credential": exp_reg }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    let exp_auth =
        build_hardware_es256_assertion(RP_ID, RP_ORIGIN, &exp_auth_chal, hw_cred_id, &hw_key, 6);
    let (st, _, resp) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/auth/finish",
        &[],
        json!({ "challenge_id": exp_auth_id, "credential": exp_auth }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    assert_eq!(
        env.pg.list_passkeys(alice.person_id).await.unwrap()[0].sign_count,
        5
    );
}

#[tokio::test]
async fn passkeys_reject_wrong_site_and_forged_bff_proof_without_mutating_sign_count_or_burning_reg()
 {
    let rig = TwoSiteRig::start().await;
    let alice = rig.env.alice(rig.org_a).await;
    let bob = rig
        .env
        .member(rig.org_a, BOB, Some(PASSWORD), None, false)
        .await;

    let (st, _, login_a) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/login",
        &[(HOST.as_str(), "a.example")],
        json!({ "tenant_id": rig.org_a, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{login_a}");
    let alice_bearer = format!("Bearer {}", login_a["access_token"].as_str().unwrap());

    // 1. Cross-site `passkey/register/start` (`Host: b.example` with org_a token) -> 401 invalid_credentials.
    let (st, _, resp) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/register/start",
        &[
            (HOST.as_str(), "b.example"),
            (AUTHORIZATION.as_str(), alice_bearer.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    assert_eq!(resp["error"], "invalid_credentials");

    // 2. Start registration on `a.example`, send `register/finish` to `b.example` -> 401 invalid_credentials
    //    WITHOUT burning the challenge, so retrying on `a.example` succeeds!
    let (st, _, reg_start) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/register/start",
        &[
            (HOST.as_str(), "a.example"),
            (AUTHORIZATION.as_str(), alice_bearer.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reg_start}");
    let reg_cid = reg_start["challenge_id"].as_str().unwrap().to_owned();
    let reg_chal = reg_start["options"]["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_owned();
    let pk_key = p256::ecdsa::SigningKey::from_bytes(&[0x66u8; 32].into()).unwrap();
    let cred_id = b"site-bound-cred-0001";
    let reg_cred =
        build_es256_registration_credential(RP_ID, RP_ORIGIN, &reg_chal, cred_id, &pk_key);
    let reg_body = json!({
        "challenge_id": reg_cid,
        "label": "Site Key",
        "credential": reg_cred,
    });
    let (st, _, wrong_site_reg) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &[
            (HOST.as_str(), "b.example"),
            (AUTHORIZATION.as_str(), alice_bearer.as_str()),
        ],
        reg_body.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{wrong_site_reg}");
    assert_eq!(wrong_site_reg["error"], "invalid_credentials");
    assert!(
        rig.env
            .pg
            .list_passkeys(alice.person_id)
            .await
            .unwrap()
            .is_empty()
    );

    // Retrying on the right site (`a.example`) succeeds because the misdirected request did not burn it!
    let (st, _, ok_reg) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &[
            (HOST.as_str(), "a.example"),
            (AUTHORIZATION.as_str(), alice_bearer.as_str()),
        ],
        reg_body,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ok_reg}");
    assert_eq!(
        rig.env.pg.list_passkeys(alice.person_id).await.unwrap()[0].sign_count,
        0
    );

    // 3. Cross-site `passkey/auth/start` (`Host: b.example` for `org_a`) -> 401 invalid_credentials.
    let (st, _, resp) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &[(HOST.as_str(), "b.example")],
        json!({ "tenant_id": rig.org_a, "identifier": ALICE }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{resp}");
    assert_eq!(resp["error"], "invalid_credentials");

    // 4. Start auth on `a.example`, submit `auth/finish` to `b.example` with `sign_count = 7` ->
    //    401 invalid_credentials AND `sign_count` in PostgreSQL MUST stay 0 (NOT mutated to 7!).
    let (st, _, auth_start) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &[(HOST.as_str(), "a.example")],
        json!({ "tenant_id": rig.org_a, "identifier": ALICE }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{auth_start}");
    let auth_chal = auth_start["options"]["publicKey"]["challenge"]
        .as_str()
        .unwrap();
    let assertion =
        build_es256_assertion_credential(RP_ID, RP_ORIGIN, auth_chal, cred_id, &pk_key, 7);
    let (st, _, wrong_site_auth) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/auth/finish",
        &[(HOST.as_str(), "b.example")],
        json!({ "challenge_id": auth_start["challenge_id"], "credential": assertion }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{wrong_site_auth}");
    assert_eq!(wrong_site_auth["error"], "invalid_credentials");
    assert_eq!(
        rig.env.pg.list_passkeys(alice.person_id).await.unwrap()[0].sign_count,
        0,
        "wrong-site passkey auth/finish MUST NOT advance sign_count in PostgreSQL"
    );

    // 5. Forged BFF sender proof on `auth/finish` with `sign_count = 9` -> 401 AND `sign_count`
    //    MUST stay 0 (NOT mutated to 9!).
    let (st, _, auth_start2) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &[(HOST.as_str(), "a.example")],
        json!({ "tenant_id": rig.org_a, "identifier": ALICE }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{auth_start2}");
    let auth_chal2 = auth_start2["options"]["publicKey"]["challenge"]
        .as_str()
        .unwrap();
    let assertion2 =
        build_es256_assertion_credential(RP_ID, RP_ORIGIN, auth_chal2, cred_id, &pk_key, 9);
    let (st, _, bad_bff) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/auth/finish",
        &[
            (HOST.as_str(), "a.example"),
            (BFF_PROOF_HEADER, "forged-proof"),
        ],
        json!({ "challenge_id": auth_start2["challenge_id"], "credential": assertion2 }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{bad_bff}");
    assert_eq!(
        rig.env.pg.list_passkeys(alice.person_id).await.unwrap()[0].sign_count,
        0,
        "forged BFF proof on passkey auth/finish MUST NOT advance sign_count in PostgreSQL"
    );

    // 6. Suspended member cannot finish an already-started passkey auth ceremony, and `sign_count` stays 0.
    let (st, _, bob_login) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/login",
        &[(HOST.as_str(), "a.example")],
        json!({ "tenant_id": rig.org_a, "identifier": BOB, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bob_login}");
    let bob_bearer = format!("Bearer {}", bob_login["access_token"].as_str().unwrap());
    let (st, _, bob_reg_start) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/register/start",
        &[
            (HOST.as_str(), "a.example"),
            (AUTHORIZATION.as_str(), bob_bearer.as_str()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bob_reg_start}");
    let bob_key = p256::ecdsa::SigningKey::from_bytes(&[0x77u8; 32].into()).unwrap();
    let bob_cred_id = b"bob-suspended-cred-1";
    let bob_reg_cred = build_es256_registration_credential(
        RP_ID,
        RP_ORIGIN,
        bob_reg_start["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap(),
        bob_cred_id,
        &bob_key,
    );
    let (st, _, _) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/register/finish",
        &[
            (HOST.as_str(), "a.example"),
            (AUTHORIZATION.as_str(), bob_bearer.as_str()),
        ],
        json!({
            "challenge_id": bob_reg_start["challenge_id"],
            "label": "Bob Key",
            "credential": bob_reg_cred,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _, bob_auth_start) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/auth/start",
        &[(HOST.as_str(), "a.example")],
        json!({ "tenant_id": rig.org_a, "identifier": BOB }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bob_auth_start}");
    rig.env
        .pg
        .suspend_member(ByServer, rig.org_a, bob.membership_id, rig.env.clock.now())
        .await
        .unwrap();
    let bob_assertion = build_es256_assertion_credential(
        RP_ID,
        RP_ORIGIN,
        bob_auth_start["options"]["publicKey"]["challenge"]
            .as_str()
            .unwrap(),
        bob_cred_id,
        &bob_key,
        3,
    );
    let (st, _, suspended_resp) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/passkeys/auth/finish",
        &[(HOST.as_str(), "a.example")],
        json!({ "challenge_id": bob_auth_start["challenge_id"], "credential": bob_assertion }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{suspended_resp}");
    assert_eq!(suspended_resp["error"], "invalid_credentials");
    assert_eq!(
        rig.env.pg.list_passkeys(bob.person_id).await.unwrap()[0].sign_count,
        0
    );
}

#[tokio::test]
async fn another_site_cannot_start_oauth() {
    let rig = TwoSiteRig::start().await;
    let (status, headers, body) = rig.start_oidc("b.example", rig.org_a, None, false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_credentials");
    assert!(!headers.contains_key(SET_COOKIE));
    let (status, headers, _) = rig.start_oidc("a.example", rig.org_a, None, false).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.contains_key(SET_COOKIE));
}
