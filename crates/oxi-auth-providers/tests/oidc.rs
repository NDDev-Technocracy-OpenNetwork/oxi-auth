//! Our OIDC client against a fake provider: correct answers are accepted, forged ones are refused
//! for the expected reason. Real Google and Apple take no part in these tests.

#[path = "fakes/idp.rs"]
mod idp;

use std::sync::Arc;
use std::time::Duration as StdDuration;

use aws_lc_rs::hmac;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::oauth::{
    OAuthClientAuth, OAuthCodeProtection, OAuthProviderConfig, OAuthProviderKind, TELEGRAM_ISSUER,
    VerifiedExternalIdentity,
};
use oxi_auth_core::ports::OAuthIdpClient;
use oxi_auth_core::{AuthError, SecretString};
use oxi_auth_providers::PooledOAuthIdpClient;
use p256::ecdsa::SigningKey as P256SigningKey;
use serde_json::{Value, json};
use wiremock::ResponseTemplate;

use idp::{
    CLIENT, FakeIdp, NONCE, PAGE, RsaKey, SECRET, VERIFIER, authorization_of, form_of, good_claims,
    signing_input,
};

async fn sign_in(
    client: &PooledOAuthIdpClient,
    provider: &OAuthProviderConfig,
    code: &str,
    now: DateTime<Utc>,
) -> Result<VerifiedExternalIdentity, AuthError> {
    client
        .exchange_and_verify(
            provider,
            code,
            PAGE,
            Some(&SecretString::new(VERIFIER)),
            NONCE,
            now,
        )
        .await
}

#[tokio::test]
async fn direct_client_validates_provider_before_sending_the_code() {
    let idp = FakeIdp::start(|_| None).await;
    let client = PooledOAuthIdpClient::new().unwrap();
    let mut provider = idp.config();
    provider.validate().unwrap();
    provider.userinfo_endpoint = Some("http://idp.example/user".parse().unwrap());
    let result = sign_in(&client, &provider, "test-code", Utc::now()).await;
    assert!(matches!(result, Err(AuthError::InvalidConfig(_))));
    assert!(idp.requests_to("/token").await.is_empty());
}

/// Fixed reason of a refusal. Every other error fails the test.
fn refusal(result: Result<VerifiedExternalIdentity, AuthError>) -> &'static str {
    match result {
        Err(AuthError::OAuthVerificationFailed(reason) | AuthError::OAuthUpstreamError(reason)) => {
            reason
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// Provider that signs whatever claims `change` produces from the correct ones. The code is the
/// name of the case.
async fn idp_changing_claims(change: fn(&str, &mut Value)) -> FakeIdp {
    let key = RsaKey::generate("k1");
    let jwk = key.jwk();
    let issuer = Arc::new(std::sync::OnceLock::<String>::new());
    let known = Arc::clone(&issuer);
    let idp = FakeIdp::start(move |code| {
        let mut claims = good_claims(known.get().expect("issuer"));
        change(code, &mut claims);
        Some(key.sign(&claims))
    })
    .await;
    issuer.set(idp.issuer()).expect("issuer once");
    idp.publish(&[jwk]);
    idp
}

fn forge(case: &str, issuer: &str, keys: &[RsaKey; 3]) -> Option<String> {
    let [own, foreign, next] = keys;
    let now = Utc::now().timestamp();
    let mut claims = good_claims(issuer);
    let mut header = json!({"alg": "RS256", "kid": "k1", "typ": "JWT"});
    let mut key = own;
    match case {
        "nonce of another login" => claims["nonce"] = json!("other"),
        "no nonce" => {
            claims.as_object_mut()?.remove("nonce");
        }
        "nonce written twice" => {
            let twice = claims.to_string().replacen('{', "{\"nonce\":\"other\",", 1);
            return Some(own.sign_raw(&header, &twice));
        }
        "aud of another client" => claims["aud"] = json!("client-2"),
        "two aud, no azp" => claims["aud"] = json!([CLIENT, "client-2"]),
        "azp of another client" => claims["azp"] = json!("client-2"),
        "iss of another provider" => claims["iss"] = json!("https://evil.example"),
        "iss with a trailing slash" => claims["iss"] = json!(format!("{issuer}/")),
        "iss as a list" => claims["iss"] = json!([issuer, "https://evil.example"]),
        "empty sub" => claims["sub"] = json!(" "),
        "no exp" => {
            claims.as_object_mut()?.remove("exp");
        }
        "no iat" => {
            claims.as_object_mut()?.remove("iat");
        }
        "foreign key, known kid" => key = foreign,
        "foreign key, unknown kid" => {
            key = foreign;
            header["kid"] = json!("k9");
        }
        "no kid" => {
            header.as_object_mut()?.remove("kid");
        }
        "embedded jwk of the attacker" => {
            key = foreign;
            header["jwk"] = foreign.jwk();
        }
        "payload changed after signing" => {
            let good = own.sign_raw(&header, &claims.to_string());
            let signature = good.rsplit('.').next()?.to_owned();
            claims["sub"] = json!("admin");
            let input = signing_input(&header, &claims.to_string());
            return Some(format!("{input}.{signature}"));
        }
        "alg none" => {
            header["alg"] = json!("none");
            return Some(format!("{}.", signing_input(&header, &claims.to_string())));
        }
        "HS256 with the client secret" | "HS256 with the public key" => {
            header["alg"] = json!("HS256");
            let secret = if case.ends_with("secret") {
                SECRET.as_bytes().to_vec()
            } else {
                own.modulus()
            };
            let input = signing_input(&header, &claims.to_string());
            let tag = hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, &secret),
                input.as_bytes(),
            );
            return Some(format!("{input}.{}", URL_SAFE_NO_PAD.encode(tag)));
        }
        "alg the provider did not list" => header["alg"] = json!("RS384"),
        "expired" => {
            claims["iat"] = json!(now - 4000);
            claims["exp"] = json!(now - 3600);
        }
        "expired 10 s ago" => {
            claims["iat"] = json!(now - 600);
            claims["exp"] = json!(now - 10);
        }
        "issued an hour ahead" => {
            claims["iat"] = json!(now + 3600);
            claims["exp"] = json!(now + 7200);
        }
        "valid in an hour" => claims["nbf"] = json!(now + 3600),
        "no id_token" => return None,
        "email_verified as string (Apple)" => claims["email_verified"] = json!("true"),
        "provider changed its key" => {
            key = next;
            header["kid"] = json!("k2");
        }
        "good" | "basic only (Telegram)" | "wrong PKCE verifier" => {}
        other => panic!("unknown case {other}"),
    }
    Some(key.sign_raw(&header, &claims.to_string()))
}

/// The 24 cases of the review and a few more. `None` means that the answer must be accepted.
const CASES: &[(&str, Option<&str>)] = &[
    ("good", None),
    ("nonce of another login", Some("id_token_nonce_mismatch")),
    ("no nonce", Some("id_token_nonce_mismatch")),
    ("nonce written twice", Some("id_token_malformed")),
    ("aud of another client", Some("id_token_audience_mismatch")),
    ("two aud, no azp", Some("id_token_azp_mismatch")),
    ("azp of another client", Some("id_token_azp_mismatch")),
    ("iss of another provider", Some("id_token_issuer_mismatch")),
    (
        "iss with a trailing slash",
        Some("id_token_issuer_mismatch"),
    ),
    ("iss as a list", Some("id_token_malformed")),
    ("empty sub", Some("id_token_without_subject")),
    ("no exp", Some("id_token_claim_missing")),
    ("no iat", Some("id_token_malformed")),
    ("foreign key, known kid", Some("id_token_signature_invalid")),
    ("foreign key, unknown kid", Some("id_token_key_unknown")),
    ("no kid", Some("id_token_without_kid")),
    (
        "embedded jwk of the attacker",
        Some("id_token_signature_invalid"),
    ),
    (
        "payload changed after signing",
        Some("id_token_signature_invalid"),
    ),
    ("alg none", Some("id_token_malformed")),
    (
        "HS256 with the client secret",
        Some("id_token_alg_not_allowed"),
    ),
    (
        "HS256 with the public key",
        Some("id_token_alg_not_allowed"),
    ),
    (
        "alg the provider did not list",
        Some("id_token_alg_not_allowed"),
    ),
    ("expired", Some("id_token_expired")),
    ("expired 10 s ago", None),
    ("issued an hour ahead", Some("id_token_issued_in_future")),
    ("valid in an hour", Some("id_token_not_valid_yet")),
    ("no id_token", Some("id_token_missing")),
    ("email_verified as string (Apple)", None),
    ("basic only (Telegram)", None),
    ("wrong PKCE verifier", Some("token_endpoint_refused")),
    ("provider changed its key", None),
];

#[tokio::test]
async fn correct_answers_are_accepted_and_forged_ones_refused_for_the_right_reason() {
    let keys = ["k1", "k1", "k2"].map(RsaKey::generate);
    let (first, next) = (keys[0].jwk(), keys[2].jwk());
    let issuer = Arc::new(std::sync::OnceLock::<String>::new());
    let known = Arc::clone(&issuer);
    let idp = FakeIdp::start(move |code| forge(code, known.get().expect("issuer"), &keys)).await;
    issuer.set(idp.issuer()).expect("issuer once");
    idp.publish(&[first]);
    let client = PooledOAuthIdpClient::new().unwrap();

    let mut wrong = Vec::new();
    for (case, expected) in CASES {
        let mut provider = idp.config();
        let mut now = Utc::now();
        let mut verifier = VERIFIER;
        match *case {
            "basic only (Telegram)" => {
                provider.client_auth = OAuthClientAuth::ClientSecretBasic {
                    secret: SecretString::new(SECRET),
                };
            }
            "wrong PKCE verifier" => verifier = "another-verifier-another-verifier-another-verif",
            "provider changed its key" => {
                idp.publish(std::slice::from_ref(&next));
                now += Duration::seconds(30);
            }
            _ => {}
        }
        let result = client
            .exchange_and_verify(
                &provider,
                case,
                PAGE,
                Some(&SecretString::new(verifier)),
                NONCE,
                now,
            )
            .await;
        let as_expected = match (&result, expected) {
            (Ok(identity), None) => identity.subject == "u-1" && identity.email_verified,
            (
                Err(
                    AuthError::OAuthVerificationFailed(reason)
                    | AuthError::OAuthUpstreamError(reason),
                ),
                Some(expected),
            ) => reason == expected,
            _ => false,
        };
        if !as_expected {
            wrong.push(format!("{case}: wanted {expected:?}, got {result:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test]
async fn a_shared_secret_in_the_key_set_verifies_nothing() {
    let idp = FakeIdp::start(|code| {
        let input = signing_input(&json!({"alg": code, "kid": "k1"}), "{}");
        let tag = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, SECRET.as_bytes()),
            input.as_bytes(),
        );
        Some(format!("{input}.{}", URL_SAFE_NO_PAD.encode(tag)))
    })
    .await;
    idp.publish(&[json!({"kty": "oct", "kid": "k1", "k": URL_SAFE_NO_PAD.encode(SECRET)})]);
    let client = PooledOAuthIdpClient::new().unwrap();
    for (alg, reason) in [
        ("HS256", "id_token_alg_not_allowed"),
        ("RS256", "id_token_key_unknown"),
    ] {
        let result = sign_in(&client, &idp.config(), alg, Utc::now()).await;
        assert_eq!(refusal(result), reason);
    }
}

#[tokio::test]
async fn only_true_and_the_string_true_confirm_an_email() {
    let idp = idp_changing_claims(|case, claims| match case {
        "absent" => {
            claims.as_object_mut().unwrap().remove("email_verified");
        }
        raw => claims["email_verified"] = serde_json::from_str(raw).unwrap(),
    })
    .await;
    let client = PooledOAuthIdpClient::new().unwrap();
    for (raw, confirmed) in [
        ("true", true),
        ("\"true\"", true),
        ("false", false),
        ("\"false\"", false),
        ("\"TRUE\"", false),
        ("1", false),
        ("\"1\"", false),
        ("null", false),
        ("[true]", false),
        ("{\"value\":true}", false),
        ("absent", false),
    ] {
        let identity = sign_in(&client, &idp.config(), raw, Utc::now())
            .await
            .unwrap_or_else(|err| panic!("{raw}: sign-in must not break: {err}"));
        assert_eq!(identity.email_verified, confirmed, "{raw}");
        assert_eq!(identity.email.as_deref(), Some("a@example.com"));
    }
}

#[tokio::test]
async fn several_audiences_are_accepted_when_azp_names_us() {
    let idp = idp_changing_claims(|_, claims| {
        claims["aud"] = json!(["client-2", CLIENT]);
        claims["azp"] = json!(CLIENT);
    })
    .await;
    let client = PooledOAuthIdpClient::new().unwrap();
    sign_in(&client, &idp.config(), "any", Utc::now())
        .await
        .unwrap();
}

#[tokio::test]
async fn basic_encodes_both_parts_and_leaves_the_body_without_credentials() {
    let idp = FakeIdp::start(|_| None).await;
    let mut provider = idp.config();
    provider.client_id = "client:1 %".to_owned();
    provider.client_auth = OAuthClientAuth::ClientSecretBasic {
        secret: SecretString::new("p:a+s/s w%rd&=ü"),
    };
    let client = PooledOAuthIdpClient::new().unwrap();
    // The fake knows another client, only the request matters here.
    assert_eq!(
        refusal(sign_in(&client, &provider, "basic only", Utc::now()).await),
        "token_endpoint_refused"
    );

    let requests = idp.requests_to("/token").await;
    let header = authorization_of(&requests[0]).unwrap();
    let pair = STANDARD
        .decode(header.strip_prefix("Basic ").unwrap())
        .unwrap();
    assert_eq!(
        String::from_utf8(pair).unwrap(),
        "client%3A1+%25:p%3Aa%2Bs%2Fs+w%25rd%26%3D%C3%BC"
    );
    let form = form_of(&requests[0]);
    assert!(!form.contains_key("client_id") && !form.contains_key("client_secret"));
}

/// PKCS#8 of a P-256 key without the public half, the way Apple writes its `.p8` files.
fn apple_p8(scalar: &[u8; 32]) -> String {
    let mut der = vec![
        0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
        0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25,
        0x02, 0x01, 0x01, 0x04, 0x20,
    ];
    der.extend_from_slice(scalar);
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(der)
    )
}

fn as_apple(mut provider: OAuthProviderConfig, private_key_pem: String) -> OAuthProviderConfig {
    provider.kind = OAuthProviderKind::Apple;
    provider.code_protection = OAuthCodeProtection::OidcNonce;
    provider.client_auth = OAuthClientAuth::ApplePrivateKey {
        team_id: "TEAM123456".to_owned(),
        key_id: "APPLEKEY01".to_owned(),
        private_key_pem: SecretString::new(private_key_pem),
    };
    provider
}

#[tokio::test]
async fn apple_gets_a_fresh_secret_signed_with_the_developer_key() {
    let idp = FakeIdp::start(|_| None).await;
    let provider = as_apple(idp.config(), apple_p8(&[0x22; 32]));
    let now = Utc::now();
    PooledOAuthIdpClient::check_provider(&provider, now).unwrap();

    let client = PooledOAuthIdpClient::new().unwrap();
    // The fake does not accept the secret of Apple, only the request matters here.
    let result = client
        .exchange_and_verify(&provider, "any", PAGE, None, NONCE, now)
        .await;
    assert_eq!(refusal(result), "token_endpoint_refused");

    let requests = idp.requests_to("/token").await;
    let form = form_of(&requests[0]);
    assert_eq!(form["client_id"], CLIENT);
    assert!(!form.contains_key("code_verifier"));
    let secret = &form["client_secret"];
    let (input, signature) = secret.rsplit_once('.').unwrap();
    let (header, claims) = input.split_once('.').unwrap();
    let read = |part: &str| -> Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    };
    assert_eq!(read(header), json!({"alg": "ES256", "kid": "APPLEKEY01"}));
    assert_eq!(
        read(claims),
        json!({
            "iss": "TEAM123456", "sub": CLIENT, "aud": "https://appleid.apple.com",
            "iat": now.timestamp(), "exp": now.timestamp() + 300
        })
    );
    let public = P256SigningKey::from_bytes(&[0x22; 32].into())
        .unwrap()
        .verifying_key()
        .to_sec1_point(false);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public.as_bytes())
        .verify(
            input.as_bytes(),
            &URL_SAFE_NO_PAD.decode(signature).unwrap(),
        )
        .unwrap();
}

#[tokio::test]
async fn a_damaged_apple_key_is_found_before_the_first_sign_in() {
    let idp = FakeIdp::start(|_| None).await;
    for pem in ["not a key".to_owned(), apple_p8(&[0; 32])] {
        let provider = as_apple(idp.config(), pem);
        let err = PooledOAuthIdpClient::check_provider(&provider, Utc::now()).unwrap_err();
        assert!(matches!(err, AuthError::InvalidConfig(_)));
    }
}

/// Every token names a key the provider has never published.
async fn idp_with_invented_keys() -> FakeIdp {
    let key = RsaKey::generate("k1");
    let jwk = key.jwk();
    let idp =
        FakeIdp::start(move |code| Some(key.sign_raw(&json!({"alg": "RS256", "kid": code}), "{}")))
            .await;
    idp.publish(&[jwk]);
    idp
}

#[tokio::test]
async fn invented_key_numbers_do_not_make_us_ask_the_provider_again_and_again() {
    let idp = idp_with_invented_keys().await;
    let provider = idp.config();
    let client = PooledOAuthIdpClient::new().unwrap();
    let start = Utc::now();
    for n in 0..20 {
        let result = sign_in(&client, &provider, &format!("invented-{n}"), start).await;
        assert_eq!(refusal(result), "id_token_key_unknown");
    }
    assert_eq!(idp.jwks_requests().await, 1);

    let result = sign_in(&client, &provider, "x", start + Duration::seconds(29)).await;
    assert_eq!(refusal(result), "id_token_key_unknown");
    assert_eq!(idp.jwks_requests().await, 1);
    let result = sign_in(&client, &provider, "x", start + Duration::seconds(30)).await;
    assert_eq!(refusal(result), "id_token_key_unknown");
    assert_eq!(idp.jwks_requests().await, 2);
}

#[tokio::test]
async fn stored_keys_are_used_for_five_minutes_and_simultaneous_sign_ins_share_a_request() {
    let idp = idp_changing_claims(|_, _| {}).await;
    let provider = idp.config();
    let client = PooledOAuthIdpClient::new().unwrap();
    let start = Utc::now();
    let results = tokio::join!(
        sign_in(&client, &provider, "a", start),
        sign_in(&client, &provider, "b", start),
        sign_in(&client, &provider, "c", start),
        sign_in(&client, &provider, "d", start),
    );
    assert!(results.0.is_ok() && results.1.is_ok() && results.2.is_ok() && results.3.is_ok());
    assert_eq!(idp.jwks_requests().await, 1);

    for (minutes, requests) in [(4, 1), (5, 2), (9, 2), (10, 3)] {
        sign_in(&client, &provider, "a", start + Duration::minutes(minutes))
            .await
            .unwrap();
        assert_eq!(idp.jwks_requests().await, requests, "after {minutes} min");
    }
}

#[tokio::test]
async fn a_failing_key_endpoint_is_left_alone_for_five_seconds() {
    let key = RsaKey::generate("k1");
    let jwk = key.jwk();
    let issuer = Arc::new(std::sync::OnceLock::<String>::new());
    let known = Arc::clone(&issuer);
    let idp = FakeIdp::start(move |_| Some(key.sign(&good_claims(known.get()?)))).await;
    issuer.set(idp.issuer()).expect("issuer once");
    let provider = idp.config();
    let client = PooledOAuthIdpClient::new().unwrap();
    let start = Utc::now();

    assert_eq!(
        refusal(sign_in(&client, &provider, "a", start).await),
        "jwks_http_error"
    );
    idp.publish(&[jwk]);
    let soon = start + Duration::seconds(4);
    assert_eq!(
        refusal(sign_in(&client, &provider, "a", soon).await),
        "jwks_unavailable"
    );
    assert_eq!(idp.jwks_requests().await, 1);
    let later = start + Duration::seconds(5);
    sign_in(&client, &provider, "a", later).await.unwrap();
    assert_eq!(idp.jwks_requests().await, 2);
}

#[tokio::test]
async fn a_failed_refresh_does_not_break_sign_ins_with_a_known_key() {
    let known = idp_changing_claims(|_, _| {}).await;
    let provider = known.config();
    let client = PooledOAuthIdpClient::new().unwrap();
    let start = Utc::now();
    sign_in(&client, &provider, "a", start).await.unwrap();

    // Another registration with the same key address sends an invented key number.
    let invented = idp_with_invented_keys().await;
    let mut forged = invented.config();
    forged.jwks_uri = provider.jwks_uri.clone();
    known.answer_jwks(ResponseTemplate::new(500));
    let later = start + Duration::seconds(30);
    assert_eq!(
        refusal(sign_in(&client, &forged, "invented", later).await),
        "jwks_http_error"
    );
    sign_in(&client, &provider, "a", later).await.unwrap();
}

#[tokio::test]
async fn a_slow_provider_does_not_hold_the_others() {
    let slow = idp_with_invented_keys().await;
    slow.answer_jwks(ResponseTemplate::new(500).set_delay(StdDuration::from_secs(5)));
    let quick = idp_changing_claims(|_, _| {}).await;
    let (slow_cfg, quick_cfg) = (slow.config(), quick.config());
    let client = PooledOAuthIdpClient::new().unwrap();
    let now = Utc::now();
    let waiting = sign_in(&client, &slow_cfg, "a", now);
    let prompt = async {
        while slow.jwks_requests().await == 0 {
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        sign_in(&client, &quick_cfg, "a", now).await.unwrap();
    };
    tokio::select! {
        _ = waiting => panic!("the slow provider answered first"),
        () = prompt => {}
    }
}

#[tokio::test]
async fn oversized_and_broken_answers_are_refused() {
    let idp = idp_with_invented_keys().await;
    let provider = idp.config();
    let start = Utc::now();
    for (answer, reason) in [
        (
            ResponseTemplate::new(200).set_body_bytes(vec![b' '; 256 * 1024 + 1]),
            "jwks_unreadable",
        ),
        (
            ResponseTemplate::new(200).set_body_string("<html>"),
            "jwks_malformed",
        ),
        (
            ResponseTemplate::new(200).set_body_json(json!({
                "keys": vec![json!({"kty": "unknown"}); 65]
            })),
            "jwks_too_many_keys",
        ),
    ] {
        idp.answer_jwks(answer);
        let client = PooledOAuthIdpClient::new().unwrap();
        assert_eq!(
            refusal(sign_in(&client, &provider, "a", start).await),
            reason
        );
    }
}

#[tokio::test]
async fn unusable_keys_in_the_set_do_not_get_in_the_way() {
    let key = RsaKey::generate("k1");
    let mut encryption = RsaKey::generate("k1").jwk();
    encryption["use"] = json!("enc");
    encryption["alg"] = json!("RSA-OAEP");
    let jwk = key.jwk();
    let issuer = Arc::new(std::sync::OnceLock::<String>::new());
    let known = Arc::clone(&issuer);
    let idp = FakeIdp::start(move |_| Some(key.sign(&good_claims(known.get()?)))).await;
    issuer.set(idp.issuer()).expect("issuer once");
    idp.publish(&[
        encryption,
        json!({"kty": "EC", "crv": "secp256k1", "kid": "k1", "x": "AA", "y": "AA"}),
        json!({"kty": "AKP", "alg": "ML-DSA-65", "kid": "k1", "pub": "AA"}),
        json!({"kty": "oct", "kid": "k1", "k": "AAAA"}),
        jwk,
    ]);
    let client = PooledOAuthIdpClient::new().unwrap();
    sign_in(&client, &idp.config(), "a", Utc::now())
        .await
        .unwrap();
}

/// The provider the way living Telegram answers: `sub` of its own, `id` as a string, no nonce.
fn as_telegram(mut provider: OAuthProviderConfig) -> OAuthProviderConfig {
    provider.kind = OAuthProviderKind::Telegram;
    provider.issuer = TELEGRAM_ISSUER.to_owned();
    provider.client_auth = OAuthClientAuth::ClientSecretBasic {
        secret: SecretString::new(SECRET),
    };
    provider.allowed_scopes = ["openid", "profile"].map(str::to_owned).into();
    provider
}

#[tokio::test]
async fn telegram_names_the_person_by_id_and_never_by_sub() {
    let key = RsaKey::generate("oidc-1");
    let mut jwk = key.jwk();
    // The shape of Telegram's key set on 22 December 2026.
    jwk["ext"] = json!(true);
    jwk["key_ops"] = json!(["verify"]);
    jwk.as_object_mut().unwrap().remove("use");
    let idp = FakeIdp::start(move |case| {
        let case = case.strip_prefix("basic only ").unwrap();
        let mut claims = good_claims(TELEGRAM_ISSUER);
        claims["sub"] = json!("1234123412341234123");
        claims.as_object_mut()?.remove("nonce");
        match case {
            "string" => claims["id"] = json!("987654321"),
            "number" => claims["id"] = json!(987654321),
            "nonce returned" => {
                claims["id"] = json!("987654321");
                claims["nonce"] = json!(NONCE);
            }
            "another nonce" => {
                claims["id"] = json!("987654321");
                claims["nonce"] = json!("other");
            }
            "no id" => {}
            "sub in id" => claims["id"] = claims["sub"].clone(),
            "id written twice" => {
                let twice = claims.to_string().replacen('{', "{\"id\":1,\"id\":2,", 1);
                return Some(key.sign_raw(&json!({"alg": "RS256", "kid": "oidc-1"}), &twice));
            }
            other => panic!("unknown case {other}"),
        }
        Some(key.sign(&claims))
    })
    .await;
    idp.publish(&[
        jwk,
        json!({"kty": "EC", "alg": "ES256K", "crv": "secp256k1", "x": "AA", "y": "AA",
               "kid": "oidc-es256k-1", "use": "sig"}),
    ]);
    let provider = as_telegram(idp.config());
    PooledOAuthIdpClient::check_provider(&provider, Utc::now()).unwrap();
    let client = PooledOAuthIdpClient::new().unwrap();

    for case in ["string", "number", "nonce returned"] {
        let identity = sign_in(
            &client,
            &provider,
            &format!("basic only {case}"),
            Utc::now(),
        )
        .await
        .unwrap_or_else(|err| panic!("{case}: {err}"));
        assert_eq!(identity.subject, "987654321", "{case}");
        assert_eq!(identity.issuer, TELEGRAM_ISSUER);
    }
    for (case, reason) in [
        ("another nonce", "id_token_nonce_mismatch"),
        ("no id", "id_token_without_telegram_id"),
        ("sub in id", "id_token_without_telegram_id"),
        ("id written twice", "id_token_malformed"),
    ] {
        let result = sign_in(
            &client,
            &provider,
            &format!("basic only {case}"),
            Utc::now(),
        )
        .await;
        assert_eq!(refusal(result), reason, "{case}");
    }
}

#[tokio::test]
async fn a_refusal_with_http_200_is_a_refusal() {
    let idp = FakeIdp::start(|_| None).await;
    let mut provider = as_telegram(idp.config());
    provider.token_endpoint = provider.token_endpoint.join("/refusing").unwrap();
    wiremock::Mock::given(wiremock::matchers::path("/refusing"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"error": "invalid_grant"})))
        .mount(&idp.server)
        .await;
    let client = PooledOAuthIdpClient::new().unwrap();
    let result = sign_in(&client, &provider, "any", Utc::now()).await;
    assert_eq!(refusal(result), "token_endpoint_refused");
}
