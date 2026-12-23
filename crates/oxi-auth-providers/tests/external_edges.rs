mod fakes;

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use chrono::Utc;
use ed25519_dalek::SigningKey;
use oxi_auth_core::SecretString;
use oxi_auth_core::oauth::{
    IdTokenAlg, OAuthClientAuth, OAuthCodeProtection, OAuthProviderConfig, OAuthProviderKind,
};
use oxi_auth_core::password::{
    Argon2Policy, PasswordCheck, PasswordEnrollmentContext, PasswordGate,
};
use oxi_auth_core::ports::{AsyncPasswordHasher, DynBreachChecker, OAuthIdpClient};
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_providers::password_pool::DEFAULT_MAX_WAIT;
use oxi_auth_providers::{BreachedPasswordFile, PooledOAuthIdpClient, TokioPasswordHasher};
use url::Url;

#[tokio::test]
async fn pooled_oidc_client_caches_jwks_and_verifies_google_and_github_external_edges() {
    let now = Utc::now();
    let idp_sk = SigningKey::from_bytes(&[0x44; 32]);
    let nonce = "nonce-xyz-987";

    let oidc_server = fakes::mount_external_oidc_idp(
        &idp_sk,
        "ext-kid-1",
        "https://accounts.google.com",
        "google-client-1",
        "109876543210987654321",
        nonce,
        now,
    )
    .await;

    let provider = OAuthProviderConfig {
        provider_id: "google".to_owned(),
        kind: OAuthProviderKind::Google,
        issuer: "https://accounts.google.com".to_owned(),
        authorization_endpoint: Url::parse("https://accounts.google.com/o/oauth2/v2/auth").unwrap(),
        token_endpoint: Url::parse(&format!("{}/token", oidc_server.uri())).unwrap(),
        jwks_uri: Some(Url::parse(&format!("{}/jwks.json", oidc_server.uri())).unwrap()),
        userinfo_endpoint: None,
        client_id: "google-client-1".to_owned(),
        client_auth: OAuthClientAuth::ClientSecretPost {
            secret: SecretString::new("google-secret"),
        },
        code_protection: OAuthCodeProtection::S256,
        allowed_redirect_uris: BTreeSet::from(["https://app.example.test/cb".to_owned()]),
        allowed_scopes: BTreeSet::from(["openid".to_owned(), "email".to_owned()]),
        allowed_id_token_algs: BTreeSet::from([IdTokenAlg::EdDSA]),
    };

    let client = PooledOAuthIdpClient::new().unwrap();
    let verified = client
        .exchange_and_verify(
            &provider,
            "auth-code-1",
            "https://app.example.test/cb",
            Some(&SecretString::new("pkce-verifier-12345678901234567890")),
            nonce,
            now,
        )
        .await
        .unwrap();

    assert_eq!(verified.issuer, "https://accounts.google.com");
    assert_eq!(verified.subject, "109876543210987654321");
    assert!(verified.oidc_id_token_verified);

    // Wrong nonce MUST FAIL closed!
    assert!(
        client
            .exchange_and_verify(
                &provider,
                "auth-code-1",
                "https://app.example.test/cb",
                Some(&SecretString::new("pkce-verifier-12345678901234567890")),
                "wrong-nonce",
                now,
            )
            .await
            .is_err()
    );

    // GitHub OAuth returns lossless numeric ID and NEVER fabricates OIDC ID token!
    let gh_server = fakes::mount_external_github_oauth(9_007_199_254_740_993).await;
    let gh_provider = OAuthProviderConfig {
        provider_id: "github".to_owned(),
        kind: OAuthProviderKind::GitHub,
        issuer: "https://github.com".to_owned(),
        authorization_endpoint: Url::parse("https://github.com/login/oauth/authorize").unwrap(),
        token_endpoint: Url::parse(&format!("{}/login/oauth/access_token", gh_server.uri()))
            .unwrap(),
        jwks_uri: None,
        userinfo_endpoint: Some(Url::parse(&format!("{}/user", gh_server.uri())).unwrap()),
        client_id: "gh-client-1".to_owned(),
        client_auth: OAuthClientAuth::ClientSecretPost {
            secret: SecretString::new("gh-secret"),
        },
        code_protection: OAuthCodeProtection::S256,
        allowed_redirect_uris: BTreeSet::from(["https://app.example.test/cb/gh".to_owned()]),
        allowed_scopes: BTreeSet::from(["read:user".to_owned()]),
        allowed_id_token_algs: BTreeSet::new(),
    };
    let gh_id = client
        .exchange_and_verify(
            &gh_provider,
            "gh-code-1",
            "https://app.example.test/cb/gh",
            Some(&SecretString::new("pkce-verifier-12345678901234567890")),
            "unused",
            now,
        )
        .await
        .unwrap();
    assert_eq!(gh_id.issuer, "https://github.com");
    assert_eq!(gh_id.subject, "9007199254740993");
    assert!(!gh_id.oidc_id_token_verified);
}

#[tokio::test]
async fn tokio_password_hasher_bounds_concurrency_with_owned_permit_into_spawn_blocking() {
    let hasher =
        TokioPasswordHasher::new(Argon2Policy::owasp_default(), 2, DEFAULT_MAX_WAIT).unwrap();
    let pw = SecretString::new("correct-horse-battery-staple-2026-unique!");
    let test_file = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/breached-test.bin");
    let gate = PasswordGate::new(
        Arc::from(DynBreachChecker::new_box(
            BreachedPasswordFile::open(Path::new(test_file)).unwrap(),
        )),
        WeakPasswordList::builtin(),
    );
    let ctx = PasswordEnrollmentContext {
        mfa_enforced: false,
        contextual_terms: Vec::new(),
    };
    let admitted = gate.admit(&pw, &ctx).await.unwrap();
    let hash = hasher.hash_new_password(admitted).await.unwrap();
    hasher
        .verify_password(pw.clone(), hash.clone())
        .await
        .unwrap();

    // A sign-in replaces only a hash weaker than today's parameters, and only after the password
    // was proven.
    let check = |hasher: &TokioPasswordHasher, typed: &'static str| {
        let (hasher, hash) = (hasher.clone(), hash.clone());
        async move {
            hasher
                .check_sign_in(SecretString::new(typed), Some(hash))
                .await
                .unwrap()
        }
    };
    let right = "correct-horse-battery-staple-2026-unique!";
    assert!(matches!(
        check(&hasher, right).await,
        PasswordCheck::Accepted { replacement: None }
    ));
    let stronger = TokioPasswordHasher::new(Argon2Policy::hardened(), 2, DEFAULT_MAX_WAIT).unwrap();
    let PasswordCheck::Accepted {
        replacement: Some(again),
        ..
    } = check(&stronger, right).await
    else {
        panic!("a weaker hash must be replaced");
    };
    assert!(again.contains("m=65536,t=3,p=1"));
    stronger.verify_password(pw, again).await.unwrap();
    assert!(matches!(
        check(&stronger, "some other password 2026").await,
        PasswordCheck::Refused
    ));
}
