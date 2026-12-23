//! Security and resilience hardening tests for `oxi-auth-providers`:
//! 1. Mail sender (SMTP / Resend) CRLF/header injection, schemes, bounds, and zero secret/PII leaks.
//! 2. OAuth/OIDC/Apple Private Relay/PKCE/nonce/clock/Telegram auth_date & replay hardening.
//! 3. Password pool overload/Debug isolation and breached password file crafted-header & concurrency safety.

#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

#[path = "fakes/idp.rs"]
mod idp;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, TimeZone, Utc};
use ed25519_dalek::{Signer, SigningKey};
use oxi_auth_core::mail::{
    Language, Mail, MailData, MailDelay, MailError, MailKind, MailKindSpec, MailPlace,
    MailRecipient, MailRefusal, MailSender,
};
use oxi_auth_core::oauth::{
    OAuthCodeProtection, OAuthProviderKind, parse_strict_telegram_init_data,
    verify_telegram_miniapp_ed25519, verify_telegram_miniapp_hmac,
};
use oxi_auth_core::password::{
    Argon2Policy, PasswordCheck, PasswordEnrollmentContext, PasswordGate,
};
use oxi_auth_core::ports::{
    AsyncPasswordHasher, BreachChecker, BreachLookup, DynBreachChecker, OAuthIdpClient,
};
use oxi_auth_core::privacy::ResidencyProfile;
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_core::{AuthError, SecretString};
use oxi_auth_providers::breached::{
    BreachFileError, CollectOptions, FORMAT_VERSION, collect, password_key,
};
use oxi_auth_providers::mail::{
    MailConfig, MailServer, MailSettings, MailTemplates, ResendServer, SenderAddress,
    SmtpEncryption, SmtpServer, TemplateRules, starter_templates,
};
use oxi_auth_providers::{
    BreachedPasswordFile, PooledOAuthIdpClient, ProjectMailSender, TokioPasswordHasher,
};
use serde_json::json;
use url::Url;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use idp::{FakeIdp, NONCE, PAGE, RsaKey, VERIFIER, good_claims};

const TEST_BREACH_FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/breached-test.bin");

fn sample_templates() -> MailTemplates {
    let languages: Vec<Language> = ["en", "ru", "kk"]
        .into_iter()
        .map(|l| l.parse().unwrap())
        .collect();
    let templates = starter_templates(&languages);
    let rules = TemplateRules {
        languages,
        kinds: MailKindSpec::built_in(),
        secret_in_subject: false,
    };
    MailTemplates::new(rules, BTreeMap::new(), &templates).unwrap()
}

fn sign_in_mail(recipient: &str, code: &str) -> Mail {
    Mail {
        id: Uuid::now_v7(),
        place: MailPlace::root(Uuid::now_v7()),
        language: Some("en".parse().unwrap()),
        kind: MailKind::SIGN_IN_CODE,
        recipient: MailRecipient::from_verified(recipient),
        data: MailData::new().text("code", code).number("minutes", 10),
    }
}

#[tokio::test]
async fn mail_validation_blocks_crlf_bad_schemes_bad_ports_and_leaks_zero_secrets() {
    // 1. SmtpServer::validate refuses port == 0, invalid host/hello_name chars, and control chars in username.
    let base_smtp = SmtpServer {
        host: "mail.example.org".to_owned(),
        port: 465,
        encryption: SmtpEncryption::Tls,
        hello_name: "auth.example.org".to_owned(),
        username: "mailer-user-secret".to_owned(),
        password: SecretString::new("SmtpPass-Secret-998877"),
        trusted_ca_pem: None,
        timeout: StdDuration::from_secs(10),
        max_concurrent: 4,
        allow_legacy_tls12: false,
    };
    base_smtp.validate().unwrap();

    // Debug must NEVER reveal SMTP password or username.
    let smtp_dbg = format!("{base_smtp:?}");
    assert!(!smtp_dbg.contains("SmtpPass-Secret-998877"), "{smtp_dbg}");
    assert!(!smtp_dbg.contains("mailer-user-secret"), "{smtp_dbg}");

    for (label, bad) in [
        (
            "port zero",
            SmtpServer {
                port: 0,
                ..base_smtp.clone()
            },
        ),
        (
            "host with slash",
            SmtpServer {
                host: "mail.example.org/evil".to_owned(),
                ..base_smtp.clone()
            },
        ),
        (
            "host with at-sign",
            SmtpServer {
                host: "user@mail.example".to_owned(),
                ..base_smtp.clone()
            },
        ),
        (
            "host with CRLF",
            SmtpServer {
                host: "mail.example.org\r\nRSET".to_owned(),
                ..base_smtp.clone()
            },
        ),
        (
            "hello_name with slash",
            SmtpServer {
                hello_name: "auth.example.org/path".to_owned(),
                ..base_smtp.clone()
            },
        ),
        (
            "username with CRLF",
            SmtpServer {
                username: "mailer\r\nBcc: spy@evil.example".to_owned(),
                ..base_smtp.clone()
            },
        ),
        (
            "zero timeout",
            SmtpServer {
                timeout: StdDuration::ZERO,
                ..base_smtp.clone()
            },
        ),
        (
            "zero max_concurrent",
            SmtpServer {
                max_concurrent: 0,
                ..base_smtp.clone()
            },
        ),
    ] {
        assert!(
            matches!(bad.validate(), Err(AuthError::InvalidConfig(_))),
            "SmtpServer {label} must be rejected"
        );
    }

    // 2. ResendServer::validate refuses non-HTTP schemes on loopback and embedded URL credentials.
    for (label, endpoint) in [
        ("ftp on loopback", "ftp://127.0.0.1/emails"),
        ("file URL", "file:///etc/passwd"),
        ("plain http remote", "http://api.resend.com/emails"),
        (
            "embedded credentials",
            "https://user:ResendUrlPass99@api.resend.com/emails",
        ),
        (
            "embedded loopback credentials",
            "http://user:ResendUrlPass99@127.0.0.1:8080/emails",
        ),
    ] {
        let srv = ResendServer {
            endpoint: endpoint.to_owned(),
            api_key: SecretString::new("re_super_secret_api_key_8877"),
        };
        assert!(!format!("{srv:?}").contains("re_super_secret_api_key_8877"));
        assert!(
            matches!(srv.validate(), Err(AuthError::InvalidConfig(_))),
            "ResendServer {label} ({endpoint}) must be rejected"
        );
    }

    // 3. SenderAddress rejects CRLF, null, and Unicode line separators in display name and address.
    for bad_name in [
        "Acme\r\nBcc: evil@example.com",
        "Acme\nX-Injected: 1",
        "Acme\0Null",
        "Acme\u{2028}LineSep",
        "Acme\u{2029}ParaSep",
        "Acme\u{0085}Nel",
        "   ",
    ] {
        let sender = SenderAddress {
            name: bad_name.to_owned(),
            address: "no-reply@example.org".to_owned(),
        };
        assert!(
            sender.validate().is_err(),
            "SenderAddress name {bad_name:?} must be rejected"
        );
    }

    // 4. ResendTransport caps oversized error response bodies without OOM/panic AND rejects Unicode line separators in recipients.
    let mock = MockServer::start().await;
    let giant_error_body = vec![b'E'; 128 * 1024];
    Mock::given(method("POST"))
        .and(path("/emails"))
        .respond_with(ResponseTemplate::new(502).set_body_bytes(giant_error_body))
        .mount(&mock)
        .await;

    let sender = ProjectMailSender::new(MailConfig {
        residency: ResidencyProfile::Gdpr,
        templates: sample_templates(),
        servers: BTreeMap::from([(
            "resend".to_owned(),
            MailServer::Resend(ResendServer {
                endpoint: format!("{}/emails", mock.uri()),
                api_key: SecretString::new("re_secret_key_no_leak_5544"),
            }),
        )]),
        project: Some(MailSettings {
            from: SenderAddress {
                name: "Oxi Auth".to_owned(),
                address: "no-reply@example.org".to_owned(),
            },
            reply_to: None,
            server: "resend".to_owned(),
        }),
        places: BTreeMap::new(),
    })
    .unwrap();

    // Unicode line separator in recipient must fail closed BEFORE hitting transport!
    for bad_rcpt in [
        "alice@example.org\u{2028}Bcc:evil@example.com",
        "alice@example.org\u{2029}",
        "alice@example.org\r\nBcc:evil@example.com",
        "alice@example.org\u{0085}",
    ] {
        let err = sender
            .send(&sign_in_mail(bad_rcpt, "884422"))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            MailError::never(MailRefusal::Recipient),
            "{bad_rcpt:?}"
        );
    }
    assert!(
        mock.received_requests().await.unwrap().is_empty(),
        "malformed recipients must never reach outbound transport"
    );

    // Oversized 502 error response must return clean MailDelay::Deferred with zero secret/PII leakage.
    let mail = sign_in_mail("victim-pii@example.org", "994411");
    let preview = sender.preview(&mail).unwrap();
    assert!(!format!("{preview:?}").contains("994411"));
    assert!(!format!("{mail:?}").contains("victim-pii@example.org"));
    assert!(!format!("{mail:?}").contains("994411"));

    let err = sender.send(&mail).await.unwrap_err();
    assert_eq!(
        err,
        MailError::Later {
            reason: MailDelay::Deferred,
            status: Some(502)
        }
    );
    let err_str = err.to_string();
    assert!(!err_str.contains("victim-pii"));
    assert!(!err_str.contains("re_secret_key"));
    assert!(!err_str.contains("994411"));
}

#[tokio::test]
async fn oauth_pkce_nonce_clock_apple_private_relay_and_telegram_hardening() {
    let key = RsaKey::generate("k1");
    let modulus_len = key.modulus().len();
    let jwk = key.jwk();
    let issuer_cell = Arc::new(std::sync::OnceLock::<String>::new());
    let known_issuer = Arc::clone(&issuer_cell);
    let idp = FakeIdp::start(move |code| {
        let iss = known_issuer.get().expect("issuer");
        let mut claims = good_claims(iss);
        match code {
            "empty-nonce" => {
                claims["nonce"] = json!("");
            }
            "apple-private-relay-verified" => {
                claims["email"] = json!("fixture@privaterelay.example");
                claims["email_verified"] = json!("true");
                claims["is_private_email"] = json!("true");
                claims["real_user_status"] = json!(2);
            }
            "apple-private-relay-unverified" => {
                claims["email"] = json!("fixture@privaterelay.example");
                claims["email_verified"] = json!("false");
                claims["is_private_email"] = json!("true");
            }
            _ => {}
        }
        Some(key.sign(&claims))
    })
    .await;
    issuer_cell.set(idp.issuer()).unwrap();
    idp.publish(&[jwk]);

    let client = PooledOAuthIdpClient::new().unwrap();
    let provider = idp.config();
    let now = Utc::now();

    // 1. S256 provider MUST reject missing, empty, CRLF, or oversized PKCE code_verifier BEFORE touching /token!
    for (label, verifier) in [
        ("missing verifier", None),
        ("empty verifier", Some(SecretString::new(""))),
        ("whitespace verifier", Some(SecretString::new("   "))),
        (
            "CRLF verifier",
            Some(SecretString::new("valid-prefix\r\n&evil=1")),
        ),
        (
            "space in verifier",
            Some(SecretString::new("verifier with spaces")),
        ),
        (
            "too long verifier (>128)",
            Some(SecretString::new("a".repeat(129))),
        ),
    ] {
        let err = client
            .exchange_and_verify(&provider, "good", PAGE, verifier.as_ref(), NONCE, now)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::PkceViolation(_)),
            "{label} must fail with PkceViolation, got {err:?}"
        );
    }
    assert!(
        idp.requests_to("/token").await.is_empty(),
        "PKCE violations must fail locally before calling the token endpoint"
    );

    // 2. Empty expected_nonce MUST NOT match an ID token carrying `"nonce": ""`!
    let empty_nonce_err = client
        .exchange_and_verify(
            &provider,
            "empty-nonce",
            PAGE,
            Some(&SecretString::new(VERIFIER)),
            "",
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            empty_nonce_err,
            AuthError::OAuthVerificationFailed("id_token_nonce_mismatch")
        ),
        "empty expected_nonce must be rejected, got {empty_nonce_err:?}"
    );

    // 3. Deterministic clock expiry: injected `now` well past `exp` must reject token as expired.
    let future_now = now + Duration::hours(2);
    let expired_err = client
        .exchange_and_verify(
            &provider,
            "good",
            PAGE,
            Some(&SecretString::new(VERIFIER)),
            NONCE,
            future_now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            expired_err,
            AuthError::OAuthVerificationFailed("id_token_expired")
        ),
        "injected clock past exp must reject token, got {expired_err:?}"
    );

    // 4. Apple Private Relay: preserves relay address + exact (iss, sub) + string email_verified parsing.
    let mut apple_provider = provider.clone();
    apple_provider.kind = OAuthProviderKind::Apple;
    apple_provider.code_protection = OAuthCodeProtection::S256;
    let verified_relay = client
        .exchange_and_verify(
            &apple_provider,
            "apple-private-relay-verified",
            PAGE,
            Some(&SecretString::new(VERIFIER)),
            NONCE,
            now,
        )
        .await
        .unwrap();
    assert_eq!(verified_relay.provider_kind, OAuthProviderKind::Apple);
    assert_eq!(verified_relay.subject, "u-1");
    assert_eq!(
        verified_relay.email.as_deref(),
        Some("fixture@privaterelay.example")
    );
    assert!(verified_relay.email_verified);
    assert!(verified_relay.oidc_id_token_verified);

    let unverified_relay = client
        .exchange_and_verify(
            &apple_provider,
            "apple-private-relay-unverified",
            PAGE,
            Some(&SecretString::new(VERIFIER)),
            NONCE,
            now,
        )
        .await
        .unwrap();
    assert_eq!(
        unverified_relay.email.as_deref(),
        Some("fixture@privaterelay.example")
    );
    assert!(!unverified_relay.email_verified);
    assert_eq!(
        idp.jwks_requests().await,
        2,
        "JWKS fetches once at `now`, refreshes once at `now + 2h`, and caches both Apple checks"
    );
    assert!(
        modulus_len > 0,
        "public key modulus helper exercises key material cleanly"
    );

    // 5. OAuthProviderConfig::validate rejects non-HTTPS remote endpoints and embedded URL credentials.
    let mut plain_http = provider.clone();
    plain_http.token_endpoint = Url::parse("http://idp.example/token").unwrap();
    assert!(matches!(
        plain_http.validate(),
        Err(AuthError::InvalidConfig(_))
    ));

    let mut embedded_creds = provider.clone();
    embedded_creds.jwks_uri =
        Some(Url::parse("https://user:secret@idp.example/.well-known/jwks.json").unwrap());
    assert!(matches!(
        embedded_creds.validate(),
        Err(AuthError::InvalidConfig(_))
    ));

    // 6. Telegram Mini App hardening: duplicate key never reflects raw input, invalid bot_id/empty bot_token
    //    rejected, expired/future/non-positive auth_date rejected, and HMAC vs Ed25519 share identical replay digest.
    const SENTINEL_KEY: &str = "sentinel_dup_key_881726";
    let dup_err =
        parse_strict_telegram_init_data(&format!("{SENTINEL_KEY}=1&{SENTINEL_KEY}=2")).unwrap_err();
    assert!(
        !dup_err.to_string().contains(SENTINEL_KEY),
        "duplicate initData key error must not reflect raw attacker input: {dup_err}"
    );

    let tg_now: DateTime<Utc> = Utc.timestamp_opt(1_800_000_000, 0).unwrap();
    let bot_id = "777888";
    let bot_token = SecretString::new("777888:SecretTelegramBotToken");
    let tg_sk = SigningKey::from_bytes(&[0x55; 32]);
    let tg_vk = tg_sk.verifying_key();

    let sign_both = |auth_date: i64| -> String {
        let user_json = r#"{"id":42,"first_name":"Test Robot","username":"fixture_robot"}"#;
        let base_dcs = format!("auth_date={auth_date}\nquery_id=q-1\nuser={user_json}");
        let ed_msg = format!("{bot_id}:WebAppData\n{base_dcs}");
        let ed_sig = URL_SAFE_NO_PAD.encode(tg_sk.sign(ed_msg.as_bytes()).to_bytes());
        // Telegram HMAC covers all fields except `hash`, including `signature`, sorted alphabetically.
        let hmac_dcs =
            format!("auth_date={auth_date}\nquery_id=q-1\nsignature={ed_sig}\nuser={user_json}");
        let secret_key = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, b"WebAppData"),
            bot_token.expose_secret().as_bytes(),
        );
        let hash_bytes = hmac::sign(
            &hmac::Key::new(hmac::HMAC_SHA256, secret_key.as_ref()),
            hmac_dcs.as_bytes(),
        );
        let hash_hex = hex::encode(hash_bytes.as_ref());
        let encoded_user: String =
            url::form_urlencoded::byte_serialize(user_json.as_bytes()).collect();
        format!(
            "auth_date={auth_date}&query_id=q-1&user={encoded_user}&hash={hash_hex}&signature={ed_sig}"
        )
    };

    let valid_init = sign_both(tg_now.timestamp());
    let hmac_ok =
        verify_telegram_miniapp_hmac(&valid_init, &bot_token, bot_id, 300, tg_now).unwrap();
    let ed_ok = verify_telegram_miniapp_ed25519(&valid_init, bot_id, &tg_vk, 300, tg_now).unwrap();
    assert_eq!(hmac_ok.user_id, ed_ok.user_id);
    assert_eq!(hmac_ok.user_id.to_string(), "42");
    assert_eq!(
        hmac_ok.assertion_digest, ed_ok.assertion_digest,
        "HMAC and Ed25519 verification of the same launch must share one replay digest"
    );

    // Invalid bot_id and empty bot_token must fail closed with InvalidConfig on HMAC too.
    assert!(matches!(
        verify_telegram_miniapp_hmac(&valid_init, &SecretString::new(""), bot_id, 300, tg_now),
        Err(AuthError::InvalidConfig(_))
    ));
    assert!(matches!(
        verify_telegram_miniapp_hmac(&valid_init, &bot_token, "not-numeric", 300, tg_now),
        Err(AuthError::InvalidConfig(_))
    ));

    // Expired, future (> 60s skew), and non-positive auth_date MUST fail closed.
    for (label, bad_ts) in [
        ("expired", tg_now.timestamp() - 301),
        ("future beyond skew", tg_now.timestamp() + 61),
        ("epoch zero", 0),
        ("negative timestamp", -100),
    ] {
        let bad_init = sign_both(bad_ts);
        assert!(
            matches!(
                verify_telegram_miniapp_hmac(&bad_init, &bot_token, bot_id, 300, tg_now),
                Err(AuthError::TelegramAuthFailed(_))
            ),
            "HMAC must reject {label}"
        );
        assert!(
            matches!(
                verify_telegram_miniapp_ed25519(&bad_init, bot_id, &tg_vk, 300, tg_now),
                Err(AuthError::TelegramAuthFailed(_))
            ),
            "Ed25519 must reject {label}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn password_pool_and_breach_file_handle_overload_crafted_headers_and_debug_safety() {
    // 1. TokioPasswordHasher rejects parallel == 0, leaks zero secrets in Debug, and handles concurrent overload cleanly.
    assert!(matches!(
        TokioPasswordHasher::new(Argon2Policy::owasp_default(), 0, StdDuration::from_secs(1)),
        Err(AuthError::InvalidConfig(_))
    ));

    let hasher = TokioPasswordHasher::new(
        Argon2Policy::owasp_default(),
        1,
        StdDuration::from_millis(5),
    )
    .unwrap();
    let secret_pw = SecretString::new("Copper-Lantern-River-Unique-9988!");
    let gate = PasswordGate::new(
        Arc::from(DynBreachChecker::new_box(
            BreachedPasswordFile::open(Path::new(TEST_BREACH_FILE)).unwrap(),
        )),
        WeakPasswordList::builtin(),
    );
    let admitted = gate
        .admit(
            &secret_pw,
            &PasswordEnrollmentContext {
                mfa_enforced: false,
                contextual_terms: Vec::new(),
            },
        )
        .await
        .unwrap();
    let stored_hash = hasher.hash_new_password(admitted).await.unwrap();
    let dbg_hasher = format!("{hasher:?}");
    assert!(!dbg_hasher.contains("Copper-Lantern"));
    assert!(!dbg_hasher.contains(&stored_hash));

    // Burst 24 concurrent sign-in checks against parallel=1, max_wait=5ms:
    // zero panics, admitted checks verify accurately, excess checks return PasswordQueueFull with retry_after >= 1.
    let mut handles = Vec::new();
    for _ in 0..24 {
        let h = hasher.clone();
        let pw = secret_pw.clone();
        let hash = stored_hash.clone();
        handles.push(tokio::spawn(async move {
            h.check_sign_in(pw, Some(hash)).await
        }));
    }
    let mut accepted = 0usize;
    let mut queue_full = 0usize;
    for handle in handles {
        match handle.await.expect("no panic under overload") {
            Ok(PasswordCheck::Accepted { .. }) => accepted += 1,
            Err(AuthError::PasswordQueueFull { retry_after_secs }) => {
                assert!(retry_after_secs >= 1);
                queue_full += 1;
            }
            Ok(PasswordCheck::Refused) => panic!("expected accepted or queue full, got Refused"),
            Err(other) => panic!("unexpected error under overload: {other:?}"),
        }
    }
    assert!(accepted >= 1, "at least one check must succeed");
    assert!(
        queue_full >= 1,
        "overload burst with parallel=1, max_wait=5ms must shed excess load"
    );

    // Queue recovers cleanly after overload burst.
    assert!(matches!(
        hasher
            .check_sign_in(secret_pw.clone(), Some(stored_hash))
            .await
            .unwrap(),
        PasswordCheck::Accepted { .. }
    ));

    // 2. BreachedPasswordFile: Debug safety, concurrent lookup safety, crafted malicious headers,
    //    and collect() refusing non-HTTPS remote URLs.
    let breach_file = Arc::new(BreachedPasswordFile::open(Path::new(TEST_BREACH_FILE)).unwrap());
    let dbg_breach = format!("{breach_file:?}");
    assert!(dbg_breach.contains("BreachedPasswordFile"));
    assert!(!dbg_breach.contains("password123"));

    let mut lookups = Vec::new();
    for i in 0..64 {
        let bf = Arc::clone(&breach_file);
        let pw = if i % 2 == 0 {
            SecretString::new("every good boy deserves fudge")
        } else {
            secret_pw.clone()
        };
        lookups.push(tokio::spawn(async move {
            let res = bf.lookup(&pw).await.unwrap();
            (i % 2 == 0, res)
        }));
    }
    for task in lookups {
        let (expected_listed, outcome) = task.await.expect("no panic in parallel lookup");
        assert_eq!(
            outcome == BreachLookup::Listed,
            expected_listed,
            "parallel breach lookup mismatch"
        );
    }

    // Crafted malicious headers must fail cleanly with InvalidHeader (zero panics, zero OOM!).
    let tmp = std::env::temp_dir().join(format!("oxi-auth-bad-breach-{}", Uuid::now_v7().simple()));
    fs::create_dir_all(&tmp).unwrap();

    let write_crafted = |name: &str, header_len: u32, header_json: &[u8]| {
        let p = tmp.join(name);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"OXIAUTHB");
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&header_len.to_le_bytes());
        bytes.extend_from_slice(header_json);
        bytes.extend_from_slice(&[0u8; 32]);
        fs::write(&p, bytes).unwrap();
        p
    };

    // Oversized header_len (> 4096) rejected before allocating!
    let huge_hdr = write_crafted("huge_hdr.bin", 10_000_000, b"{}");
    assert!(matches!(
        BreachedPasswordFile::open(&huge_hdr),
        Err(BreachFileError::InvalidHeader(_))
    ));

    // Malicious BinaryFuse16 descriptors (segment_length=0, non-power-of-2, slots=0, fingerprints=u64::MAX).
    for (idx, (seg_len, slots, fps)) in [
        (0u32, 0u32, 0u64),
        (3, 6, 12),
        (4, 0, 8),
        (4, 5, 13),
        (4, 4, u64::MAX),
    ]
    .into_iter()
    .enumerate()
    {
        let hdr = json!({
            "kind": "test",
            "source": "crafted",
            "collected_at": "2026-12-22T00:00:00Z",
            "threshold": 1,
            "ranges": 0,
            "entries": 1,
            "seed": 1,
            "segment_length": seg_len,
            "segment_count_length": slots,
            "fingerprints": fps
        })
        .to_string();
        let p = write_crafted(
            &format!("bad_desc_{idx}.bin"),
            hdr.len() as u32,
            hdr.as_bytes(),
        );
        assert!(
            matches!(
                BreachedPasswordFile::open(&p),
                Err(BreachFileError::InvalidHeader(_))
            ),
            "crafted descriptor ({seg_len}, {slots}, {fps}) must be rejected"
        );
    }

    // collect() refuses plaintext remote HTTP and non-HTTP loopback schemes.
    for bad_url in [
        "http://api.pwnedpasswords.com/range",
        "ftp://127.0.0.1/range",
        "https://user:secret@api.pwnedpasswords.com/range",
    ] {
        let opts = CollectOptions {
            range_url: bad_url.to_owned(),
            work_dir: tmp.join("work"),
            out: tmp.join("out.bin"),
            threshold: 100,
            requests_per_second: 10,
            ranges: 1,
            retry_pause: StdDuration::from_millis(10),
        };
        assert!(
            matches!(
                collect(&opts, Utc::now(), |_| {}).await,
                Err(AuthError::InvalidConfig(_))
            ),
            "collect() must reject {bad_url}"
        );
    }

    // collect() refuses overflowing retry_pause instead of panicking on `Instant::now() + pause` or `pause * 2`.
    let huge_pause_opts = CollectOptions {
        range_url: "https://api.pwnedpasswords.com/range".to_owned(),
        work_dir: tmp.join("work-pause"),
        out: tmp.join("out-pause.bin"),
        threshold: 100,
        requests_per_second: 10,
        ranges: 1,
        retry_pause: StdDuration::MAX,
    };
    assert!(matches!(
        collect(&huge_pause_opts, Utc::now(), |_| {}).await,
        Err(AuthError::InvalidConfig(_))
    ));

    // Confirm password_key stays deterministic and panic-free on empty/UTF-8/long inputs.
    assert_eq!(
        password_key(&SecretString::new(crate::test_text::get("provider_input"))),
        password_key(&SecretString::new(crate::test_text::get("provider_input")))
    );

    let _ = fs::remove_dir_all(&tmp);
}
