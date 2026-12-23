//! Deep security audit tests for `oxi-auth-providers` and `oxi-auth-core`:
//! 1. Mail templates & localization (`ru`/`kk`/`en`): HTML escaping of all substituted values,
//!    `javascript:`/dangerous URL rejection, CRLF header injection, and Unicode Bidi/RLO spoofing.
//! 2. Provider HTTP clients (OAuth token/userinfo/JWKS, Resend, breach collector):
//!    redirect refusal (`Policy::none()`), response body size caps, explicit timeouts,
//!    redirect URI scheme validation, and zero secret/credential leakage.
//! 3. Breached password file (`BreachedPasswordFile`):
//!    sparse multi-GB OOM bomb defense, non-regular file (directory/FIFO) non-blocking refusal,
//!    corrupted/empty/truncated/wrong-version/trailing-byte handling, and fail-closed admission
//!    versus non-blocking sign-in advice.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration as StdDuration, Instant};

use chrono::Utc;
use oxi_auth_core::mail::{
    Language, Mail, MailData, MailDelay, MailError, MailKind, MailKindSpec, MailPlace,
    MailRecipient, MailRefusal, MailSender,
};
use oxi_auth_core::oauth::{
    IdTokenAlg, OAuthClientAuth, OAuthCodeProtection, OAuthProviderConfig, OAuthProviderKind,
};
use oxi_auth_core::password::{PasswordEnrollmentContext, PasswordGate};
use oxi_auth_core::ports::{
    BreachChecker, BreachListKind, BreachLookup, DynBreachChecker, OAuthIdpClient,
};
use oxi_auth_core::privacy::ResidencyProfile;
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_core::{AuthError, SecretString};
use oxi_auth_providers::breached::{
    BreachFileError, CollectOptions, FORMAT_VERSION, ListSource, collect,
    write_breached_password_file,
};
use oxi_auth_providers::http_client::build_pooled_rustls_client;
use oxi_auth_providers::mail::{
    MailConfig, MailServer, MailSettings, MailTemplate, MailTemplates, ResendServer, SenderAddress,
    SmtpEncryption, SmtpServer, TemplateRules, starter_templates,
};
use oxi_auth_providers::{BreachedPasswordFile, PooledOAuthIdpClient, ProjectMailSender};
use serde_json::json;
use url::Url;
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const BIDI_CONTROLS: [(char, &str); 12] = [
    ('\u{061C}', "ALM"),
    ('\u{200E}', "LRM"),
    ('\u{200F}', "RLM"),
    ('\u{202A}', "LRE"),
    ('\u{202B}', "RLE"),
    ('\u{202C}', "PDF"),
    ('\u{202D}', "LRO"),
    ('\u{202E}', "RLO"),
    ('\u{2066}', "LRI"),
    ('\u{2067}', "RLI"),
    ('\u{2068}', "FSI"),
    ('\u{2069}', "PDI"),
];

/// P-256 PKCS#8 scalar 0x22..22 for testing Apple client secret JWT generation (not a real key).
const TEST_APPLE_P8: &str = "-----BEGIN PRIVATE KEY-----\nMEECAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCAiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIg==\n-----END PRIVATE KEY-----\n";

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::now_v7().simple()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn lang(tag: &str) -> Language {
    tag.parse().unwrap()
}

fn rules_all_locales() -> TemplateRules {
    TemplateRules {
        languages: ["kk", "ru", "en"].map(lang).to_vec(),
        kinds: MailKindSpec::built_in(),
        secret_in_subject: false,
    }
}

fn sender_with(
    endpoint: String,
    api_key: &str,
    from_name: &str,
    templates: Option<MailTemplates>,
) -> ProjectMailSender {
    let rules = rules_all_locales();
    let templates = templates.unwrap_or_else(|| {
        let starter = starter_templates(&rules.languages);
        MailTemplates::new(rules, BTreeMap::new(), &starter).unwrap()
    });
    ProjectMailSender::new(MailConfig {
        residency: ResidencyProfile::Gdpr,
        templates,
        servers: BTreeMap::from([(
            "resend".to_owned(),
            MailServer::Resend(ResendServer {
                endpoint,
                api_key: SecretString::new(api_key),
            }),
        )]),
        project: Some(MailSettings {
            from: SenderAddress {
                name: from_name.to_owned(),
                address: "auth@example.org".to_owned(),
            },
            reply_to: None,
            server: "resend".to_owned(),
        }),
        places: BTreeMap::new(),
    })
    .unwrap()
}

#[tokio::test]
async fn mail_templates_escape_xss_across_locales_and_block_javascript_urls_and_bidi_spoofing() {
    // 1. HTML escaping of every substituted value (org/sender name, person_name, inviter_name,
    //    code, site, detail, link) across all three locales (ru, kk, en).
    let sender = sender_with(
        "https://api.resend.com/emails".to_owned(),
        "re_test_key",
        r#"Org <script>alert("org")</script> & 'Co'"#,
        None,
    );

    for locale in ["ru", "kk", "en"] {
        // Sign-in code with XSS & SSTI probes.
        let sign_in = Mail {
            id: Uuid::now_v7(),
            place: MailPlace::root(Uuid::now_v7()),
            language: Some(lang(locale)),
            kind: MailKind::SIGN_IN_CODE,
            recipient: MailRecipient::from_verified("user@example.org"),
            data: MailData::new()
                .text("code", r#"884422"><script>alert(1)</script>"#)
                .number("minutes", 10)
                .text("person_name", r#"<img src=x onerror="pwn()"> {{ code }}"#),
        };
        let preview = sender.preview(&sign_in).unwrap();
        assert!(
            !preview.html.contains("<script>"),
            "{locale}: {}",
            preview.html
        );
        assert!(
            !preview.html.contains("<img "),
            "{locale}: {}",
            preview.html
        );
        assert!(
            preview.html.contains("&lt;script&gt;"),
            "{locale}: {}",
            preview.html
        );
        assert!(
            preview.html.contains("&lt;img src=x"),
            "{locale}: {}",
            preview.html
        );
        // Template syntax inside person_name must NOT be evaluated.
        assert_eq!(preview.text.matches("884422").count(), 1, "{locale}");

        // Invitation with safe HTTPS URL carrying query `&` and XSS probes in names.
        let invite = Mail {
            id: Uuid::now_v7(),
            place: MailPlace::root(Uuid::now_v7()),
            language: Some(lang(locale)),
            kind: MailKind::INVITATION,
            recipient: MailRecipient::from_verified("user@example.org"),
            data: MailData::new()
                .text(
                    "link",
                    r#"https://app.example.org/join?t=abc&next="><script>alert(1)</script>"#,
                )
                .number("days", 3)
                .text("inviter_name", r#"<svg onload="alert(2)">"#)
                .text("person_name", r#"<b>Alice</b>"#),
        };
        let inv_preview = sender.preview(&invite).unwrap();
        assert!(
            !inv_preview.html.contains("<script>"),
            "{locale}: {}",
            inv_preview.html
        );
        assert!(
            !inv_preview.html.contains("<svg "),
            "{locale}: {}",
            inv_preview.html
        );
        assert!(
            !inv_preview.html.contains("<b>Alice</b>"),
            "{locale}: {}",
            inv_preview.html
        );
        assert!(
            inv_preview
                .html
                .contains("&amp;next=&quot;&gt;&lt;script&gt;"),
            "{locale}: {}",
            inv_preview.html
        );

        // Security alert with XSS probes in site, detail, device, person_name.
        let alert = Mail {
            id: Uuid::now_v7(),
            place: MailPlace::root(Uuid::now_v7()),
            language: Some(lang(locale)),
            kind: MailKind::SECURITY_ALERT,
            recipient: MailRecipient::from_verified("user@example.org"),
            data: MailData::new()
                .text("event", "address_added")
                .text("time", "2026-12-23 01:00 (UTC+5)")
                .text("detail", r#"<a href="javascript:alert(1)">evil</a>"#)
                .text("device", r#"Chrome"><script>x</script>"#)
                .text("site", r#"https://site.example/" onclick="steal()"#)
                .text("person_name", r#"<iframe src="evil">"#),
        };
        let alert_preview = sender.preview(&alert).unwrap();
        for forbidden in ["<script>", "<iframe", "href=\"javascript:", "\" onclick=\""] {
            assert!(
                !alert_preview.html.contains(forbidden),
                "{locale} leaked {forbidden} in {}",
                alert_preview.html
            );
        }
    }

    // 2. Dangerous URL schemes, protocol-relative paths, embedded credentials, CRLF, and Bidi
    //    MUST be refused in `MailKind::INVITATION` `link` before rendering!
    for bad_link in [
        "javascript:alert(1)",
        "JavaScript:alert(document.cookie)",
        "   javascript:alert(1)",
        "java\tscript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "ftp://evil.example/join",
        "//evil.example/join",
        "/relative/join",
        "https://user:secret@app.example.org/join",
        "https://app.example.org/join\r\nX-Injected: 1",
        "https://app.example.org/join\u{202E}evil",
        "",
    ] {
        let mail = Mail {
            id: Uuid::now_v7(),
            place: MailPlace::root(Uuid::now_v7()),
            language: Some(lang("en")),
            kind: MailKind::INVITATION,
            recipient: MailRecipient::from_verified("user@example.org"),
            data: MailData::new().text("link", bad_link).number("days", 2),
        };
        let err = sender.preview(&mail).unwrap_err();
        assert_eq!(
            err,
            MailError::never(MailRefusal::Data),
            "dangerous invitation link {bad_link:?} must be refused"
        );
    }

    // 3. Unicode Bidi / RLO spoofing MUST be rejected in SenderAddress (From & Reply-To),
    //    static template Subject, dynamic rendered Subject, Recipient, and SmtpServer username.
    let base_smtp = SmtpServer {
        host: "mail.example.org".to_owned(),
        port: 465,
        encryption: SmtpEncryption::Tls,
        hello_name: "auth.example.org".to_owned(),
        username: "mailer".to_owned(),
        password: SecretString::new("SmtpPass-Secret-2026"),
        trusted_ca_pem: None,
        timeout: StdDuration::from_secs(10),
        max_concurrent: 4,
        allow_legacy_tls12: false,
    };

    // Custom templates putting `person_name` into Subject to exercise dynamic header rendering.
    let rules = rules_all_locales();
    let mut dynamic_subject_templates = starter_templates(&rules.languages);
    for tpl in &mut dynamic_subject_templates {
        if tpl.kind == MailKind::SIGN_IN_CODE {
            tpl.subject =
                "Auth {% if person_name %}{{ person_name }}{% else %}code{% endif %}".to_owned();
        }
    }
    let dyn_templates =
        MailTemplates::new(rules.clone(), BTreeMap::new(), &dynamic_subject_templates).unwrap();
    let mock = MockServer::start().await;
    let dyn_sender = sender_with(
        format!("{}/emails", mock.uri()),
        "re_test_key",
        "Oxi Auth",
        Some(dyn_templates),
    );

    for (ch, label) in BIDI_CONTROLS {
        let spoofed_sender = SenderAddress {
            name: format!("Bank {ch}moc.live"),
            address: "auth@example.org".to_owned(),
        };
        assert!(
            matches!(spoofed_sender.validate(), Err(AuthError::InvalidConfig(_))),
            "SenderAddress must reject Bidi control {label}"
        );

        let bad_tpl = MailTemplate {
            place: None,
            kind: MailKind::SIGN_IN_CODE,
            language: lang("en"),
            subject: format!("Code {ch}spoof"),
            text: "Code: {{ code }}".to_owned(),
            html: "<p>{{ code }}</p>".to_owned(),
        };
        assert!(
            rules.check(&bad_tpl).is_err(),
            "TemplateRules::check must reject Bidi control {label} in static subject"
        );

        // Dynamic subject injection via person_name.
        let dyn_mail = Mail {
            id: Uuid::now_v7(),
            place: MailPlace::root(Uuid::now_v7()),
            language: Some(lang("en")),
            kind: MailKind::SIGN_IN_CODE,
            recipient: MailRecipient::from_verified("user@example.org"),
            data: MailData::new()
                .text("code", "123456")
                .number("minutes", 10)
                .text("person_name", format!("Alice{ch}spoof")),
        };
        assert_eq!(
            dyn_sender.preview(&dyn_mail).unwrap_err(),
            MailError::never(MailRefusal::Subject),
            "rendered subject must reject Bidi control {label}"
        );

        // Recipient header injection with Bidi control.
        let bad_rcpt = Mail {
            id: Uuid::now_v7(),
            place: MailPlace::root(Uuid::now_v7()),
            language: Some(lang("en")),
            kind: MailKind::SIGN_IN_CODE,
            recipient: MailRecipient::from_verified(format!("user{ch}@example.org")),
            data: MailData::new().text("code", "123456").number("minutes", 10),
        };
        assert_eq!(
            dyn_sender.send(&bad_rcpt).await.unwrap_err(),
            MailError::never(MailRefusal::Recipient),
            "recipient must reject Bidi control {label}"
        );

        // SMTP username with Bidi control.
        let bad_smtp = SmtpServer {
            username: format!("user{ch}name"),
            ..base_smtp.clone()
        };
        assert!(
            matches!(bad_smtp.validate(), Err(AuthError::InvalidConfig(_))),
            "SmtpServer must reject Bidi control {label} in username"
        );
    }
    assert!(
        mock.received_requests().await.unwrap().is_empty(),
        "blocked Bidi mails must never reach transport"
    );
}

#[tokio::test]
async fn oauth_resend_and_collect_block_redirects_cap_bodies_and_enforce_timeouts() {
    // 1. OAuthProviderConfig rejects dangerous schemes, non-loopback HTTP, embedded credentials,
    //    fragments, and Bidi/CRLF in `allowed_redirect_uris` on BOTH deserialize and validate().
    let base_oauth_json = |redirect_uri: &str| {
        json!({
            "provider_id": "google",
            "kind": "google",
            "issuer": "https://accounts.google.com",
            "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
            "token_endpoint": "https://oauth2.googleapis.com/token",
            "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
            "userinfo_endpoint": null,
            "client_id": "client-1",
            "client_auth": { "method": "client_secret_post", "secret": "oauth-secret-do-not-leak" },
            "code_protection": "s256",
            "allowed_redirect_uris": [redirect_uri],
            "allowed_scopes": ["openid"],
            "allowed_id_token_algs": ["RS256"]
        })
    };

    for bad_uri in [
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "http://app.example.org/cb",
        "https://user:UriPass99@app.example.org/cb",
        "https://app.example.org/cb#frag",
        "https://app.example.org/cb\u{202E}evil",
        "ftp://app.example.org/cb",
    ] {
        let deser = serde_json::from_value::<OAuthProviderConfig>(base_oauth_json(bad_uri));
        assert!(
            deser.is_err(),
            "deserializing dangerous allowed_redirect_uris {bad_uri:?} must fail"
        );
        let mut manual: OAuthProviderConfig =
            serde_json::from_value(base_oauth_json("https://app.example.org/cb")).unwrap();
        manual.allowed_redirect_uris = BTreeSet::from([bad_uri.to_owned()]);
        let err = manual.validate().unwrap_err();
        assert!(
            matches!(err, AuthError::InvalidConfig(_)),
            "validate() must reject dangerous redirect_uri {bad_uri:?}"
        );
        assert!(
            !err.to_string().contains("UriPass99"),
            "validate() error must never leak credentials: {err}"
        );
    }

    // Legitimate HTTPS, loopback HTTP, and RFC 8252 reverse-DNS native schemes remain accepted.
    for good_uri in [
        "https://app.example.org/cb",
        "http://127.0.0.1:8080/cb",
        "http://[::1]:8080/cb",
        "http://localhost:3000/cb",
        "kz.oxi.app:/oauth/cb",
    ] {
        let cfg: OAuthProviderConfig = serde_json::from_value(base_oauth_json(good_uri)).unwrap();
        cfg.validate()
            .unwrap_or_else(|e| panic!("valid redirect_uri {good_uri:?} failed: {e}"));
    }

    // 2. Redirect refusal (`Policy::none()`): 302/307 redirects MUST NEVER forward secrets to another host!
    let attacker = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&attacker)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&attacker)
        .await;

    let upstream = MockServer::start().await;
    let client = PooledOAuthIdpClient::new().unwrap();
    let now = Utc::now();

    // 2a. OAuth /token 302 & 307 with ClientSecretPost, ClientSecretBasic, and ApplePrivateKey.
    for (idx, (status, kind, client_auth)) in [
        (
            302u16,
            OAuthProviderKind::Google,
            OAuthClientAuth::ClientSecretPost {
                secret: SecretString::new("post-secret-sentinel-7711"),
            },
        ),
        (
            307u16,
            OAuthProviderKind::Google,
            OAuthClientAuth::ClientSecretBasic {
                secret: SecretString::new("basic-secret-sentinel-7722"),
            },
        ),
        (
            302u16,
            OAuthProviderKind::Apple,
            OAuthClientAuth::ApplePrivateKey {
                team_id: "TEAM123456".to_owned(),
                key_id: "KEYID12345".to_owned(),
                private_key_pem: SecretString::new(TEST_APPLE_P8),
            },
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let token_path = format!("/token-redir-{idx}");
        Mock::given(method("POST"))
            .and(path(&token_path))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("Location", format!("{}/steal-{idx}", attacker.uri())),
            )
            .mount(&upstream)
            .await;

        let provider = OAuthProviderConfig {
            provider_id: format!("p-{idx}"),
            kind,
            issuer: upstream.uri(),
            authorization_endpoint: Url::parse(&format!("{}/auth", upstream.uri())).unwrap(),
            token_endpoint: Url::parse(&format!("{}{}", upstream.uri(), token_path)).unwrap(),
            jwks_uri: Some(Url::parse(&format!("{}/jwks.json", upstream.uri())).unwrap()),
            userinfo_endpoint: None,
            client_id: "client-1".to_owned(),
            client_auth,
            code_protection: OAuthCodeProtection::S256,
            allowed_redirect_uris: BTreeSet::from(["https://app.example.org/cb".to_owned()]),
            allowed_scopes: BTreeSet::from(["openid".to_owned()]),
            allowed_id_token_algs: BTreeSet::from([IdTokenAlg::RS256]),
        };

        let err = client
            .exchange_and_verify(
                &provider,
                "auth-code",
                "https://app.example.org/cb",
                Some(&SecretString::new("valid-pkce-verifier-1234567890")),
                "nonce-1",
                now,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                AuthError::OAuthUpstreamError("token_endpoint_http_error")
            ),
            "redirect {status} on /token must fail with token_endpoint_http_error, got {err:?}"
        );
        let text = format!("{err} {err:?}");
        assert!(!text.contains("post-secret-sentinel-7711"));
        assert!(!text.contains("basic-secret-sentinel-7722"));
        assert!(!text.contains("PRIVATE KEY"));
    }

    // 2b. GitHub /user 302 redirect MUST NOT forward Bearer access_token to attacker!
    Mock::given(method("POST"))
        .and(path("/gh-token-redir"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "gho_secret_token_sentinel_8833"
        })))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/gh-user-redir"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("Location", format!("{}/steal-gh", attacker.uri())),
        )
        .mount(&upstream)
        .await;
    let gh_redir_provider = OAuthProviderConfig {
        provider_id: "github-redir".to_owned(),
        kind: OAuthProviderKind::GitHub,
        issuer: "https://github.com".to_owned(),
        authorization_endpoint: Url::parse("https://github.com/login/oauth/authorize").unwrap(),
        token_endpoint: Url::parse(&format!("{}/gh-token-redir", upstream.uri())).unwrap(),
        jwks_uri: None,
        userinfo_endpoint: Some(Url::parse(&format!("{}/gh-user-redir", upstream.uri())).unwrap()),
        client_id: "gh-1".to_owned(),
        client_auth: OAuthClientAuth::ClientSecretPost {
            secret: SecretString::new("gh-secret-sentinel"),
        },
        code_protection: OAuthCodeProtection::S256,
        allowed_redirect_uris: BTreeSet::from(["https://app.example.org/cb".to_owned()]),
        allowed_scopes: BTreeSet::from(["read:user".to_owned()]),
        allowed_id_token_algs: BTreeSet::new(),
    };
    let gh_err = client
        .exchange_and_verify(
            &gh_redir_provider,
            "code",
            "https://app.example.org/cb",
            Some(&SecretString::new("valid-pkce-verifier-1234567890")),
            "unused",
            now,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(gh_err, AuthError::OAuthUpstreamError("userinfo_http_error")),
        "expected userinfo_http_error, got {gh_err:?}"
    );
    assert!(
        !gh_err
            .to_string()
            .contains("gho_secret_token_sentinel_8833")
    );

    // 2c. OIDC /jwks.json 302 redirect MUST NOT follow redirect to attacker!
    // Valid JWT header `{"alg":"RS256","kid":"k1"}` triggers JWKS fetch without needing a real key.
    let stub_id_token = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.e30.c2ln";
    Mock::given(method("POST"))
        .and(path("/oidc-token-for-jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id_token": stub_id_token
        })))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/jwks-redir"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("Location", format!("{}/steal-jwks", attacker.uri())),
        )
        .mount(&upstream)
        .await;
    let jwks_redir_provider = OAuthProviderConfig {
        provider_id: "oidc-jwks-redir".to_owned(),
        kind: OAuthProviderKind::Google,
        issuer: upstream.uri(),
        authorization_endpoint: Url::parse(&format!("{}/auth", upstream.uri())).unwrap(),
        token_endpoint: Url::parse(&format!("{}/oidc-token-for-jwks", upstream.uri())).unwrap(),
        jwks_uri: Some(Url::parse(&format!("{}/jwks-redir", upstream.uri())).unwrap()),
        userinfo_endpoint: None,
        client_id: "client-jwks".to_owned(),
        client_auth: OAuthClientAuth::ClientSecretPost {
            secret: SecretString::new("jwks-secret-sentinel"),
        },
        code_protection: OAuthCodeProtection::S256,
        allowed_redirect_uris: BTreeSet::from(["https://app.example.org/cb".to_owned()]),
        allowed_scopes: BTreeSet::from(["openid".to_owned()]),
        allowed_id_token_algs: BTreeSet::from([IdTokenAlg::RS256]),
    };
    let jwks_redir_err = client
        .exchange_and_verify(
            &jwks_redir_provider,
            "code",
            "https://app.example.org/cb",
            Some(&SecretString::new("valid-pkce-verifier-1234567890")),
            "nonce-1",
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        jwks_redir_err,
        AuthError::OAuthUpstreamError("jwks_http_error")
    ));

    // 2d. Resend /emails 302 & 307 redirect MUST NOT forward Bearer api_key to attacker!
    for status in [302u16, 307u16] {
        let resend_path = format!("/resend-redir-{status}");
        Mock::given(method("POST"))
            .and(path(&resend_path))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("Location", format!("{}/steal-resend", attacker.uri())),
            )
            .mount(&upstream)
            .await;
        let resend_sender = sender_with(
            format!("{}{}", upstream.uri(), resend_path),
            "re_secret_redirect_sentinel_9944",
            "Oxi Auth",
            None,
        );
        let mail = Mail {
            id: Uuid::now_v7(),
            place: MailPlace::root(Uuid::now_v7()),
            language: Some(lang("en")),
            kind: MailKind::SIGN_IN_CODE,
            recipient: MailRecipient::from_verified("alice@example.org"),
            data: MailData::new().text("code", "112233").number("minutes", 10),
        };
        let err = resend_sender.send(&mail).await.unwrap_err();
        assert_eq!(
            err,
            MailError::Later {
                reason: MailDelay::Deferred,
                status: Some(status),
            }
        );
        assert!(!err.to_string().contains("re_secret_redirect_sentinel_9944"));
        assert!(!err.to_string().contains("alice@example.org"));
    }

    assert!(
        attacker.received_requests().await.unwrap().is_empty(),
        "attacker redirect target must NEVER receive any request or secret"
    );

    // 3. Response size caps protect against giant / OOM upstream responses across OAuth & GitHub & breach collect.
    let giant_token_body = format!(r#"{{"access_token":"{}"}}"#, "x".repeat(96 * 1024));
    Mock::given(method("POST"))
        .and(path("/giant-token"))
        .respond_with(ResponseTemplate::new(200).set_body_string(giant_token_body))
        .mount(&upstream)
        .await;
    let giant_token_provider = OAuthProviderConfig {
        token_endpoint: Url::parse(&format!("{}/giant-token", upstream.uri())).unwrap(),
        ..gh_redir_provider.clone()
    };
    let giant_tok_err = client
        .exchange_and_verify(
            &giant_token_provider,
            "code",
            "https://app.example.org/cb",
            Some(&SecretString::new("valid-pkce-verifier-1234567890")),
            "unused",
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        giant_tok_err,
        AuthError::OAuthUpstreamError("token_endpoint_malformed")
    ));

    let giant_user_body = format!(r#"{{"id":1,"bio":"{}"}}"#, "y".repeat(96 * 1024));
    Mock::given(method("POST"))
        .and(path("/gh-token-ok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "gho_ok"
        })))
        .mount(&upstream)
        .await;
    Mock::given(method("GET"))
        .and(path("/giant-user"))
        .respond_with(ResponseTemplate::new(200).set_body_string(giant_user_body))
        .mount(&upstream)
        .await;
    let giant_user_provider = OAuthProviderConfig {
        token_endpoint: Url::parse(&format!("{}/gh-token-ok", upstream.uri())).unwrap(),
        userinfo_endpoint: Some(Url::parse(&format!("{}/giant-user", upstream.uri())).unwrap()),
        ..gh_redir_provider.clone()
    };
    let giant_user_err = client
        .exchange_and_verify(
            &giant_user_provider,
            "code",
            "https://app.example.org/cb",
            Some(&SecretString::new("valid-pkce-verifier-1234567890")),
            "unused",
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        giant_user_err,
        AuthError::OAuthUpstreamError("userinfo_malformed")
    ));

    // OIDC /jwks.json returning > 256 KiB is rejected upfront without unbounded buffering.
    let giant_jwks_body = format!(r#"{{"keys":[{{"kid":"{}"}}]}}"#, "k".repeat(300 * 1024));
    Mock::given(method("GET"))
        .and(path("/jwks-giant"))
        .respond_with(ResponseTemplate::new(200).set_body_string(giant_jwks_body))
        .mount(&upstream)
        .await;
    let giant_jwks_provider = OAuthProviderConfig {
        jwks_uri: Some(Url::parse(&format!("{}/jwks-giant", upstream.uri())).unwrap()),
        ..jwks_redir_provider
    };
    let giant_jwks_err = client
        .exchange_and_verify(
            &giant_jwks_provider,
            "code",
            "https://app.example.org/cb",
            Some(&SecretString::new("valid-pkce-verifier-1234567890")),
            "nonce-1",
            now,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        giant_jwks_err,
        AuthError::OAuthUpstreamError("jwks_unreadable")
    ));

    // Breach collect() caps oversized (> 1 MiB) range responses and rejects query/fragment URLs.
    let tmp = TempDir::new("collect-audit");
    for bad_range in [
        "https://api.pwnedpasswords.com/range?api_key=SecretRangeKey99",
        "https://api.pwnedpasswords.com/range#frag",
    ] {
        let opts = CollectOptions {
            range_url: bad_range.to_owned(),
            work_dir: tmp.path("w-bad"),
            out: tmp.path("out-bad.bin"),
            threshold: 100,
            requests_per_second: 50,
            ranges: 1,
            retry_pause: StdDuration::from_millis(10),
        };
        let err = collect(&opts, now, |_| {}).await.unwrap_err();
        assert!(
            matches!(err, AuthError::InvalidConfig(_)),
            "collect() must reject {bad_range}: {err:?}"
        );
        assert!(!err.to_string().contains("SecretRangeKey99"));
    }

    Mock::given(method("GET"))
        .and(path("/range/00000"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("00000000000000000000000000000000000:100\n".repeat(30_000)),
        )
        .mount(&upstream)
        .await;
    let oversized_opts = CollectOptions {
        range_url: format!("{}/range", upstream.uri()),
        work_dir: tmp.path("w-giant"),
        out: tmp.path("out-giant.bin"),
        threshold: 100,
        requests_per_second: 50,
        ranges: 1,
        retry_pause: StdDuration::from_millis(10),
    };
    let collect_err = collect(&oversized_opts, now, |_| {}).await.unwrap_err();
    assert!(
        matches!(collect_err, AuthError::StoreUnavailable(_)),
        "oversized range response must fail cleanly: {collect_err:?}"
    );

    // 4. Explicit request timeout cuts off stalled upstream responses cleanly without hanging.
    Mock::given(method("POST"))
        .and(path("/slow-token"))
        .respond_with(ResponseTemplate::new(200).set_delay(StdDuration::from_secs(3)))
        .mount(&upstream)
        .await;
    let fast_timeout_http = build_pooled_rustls_client(
        StdDuration::from_millis(100),
        StdDuration::from_millis(200),
        "oxi-auth-providers-test",
    )
    .unwrap();
    let fast_client = PooledOAuthIdpClient::with_client(fast_timeout_http);
    let slow_provider = OAuthProviderConfig {
        token_endpoint: Url::parse(&format!("{}/slow-token", upstream.uri())).unwrap(),
        ..gh_redir_provider
    };
    let started = Instant::now();
    let timeout_err = fast_client
        .exchange_and_verify(
            &slow_provider,
            "code",
            "https://app.example.org/cb",
            Some(&SecretString::new("valid-pkce-verifier-1234567890")),
            "unused",
            now,
        )
        .await
        .unwrap_err();
    assert!(
        started.elapsed() < StdDuration::from_secs(2),
        "request timeout must cut off stalled upstream: {:?}",
        started.elapsed()
    );
    assert!(matches!(
        timeout_err,
        AuthError::OAuthUpstreamError("token_endpoint_unreachable")
    ));
}

#[tokio::test]
async fn breach_file_blocks_sparse_oom_bombs_non_regular_files_and_trailing_bytes_without_panics() {
    let tmp = TempDir::new("breach-audit");

    // 1. Opening a directory MUST fail cleanly without panic.
    let dir_err = BreachedPasswordFile::open(&tmp.0).unwrap_err();
    assert!(
        matches!(dir_err, BreachFileError::Io(_)),
        "opening directory must fail with Io, got {dir_err:?}"
    );

    // 2. Opening a FIFO (named pipe) MUST fail immediately without hanging!
    #[cfg(unix)]
    {
        let fifo = tmp.path("trap.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed");

        let fifo_clone = fifo.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let res = BreachedPasswordFile::open(&fifo_clone);
            let _ = tx.send(res.map(|_| ()));
        });
        let res = rx
            .recv_timeout(StdDuration::from_secs(2))
            .expect("BreachedPasswordFile::open hung on FIFO!");
        assert!(
            matches!(res, Err(BreachFileError::Io(_))),
            "opening FIFO must fail immediately with Io, got {res:?}"
        );
    }

    // 3. Sparse-file multi-GB OOM bomb: valid descriptor geometry claiming 600M fingerprints
    //    (~1.2 GiB sparse file taking ~0 disk blocks) MUST be refused BEFORE allocating memory!
    let sparse_path = tmp.path("sparse-oom-bomb.bin");
    let seg_len: u32 = 1 << 20; // 1,048,576
    let slots: u32 = 598 * seg_len; // 627,048,448
    let fps: u64 = u64::from(slots) + 2 * u64::from(seg_len); // 629,145,600 (> 512M cap, ~1.26 GiB)
    let hdr = json!({
        "kind": "test",
        "source": "sparse-bomb",
        "collected_at": "2026-12-23T00:00:00Z",
        "threshold": 1,
        "ranges": 0,
        "entries": 1,
        "seed": 42,
        "segment_length": seg_len,
        "segment_count_length": slots,
        "fingerprints": fps
    })
    .to_string();
    let total_len = 16u64 + hdr.len() as u64 + fps * 2 + 32;
    {
        let mut f = File::create(&sparse_path).unwrap();
        f.write_all(b"OXIAUTHB").unwrap();
        f.write_all(&FORMAT_VERSION.to_le_bytes()).unwrap();
        f.write_all(&(hdr.len() as u32).to_le_bytes()).unwrap();
        f.write_all(hdr.as_bytes()).unwrap();
        f.set_len(total_len).unwrap();
    }
    let started = Instant::now();
    let sparse_err = BreachedPasswordFile::open(&sparse_path).unwrap_err();
    assert!(
        started.elapsed() < StdDuration::from_secs(1),
        "sparse OOM bomb took too long: {:?}",
        started.elapsed()
    );
    assert!(
        matches!(sparse_err, BreachFileError::InvalidHeader(_)),
        "sparse OOM bomb must be rejected at header validation, got {sparse_err:?}"
    );

    // 4. Exhaustive corrupted/truncated/unknown-field/version/zero-entry/invalid-UTF-8 cases.
    let valid_path = tmp.path("valid.bin");
    write_breached_password_file(
        &valid_path,
        &ListSource {
            kind: BreachListKind::Test,
            source: "audit".to_owned(),
            collected_at: Utc::now(),
            threshold: 1,
            ranges: 0,
        },
        vec![1, 2, 3, 4, 5],
    )
    .unwrap();
    let valid_bytes = fs::read(&valid_path).unwrap();

    // Version 0 and version u32::MAX.
    for bad_ver in [0u32, u32::MAX] {
        let mut mutated = valid_bytes.clone();
        mutated[8..12].copy_from_slice(&bad_ver.to_le_bytes());
        let p = tmp.path(&format!("ver-{bad_ver}.bin"));
        fs::write(&p, &mutated).unwrap();
        assert!(matches!(
            BreachedPasswordFile::open(&p),
            Err(BreachFileError::UnsupportedVersion { found }) if found == bad_ver
        ));
    }

    // Invalid UTF-8 in JSON header.
    let bad_utf8_path = tmp.path("bad-utf8.bin");
    {
        let bad_hdr = [0xffu8, 0xfe, 0xfd, 0xfc];
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"OXIAUTHB");
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&(bad_hdr.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&bad_hdr);
        bytes.extend_from_slice(&[0u8; 32]);
        fs::write(&bad_utf8_path, &bytes).unwrap();
    }
    assert!(matches!(
        BreachedPasswordFile::open(&bad_utf8_path),
        Err(BreachFileError::InvalidHeader(_))
    ));

    // Unknown JSON field in header (deny_unknown_fields).
    let unknown_field_path = tmp.path("unknown-field.bin");
    {
        let hdr = json!({
            "kind": "test",
            "source": "audit",
            "collected_at": "2026-12-23T00:00:00Z",
            "threshold": 1,
            "ranges": 0,
            "entries": 1,
            "seed": 1,
            "segment_length": 4,
            "segment_count_length": 4,
            "fingerprints": 12,
            "unexpected_extra": true
        })
        .to_string();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"OXIAUTHB");
        bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&(hdr.len() as u32).to_le_bytes());
        bytes.extend_from_slice(hdr.as_bytes());
        bytes.extend_from_slice(&[0u8; 24 + 32]);
        fs::write(&unknown_field_path, &bytes).unwrap();
    }
    assert!(matches!(
        BreachedPasswordFile::open(&unknown_field_path),
        Err(BreachFileError::InvalidHeader(_))
    ));

    // Truncated at every boundary below valid length (including 1 byte, 8 bytes, 15 bytes).
    for cut in [
        1usize,
        8,
        12,
        15,
        16,
        20,
        valid_bytes.len() - 33,
        valid_bytes.len() - 1,
    ] {
        let p = tmp.path(&format!("cut-{cut}.bin"));
        fs::write(&p, &valid_bytes[..cut]).unwrap();
        assert!(
            BreachedPasswordFile::open(&p).is_err(),
            "truncated file at {cut} bytes must fail cleanly"
        );
    }

    // 5. Failing BreachChecker fails closed on admission (`admit`) and returns a typed error on
    //    `is_breached` (never panicking or silently treating failure as "not breached").
    struct BrokenChecker;
    impl BreachChecker for BrokenChecker {
        async fn lookup(&self, _password: &SecretString) -> Result<BreachLookup, AuthError> {
            Err(AuthError::StoreUnavailable(
                "breach backend unreachable".to_owned(),
            ))
        }
        fn list_kind(&self) -> BreachListKind {
            BreachListKind::Production
        }
    }
    let gate = PasswordGate::new(
        Arc::from(DynBreachChecker::new_box(BrokenChecker)),
        WeakPasswordList::builtin(),
    );
    let pw = SecretString::new("copper lantern quiet river");
    let ctx = PasswordEnrollmentContext {
        mfa_enforced: false,
        contextual_terms: Vec::new(),
    };
    assert!(matches!(
        gate.admit(&pw, &ctx).await,
        Err(AuthError::PasswordCheckUnavailable(_))
    ));
    assert!(matches!(
        gate.is_breached(&pw).await,
        Err(AuthError::PasswordCheckUnavailable(_))
    ));
}
