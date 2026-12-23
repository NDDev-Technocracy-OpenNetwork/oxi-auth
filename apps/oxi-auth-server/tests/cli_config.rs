//! Comprehensive CLI and configuration hardening tests for `oxi-auth-server`:
//! 1. Invalid, empty, conflicting, and overflowing flags, environment variables, and config files
//!    (including HTTPS-only issuer/public-base-url/rp-origin outside loopback, zero userinfo/query/
//!    fragment, bounded TTLs, invalid CIDRs, duplicate providers/bots/sites, broken JSON/TOML).
//! 2. Secret file permissions (hard refusal on world-writable 0o666 and non-regular files, warning
//!    event on wide 0o644, clean acceptance on 0o600) and zero secret/credential/key leaks across
//!    every error path (`DATABASE_URL`, `VALKEY_URL`, PEM/hex keys, tokens, passwords).
//! 3. Real PostgreSQL 19 subcommand idempotency and exit codes (`check-contacts` on empty and
//!    broken data, atomic repeated `bootstrap` without orphan organizations, `revoke-key` on
//!    invalid/nonexistent/active/already-revoked kids, `rewrap-secrets` error paths).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};

use chrono::Utc;
use oxi_auth_core::keys::{Ed25519KeyPair, KeyDomain};
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool};
use uuid::Uuid;

#[path = "../../../crates/oxi-auth-axum/tests/support/containers.rs"]
mod containers;

use containers::{connect_when_ready, spawn_watchdog, start_postgres};

const BREACH_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/oxi-auth-providers/testdata/breached-test.bin"
);

const DB_SECRET: &str = "CliCfgDbPassSentinel91827!";
const IDENTITY_DB_SECRET: &str = "CliCfgIdDbPassSentinel73645!";
const MIGRATOR_DB_SECRET: &str = "CliCfgMigDbPassSentinel55432!";
const VALKEY_SECRET: &str = "CliCfgValkeyPassSentinel82914!";
const URL_SECRET: &str = "CliCfgUrlCredSentinel61923!";
const ADMIN_SECRET: &str = "crimson-lantern-quiet-harbor-cli-cfg-2026!";
const SALT_SECRET: &str = "cli-cfg-pseudonym-salt-sentinel-2026";
const OAUTH_SECRET: &str = "CliCfgOAuthClientSecretSentinel4491!";
const TELEGRAM_SECRET: &str = "987654321:CliCfgTelegramBotTokenSentinel5582";
const BFF_HEX_SECRET: &str = "ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12cd34ef56ab12";
const ACCESS_SEED_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const ID_SEED_HEX: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const SEAL_KEY_HEX: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const REFRESH_KEY_HEX: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const APPLE_PEM_BODY: &str =
    "MEECAQAwEwYHKoZIzj0CAQYIKoZIzj0DAQcEJzAlAgEBBCAiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIg==";

fn all_sentinels() -> [&'static str; 13] {
    [
        DB_SECRET,
        IDENTITY_DB_SECRET,
        MIGRATOR_DB_SECRET,
        VALKEY_SECRET,
        URL_SECRET,
        ADMIN_SECRET,
        SALT_SECRET,
        OAUTH_SECRET,
        TELEGRAM_SECRET,
        BFF_HEX_SECRET,
        ACCESS_SEED_HEX,
        ID_SEED_HEX,
        APPLE_PEM_BODY,
    ]
}

fn assert_no_secret_leaks(output: &Output, context: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for (stream, text) in [("stdout", stdout.as_ref()), ("stderr", stderr.as_ref())] {
        assert!(
            !text.contains("panicked at"),
            "{context} ({stream}): CLI panicked: {text}"
        );
        for secret in all_sentinels() {
            assert!(
                !text.contains(secret),
                "{context} ({stream}): leaked secret (len={}): {text}",
                secret.len()
            );
        }
        for key_hex in [SEAL_KEY_HEX, REFRESH_KEY_HEX] {
            assert!(
                !text.contains(key_hex),
                "{context} ({stream}): leaked hex key material: {text}"
            );
        }
    }
}

struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "oxi-auth-cli-cfg-{tag}-{}",
            Uuid::now_v7().simple()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn write_file(&self, name: &str, content: &str, mode: u32) -> PathBuf {
        let p = self.path.join(name);
        fs::write(&p, content).unwrap();
        set_mode(&p, mode);
        p
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

fn valid_keyring_json() -> String {
    json!({
        "access_jwt": {
            "active_kid": "k1",
            "active_seed_hex": ACCESS_SEED_HEX
        },
        "id_jwt": {
            "active_kid": "id-1",
            "active_seed_hex": ID_SEED_HEX
        },
        "sealing_keys": {
            "active_key_id": "seal-1",
            "active_key_hex": SEAL_KEY_HEX
        },
        "refresh_keys": {
            "active_key_id": "refresh-1",
            "active_key_hex": REFRESH_KEY_HEX
        }
    })
    .to_string()
}

fn run_bin(args: &[&str], env: &[(&str, &str)]) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"))
        .env_clear()
        .env("OXI_AUTH_SCHEMA", "auth")
        .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
        .env("OXI_AUTH_ISSUER", "https://auth.example.test")
        .env("OXI_AUTH_AUDIENCE", "oxi-api")
        .envs(env.iter().copied())
        .args(args)
        .output()
        .unwrap();
    assert_no_secret_leaks(&out, &format!("args={args:?}"));
    out
}

fn base_startup_env<'a>(
    keys: &'a str,
    salt: &'a str,
    extra: &[(&'a str, &'a str)],
) -> Vec<(&'a str, &'a str)> {
    let mut env = vec![
        ("OXI_AUTH_BREACH_FILE", BREACH_FILE),
        ("OXI_AUTH_KEYRING_FILE", keys),
        ("OXI_AUTH_PSEUDONYM_SALT_FILE", salt),
        (
            "OXI_AUTH_DATABASE_URL",
            "postgres://app:CliCfgDbPassSentinel91827!@127.0.0.1:1/auth",
        ),
        (
            "OXI_AUTH_IDENTITY_DATABASE_URL",
            "postgres://app_id:CliCfgIdDbPassSentinel73645!@127.0.0.1:1/auth",
        ),
        ("OXI_AUTH_RESIDENCY", "gdpr"),
    ];
    env.extend_from_slice(extra);
    env
}

#[test]
fn invalid_empty_conflicting_and_overflowing_flags_and_env_are_rejected_without_leaks() {
    let dir = ScratchDir::new("flags");
    let keys = dir.write_file("keys.json", &valid_keyring_json(), 0o600);
    let salt = dir.write_file("salt", SALT_SECRET, 0o600);
    let keys_s = keys.to_str().unwrap();
    let salt_s = salt.to_str().unwrap();

    type StartupCase<'a> = (&'a str, Vec<&'a str>, Vec<(&'a str, &'a str)>);
    let bad_startup_cases: Vec<StartupCase<'_>> = vec![
        // Issuer validation: HTTPS required outside loopback, zero userinfo/query/fragment/empty.
        (
            "issuer non-HTTPS remote",
            vec!["--issuer", "http://auth.prod.example"],
            vec![],
        ),
        (
            "issuer embedded credentials",
            vec![
                "--issuer",
                "https://admin:CliCfgUrlCredSentinel61923!@auth.prod.example",
            ],
            vec![],
        ),
        (
            "issuer with query string",
            vec!["--issuer", "https://auth.prod.example?foo=bar"],
            vec![],
        ),
        (
            "issuer with fragment",
            vec!["--issuer", "https://auth.prod.example#frag"],
            vec![],
        ),
        ("issuer empty", vec!["--issuer", ""], vec![]),
        ("issuer whitespace", vec!["--issuer", "   "], vec![]),
        ("issuer malformed", vec!["--issuer", "not-a-url"], vec![]),
        // Public base URL validation.
        (
            "public-base-url non-HTTPS remote",
            vec!["--public-base-url", "http://public.prod.example"],
            vec![],
        ),
        (
            "public-base-url embedded credentials",
            vec![
                "--public-base-url",
                "https://u:CliCfgUrlCredSentinel61923!@public.prod.example",
            ],
            vec![],
        ),
        (
            "public-base-url with query",
            vec!["--public-base-url", "https://public.prod.example?x=1"],
            vec![],
        ),
        (
            "public-base-url with fragment",
            vec!["--public-base-url", "https://public.prod.example#top"],
            vec![],
        ),
        (
            "public-base-url empty",
            vec!["--public-base-url", "   "],
            vec![],
        ),
        // RP origin validation.
        (
            "rp-origin non-HTTPS remote",
            vec!["--rp-origin", "http://rp.prod.example"],
            vec![],
        ),
        (
            "rp-origin embedded credentials",
            vec![
                "--rp-origin",
                "https://u:CliCfgUrlCredSentinel61923!@rp.prod.example",
            ],
            vec![],
        ),
        // Empty identifiers and invalid prefixes/timezones.
        ("empty audience", vec!["--audience", "   "], vec![]),
        ("empty service name", vec!["--service-name", ""], vec![]),
        (
            "empty deployment realm",
            vec!["--deployment-realm", "  "],
            vec![],
        ),
        ("empty valkey prefix", vec!["--valkey-prefix", ""], vec![]),
        (
            "valkey prefix with colon",
            vec!["--valkey-prefix", "bad:prefix"],
            vec![],
        ),
        ("empty time zone", vec!["--time-zone", " "], vec![]),
        // TTL bounds and chrono overflow protection.
        ("access TTL zero", vec!["--access-ttl-secs", "0"], vec![]),
        ("access TTL negative", vec!["--access-ttl-secs=-60"], vec![]),
        (
            "access TTL above 3600",
            vec!["--access-ttl-secs", "3601"],
            vec![],
        ),
        (
            "refresh idle below 300",
            vec!["--refresh-idle-ttl-secs", "299"],
            vec![],
        ),
        (
            "refresh absolute below 3600",
            vec!["--refresh-absolute-ttl-secs", "3599"],
            vec![],
        ),
        (
            "refresh idle > absolute",
            vec![
                "--refresh-idle-ttl-secs",
                "7200",
                "--refresh-absolute-ttl-secs",
                "3600",
            ],
            vec![],
        ),
        (
            "refresh absolute > 365 days",
            vec!["--refresh-absolute-ttl-secs", "31536001"],
            vec![],
        ),
        (
            "refresh absolute chrono overflow 1e15",
            vec!["--refresh-absolute-ttl-secs", "1000000000000000"],
            vec![],
        ),
        (
            "refresh absolute chrono overflow i64::MAX",
            vec!["--refresh-absolute-ttl-secs", "9223372036854775807"],
            vec![],
        ),
        (
            "password min length 7",
            vec!["--password-min-length", "7"],
            vec![],
        ),
        (
            "password min length 65",
            vec!["--password-min-length", "65"],
            vec![],
        ),
        (
            "password max wait 0",
            vec!["--password-max-wait-secs", "0"],
            vec![],
        ),
        (
            "password max wait 61",
            vec!["--password-max-wait-secs", "61"],
            vec![],
        ),
        (
            "password parallel 0",
            vec!["--password-parallel", "0"],
            vec![],
        ),
        // Trusted proxies invalid CIDRs and invalid trusted origins.
        (
            "trusted proxy IPv4 prefix > 32",
            vec!["--trusted-proxies", "10.0.0.0/33"],
            vec![],
        ),
        (
            "trusted proxy IPv6 prefix > 128",
            vec!["--trusted-proxies", "::1/129"],
            vec![],
        ),
        (
            "trusted proxy garbage",
            vec!["--trusted-proxies", "not-a-cidr"],
            vec![],
        ),
        (
            "trusted origins wildcard",
            vec!["--trusted-origins", "https://*.example"],
            vec![],
        ),
        // Conflicting DB flags and invalid env credentials.
        (
            "shared-login conflicts with identity-database-url",
            vec!["--shared-login"],
            vec![],
        ),
        (
            "invalid VALKEY_URL with secret password",
            vec![],
            vec![(
                "OXI_AUTH_VALKEY_URL",
                "http://default:CliCfgValkeyPassSentinel82914!@127.0.0.1:6379/0",
            )],
        ),
        (
            "OTLP endpoint with embedded credentials",
            vec![
                "--otlp-grpc-endpoint",
                "https://u:CliCfgUrlCredSentinel61923!@127.0.0.1:4317",
            ],
            vec![],
        ),
        // Unknown flag and unknown subcommand.
        ("unknown flag", vec!["--nonexistent-flag-xyz"], vec![]),
        ("unknown subcommand", vec!["not-a-real-subcommand"], vec![]),
    ];

    for (label, args, extra_env) in bad_startup_cases {
        let env = base_startup_env(keys_s, salt_s, &extra_env);
        let out = run_bin(&args, &env);
        assert!(
            !out.status.success(),
            "{label}: expected non-zero exit code, stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.trim().is_empty(),
            "{label}: expected clear error message on stderr"
        );
        // Must fail BEFORE attempting TCP connection to the dead 127.0.0.1:1 PostgreSQL port!
        assert!(
            !stderr.contains("PostgreSQL check failed"),
            "{label}: should fail at startup validation before touching DB: {stderr}"
        );
    }

    // Remote PostgreSQL URL without verified TLS or with hostaddr must fail without leaking DB password.
    for (label, bad_db_url) in [
        (
            "remote postgres without TLS",
            "postgres://app:CliCfgDbPassSentinel91827!@db.remote.example/auth",
        ),
        (
            "remote postgres sslmode=require",
            "postgres://app:CliCfgDbPassSentinel91827!@db.remote.example/auth?sslmode=require",
        ),
        (
            "postgres with HOSTADDR uppercase",
            "postgres://app:CliCfgDbPassSentinel91827!@localhost/auth?HOSTADDR=203.0.113.10",
        ),
        (
            "malformed postgres URL",
            "postgres://app:CliCfgDbPassSentinel91827!@localhost:notaport/auth",
        ),
    ] {
        let out = run_bin(
            &["check-contacts"],
            &[
                ("OXI_AUTH_DATABASE_URL", bad_db_url),
                ("OXI_AUTH_SHARED_LOGIN", "true"),
            ],
        );
        assert!(!out.status.success(), "{label}: must exit non-zero");
    }

    // Subcommand argument bounds: migrate, rewrap-secrets, breach-file collect, revoke-key, bootstrap.
    for (label, args) in [
        (
            "migrate --lock-wait-secs 0",
            vec![
                "migrate",
                "--migrator-database-url",
                "postgres://m:CliCfgMigDbPassSentinel55432!@127.0.0.1:1/auth",
                "--lock-wait-secs",
                "0",
            ],
        ),
        (
            "migrate --print-roles empty tenant-login",
            vec![
                "migrate",
                "--print-roles",
                "--tenant-login",
                "",
                "--identity-login",
                "app_id",
            ],
        ),
        (
            "migrate --print-roles SQL injection login",
            vec![
                "migrate",
                "--print-roles",
                "--tenant-login",
                "app; DROP TABLE auth.person; --",
                "--identity-login",
                "app_id",
            ],
        ),
        (
            "rewrap-secrets --batch-size 0",
            vec![
                "rewrap-secrets",
                "--keyring-file",
                keys_s,
                "--batch-size",
                "0",
            ],
        ),
        (
            "rewrap-secrets --max-batches 0",
            vec![
                "rewrap-secrets",
                "--keyring-file",
                keys_s,
                "--max-batches",
                "0",
            ],
        ),
        (
            "rewrap-secrets empty deployment realm",
            vec![
                "rewrap-secrets",
                "--keyring-file",
                keys_s,
                "--deployment-realm",
                "",
            ],
        ),
        (
            "rewrap-secrets whitespace deployment realm",
            vec![
                "rewrap-secrets",
                "--keyring-file",
                keys_s,
                "--deployment-realm",
                "   ",
            ],
        ),
        (
            "rewrap-secrets padded deployment realm",
            vec![
                "rewrap-secrets",
                "--keyring-file",
                keys_s,
                "--deployment-realm",
                " prod-realm ",
            ],
        ),
        ("revoke-key empty kid", vec!["revoke-key", "--kid", "   "]),
        (
            "revoke-key invalid kid chars",
            vec!["revoke-key", "--kid", "bad kid; --"],
        ),
        (
            "breach-file collect --rate 0",
            vec![
                "breach-file",
                "collect",
                "--work-dir",
                dir.path.to_str().unwrap(),
                "--out",
                dir.path.join("out.bin").to_str().unwrap(),
                "--rate",
                "0",
            ],
        ),
        (
            "breach-file collect --parts 0",
            vec![
                "breach-file",
                "collect",
                "--work-dir",
                dir.path.to_str().unwrap(),
                "--out",
                dir.path.join("out.bin").to_str().unwrap(),
                "--parts",
                "0",
            ],
        ),
        (
            "breach-file collect --threshold 0",
            vec![
                "breach-file",
                "collect",
                "--work-dir",
                dir.path.to_str().unwrap(),
                "--out",
                dir.path.join("out.bin").to_str().unwrap(),
                "--threshold",
                "0",
            ],
        ),
        (
            "bootstrap empty tenant name",
            vec![
                "bootstrap",
                "--tenant-name",
                "   ",
                "--admin-identifier",
                "owner@example.org",
                "--admin-password-file",
                salt_s,
            ],
        ),
        (
            "bootstrap nil tenant id",
            vec![
                "bootstrap",
                "--tenant-id",
                "00000000-0000-0000-0000-000000000000",
                "--tenant-name",
                "Acme",
                "--admin-identifier",
                "owner@example.org",
                "--admin-password-file",
                salt_s,
            ],
        ),
    ] {
        let out = run_bin(
            &args,
            &[
                ("OXI_AUTH_BREACH_FILE", BREACH_FILE),
                (
                    "OXI_AUTH_DATABASE_URL",
                    "postgres://app:CliCfgDbPassSentinel91827!@127.0.0.1:1/auth",
                ),
                ("OXI_AUTH_SHARED_LOGIN", "true"),
            ],
        );
        assert!(
            !out.status.success(),
            "{label}: expected non-zero exit code, stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("PostgreSQL check failed"),
            "{label}: should fail before touching DB: {stderr}"
        );
    }
}

#[test]
fn broken_config_files_duplicate_entries_and_secret_file_permissions_are_handled_safely() {
    let dir = ScratchDir::new("files");
    let good_keys = dir.write_file("keys.json", &valid_keyring_json(), 0o600);
    let good_salt = dir.write_file("salt", SALT_SECRET, 0o600);
    let keys_s = good_keys.to_str().unwrap();
    let salt_s = good_salt.to_str().unwrap();

    // 1. Broken TOML / invalid JSON / duplicate sites / duplicate OAuth / duplicate Telegram /
    //    out-of-range Telegram max_age_secs / duplicate BFF key_id / short salt file:
    //    all MUST fail fast BEFORE connecting to DB and NEVER leak PEM/hex/token secrets!
    let toml_file = dir.write_file(
        "providers.toml",
        &format!("[telegram]\nbot_token = \"{TELEGRAM_SECRET}\"\nsecret = \"{OAUTH_SECRET}\"\n"),
        0o600,
    );
    let broken_json = dir.write_file(
        "broken.json",
        &format!(
            "{{\"oauth_providers\": [{{\"secret\": \"{OAUTH_SECRET}\", \"pem\": \"-----BEGIN PRIVATE KEY-----\\n{APPLE_PEM_BODY}\\n-----END PRIVATE KEY-----\""
        ),
        0o600,
    );
    let dup_sites = dir.write_file(
        "dup-sites.json",
        &json!({
            "sites": [
                { "origin": "https://acme.example" },
                { "origin": "https://acme.example" }
            ]
        })
        .to_string(),
        0o600,
    );
    let dup_oauth = dir.write_file(
        "dup-oauth.json",
        &json!({
            "oauth_providers": [
                {
                    "provider_id": "corp",
                    "kind": "generic_oidc",
                    "issuer": "https://idp.example",
                    "authorization_endpoint": "https://idp.example/auth",
                    "token_endpoint": "https://idp.example/token",
                    "jwks_uri": "https://idp.example/jwks",
                    "client_id": "c1",
                    "client_auth": { "method": "client_secret_basic", "secret": OAUTH_SECRET },
                    "code_protection": "s256",
                    "allowed_redirect_uris": ["https://app.example/cb"],
                    "allowed_scopes": ["openid"],
                    "allowed_id_token_algs": ["EdDSA"]
                },
                {
                    "provider_id": "corp",
                    "kind": "generic_oidc",
                    "issuer": "https://idp2.example",
                    "authorization_endpoint": "https://idp2.example/auth",
                    "token_endpoint": "https://idp2.example/token",
                    "jwks_uri": "https://idp2.example/jwks",
                    "client_id": "c2",
                    "client_auth": { "method": "client_secret_basic", "secret": OAUTH_SECRET },
                    "code_protection": "s256",
                    "allowed_redirect_uris": ["https://app.example/cb"],
                    "allowed_scopes": ["openid"],
                    "allowed_id_token_algs": ["EdDSA"]
                }
            ]
        })
        .to_string(),
        0o600,
    );
    let dup_tg = dir.write_file(
        "dup-tg.json",
        &json!({
            "telegram_bots": [
                { "bot_id": "100", "bot_token": TELEGRAM_SECRET, "max_age_secs": 300 },
                { "bot_id": "100", "bot_token": TELEGRAM_SECRET, "max_age_secs": 300 }
            ]
        })
        .to_string(),
        0o600,
    );
    let bad_tg_age = dir.write_file(
        "bad-tg-age.json",
        &json!({
            "telegram_bots": [
                { "bot_id": "100", "bot_token": TELEGRAM_SECRET, "max_age_secs": 10 }
            ]
        })
        .to_string(),
        0o600,
    );
    let dup_bff = dir.write_file(
        "dup-bff.json",
        &json!({
            "bff_signing_keys": [
                { "key_id": "web-1", "secret_hex": BFF_HEX_SECRET },
                { "key_id": " web-1 ", "secret_hex": BFF_HEX_SECRET }
            ]
        })
        .to_string(),
        0o600,
    );
    let bad_bff_hex = dir.write_file(
        "bad-bff-hex.json",
        &json!({
            "bff_signing_keys": [
                { "key_id": "web-1", "secret_hex": "z".repeat(64) }
            ]
        })
        .to_string(),
        0o600,
    );
    let dup_sites_port = dir.write_file(
        "dup-sites-port.json",
        &json!({
            "sites": [
                { "origin": "https://acme.example" },
                { "origin": "https://acme.example:443" }
            ]
        })
        .to_string(),
        0o600,
    );

    for (label, file_path) in [
        ("TOML providers file", &toml_file),
        ("truncated JSON providers file", &broken_json),
        ("duplicate sites", &dup_sites),
        ("duplicate sites canonical default port", &dup_sites_port),
        ("duplicate OAuth provider_id", &dup_oauth),
        ("duplicate Telegram bot_id", &dup_tg),
        ("out-of-range Telegram max_age_secs", &bad_tg_age),
        ("duplicate BFF key_id", &dup_bff),
        ("non-hex BFF secret_hex", &bad_bff_hex),
    ] {
        let env = base_startup_env(
            keys_s,
            salt_s,
            &[("OXI_AUTH_PROVIDERS_FILE", file_path.to_str().unwrap())],
        );
        let out = run_bin(&[], &env);
        assert!(!out.status.success(), "{label}: must fail");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("PostgreSQL check failed"),
            "{label}: must fail before connecting to PostgreSQL: {stderr}"
        );
    }

    // Short pseudonym salt file (< 16 chars) fails fast before DB without echoing salt.
    let short_salt = dir.write_file("short-salt", "too-short", 0o600);
    let env = base_startup_env(keys_s, short_salt.to_str().unwrap(), &[]);
    let out = run_bin(&[], &env);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("too-short") && !stderr.contains("PostgreSQL check failed"),
        "{stderr}"
    );

    // Broken keyring JSON containing raw hex seed fails cleanly without leaking seed.
    let broken_keys = dir.write_file(
        "broken-keys.json",
        &format!("{{\"access_jwt\": {{\"active_seed_hex\": \"{ACCESS_SEED_HEX}\""),
        0o600,
    );
    let out = run_bin(
        &[
            "rewrap-secrets",
            "--keyring-file",
            broken_keys.to_str().unwrap(),
        ],
        &[
            (
                "OXI_AUTH_DATABASE_URL",
                "postgres://app:CliCfgDbPassSentinel91827!@127.0.0.1:1/auth",
            ),
            ("OXI_AUTH_SHARED_LOGIN", "true"),
        ],
    );
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("PostgreSQL check failed"),
        "broken keyring in rewrap-secrets must fail before touching DB: {stderr}"
    );

    // 2. Unix file permissions on secret/key files:
    //    - Directory passed as secret file -> refused cleanly.
    //    - World-writable (0o666) -> HARD REFUSAL across startup, rewrap-secrets, bootstrap.
    //    - World-readable (0o644) -> emits `secret_file_permissions_wide` warning event.
    //    - Owner-only (0o600) -> does NOT emit `secret_file_permissions_wide`.
    let dir_as_keys = base_startup_env(dir.path.to_str().unwrap(), salt_s, &[]);
    let out = run_bin(&[], &dir_as_keys);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("not a regular file"),
        "directory as keyring must be refused cleanly: {stderr}"
    );

    #[cfg(unix)]
    {
        let ww_keys = dir.write_file("ww-keys.json", &valid_keyring_json(), 0o666);
        let ww_salt = dir.write_file("ww-salt", SALT_SECRET, 0o666);
        let ww_pw = dir.write_file("ww-pw", ADMIN_SECRET, 0o666);
        let ww_prov = dir.write_file("ww-prov.json", "{}", 0o666);

        let out_ww_keys = run_bin(
            &[],
            &base_startup_env(ww_keys.to_str().unwrap(), salt_s, &[]),
        );
        assert!(!out_ww_keys.status.success());
        assert!(
            String::from_utf8_lossy(&out_ww_keys.stderr).contains("world-writable"),
            "{}",
            String::from_utf8_lossy(&out_ww_keys.stderr)
        );

        let out_ww_salt = run_bin(
            &[],
            &base_startup_env(keys_s, ww_salt.to_str().unwrap(), &[]),
        );
        assert!(!out_ww_salt.status.success());
        assert!(
            String::from_utf8_lossy(&out_ww_salt.stderr).contains("world-writable"),
            "{}",
            String::from_utf8_lossy(&out_ww_salt.stderr)
        );

        let out_ww_prov = run_bin(
            &[],
            &base_startup_env(
                keys_s,
                salt_s,
                &[("OXI_AUTH_PROVIDERS_FILE", ww_prov.to_str().unwrap())],
            ),
        );
        assert!(!out_ww_prov.status.success());
        assert!(
            String::from_utf8_lossy(&out_ww_prov.stderr).contains("world-writable"),
            "{}",
            String::from_utf8_lossy(&out_ww_prov.stderr)
        );

        let out_ww_rewrap = run_bin(
            &[
                "rewrap-secrets",
                "--keyring-file",
                ww_keys.to_str().unwrap(),
            ],
            &[
                (
                    "OXI_AUTH_DATABASE_URL",
                    "postgres://app:CliCfgDbPassSentinel91827!@127.0.0.1:1/auth",
                ),
                ("OXI_AUTH_SHARED_LOGIN", "true"),
            ],
        );
        assert!(!out_ww_rewrap.status.success());
        assert!(
            String::from_utf8_lossy(&out_ww_rewrap.stderr).contains("world-writable"),
            "{}",
            String::from_utf8_lossy(&out_ww_rewrap.stderr)
        );

        let out_ww_boot = run_bin(
            &[
                "bootstrap",
                "--tenant-name",
                "Acme",
                "--admin-identifier",
                "owner@example.org",
                "--admin-password-file",
                ww_pw.to_str().unwrap(),
            ],
            &[
                ("OXI_AUTH_BREACH_FILE", BREACH_FILE),
                (
                    "OXI_AUTH_DATABASE_URL",
                    "postgres://app:CliCfgDbPassSentinel91827!@127.0.0.1:1/auth",
                ),
                ("OXI_AUTH_SHARED_LOGIN", "true"),
            ],
        );
        assert!(!out_ww_boot.status.success());
        assert!(
            String::from_utf8_lossy(&out_ww_boot.stderr).contains("world-writable"),
            "{}",
            String::from_utf8_lossy(&out_ww_boot.stderr)
        );

        let out_ww_account = run_bin(
            &[
                "account",
                "reset-password",
                "--login",
                "owner@example.org",
                "--password-file",
                ww_pw.to_str().unwrap(),
            ],
            &[
                ("OXI_AUTH_BREACH_FILE", BREACH_FILE),
                (
                    "OXI_AUTH_DATABASE_URL",
                    "postgres://app:CliCfgDbPassSentinel91827!@127.0.0.1:1/auth",
                ),
                ("OXI_AUTH_SHARED_LOGIN", "true"),
            ],
        );
        assert!(!out_ww_account.status.success());
        assert!(
            String::from_utf8_lossy(&out_ww_account.stderr).contains("world-writable"),
            "{}",
            String::from_utf8_lossy(&out_ww_account.stderr)
        );

        // Wide permissions (0o644) emit the `secret_file_permissions_wide` warning event,
        // while strict 0o600 permissions stay quiet.
        let wide_keys = dir.write_file("wide-keys.json", &valid_keyring_json(), 0o644);
        let out_wide = run_bin(
            &[],
            &base_startup_env(wide_keys.to_str().unwrap(), salt_s, &[]),
        );
        assert!(!out_wide.status.success());
        let wide_stderr = String::from_utf8_lossy(&out_wide.stderr);
        assert!(
            wide_stderr.contains("secret_file_permissions_wide"),
            "0o644 secret file must emit secret_file_permissions_wide warning: {wide_stderr}"
        );

        let out_strict = run_bin(&[], &base_startup_env(keys_s, salt_s, &[]));
        assert!(!out_strict.status.success());
        let strict_stderr = String::from_utf8_lossy(&out_strict.stderr);
        assert!(
            !strict_stderr.contains("secret_file_permissions_wide"),
            "0o600 secret files must not emit secret_file_permissions_wide warning: {strict_stderr}"
        );

        // Group-writable (0o660) secret files MUST be refused across all entrypoints.
        let gw_keys = dir.write_file("gw-keys.json", &valid_keyring_json(), 0o660);
        let gw_salt = dir.write_file("gw-salt", SALT_SECRET, 0o660);
        let gw_pw = dir.write_file("gw-pw", ADMIN_SECRET, 0o660);
        let gw_prov = dir.write_file("gw-prov.json", "{}", 0o660);

        for (label, args, env) in [
            (
                "startup group-writable keyring",
                vec![],
                base_startup_env(gw_keys.to_str().unwrap(), salt_s, &[]),
            ),
            (
                "startup group-writable salt",
                vec![],
                base_startup_env(keys_s, gw_salt.to_str().unwrap(), &[]),
            ),
            (
                "startup group-writable providers",
                vec![],
                base_startup_env(
                    keys_s,
                    salt_s,
                    &[("OXI_AUTH_PROVIDERS_FILE", gw_prov.to_str().unwrap())],
                ),
            ),
            (
                "rewrap-secrets group-writable keyring",
                vec![
                    "rewrap-secrets",
                    "--keyring-file",
                    gw_keys.to_str().unwrap(),
                ],
                vec![
                    (
                        "OXI_AUTH_DATABASE_URL",
                        "postgres://app:CliCfgDbPassSentinel91827!@127.0.0.1:1/auth",
                    ),
                    ("OXI_AUTH_SHARED_LOGIN", "true"),
                ],
            ),
            (
                "bootstrap group-writable password",
                vec![
                    "bootstrap",
                    "--tenant-name",
                    "Acme",
                    "--admin-identifier",
                    "owner@example.org",
                    "--admin-password-file",
                    gw_pw.to_str().unwrap(),
                ],
                vec![
                    ("OXI_AUTH_BREACH_FILE", BREACH_FILE),
                    (
                        "OXI_AUTH_DATABASE_URL",
                        "postgres://app:CliCfgDbPassSentinel91827!@127.0.0.1:1/auth",
                    ),
                    ("OXI_AUTH_SHARED_LOGIN", "true"),
                ],
            ),
            (
                "account reset-password group-writable password",
                vec![
                    "account",
                    "reset-password",
                    "--login",
                    "owner@example.org",
                    "--password-file",
                    gw_pw.to_str().unwrap(),
                ],
                vec![
                    ("OXI_AUTH_BREACH_FILE", BREACH_FILE),
                    (
                        "OXI_AUTH_DATABASE_URL",
                        "postgres://app:CliCfgDbPassSentinel91827!@127.0.0.1:1/auth",
                    ),
                    ("OXI_AUTH_SHARED_LOGIN", "true"),
                ],
            ),
        ] {
            let out = run_bin(&args, &env);
            assert!(!out.status.success(), "{label}: must fail");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("group-writable"),
                "{label}: expected group-writable refusal, got: {stderr}"
            );
        }

        // Symbolic links pointing even to strict 0o600 regular files MUST be refused.
        let good_pw = dir.write_file("good-pw", ADMIN_SECRET, 0o600);
        let good_prov = dir.write_file("good-prov.json", "{}", 0o600);
        let sym_keys = dir.path.join("sym-keys.json");
        let sym_salt = dir.path.join("sym-salt");
        let sym_pw = dir.path.join("sym-pw");
        let sym_prov = dir.path.join("sym-prov.json");
        std::os::unix::fs::symlink(&good_keys, &sym_keys).unwrap();
        std::os::unix::fs::symlink(&good_salt, &sym_salt).unwrap();
        std::os::unix::fs::symlink(&good_pw, &sym_pw).unwrap();
        std::os::unix::fs::symlink(&good_prov, &sym_prov).unwrap();

        for (label, args, env) in [
            (
                "startup symlink keyring",
                vec![],
                base_startup_env(sym_keys.to_str().unwrap(), salt_s, &[]),
            ),
            (
                "startup symlink salt",
                vec![],
                base_startup_env(keys_s, sym_salt.to_str().unwrap(), &[]),
            ),
            (
                "startup symlink providers",
                vec![],
                base_startup_env(
                    keys_s,
                    salt_s,
                    &[("OXI_AUTH_PROVIDERS_FILE", sym_prov.to_str().unwrap())],
                ),
            ),
            (
                "rewrap-secrets symlink keyring",
                vec![
                    "rewrap-secrets",
                    "--keyring-file",
                    sym_keys.to_str().unwrap(),
                ],
                vec![
                    (
                        "OXI_AUTH_DATABASE_URL",
                        "postgres://app:CliCfgDbPassSentinel91827!@127.0.0.1:1/auth",
                    ),
                    ("OXI_AUTH_SHARED_LOGIN", "true"),
                ],
            ),
            (
                "bootstrap symlink password",
                vec![
                    "bootstrap",
                    "--tenant-name",
                    "Acme",
                    "--admin-identifier",
                    "owner@example.org",
                    "--admin-password-file",
                    sym_pw.to_str().unwrap(),
                ],
                vec![
                    ("OXI_AUTH_BREACH_FILE", BREACH_FILE),
                    (
                        "OXI_AUTH_DATABASE_URL",
                        "postgres://app:CliCfgDbPassSentinel91827!@127.0.0.1:1/auth",
                    ),
                    ("OXI_AUTH_SHARED_LOGIN", "true"),
                ],
            ),
            (
                "account reset-password symlink password",
                vec![
                    "account",
                    "reset-password",
                    "--login",
                    "owner@example.org",
                    "--password-file",
                    sym_pw.to_str().unwrap(),
                ],
                vec![
                    ("OXI_AUTH_BREACH_FILE", BREACH_FILE),
                    (
                        "OXI_AUTH_DATABASE_URL",
                        "postgres://app:CliCfgDbPassSentinel91827!@127.0.0.1:1/auth",
                    ),
                    ("OXI_AUTH_SHARED_LOGIN", "true"),
                ],
            ),
        ] {
            let out = run_bin(&args, &env);
            assert!(!out.status.success(), "{label}: must fail");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("symbolic link"),
                "{label}: expected symbolic link refusal, got: {stderr}"
            );
        }
    }
}

/// Real PostgreSQL 19 environment; `watchdog` is LAST so the container is dropped only after
/// the superuser pool closes.
struct PgCliEnv {
    dir: ScratchDir,
    migrator_dsn: String,
    tenant_dsn: String,
    identity_dsn: String,
    superuser: PgPool,
    watchdog: Child,
}

impl PgCliEnv {
    async fn start() -> Self {
        oxi_auth_axum::telemetry::install_aws_lc_provider().unwrap();
        let id = Uuid::now_v7().simple().to_string();
        let container = format!("oxi-auth-test-pg19-clicfg-{id}");
        let watchdog = spawn_watchdog(&[&container]);
        let port = start_postgres(&container, 40);
        let superuser = connect_when_ready(port).await;

        for (login, pass) in [
            ("migrator", MIGRATOR_DB_SECRET),
            ("app", DB_SECRET),
            ("app_identity", IDENTITY_DB_SECRET),
        ] {
            sqlx::raw_sql(AssertSqlSafe(format!(
                "CREATE ROLE {login} LOGIN PASSWORD '{pass}'"
            )))
            .execute(&superuser)
            .await
            .unwrap();
        }
        sqlx::raw_sql("GRANT CREATE ON DATABASE postgres TO migrator")
            .execute(&superuser)
            .await
            .unwrap();

        let dsn = |login: &str, pass: &str| {
            format!("postgres://{login}:{pass}@127.0.0.1:{port}/postgres?sslmode=disable")
        };

        let env = Self {
            dir: ScratchDir::new("pg"),
            migrator_dsn: dsn("migrator", MIGRATOR_DB_SECRET),
            tenant_dsn: dsn("app", DB_SECRET),
            identity_dsn: dsn("app_identity", IDENTITY_DB_SECRET),
            superuser,
            watchdog,
        };

        let roles = run_bin(
            &[
                "migrate",
                "--print-roles",
                "--tenant-login",
                "app",
                "--identity-login",
                "app_identity",
            ],
            &[],
        );
        assert!(
            roles.status.success(),
            "{}",
            String::from_utf8_lossy(&roles.stderr)
        );
        sqlx::raw_sql(AssertSqlSafe(String::from_utf8(roles.stdout).unwrap()))
            .execute(&env.superuser)
            .await
            .unwrap();

        let mig = run_bin(
            &["migrate"],
            &[("OXI_AUTH_MIGRATOR_DATABASE_URL", env.migrator_dsn.as_str())],
        );
        assert!(
            mig.status.success(),
            "{}",
            String::from_utf8_lossy(&mig.stderr)
        );
        env
    }

    fn app_env(&self) -> [(&str, &str); 3] {
        [
            ("OXI_AUTH_BREACH_FILE", BREACH_FILE),
            ("OXI_AUTH_DATABASE_URL", self.tenant_dsn.as_str()),
            ("OXI_AUTH_IDENTITY_DATABASE_URL", self.identity_dsn.as_str()),
        ]
    }
}

impl Drop for PgCliEnv {
    fn drop(&mut self) {
        drop(self.watchdog.stdin.take());
        let _ = self.watchdog.wait();
    }
}

#[tokio::test]
async fn subcommand_idempotency_atomicity_and_exit_codes_on_real_postgres() {
    let env = PgCliEnv::start().await;
    let app_env = env.app_env();

    // 1. `check-contacts` on an EMPTY migrated database exits 0 cleanly.
    let empty_contacts = run_bin(&["check-contacts"], &app_env);
    assert!(
        empty_contacts.status.success(),
        "{}",
        String::from_utf8_lossy(&empty_contacts.stderr)
    );
    let empty_json: Value = serde_json::from_slice(&empty_contacts.stdout).unwrap();
    assert_eq!(empty_json, json!({ "checked": 0, "wrong": [] }));

    // 2. `bootstrap` creates initial org + owner, and repeated `bootstrap` (both WITH same
    //    `--tenant-id` AND WITHOUT `--tenant-id` reusing the same `--admin-identifier`) MUST fail
    //    cleanly AND leave ZERO orphan organizations in PostgreSQL!
    let pw_file = env.dir.write_file("admin.pw", ADMIN_SECRET, 0o600);
    let tenant_id = Uuid::now_v7();
    let tenant_str = tenant_id.to_string();

    let boot_1 = run_bin(
        &[
            "bootstrap",
            "--tenant-id",
            &tenant_str,
            "--tenant-name",
            "Acme Primary",
            "--admin-identifier",
            "owner@cli-cfg.example",
            "--admin-password-file",
            pw_file.to_str().unwrap(),
            "--require-mfa",
            "false",
        ],
        &app_env,
    );
    assert!(
        boot_1.status.success(),
        "{}",
        String::from_utf8_lossy(&boot_1.stderr)
    );

    // Repeat with same tenant-id -> non-zero exit.
    let boot_same_tenant = run_bin(
        &[
            "bootstrap",
            "--tenant-id",
            &tenant_str,
            "--tenant-name",
            "Acme Primary",
            "--admin-identifier",
            "other@cli-cfg.example",
            "--admin-password-file",
            pw_file.to_str().unwrap(),
        ],
        &app_env,
    );
    assert!(!boot_same_tenant.status.success());

    // Repeat WITHOUT --tenant-id but same --admin-identifier -> non-zero exit AND atomic rollback
    // (must NOT leave an orphan second organization in auth.tenant_access!).
    let boot_dup_admin = run_bin(
        &[
            "bootstrap",
            "--tenant-name",
            "Acme Orphan Attempt",
            "--admin-identifier",
            "owner@cli-cfg.example",
            "--admin-password-file",
            pw_file.to_str().unwrap(),
        ],
        &app_env,
    );
    assert!(
        !boot_dup_admin.status.success(),
        "repeated bootstrap with existing admin contact must fail"
    );
    let org_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM auth.tenant_access")
        .fetch_one(&env.superuser)
        .await
        .unwrap();
    assert_eq!(
        org_count, 1,
        "failed repeated bootstrap must roll back organization creation atomically"
    );

    // 3. `check-contacts` on broken/corrupted contact rows exits non-zero without printing email.
    let mut conn = PgConnection::connect(&env.identity_dsn).await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('role', 'auth_identity', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let broken_id: Uuid = sqlx::query_scalar(
        "UPDATE auth.contact SET entered = 'not-an-email', value_key = 'BROKEN' RETURNING id",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    conn.close().await.unwrap();

    let broken_contacts = run_bin(&["check-contacts"], &app_env);
    assert!(!broken_contacts.status.success());
    let broken_json: Value = serde_json::from_slice(&broken_contacts.stdout).unwrap();
    assert_eq!(broken_json["checked"], 1);
    assert_eq!(broken_json["wrong"][0]["contact_id"], broken_id.to_string());
    let broken_stderr = String::from_utf8_lossy(&broken_contacts.stderr);
    assert!(
        !broken_stderr.contains("not-an-email") && !broken_stderr.contains('@'),
        "check-contacts stderr must not leak raw contact values: {broken_stderr}"
    );

    // 4. `revoke-key` idempotency and exit codes:
    //    - nonexistent kid -> non-zero ("not found")
    //    - active sole key without --force -> non-zero ("--force")
    //    - active sole key with --force -> exit 0 ("previous_state": "active")
    //    - already-revoked key repeated -> exit 0 idempotently ("previous_state": "revoked", same revoked_at)
    let missing_kid = run_bin(&["revoke-key", "--kid", "k-nonexistent"], &app_env);
    assert!(!missing_kid.status.success());
    assert!(
        String::from_utf8_lossy(&missing_kid.stderr).contains("not found"),
        "{}",
        String::from_utf8_lossy(&missing_kid.stderr)
    );

    let key = Ed25519KeyPair::from_seed("k-active", KeyDomain::AccessJwt, [7u8; 32]).unwrap();
    let mut conn = PgConnection::connect(&env.identity_dsn).await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('role', 'auth_identity', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        r#"
        INSERT INTO auth.signing_keys (
            kid, domain, public_x_b64, state, set_generation, created_at, promoted_at
        )
        VALUES ($1, $2, $3, 'active', 1, $4, $4)
        "#,
    )
    .bind(key.kid())
    .bind(KeyDomain::AccessJwt.as_str())
    .bind(key.public_key_base64url())
    .bind(Utc::now())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    conn.close().await.unwrap();

    let need_force = run_bin(&["revoke-key", "--kid", "k-active"], &app_env);
    assert!(!need_force.status.success());
    assert!(
        String::from_utf8_lossy(&need_force.stderr).contains("--force"),
        "{}",
        String::from_utf8_lossy(&need_force.stderr)
    );

    let first_revoke = run_bin(&["revoke-key", "--kid", "k-active", "--force"], &app_env);
    assert!(
        first_revoke.status.success(),
        "{}",
        String::from_utf8_lossy(&first_revoke.stderr)
    );
    let first_json: Value = serde_json::from_slice(&first_revoke.stdout).unwrap();
    assert_eq!(first_json["revoked"], true);
    assert_eq!(first_json["previous_state"], "active");

    let repeat_revoke = run_bin(&["revoke-key", "--kid", "k-active"], &app_env);
    assert!(
        repeat_revoke.status.success(),
        "{}",
        String::from_utf8_lossy(&repeat_revoke.stderr)
    );
    let repeat_json: Value = serde_json::from_slice(&repeat_revoke.stdout).unwrap();
    assert_eq!(repeat_json["revoked"], true);
    assert_eq!(repeat_json["previous_state"], "revoked");
    assert_eq!(repeat_json["revoked_at"], first_json["revoked_at"]);

    // 5. `rewrap-secrets --check` on a clean DB with strict 0o600 keyring succeeds with 0 remaining.
    let keys = env
        .dir
        .write_file("keys.json", &valid_keyring_json(), 0o600);
    let check_out = run_bin(
        &[
            "rewrap-secrets",
            "--keyring-file",
            keys.to_str().unwrap(),
            "--check",
        ],
        &app_env,
    );
    assert!(
        check_out.status.success(),
        "{}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_json: Value = serde_json::from_slice(&check_out.stdout).unwrap();
    assert_eq!(check_json["other_keys_remaining"], 0);
}

#[test]
fn binary_help_matches_operations_doc_flags_and_subcommands() {
    use std::collections::BTreeSet;

    fn extract_help_long_flags(help: &str) -> BTreeSet<String> {
        let mut flags = BTreeSet::new();
        let mut in_options = false;
        for line in help.lines() {
            let trimmed = line.trim();
            if trimmed == "Options:" {
                in_options = true;
                continue;
            }
            if !in_options {
                continue;
            }
            if !trimmed.is_empty() && !line.starts_with(' ') {
                in_options = false;
                continue;
            }
            // Clap declares options with a leading `--flag` or `-x, --flag` token.
            let long_token = if trimmed.starts_with("--") {
                trimmed.split_whitespace().next()
            } else if trimmed.starts_with('-') {
                trimmed.split_whitespace().find(|t| t.starts_with("--"))
            } else {
                None
            };
            if let Some(rest) = long_token.and_then(|t| t.strip_prefix("--")) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .collect();
                if !name.is_empty() && name != "help" && name != "version" {
                    flags.insert(format!("--{name}"));
                }
            }
        }
        flags
    }

    fn extract_help_subcommands(help: &str) -> BTreeSet<String> {
        let mut cmds = BTreeSet::new();
        let mut in_commands = false;
        for line in help.lines() {
            if line.trim() == "Commands:" {
                in_commands = true;
                continue;
            }
            if in_commands {
                if line.trim().is_empty() || !line.starts_with(' ') {
                    if !line.trim().is_empty() {
                        in_commands = false;
                    }
                    continue;
                }
                // Clap indents top-level command names by 2 spaces (descriptions wrap deeper).
                if line.starts_with("  ")
                    && !line.starts_with("   ")
                    && let Some(name) = line.split_whitespace().next()
                    && name != "help"
                {
                    cmds.insert(name.to_owned());
                }
            }
        }
        cmds
    }

    let doc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/operations.md");
    let doc = fs::read_to_string(&doc_path).unwrap();

    let root_help = run_bin(&["--help"], &[]);
    assert!(
        root_help.status.success(),
        "oxi-auth-server --help failed: {}",
        String::from_utf8_lossy(&root_help.stderr)
    );
    let root_help_text = String::from_utf8_lossy(&root_help.stdout);

    let root_flags = extract_help_long_flags(&root_help_text);
    assert!(
        root_flags.len() >= 45,
        "expected >= 45 top-level flags in --help, found {}",
        root_flags.len()
    );
    for flag in &root_flags {
        assert!(
            doc.contains(&format!("| `{flag}` |")),
            "docs/operations.md is missing top-level flag `{flag}` from `oxi-auth-server --help`"
        );
    }

    let root_subcommands = extract_help_subcommands(&root_help_text);
    assert!(
        root_subcommands.len() >= 10,
        "expected >= 10 subcommands in --help, found {}",
        root_subcommands.len()
    );
    for sub in &root_subcommands {
        let leaf_pattern = format!("| `{sub}` |");
        let group_pattern = format!("| `{sub} ");
        assert!(
            doc.contains(&leaf_pattern) || doc.contains(&group_pattern),
            "docs/operations.md subcommands table is missing `{sub}` from `oxi-auth-server --help`"
        );
    }

    let migrate_help = run_bin(&["migrate", "--help"], &[]);
    assert!(
        migrate_help.status.success(),
        "oxi-auth-server migrate --help failed: {}",
        String::from_utf8_lossy(&migrate_help.stderr)
    );
    let migrate_flags = extract_help_long_flags(&String::from_utf8_lossy(&migrate_help.stdout));
    for flag in &migrate_flags {
        assert!(
            doc.contains(&format!("| `{flag}` |")),
            "docs/operations.md is missing migrate flag `{flag}` from `oxi-auth-server migrate --help`"
        );
    }

    for (args, label) in [
        (&["import-people", "--help"][..], "import-people"),
        (
            &["import-people", "rollback", "--help"][..],
            "import-people rollback",
        ),
    ] {
        let help = run_bin(args, &[]);
        assert!(
            help.status.success(),
            "oxi-auth-server {label} --help failed: {}",
            String::from_utf8_lossy(&help.stderr)
        );
        let flags = extract_help_long_flags(&String::from_utf8_lossy(&help.stdout));
        assert!(!flags.is_empty(), "expected flags in {label} --help");
        for flag in &flags {
            assert!(
                doc.contains(&format!("| `{flag}` |")),
                "docs/operations.md is missing {label} flag `{flag}` from `oxi-auth-server {label} --help`"
            );
        }
    }
}

#[test]
fn rewrap_requires_a_realm_before_opening_files_or_databases() {
    let out = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"))
        .env_clear()
        .args(["rewrap-secrets", "--check"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("OXI_AUTH_DEPLOYMENT_REALM"));
}
