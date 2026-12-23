//! Integration tests of `oxi-auth-server doctor [--json]` against real PostgreSQL 19.

#[path = "../../../crates/oxi-auth-axum/tests/support/infra.rs"]
mod infra;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use chrono::{Duration, Utc};
use oxi_auth_core::contact::Email;
use oxi_auth_core::keys::{Ed25519KeyPair, KeyDomain, KeyState};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::people::{NewContact, NewMembership, NewName, NewPerson, StartingRole};
use oxi_auth_core::ports::{
    FactorStore, KeyMetadataStore, NewOrganization, PeopleStore, PlaceStore, SigningKeyMetadata,
};
use oxi_auth_core::secret::{SealingKey, SealingKeyRing};
use oxi_auth_core::totp::{PendingTotpEnrollment, TotpAlgorithm, TotpSecret};
use oxi_auth_pg::PgAuthStore;
use serde_json::{Value, json};
use uuid::Uuid;

use infra::{SharedInfra, TestDatabase};

const BREACH_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/oxi-auth-providers/testdata/breached-test.bin"
);

const ACCESS_SEED_SENTINEL: &str =
    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
const ID_SEED_SENTINEL: &str = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
const SEALING_KEY_SENTINEL: &str =
    "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef";
const REFRESH_KEY_SENTINEL: &str =
    "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const SALT_SENTINEL: &str = "DoctorPseudonymSaltSentinel_7a6b5c4d";
const DB_PASSWORD_SENTINEL: &str = "DoctorPgSecretPasswordSentinel_99887766";

fn write_file_mode(path: &Path, content: &str, mode: u32) {
    std::fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
}

fn assert_no_secret_leaks(output: &Output, context: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    for (stream_name, text) in [("stdout", stdout.as_ref()), ("stderr", stderr.as_ref())] {
        for sentinel in [
            ACCESS_SEED_SENTINEL,
            ID_SEED_SENTINEL,
            SEALING_KEY_SENTINEL,
            REFRESH_KEY_SENTINEL,
            SALT_SENTINEL,
            DB_PASSWORD_SENTINEL,
        ] {
            assert!(
                !text.contains(sentinel),
                "{context}: {stream_name} leaked secret sentinel `{sentinel}`:\n{text}"
            );
        }
    }
}

/// Live test fixture. `database` MUST stay last so pools drop before the temporary database.
struct DoctorSite {
    dir: PathBuf,
    door_dir: PathBuf,
    store: PgAuthStore,
    database: TestDatabase,
}

impl Drop for DoctorSite {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl DoctorSite {
    async fn start() -> Self {
        oxi_auth_axum::telemetry::install_aws_lc_provider().unwrap();
        let infra = SharedInfra::get().await;
        let database = infra.create_database().await;
        let store = database.connect(4, 4).await;
        let dir = std::env::temp_dir().join(format!("oxi-auth-doctor-{}", Uuid::now_v7().simple()));
        let door_dir = dir.join("door");
        std::fs::create_dir_all(&door_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&door_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        }

        let keys = json!({
            "access_jwt": { "active_kid": "doc-access-1", "active_seed_hex": ACCESS_SEED_SENTINEL },
            "id_jwt": { "active_kid": "doc-id-1", "active_seed_hex": ID_SEED_SENTINEL },
            "sealing_keys": { "active_key_id": "doc-seal-1", "active_key_hex": SEALING_KEY_SENTINEL },
            "refresh_keys": { "active_key_id": "doc-refresh-1", "active_key_hex": REFRESH_KEY_SENTINEL }
        });
        write_file_mode(&dir.join("keys.json"), &keys.to_string(), 0o600);
        write_file_mode(&dir.join("salt"), SALT_SENTINEL, 0o600);

        Self {
            dir,
            door_dir,
            store,
            database,
        }
    }

    fn run_doctor(&self, extra_args: &[&str], env_overrides: &[(&str, &str)]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"));
        cmd.env_clear()
            .env("OXI_AUTH_SCHEMA", "auth")
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("OXI_AUTH_DATABASE_URL", &self.database.tenant_dsn)
            .env(
                "OXI_AUTH_IDENTITY_DATABASE_URL",
                &self.database.identity_dsn,
            )
            .env("OXI_AUTH_KEYRING_FILE", self.dir.join("keys.json"))
            .env("OXI_AUTH_PSEUDONYM_SALT_FILE", self.dir.join("salt"))
            .env("OXI_AUTH_BREACH_FILE", BREACH_FILE)
            .env("OXI_AUTH_DEPLOYMENT_REALM", "doctor-realm")
            .env("OXI_AUTH_ISSUER", "https://auth.example.org")
            .env("OXI_AUTH_AUDIENCE", "https://api.example.org")
            .env("OXI_AUTH_RP_ID", "auth.example.org")
            .env("OXI_AUTH_RP_ORIGIN", "https://auth.example.org")
            .env(
                "OXI_AUTH_OPERATOR_SOCKET",
                self.door_dir.join("operator.sock"),
            );
        for (k, v) in env_overrides {
            if v.is_empty() {
                cmd.env_remove(k);
            } else {
                cmd.env(k, v);
            }
        }
        cmd.arg("doctor");
        cmd.args(extra_args);
        cmd.output().expect("spawn oxi-auth-server doctor")
    }
}

fn find_check<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("missing check `{id}` in report: {report}"))
}

#[tokio::test]
async fn doctor_verifies_healthy_deployment_and_catches_perms_totp_cookie_db_and_revoked_key() {
    let site = DoctorSite::start().await;
    for key in [
        "OXI_AUTH_DEPLOYMENT_REALM",
        "OXI_AUTH_ISSUER",
        "OXI_AUTH_AUDIENCE",
    ] {
        let out = site.run_doctor(&["--json"], &[(key, "")]);
        assert_no_secret_leaks(&out, key);
        assert!(!out.status.success());
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["ok"], false);
        assert_eq!(
            find_check(&report, "startup_config")["code"],
            "invalid_startup_config"
        );
    }

    // 1. Healthy deployment: `--json` exits 0 with `ok: true` and all checks clean.
    let ok_json_out = site.run_doctor(&["--json"], &[]);
    assert_no_secret_leaks(&ok_json_out, "healthy --json");
    assert!(
        ok_json_out.status.success(),
        "expected exit 0 on healthy doctor --json; stdout={} stderr={}",
        String::from_utf8_lossy(&ok_json_out.stdout),
        String::from_utf8_lossy(&ok_json_out.stderr)
    );
    let report: Value = serde_json::from_slice(&ok_json_out.stdout).expect("valid doctor JSON");
    assert_eq!(report["ok"], true, "{report}");
    for id in [
        "startup_config",
        "secret_file_permissions",
        "operator_door_permissions",
        "erasure_coverage",
        "breach_file",
        "keyring_file",
        "passkey_config",
        "deployment_realm",
        "pseudonym_salt",
        "token_and_session_ttls",
        "signing_key_rings",
        "cookie_budget",
        "sign_in_rules",
        "database_and_migrations",
        "erasure_readiness",
        "sealed_totp_samples",
        "signing_keys_database",
    ] {
        let status = find_check(&report, id)["status"].as_str().unwrap();
        assert!(
            matches!(status, "pass" | "warn"),
            "expected {id} to pass or warn, got {status}: {report}"
        );
    }

    // Human table mode also exits 0 and prints a readable summary.
    let ok_table_out = site.run_doctor(&[], &[]);
    assert_no_secret_leaks(&ok_table_out, "healthy table");
    assert!(ok_table_out.status.success());
    let table_text = String::from_utf8_lossy(&ok_table_out.stdout);
    assert!(table_text.contains("Result: OK"), "{table_text}");

    // 2. World-readable keyring file (`0644`) fails `secret_file_permissions` with non-zero exit.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            site.dir.join("keys.json"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let bad_key_perm = site.run_doctor(&["--json"], &[]);
        assert_no_secret_leaks(&bad_key_perm, "bad keyring perms");
        assert!(!bad_key_perm.status.success(), "0644 keyring must fail");
        let parsed: Value = serde_json::from_slice(&bad_key_perm.stdout).unwrap();
        assert_eq!(parsed["ok"], false);
        assert_eq!(
            find_check(&parsed, "secret_file_permissions")["status"],
            "fail"
        );
        assert_eq!(
            find_check(&parsed, "secret_file_permissions")["code"],
            "secret_file_permissions_too_open"
        );
        std::fs::set_permissions(
            site.dir.join("keys.json"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }

    // 3. Overly permissive OperatorDoor directory (`0777`) and socket mode (`0666`) both fail.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;

        std::fs::set_permissions(&site.door_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let bad_dir = site.run_doctor(&["--json"], &[]);
        assert!(!bad_dir.status.success(), "0777 OperatorDoor dir must fail");
        let parsed: Value = serde_json::from_slice(&bad_dir.stdout).unwrap();
        assert_eq!(
            find_check(&parsed, "operator_door_permissions")["code"],
            "operator_door_dir_permissions_too_open"
        );

        std::fs::set_permissions(&site.door_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let sock_path = site.door_dir.join("operator.sock");
        let _listener = UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let bad_sock = site.run_doctor(&["--json"], &[]);
        assert!(
            !bad_sock.status.success(),
            "0666 OperatorDoor socket must fail"
        );
        let parsed: Value = serde_json::from_slice(&bad_sock.stdout).unwrap();
        assert_eq!(
            find_check(&parsed, "operator_door_permissions")["code"],
            "operator_door_socket_permissions_invalid"
        );
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o660)).unwrap();
        let ok_sock = site.run_doctor(&["--json"], &[]);
        assert!(
            ok_sock.status.success(),
            "0660 OperatorDoor socket must pass"
        );
        drop(_listener);
        let _ = std::fs::remove_file(&sock_path);
    }

    // 4. Oversized `--issuer` overflowing 4096 B browser cookie budget fails `cookie_budget`.
    let huge_issuer = format!("https://auth.example.org/{}", "q".repeat(3000));
    let cookie_fail = site.run_doctor(&["--json"], &[("OXI_AUTH_ISSUER", &huge_issuer)]);
    assert_no_secret_leaks(&cookie_fail, "cookie budget overflow");
    assert!(!cookie_fail.status.success());
    let parsed: Value = serde_json::from_slice(&cookie_fail.stdout).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(
        find_check(&parsed, "cookie_budget")["code"],
        "cookie_budget_exceeded"
    );

    // 5. Stored TOTP secret sealed under `doctor-realm` fails when doctor runs with `other-realm`.
    let tenant = Uuid::now_v7();
    let now = Utc::now();
    site.store
        .create_organization(
            NewOrganization {
                tenant_id: tenant,
                kind: "organization".to_owned(),
                name: "DoctorOrg".to_owned(),
                allow_self_signup: false,
            },
            now,
        )
        .await
        .unwrap();
    let member = site
        .store
        .create_member(
            NewPerson {
                display_name: Some(NewName {
                    text: "Alice".to_owned(),
                    confirmed: true,
                }),
                locale: Some("en".to_owned()),
                contacts: vec![NewContact::imported(
                    Email::parse("alice.doctor@example.org").unwrap().into(),
                    now,
                )],
                password_hash: None,
            },
            NewMembership {
                tenant_id: tenant,
                requires_second_factor: false,
                role: Some(StartingRole::OwnerByServer),
            },
            now,
        )
        .await
        .unwrap();
    let sealing_ring =
        SealingKeyRing::new(SealingKey::from_hex("doc-seal-1", SEALING_KEY_SENTINEL).unwrap());
    let envelope = TotpSecret::generate(TotpAlgorithm::Sha1)
        .seal_at_rest(&sealing_ring, "doctor-realm", member.person_id, 1)
        .unwrap();
    let enroll_id = Uuid::now_v7();
    site.store
        .stage_pending_totp(PendingTotpEnrollment {
            enrollment_id: enroll_id,
            person_id: member.person_id,
            next_credential_version: 1,
            algorithm: TotpAlgorithm::Sha1,
            encrypted_seed: envelope,
            recovery_code_hashes: vec!["h1".to_owned()],
            created_at: now,
            expires_at: now + Duration::minutes(15),
        })
        .await
        .unwrap();
    site.store
        .confirm_pending_totp(member.person_id, enroll_id, 1, &Occasion::at(now))
        .await
        .unwrap();

    let realm_fail = site.run_doctor(&["--json"], &[("OXI_AUTH_DEPLOYMENT_REALM", "wrong-realm")]);
    assert_no_secret_leaks(&realm_fail, "wrong realm totp");
    assert!(!realm_fail.status.success());
    let parsed: Value = serde_json::from_slice(&realm_fail.stdout).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(
        find_check(&parsed, "sealed_totp_samples")["code"],
        "unreadable_sealed_totp"
    );

    // 6. Revoked active signing key in PostgreSQL fails `signing_keys_database`.
    let access_pair =
        Ed25519KeyPair::from_seed_hex("doc-access-1", KeyDomain::AccessJwt, ACCESS_SEED_SENTINEL)
            .unwrap();
    site.store
        .upsert_key_metadata(SigningKeyMetadata {
            kid: "doc-access-1".to_owned(),
            domain: KeyDomain::AccessJwt,
            public_x_b64: access_pair.public_key_base64url(),
            state: KeyState::Revoked,
            set_generation: 1,
            created_at: now,
            promoted_at: None,
            retired_at: None,
            revoked_at: Some(now),
        })
        .await
        .unwrap();
    let revoked_fail = site.run_doctor(&["--json"], &[]);
    assert_no_secret_leaks(&revoked_fail, "revoked key in db");
    assert!(!revoked_fail.status.success());
    let parsed: Value = serde_json::from_slice(&revoked_fail.stdout).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(
        find_check(&parsed, "signing_keys_database")["code"],
        "signing_key_retired_or_revoked"
    );

    // 7. Mismatched WebAuthn RP ID / RP Origin fails `passkey_config` while still checking DB.
    let rp_mismatch = site.run_doctor(&["--json"], &[("OXI_AUTH_RP_ID", "localhost")]);
    assert_no_secret_leaks(&rp_mismatch, "mismatched rp_id");
    assert!(!rp_mismatch.status.success());
    let parsed: Value = serde_json::from_slice(&rp_mismatch.stdout).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(
        find_check(&parsed, "passkey_config")["code"],
        "invalid_passkey_config"
    );
    assert_eq!(
        find_check(&parsed, "database_and_migrations")["status"],
        "pass"
    );

    // 8. Unreachable DB with password sentinel still prints clean JSON and leaks zero secrets!
    let bad_dsn = format!("postgres://app:{DB_PASSWORD_SENTINEL}@127.0.0.1:1/auth");
    let db_fail = site.run_doctor(&["--json"], &[("OXI_AUTH_DATABASE_URL", &bad_dsn)]);
    assert_no_secret_leaks(&db_fail, "unreachable db");
    assert!(!db_fail.status.success());
    let parsed: Value = serde_json::from_slice(&db_fail.stdout).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(
        find_check(&parsed, "database_and_migrations")["status"],
        "fail"
    );

    // 9. Trusted origin containing embedded user:password AND missing sign-in rules file path
    //    must fail cleanly without leaking credentials, filesystem paths, or raw OS errors.
    let missing_rules_path = "/nonexistent/doctor-secret-dir-sentinel/sign-in-rules.json";
    let leak_probe = site.run_doctor(
        &["--json"],
        &[
            (
                "OXI_AUTH_TRUSTED_ORIGINS",
                "https://alice:supersecret@example.com",
            ),
            ("OXI_AUTH_SIGN_IN_RULES_FILE", missing_rules_path),
        ],
    );
    assert_no_secret_leaks(&leak_probe, "trusted origin creds and missing rules path");
    assert!(!leak_probe.status.success());
    let parsed: Value = serde_json::from_slice(&leak_probe.stdout).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(find_check(&parsed, "startup_config")["status"], "fail");
    assert_eq!(
        find_check(&parsed, "startup_config")["code"],
        "invalid_startup_config"
    );
    assert_eq!(find_check(&parsed, "sign_in_rules")["status"], "fail");
    assert_eq!(
        find_check(&parsed, "sign_in_rules")["code"],
        "invalid_sign_in_rules"
    );

    let stdout = String::from_utf8_lossy(&leak_probe.stdout);
    let stderr = String::from_utf8_lossy(&leak_probe.stderr);
    let debug = format!("{parsed:?}");
    for (surface, text) in [
        ("stdout", stdout.as_ref()),
        ("stderr", stderr.as_ref()),
        ("debug", debug.as_str()),
    ] {
        for forbidden in [
            "supersecret",
            "alice",
            missing_rules_path,
            "doctor-secret-dir-sentinel",
            "sign-in-rules.json",
            "os error",
            "No such file",
        ] {
            assert!(
                !text.contains(forbidden),
                "doctor --json {surface} leaked `{forbidden}`:\n{text}"
            );
        }
    }
}

#[tokio::test]
async fn doctor_enforces_unified_4096_byte_cookie_budget_for_mldsa44_and_mldsa65() {
    let site = DoctorSite::start().await;
    for key in [
        "OXI_AUTH_DEPLOYMENT_REALM",
        "OXI_AUTH_ISSUER",
        "OXI_AUTH_AUDIENCE",
    ] {
        let out = site.run_doctor(&["--json"], &[(key, "")]);
        assert_no_secret_leaks(&out, key);
        assert!(!out.status.success());
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["ok"], false);
        assert_eq!(
            find_check(&report, "startup_config")["code"],
            "invalid_startup_config"
        );
    }

    let write_pqc_keys = |alg: &str, kid: &str| {
        let keys = json!({
            "access_jwt": { "alg": alg, "active_kid": kid, "active_seed_hex": ACCESS_SEED_SENTINEL },
            "id_jwt": { "active_kid": "doc-id-1", "active_seed_hex": ID_SEED_SENTINEL },
            "sealing_keys": { "active_key_id": "doc-seal-1", "active_key_hex": SEALING_KEY_SENTINEL },
            "refresh_keys": { "active_key_id": "doc-refresh-1", "active_key_hex": REFRESH_KEY_SENTINEL }
        });
        write_file_mode(&site.dir.join("keys.json"), &keys.to_string(), 0o600);
    };

    // 1. Compact ML-DSA-44 + --access-token-cookie passes doctor (ok: true, cookie_budget warn/pass).
    write_pqc_keys("ML-DSA-44", "access-2026-12");
    let ok_44 = site.run_doctor(
        &["--json"],
        &[
            ("OXI_AUTH_ISSUER", "https://auth.example.test"),
            ("OXI_AUTH_AUDIENCE", "oxi-api"),
            ("OXI_AUTH_ACCESS_TOKEN_COOKIE", "__Host-oxi_access"),
        ],
    );
    assert_no_secret_leaks(&ok_44, "compact ML-DSA-44 doctor");
    assert!(
        ok_44.status.success(),
        "compact ML-DSA-44 doctor must exit 0; stdout={} stderr={}",
        String::from_utf8_lossy(&ok_44.stdout),
        String::from_utf8_lossy(&ok_44.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok_44.stdout).unwrap();
    assert_eq!(parsed["ok"], true, "{parsed}");
    assert!(matches!(
        find_check(&parsed, "cookie_budget")["status"].as_str(),
        Some("pass" | "warn")
    ));

    // 2. Oversized issuer with ML-DSA-44 + --access-token-cookie FAILS doctor fail-closed!
    let long_44 = site.run_doctor(
        &["--json"],
        &[
            (
                "OXI_AUTH_ISSUER",
                "https://auth.very-long-production-subdomain.example.org/tenant",
            ),
            ("OXI_AUTH_AUDIENCE", "oxi-api"),
            ("OXI_AUTH_ACCESS_TOKEN_COOKIE", "__Host-oxi_access"),
        ],
    );
    assert_no_secret_leaks(&long_44, "long issuer ML-DSA-44 doctor");
    assert!(
        !long_44.status.success(),
        "oversized issuer with ML-DSA-44 cookie must fail doctor"
    );
    let parsed: Value = serde_json::from_slice(&long_44.stdout).unwrap();
    assert_eq!(parsed["ok"], false, "{parsed}");
    assert_eq!(find_check(&parsed, "cookie_budget")["status"], "fail");
    assert_eq!(
        find_check(&parsed, "cookie_budget")["code"],
        "cookie_budget_exceeded"
    );

    // 3. ML-DSA-65 + --access-token-cookie ALWAYS fails doctor with cookie_budget_exceeded.
    write_pqc_keys("ML-DSA-65", "access-65-1");
    let fail_65 = site.run_doctor(
        &["--json"],
        &[
            ("OXI_AUTH_ISSUER", "https://auth.example.test"),
            ("OXI_AUTH_AUDIENCE", "oxi-api"),
            ("OXI_AUTH_ACCESS_TOKEN_COOKIE", "__Host-oxi_access"),
        ],
    );
    assert_no_secret_leaks(&fail_65, "ML-DSA-65 cookie doctor");
    assert!(
        !fail_65.status.success(),
        "ML-DSA-65 with access-token cookie must fail doctor"
    );
    let parsed: Value = serde_json::from_slice(&fail_65.stdout).unwrap();
    assert_eq!(parsed["ok"], false, "{parsed}");
    assert_eq!(find_check(&parsed, "cookie_budget")["status"], "fail");
    assert_eq!(
        find_check(&parsed, "cookie_budget")["code"],
        "cookie_budget_exceeded"
    );

    // 4. ML-DSA-65 WITHOUT --access-token-cookie (header-only Bearer/DPoP) passes doctor cleanly.
    let ok_65_header = site.run_doctor(
        &["--json"],
        &[
            ("OXI_AUTH_ISSUER", "https://auth.example.test"),
            ("OXI_AUTH_AUDIENCE", "oxi-api"),
        ],
    );
    assert_no_secret_leaks(&ok_65_header, "ML-DSA-65 header-only doctor");
    assert!(
        ok_65_header.status.success(),
        "ML-DSA-65 header-only doctor must exit 0; stdout={} stderr={}",
        String::from_utf8_lossy(&ok_65_header.stdout),
        String::from_utf8_lossy(&ok_65_header.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok_65_header.stdout).unwrap();
    assert_eq!(parsed["ok"], true, "{parsed}");
    assert_eq!(
        find_check(&parsed, "cookie_budget")["code"],
        "cookie_budget_header_only"
    );
}
