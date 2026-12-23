//! The real server binary and its file of breached passwords. Everything here is decided before
//! the first connection to a database.

#[path = "../../../tests/i18n/mod.rs"]
mod test_text;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use uuid::Uuid;

const TEST_FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/oxi-auth-providers/testdata/breached-test.bin"
);

struct TempFile(PathBuf);

impl TempFile {
    fn new(content: &[u8]) -> Self {
        let path = std::env::temp_dir().join(format!("server-{}", Uuid::now_v7().simple()));
        fs::write(&path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn server(args: &[&str], breach_file: Option<&str>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"));
    command
        .env_clear()
        .env("OXI_AUTH_SCHEMA", "auth")
        .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
        .env("OXI_AUTH_ISSUER", "https://auth.example.test")
        .env("OXI_AUTH_AUDIENCE", "oxi-api")
        .env(
            "OXI_AUTH_DATABASE_URL",
            "postgres://runtime:pass@127.0.0.1:1/auth",
        )
        .env("OXI_AUTH_SHARED_LOGIN", "true")
        .env("OXI_AUTH_RESIDENCY", "kz-pd-strict")
        .env("OXI_AUTH_SERVICE_NAME", "northwind-club")
        .args(args);
    if let Some(path) = breach_file {
        command.env("OXI_AUTH_BREACH_FILE", path);
    }
    command.output().unwrap()
}

fn refusal(output: &Output) -> String {
    assert!(!output.status.success());
    String::from_utf8(output.stderr.clone()).unwrap()
}

#[test]
fn the_server_refuses_to_start_without_a_sound_file() {
    let error = refusal(&server(&[], None));
    assert!(error.contains("OXI_AUTH_BREACH_FILE"), "{error}");

    let error = refusal(&server(&[], Some("/nonexistent/breached.bin")));
    assert!(error.contains("does not exist"), "{error}");

    let good = fs::read(TEST_FILE).unwrap();
    let cut = TempFile::new(&good[..good.len() - 1]);
    let error = refusal(&server(&[], Some(cut.path())));
    assert!(error.contains("it was cut or extended"), "{error}");

    let mut changed = good;
    let middle = changed.len() - 50;
    changed[middle] ^= 1;
    let changed = TempFile::new(&changed);
    let error = refusal(&server(&[], Some(changed.path())));
    assert!(error.contains("damaged"), "{error}");
}

#[test]
fn a_smallest_password_length_below_8_stops_the_start() {
    let start =
        |length: &str| refusal(&server(&["--password-min-length", length], Some(TEST_FILE)));
    let error = start("7");
    assert!(error.contains("OXI_AUTH_PASSWORD_MIN_LENGTH"), "{error}");
    // Goes past the length and stops at the next missing setting.
    let error = start("12");
    assert!(error.contains("OXI_AUTH_KEYRING_FILE"), "{error}");
}

#[test]
fn every_start_reports_the_file_and_warns_about_a_test_list() {
    // Goes past the file and stops at the next missing setting.
    let log = refusal(&server(&[], Some(TEST_FILE)));
    assert!(log.contains("OXI_AUTH_KEYRING_FILE"), "{log}");

    let line = log
        .lines()
        .find(|line| line.starts_with(r#"{"breached_passwords""#))
        .unwrap();
    let report: serde_json::Value = serde_json::from_str(line).unwrap();
    let report = &report["breached_passwords"];
    assert_eq!(report["list"], "test");
    assert_eq!(report["entries"], 6);
    assert_eq!(report["threshold"], 1);
    assert!(report["collected_at"].is_string());
    assert_eq!(report["sha256"].as_str().unwrap().len(), 64);
    assert!(report["warning"].as_str().unwrap().contains("test list"));
    assert!(log.contains(r#""level":"WARN""#), "{log}");
}

#[test]
fn the_first_owner_password_is_checked_like_any_other() {
    let bootstrap = |password: &str| {
        let secret = TempFile::new(password.as_bytes());
        refusal(&server(
            &[
                "bootstrap",
                "--tenant-name",
                "Northwind",
                "--admin-identifier",
                "alex.m@example.org",
                "--admin-password-file",
                secret.path(),
            ],
            Some(TEST_FILE),
        ))
    };
    for (password, reason) in [
        (crate::test_text::get("layout_sequence"), "keyboard"),
        (
            crate::test_text::get("second_layout_sequence"),
            "common words",
        ),
        ("111111111111112", "repeats"),
        ("Northwind2026", "name of the account or the service"),
        ("Northwind2026Club", "name of the account or the service"),
        ("every good boy deserves fudge", "known breach"),
    ] {
        let error = bootstrap(password);
        assert!(error.contains("initial admin password rejected"), "{error}");
        assert!(error.contains(reason), "{password}: {error}");
        for secret in [password, "alexm", "Northwind", "Northwind"] {
            assert!(!error.contains(secret), "{error}");
        }
    }
    // A good password gets as far as the database, which is not there.
    let error = bootstrap("copper lantern quiet river");
    assert!(!error.contains("password rejected"), "{error}");
    assert!(error.contains("PostgreSQL"), "{error}");
}

#[test]
fn the_production_guide_checks_the_list_kind_and_the_embedded_checksum() {
    let guide = include_str!("../../../docs/connect.md");
    let section = guide
        .split_once("**Prebuilt production filter.**")
        .expect("the guide covers managed deployments")
        .1
        .split_once("**Create the first owner.**")
        .unwrap()
        .0;
    let args = ["breach-file", "check", "--file"];
    assert!(section.contains(&args.join(" ")));
    assert!(section.contains("breached_passwords.list"));
    assert!(section.contains("breached_passwords.sha256"));
    let checked = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"))
        .env_clear()
        .args(args)
        .arg(TEST_FILE)
        .output()
        .unwrap();
    // A valid test file passes the integrity check but must fail production admission.
    assert!(checked.status.success());
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    let info = &report["breached_passwords"];
    let bytes = fs::read(TEST_FILE).unwrap();
    assert_eq!(info["list"], "test");
    assert_eq!(info["file_bytes"], bytes.len());
    assert_eq!(info["sha256"], hex::encode(&bytes[bytes.len() - 32..]));
}

#[test]
fn the_file_command_needs_no_server_settings() {
    let out = std::env::temp_dir().join(format!("list-{}.bin", Uuid::now_v7().simple()));
    let words = TempFile::new("copper lantern quiet river\n".as_bytes());
    let made = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"))
        .env_clear()
        .env("OXI_AUTH_SCHEMA", "auth")
        .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
        .env("OXI_AUTH_ISSUER", "https://auth.example.test")
        .env("OXI_AUTH_AUDIENCE", "oxi-api")
        .args([
            "breach-file",
            "test-list",
            "--passwords",
            words.path(),
            "--out",
        ])
        .arg(&out)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let checked = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"))
        .env_clear()
        .env("OXI_AUTH_SCHEMA", "auth")
        .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
        .env("OXI_AUTH_ISSUER", "https://auth.example.test")
        .env("OXI_AUTH_AUDIENCE", "oxi-api")
        .args(["breach-file", "check", "--file"])
        .arg(&out)
        .output()
        .unwrap();
    fs::remove_file(&out).unwrap();
    assert!(checked.status.success(), "{checked:?}");
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(report["breached_passwords"]["entries"], 1);
}
