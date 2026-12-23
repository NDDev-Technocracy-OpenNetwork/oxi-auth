//! Global subscriber installation is isolated in this test binary.
use oxi_auth_axum::telemetry::{
    ComplianceProfile, TelemetryConfig, TelemetryError, TelemetryPerimeter, init,
};
use std::process::Command;

#[test]
fn strict_stderr() {
    if let Ok(profile) = std::env::var("TEST_STRICT_PROFILE") {
        let config = TelemetryConfig::offline(
            "test",
            profile.parse::<ComplianceProfile>().unwrap(),
            TelemetryPerimeter::LocalDefault,
        );
        let _guard = init(&config).unwrap();
        tracing::warn!(
            name: "projection_probe",
            target: "oxi_auth.request",
            method = "GET",
            tenant_id = 123,
            session_id = "private",
            telegram_id = 456,
            build = "192.0.2.1",
            "private 12345678-1234-1234-1234-123456789abc +1 202 555 0142"
        );
        tracing::warn!(target: "private.192.0.2.1", "private");
        return;
    }
    for profile in ["kz-pd-strict", "ru-fz152-strict", "gdpr"] {
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "strict_stderr", "--nocapture"])
            .env("TEST_STRICT_PROFILE", profile)
            .env("RUST_LOG", "warn")
            .output()
            .unwrap();
        assert!(result.status.success());
        let text = String::from_utf8(result.stderr).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["event"], "projection_probe");
        assert_eq!(lines[0]["fields"], serde_json::json!({"method":"GET"}));
        for line in lines {
            assert_eq!(line["message"], "[REDACTED_FREE_TEXT]");
        }
        for hidden in [
            "private",
            "192.0.2.1",
            "12345678",
            "555",
            "tenant_id",
            "session_id",
            "telegram_id",
        ] {
            assert!(!text.contains(hidden));
        }
    }
}

#[test]
fn rejects_occupied_subscriber() {
    let config = TelemetryConfig::offline(
        "test",
        ComplianceProfile::Gdpr,
        TelemetryPerimeter::LocalDefault,
    );
    tracing::subscriber::set_global_default(tracing_subscriber::registry()).unwrap();
    assert!(matches!(init(&config), Err(TelemetryError::Init(_))));
}
