//! Signing keys: several processes, the key file, SIGHUP, and `revoke-key`. The time limits are
//! tested with a movable clock in `oxi-auth-axum`.

use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use oxi_auth_core::keys::{KEY_SYNC_INTERVAL_SECS, KeyDomain, KeyState};
use oxi_auth_core::ports::KeyMetadataStore;
use reqwest::StatusCode;
use serde_json::Value;

use crate::support::{Installation, eventually, kid_of};

#[tokio::test]
async fn revocation_reaches_running_servers_and_survives_a_restart() {
    let site = Installation::with_alice().await;
    site.publish_long_ago(2).await;
    site.write_keys("keys", 1, &[]);
    let one = site.serve("keys").await;
    let two = site.serve("keys").await;
    let old_token = site.sign_in(&one).await;
    assert_eq!(kid_of(&old_token), "k1");

    // Ordinary rotation: both processes re-read the file, tokens of the old key stay valid.
    site.write_keys("keys", 2, &[1]);
    one.signal("HUP");
    two.signal("HUP");
    eventually!(
        "the new key becomes active",
        site.state_of("k2").await == Some(KeyState::Active)
    );
    let new_token = site.sign_in(&one).await;
    assert_eq!(kid_of(&new_token), "k2");
    assert!(one.accepts(&old_token).await && two.accepts(&old_token).await);

    let output = site.revoke(&["--kid", "k1"]);
    assert!(output.status.success(), "{output:?}");
    let revoked = Instant::now();
    eventually!(
        "both servers reject the revoked key",
        !one.accepts(&old_token).await && !two.accepts(&old_token).await
    );
    println!(
        "revoke-key reached both running servers in {:?}",
        revoked.elapsed()
    );
    let printed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(printed["revoked"], true);
    assert_eq!(printed["kid"], "k1");
    assert_eq!(printed["domain"], "access_jwt");
    assert_eq!(printed["previous_state"], "retired");

    // The file still lists the revoked key.
    one.stop();
    let restarted = site.serve("keys").await;
    assert!(!restarted.accepts(&old_token).await);
    assert!(restarted.accepts(&new_token).await);
    assert!(!restarted.publishes("k1").await && !two.publishes("k1").await);
    assert_eq!(restarted.readiness().await.0, StatusCode::OK);
}

#[tokio::test]
async fn unpublished_key_waits_and_replaces_a_revoked_one() {
    let site = Installation::new().await;
    site.write_keys("old", 1, &[]);
    site.write_keys("new", 2, &[1]);
    let old = site.serve("old").await;
    assert_eq!(old.readiness().await.0, StatusCode::OK);

    // A new version with a key nobody has published says why it is not ready.
    let new = site.serve("new").await;
    let (status, reason) = new.readiness().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let seconds = reason
        .strip_prefix("waiting: the new key is published and starts signing in ")
        .and_then(|rest| rest.strip_suffix(" s"))
        .and_then(|seconds| seconds.parse::<i64>().ok());
    assert!(
        seconds.is_some_and(|s| (280..=310).contains(&s)),
        "{reason}"
    );
    eventually!(
        "the journal names the reason",
        new.journal()
            .contains("access_jwt: not ready: the new key is published and starts signing in 3")
    );
    new.stop();
    assert_eq!(old.readiness().await.0, StatusCode::OK);
    assert_eq!(site.state_of("k1").await, Some(KeyState::Active));

    // Emergency: the active key is withdrawn, the replacement signs as soon as it arrives.
    let output = site.revoke(&["--kid", "k1"]);
    assert!(output.status.success(), "{output:?}");
    eventually!(
        "the server without a key is not ready",
        old.readiness().await
            == (
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable: no key is allowed to sign".to_owned()
            )
    );
    site.write_keys("old", 2, &[]);
    old.signal("HUP");
    eventually!(
        "the new key signs",
        old.readiness().await.0 == StatusCode::OK
    );
    assert!(!old.publishes("k1").await && old.publishes("k2").await);

    // A broken file changes nothing, and the journal says where the mistake is.
    crate::support::write_secret_file(
        &site.dir.join("old"),
        r#"{ "access_jwt": "misplaced-secret" }"#,
    );
    old.signal("HUP");
    eventually!(
        "the reason for the rejected reload",
        old.journal()
            .contains("wrong value at line 1 column 34, in access_jwt")
    );
    assert!(!old.journal().contains("misplaced-secret"));
    assert_eq!(old.readiness().await.0, StatusCode::OK);

    let refused = site
        .command()
        .arg("--keyring-file")
        .arg(site.dir.join("old"))
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let printed = String::from_utf8_lossy(&refused.stderr);
    assert!(printed.contains("wrong value at line 1"), "{printed}");
    assert!(!printed.contains("misplaced-secret"));
}

#[tokio::test]
async fn previous_version_kept_for_rollback_goes_on_signing_and_warns_once() {
    let site = Installation::with_alice().await;
    site.write_keys("old", 1, &[]);
    site.write_keys("new", 2, &[1]);
    let old = site.serve("old").await;
    site.publish_long_ago(2).await;
    let new = site.serve("new").await;
    assert_eq!(new.readiness().await.0, StatusCode::OK);
    assert_eq!(site.state_of("k1").await, Some(KeyState::Retired));

    let warning = "access_jwt: still signing with a retired key; it stops in ";
    eventually!("the warning", old.journal().contains(warning));
    tokio::time::sleep(Duration::from_secs(
        2 * KEY_SYNC_INTERVAL_SECS.unsigned_abs(),
    ))
    .await;
    assert_eq!(old.journal().matches(warning).count(), 1);
    assert_eq!(old.readiness().await.0, StatusCode::OK);
    let token = site.sign_in(&old).await;
    assert_eq!(kid_of(&token), "k1");
    assert!(new.accepts(&token).await);
}

#[tokio::test]
async fn revoke_command_asks_before_it_stops_sign_in() {
    let site = Installation::new().await;
    site.publish_long_ago(1).await;
    let now = Utc::now();
    site.store
        .promote_key(KeyDomain::AccessJwt, "k1", now, now)
        .await
        .unwrap();

    let unknown = site.revoke(&["--kid", "k9"]);
    assert!(!unknown.status.success());
    assert!(unknown.stdout.is_empty());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("not found"));

    let refused = site.revoke(&["--kid", "k1"]);
    assert!(!refused.status.success());
    let reason = String::from_utf8_lossy(&refused.stderr).into_owned();
    assert!(
        reason.contains("nobody could sign in") && reason.contains("--force"),
        "{reason}"
    );
    assert_eq!(site.state_of("k1").await, Some(KeyState::Active));

    let first = site.revoke(&["--kid", "k1", "--force"]);
    assert!(first.status.success(), "{first:?}");
    let first: Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(first["previous_state"], "active");
    let repeated = site.revoke(&["--kid", "k1"]);
    assert!(repeated.status.success(), "{repeated:?}");
    let repeated: Value = serde_json::from_slice(&repeated.stdout).unwrap();
    assert_eq!(repeated["previous_state"], "revoked");
    let revoked_at = |value: &Value| {
        value["revoked_at"]
            .as_str()
            .unwrap()
            .parse::<DateTime<Utc>>()
            .unwrap()
    };
    assert_eq!(revoked_at(&repeated), revoked_at(&first));
    assert_eq!(site.state_of("k1").await, Some(KeyState::Revoked));
}
