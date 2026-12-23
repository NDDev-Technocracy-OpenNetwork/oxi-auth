//! The command that looks for people whom a newer rule for addresses would no longer find.

use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::support::Installation;

#[tokio::test]
async fn contacts_nobody_would_find_are_reported_without_the_address() {
    let site = Installation::with_alice().await;
    let check = || {
        let output = site.command().arg("check-contacts").output().unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let error = String::from_utf8(output.stderr).unwrap();
        (output.status.success(), report, error)
    };
    let (sound, report, _) = check();
    assert!(sound);
    assert_eq!(report, json!({ "checked": 1, "wrong": [] }));

    // What an older rule could have written.
    let mut connection = PgConnection::connect(&site.database.identity_dsn)
        .await
        .unwrap();
    let mut tx = connection.begin().await.unwrap();
    sqlx::query("SELECT set_config('role', 'auth_identity', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let broken: Uuid =
        sqlx::query_scalar("UPDATE auth.contact SET value_key = upper(value_key) RETURNING id")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    let (sound, report, error) = check();
    assert!(!sound);
    let wrong = json!([{ "contact_id": broken, "reason": "contact_stored_key_outdated" }]);
    assert_eq!(report, json!({ "checked": 1, "wrong": wrong }));
    assert!(!error.contains('@') && error.contains("wrong lookup keys: 1"));
}
