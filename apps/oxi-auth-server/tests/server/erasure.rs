//! Live CLI tests for erasure operator commands (`confirm-holds`, `clear-recovery-stop`,
//! `recover --copy-made-at`) including telemetry initialization and fail-closed invariants.

use std::collections::BTreeMap;

use chrono::{Duration, SubsecRound, Utc};
use oxi_auth_core::code::Code;
use oxi_auth_core::contact::Email;
use oxi_auth_core::erasure::{By, Grace, SealWith};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson};
use oxi_auth_core::ports::{ErasureAsk, ErasureStore, PeopleStore};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::support::Installation;

#[tokio::test]
async fn erasure_cli_confirm_holds_clear_stop_emits_telemetry_and_refuses_unreadable_and_future() {
    let site = Installation::with_alice().await;
    let now = Utc::now().trunc_subsecs(6);

    // Create a non-owner member and start a waiting erasure.
    let member = site
        .store
        .create_member(
            NewPerson {
                contacts: vec![NewContact::imported(
                    Email::parse("cli-erasure@example.test").unwrap().into(),
                    now,
                )],
                ..NewPerson::default()
            },
            NewMembership {
                tenant_id: site.tenant,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    let erasure_id = Uuid::new_v4();
    site.store
        .request_erasure(
            ErasureAsk {
                id: erasure_id,
                person: member.person_id,
                by: By::Operator,
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();

    // Start a recovery and restart waiting requests so `erasure_id` needs `confirm-holds`.
    let rec_id = Uuid::now_v7();
    site.store
        .begin_recovery(rec_id, now - Duration::minutes(10), now)
        .await
        .unwrap();
    site.store
        .restart_waiting_for_recovery(rec_id, now)
        .await
        .unwrap();
    assert!(
        !site
            .store
            .find_erasure(erasure_id)
            .await
            .unwrap()
            .unwrap()
            .erasure
            .after_restore()
            .unwrap()
            .holds_confirmed
    );

    // 1. `confirm-holds` unblocks the restarted waiting erasure!
    let confirm_out = site
        .command()
        .args([
            "confirm-holds",
            "--erasure-id",
            &erasure_id.to_string(),
            "--recovery-id",
            &rec_id.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        confirm_out.status.success(),
        "confirm-holds failed: {}",
        String::from_utf8_lossy(&confirm_out.stderr)
    );
    let confirm_json: Value = serde_json::from_str(
        String::from_utf8(confirm_out.stdout)
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(confirm_json["confirmed"], true, "{confirm_json}");
    assert_eq!(confirm_json["erasure_id"], erasure_id.to_string());
    assert_eq!(confirm_json["recovery_id"], rec_id.to_string());
    assert!(
        site.store
            .find_erasure(erasure_id)
            .await
            .unwrap()
            .unwrap()
            .erasure
            .after_restore()
            .unwrap()
            .holds_confirmed
    );
    // Sealing past the restarted grace window now succeeds!
    site.store
        .seal_erasure(
            erasure_id,
            SealWith {
                kept: member.person_id,
                joined: vec![],
                people: Code::fixed("auth"),
                project: BTreeMap::from([(member.person_id, BTreeMap::new())]),
            },
            now + Duration::hours(1),
        )
        .await
        .unwrap();

    // 2. `clear-recovery-stop` strictly refuses `ReplayStop::Unreadable`.
    let mut conn = PgConnection::connect(&site.database.identity_dsn)
        .await
        .unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('role', 'auth_identity', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE auth.erasure_recovery SET stop = $2 WHERE id = $1")
        .bind(rec_id)
        .bind(json!({
            "kind": "unreadable_damaged",
            "place": "chain/00000000000000000007",
            "message": "signature mismatch"
        }))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let refuse_unreadable = site
        .command()
        .args([
            "clear-recovery-stop",
            "--recovery-id",
            &rec_id.to_string(),
            "--note",
            "inc-attempt-bypass",
        ])
        .output()
        .unwrap();
    assert!(!refuse_unreadable.status.success());
    let refuse_stderr = String::from_utf8_lossy(&refuse_unreadable.stderr);
    assert!(
        refuse_stderr.contains("acknowledge-journal-damage"),
        "{refuse_stderr}"
    );

    // 3. `clear-recovery-stop` succeeds on `ReplayStop::TooShort`, emits Layer-0 tracing event
    //    `erasure_recovery_stop_cleared` to stderr (telemetry initialized!), prints `--note` in
    //    JSON, and durably records `erasure.recovery_stop_cleared` in `event_outbox`.
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('role', 'auth_identity', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE auth.erasure_recovery SET stop = $2 WHERE id = $1")
        .bind(rec_id)
        .bind(json!({
            "kind": "too_short",
            "complete_since": now,
            "copy_made_at": now - Duration::minutes(10),
        }))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let clear_ok = site
        .command()
        .args([
            "clear-recovery-stop",
            "--recovery-id",
            &rec_id.to_string(),
            "--note",
            "inc-2026-12-22-newer-backup-restored",
        ])
        .output()
        .unwrap();
    assert!(
        clear_ok.status.success(),
        "clear-recovery-stop failed: {}",
        String::from_utf8_lossy(&clear_ok.stderr)
    );
    let clear_stderr = String::from_utf8(clear_ok.stderr).unwrap();
    let has_clear_event = clear_stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .any(|line| line["event"] == "erasure_recovery_stop_cleared");
    assert!(
        has_clear_event,
        "expected Layer-0 telemetry event `erasure_recovery_stop_cleared` on stderr:\n{clear_stderr}"
    );
    let clear_json: Value = serde_json::from_str(
        String::from_utf8(clear_ok.stdout)
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(clear_json["cleared"], true, "{clear_json}");
    assert_eq!(clear_json["note"], "inc-2026-12-22-newer-backup-restored");

    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('role', 'auth_identity', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    let stored_note: String = sqlx::query_scalar(
        "SELECT body->>'note' FROM auth.event_outbox \
         WHERE event = 'erasure.recovery_stop_cleared' ORDER BY at DESC LIMIT 1",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(stored_note, "inc-2026-12-22-newer-backup-restored");

    // 4. Starting the server with `--erasure-journal-file` and WITHOUT `--erasure-base-mark` MUST
    //    fail closed immediately instead of reading `erasure_base.mark` from the database itself.
    site.write_keys("keys.json", 1, &[]);
    let dummy_journal = site.dir.join("journal.json");
    std::fs::write(&dummy_journal, "{}").unwrap();
    let missing_mark = site
        .command()
        .args(["--rp-origin", "http://localhost:8085"])
        .arg("--keyring-file")
        .arg(site.dir.join("keys.json"))
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .arg("--erasure-journal-file")
        .arg(&dummy_journal)
        .output()
        .unwrap();
    assert!(
        !missing_mark.status.success(),
        "server must refuse starting with erasure journal without explicit base mark"
    );
    let missing_mark_stderr = String::from_utf8_lossy(&missing_mark.stderr);
    assert!(
        missing_mark_stderr.contains("OXI_AUTH_ERASURE_BASE_MARK"),
        "expected missing base mark error:\n{missing_mark_stderr}"
    );

    // 5. Unsanitized rogue place in `erasure_recovery.stop` MUST NOT echo raw PII to CLI stderr.
    let rogue_pii = "secret.victim@leaked.example";
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("SELECT set_config('role', 'auth_identity', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("UPDATE auth.erasure_recovery SET stop = $2 WHERE id = $1")
        .bind(rec_id)
        .bind(json!({
            "kind": "unreadable_damaged",
            "place": format!("rogue/{rogue_pii}"),
            "message": format!("raw {rogue_pii}"),
        }))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let refuse_rogue = site
        .command()
        .args([
            "clear-recovery-stop",
            "--recovery-id",
            &rec_id.to_string(),
            "--note",
            "inc-rogue-check",
        ])
        .output()
        .unwrap();
    assert!(!refuse_rogue.status.success());
    let refuse_rogue_stderr = String::from_utf8_lossy(&refuse_rogue.stderr);
    assert!(
        !refuse_rogue_stderr.contains(rogue_pii),
        "CLI stderr leaked raw rogue place PII:\n{refuse_rogue_stderr}"
    );
    assert!(
        refuse_rogue_stderr.contains("unrecognized_place"),
        "expected sanitized placeholder in CLI stderr:\n{refuse_rogue_stderr}"
    );
    let _ = conn.close().await;
}
