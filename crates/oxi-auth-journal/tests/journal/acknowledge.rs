//! Explicit operator damage acknowledgement on real RustFS over TLS.

use chrono::Utc;
use oxi_auth_core::erasure::{ErasureJournal, JournalEntry};

use super::storage::{COMPLIANCE, Keeps, Storage, line, line_place, lines, link, read_all};
use crate::{AcknowledgeError, DamageDisposition};

#[tokio::test]
async fn acknowledging_extra_version_under_object_lock_preserves_first_version_and_stops_on_new_tampering()
 {
    let storage = Storage::with(COMPLIANCE).await;
    let journal = storage.journal();
    for n in 1..=3 {
        journal.append(&line(n)).await.unwrap();
    }

    // Intact objects are refused.
    assert!(matches!(
        journal
            .acknowledge_damage(&link(2), "false-alarm", Utc::now())
            .await,
        Err(AcknowledgeError::NotDamaged(_))
    ));
    assert!(matches!(
        journal
            .acknowledge_damage("acknowledged/anything", "bad-place", Utc::now())
            .await,
        Err(AcknowledgeError::InvalidPlace(_))
    ));
    assert!(matches!(
        journal
            .acknowledge_damage(&link(2), "   ", Utc::now())
            .await,
        Err(AcknowledgeError::InvalidNote)
    ));

    // Overwrite line 2 and hide link 3 under Object Lock COMPLIANCE.
    let rogue = storage.text(&line_place(1)).await;
    storage.overwrite(&line_place(2), rogue.clone()).await;
    storage.hide(&link(3)).await;

    // Without acknowledgement, both reading and appending stop.
    assert_eq!(
        journal.append(&line(4)).await.unwrap_err().code.as_str(),
        "journal_damaged"
    );

    // Operator explicitly acknowledges both observed incidents.
    let now = Utc::now();
    let ack_line = journal
        .acknowledge_damage(&line_place(2), "inc-2026-12-22-rogue-put", now)
        .await
        .unwrap();
    assert_eq!(
        ack_line.disposition,
        DamageDisposition::FirstVersionPreserved
    );
    assert_eq!(ack_line.observed_versions, 2);
    assert!(!ack_line.observed_hidden);
    assert!(ack_line.accepted_version.is_some());

    let ack_link = journal
        .acknowledge_damage(&link(3), "inc-2026-12-22-delete-marker", now)
        .await
        .unwrap();
    assert_eq!(
        ack_link.disposition,
        DamageDisposition::FirstVersionPreserved
    );
    assert_eq!(ack_link.observed_versions, 1);
    assert!(ack_link.observed_hidden);

    // Original signed first versions are replayed cleanly and new erasures append cleanly.
    assert_eq!(read_all(&storage.journal()).await, lines(1..=3));
    journal.append(&line(4)).await.unwrap();
    assert_eq!(read_all(&storage.journal()).await, lines(1..=4));

    // A NEW 3rd version on the same place MUST stop the journal again immediately!
    storage.overwrite(&line_place(2), rogue).await;
    let read = read_all(&storage.journal()).await;
    assert!(
        read.iter()
            .any(|entry| matches!(entry, JournalEntry::Unreadable { place, .. } if place == &line_place(2))),
        "a new version after acknowledgement must stop reading again: {read:?}"
    );
}

#[tokio::test]
async fn acknowledging_deleted_link_records_break_and_resumes_chain() {
    let storage = Storage::with(Keeps::Versions).await;
    let journal = storage.journal();
    for n in 1..=4 {
        journal.append(&line(n)).await.unwrap();
    }

    // Delete link 2 completely (no Object Lock).
    assert!(storage.destroy(&link(2)).await);
    assert_eq!(
        storage
            .journal()
            .append(&line(5))
            .await
            .unwrap_err()
            .code
            .as_str(),
        "journal_damaged"
    );

    // Operator explicitly records the break at link 2.
    let ack = journal
        .acknowledge_damage(&link(2), "inc-missing-link-2", Utc::now())
        .await
        .unwrap();
    assert_eq!(ack.disposition, DamageDisposition::BreakRecorded);
    assert_eq!(ack.observed_versions, 0);
    assert!(!ack.observed_hidden);
    assert!(ack.accepted_version.is_none());

    // Because `lines/<2>` is still intact, `settle()` automatically rescues it at the end of the
    // chain once the break at link 2 is acknowledged, and new erasures append cleanly.
    let read = read_all(&storage.journal()).await;
    assert_eq!(
        read,
        vec![
            JournalEntry::Line(line(1)),
            JournalEntry::Line(line(3)),
            JournalEntry::Line(line(4)),
            JournalEntry::Line(line(2)),
        ]
    );
    storage.journal().append(&line(5)).await.unwrap();
    let after = read_all(&storage.journal()).await;
    assert_eq!(
        after,
        vec![
            JournalEntry::Line(line(1)),
            JournalEntry::Line(line(3)),
            JournalEntry::Line(line(4)),
            JournalEntry::Line(line(2)),
            JournalEntry::Line(line(5)),
        ]
    );

    // When BOTH a link and its line are lost, acknowledging both skips only the lost entry.
    assert!(storage.destroy(&link(3)).await);
    assert!(storage.destroy(&line_place(3)).await);
    journal
        .acknowledge_damage(&link(3), "inc-missing-link-3", Utc::now())
        .await
        .unwrap();
    journal
        .acknowledge_damage(&line_place(3), "inc-missing-line-3", Utc::now())
        .await
        .unwrap();
    let after_both = read_all(&storage.journal()).await;
    assert_eq!(
        after_both,
        vec![
            JournalEntry::Line(line(1)),
            JournalEntry::Line(line(4)),
            JournalEntry::Line(line(2)),
            JournalEntry::Line(line(5)),
        ]
    );
}

#[tokio::test]
async fn acknowledge_refuses_future_chain_slots_and_checks_former_before_preserving_first_version()
{
    let storage = Storage::with(Keeps::Versions).await;
    let journal = storage.journal();
    for n in 1..=3 {
        journal.append(&line(n)).await.unwrap();
    }

    // Pre-acknowledging non-existent chain links at or beyond the end of the chain (or absent
    // anchors) MUST be refused so nobody can pre-authorize future holes.
    for future in [link(4), link(5), "anchor/00000000000000000005".to_owned()] {
        assert!(
            matches!(
                journal
                    .acknowledge_damage(&future, "future-hole", Utc::now())
                    .await,
                Err(AcknowledgeError::NotDamaged(_))
            ),
            "must refuse non-existent future place {future}"
        );
    }

    // Build a second independent chain with the same signing keys so its link 2 has a valid
    // signature and seq=2, yet its `former` digest does NOT match our chain's link 1!
    let other = Storage::with(Keeps::Versions).await;
    let other_journal = other.with_keys(storage.settings.keys.clone());
    other_journal.append(&line(91)).await.unwrap();
    other_journal.append(&line(92)).await.unwrap();
    let foreign_link_2 = other.text(&link(2)).await;

    // Forge our chain's link 2 with the foreign first version AND add a 2nd version on top.
    storage.forge(&link(2), foreign_link_2).await;
    storage
        .overwrite(&link(2), r#"{"email":"alice.leak@example.com"}"#.to_owned())
        .await;

    // Reading the corrupted object must never echo raw untrusted PII from the forged body.
    let before_ack = read_all(&storage.journal()).await;
    for entry in &before_ack {
        if let JournalEntry::Unreadable { why, .. } = entry {
            assert!(!why.to_string().contains("alice.leak@example.com"), "{why}");
        }
    }

    // Acknowledging link 2 MUST record a break (NOT `FirstVersionPreserved`), because the first
    // version's `former` digest does not match link 1 and preserving it would deadlock the chain!
    let ack = journal
        .acknowledge_damage(&link(2), "inc-wrong-former-link-2", Utc::now())
        .await
        .unwrap();
    assert_eq!(ack.disposition, DamageDisposition::BreakRecorded);
    assert!(ack.accepted_version.is_none());

    // After acknowledging the break, `lines/<2>` is rescued cleanly and reading succeeds!
    let after_ack = read_all(&storage.journal()).await;
    assert_eq!(
        after_ack,
        vec![
            JournalEntry::Line(line(1)),
            JournalEntry::Line(line(3)),
            JournalEntry::Line(line(2)),
        ]
    );
}
