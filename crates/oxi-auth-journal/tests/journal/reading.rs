//! Reading: pages, and everything a stranger can do to the bucket.

use oxi_auth_core::SecretString;
use oxi_auth_core::erasure::{ErasureJournal, JournalEntry, LineError};
use serde_json::{Value, json};

use super::storage::{COMPLIANCE, Keeps, Storage, line, line_place, lines, link, read_all};
use crate::journal::S3Journal;
use crate::sealed;
use crate::settings::SigningKeys;

async fn with_lines(keeps: Keeps, count: u128) -> (Storage, S3Journal) {
    let storage = Storage::with(keeps).await;
    let journal = storage.journal();
    for n in 1..=count {
        journal.append(&line(n)).await.unwrap();
    }
    (storage, journal)
}

/// Places that could not be read, without repeats.
fn unreadable(entries: &[JournalEntry]) -> Vec<&str> {
    let mut places: Vec<&str> = entries
        .iter()
        .filter_map(|entry| match entry {
            JournalEntry::Unreadable { place, .. } => Some(place.as_str()),
            JournalEntry::Line(_) => None,
        })
        .collect();
    places.dedup();
    places
}

#[tokio::test]
async fn an_empty_journal_and_one_of_several_pages() {
    let (_storage, journal) = with_lines(Keeps::Versions, 0).await;
    let page = journal.read(None).await.unwrap();
    assert_eq!(
        (page.entries.len(), page.next, page.complete_since),
        (0, None, None)
    );

    for n in 1..=201 {
        journal.append(&line(n)).await.unwrap();
    }
    let first = journal.read(None).await.unwrap();
    assert_eq!(first.entries, lines(1..=100));
    assert!(first.next.is_some());
    assert_eq!(read_all(&journal).await, lines(1..=201));
    let foreign = journal.read(Some("page two")).await.unwrap_err();
    assert_eq!(foreign.code.as_str(), "journal_cursor_unknown");
}

/// The lock keeps the first version. It does not keep an ordinary read from showing another one.
#[tokio::test]
async fn a_locked_line_cannot_be_destroyed_and_a_covered_one_is_noticed() {
    let (storage, journal) = with_lines(COMPLIANCE, 3).await;
    for place in [link(2), line_place(2)] {
        assert!(!storage.destroy(&place).await, "{place}");
    }
    assert_eq!(read_all(&journal).await, lines(1..=3));

    let evil = storage.text(&line_place(1)).await;
    storage.overwrite(&line_place(2), evil).await;
    let read = read_all(&journal).await;
    assert_eq!(unreadable(&read), [line_place(2)]);
    storage.hide(&link(3)).await;
    let read = read_all(&storage.journal()).await;
    assert_eq!(unreadable(&read), [link(3), line_place(2), link(3)]);
    let refused = journal.append(&line(4)).await.unwrap_err();
    assert_eq!(refused.code.as_str(), "journal_damaged");
}

/// Without a lock everything can be destroyed. Each way is noticed at its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whatever_a_stranger_changes_is_named() {
    let mut runs = tokio::task::JoinSet::new();
    runs.spawn(async {
        let (storage, journal) = with_lines(Keeps::Versions, 4).await;
        assert!(storage.destroy(&link(2)).await);
        let read = read_all(&journal).await;
        assert!(unreadable(&read).contains(&link(2).as_str()), "{read:?}");
        let refused = storage.journal().append(&line(5)).await.unwrap_err();
        assert_eq!(refused.code.as_str(), "journal_damaged");
    });
    runs.spawn(async {
        let (storage, journal) = with_lines(Keeps::Versions, 4).await;
        assert!(storage.destroy(&line_place(2)).await);
        let read = read_all(&journal).await;
        assert_eq!(unreadable(&read), [line_place(2)]);
        assert_eq!(read.len(), 4, "the others are still there");
    });
    runs.spawn(async {
        // A signed object under the name of another one.
        let (storage, journal) = with_lines(Keeps::Versions, 3).await;
        let third = storage.text(&link(3)).await;
        storage.forge(&link(2), third).await;
        assert_eq!(unreadable(&read_all(&journal).await)[0], link(2));
    });
    runs.spawn(async {
        // One letter inside.
        let (storage, journal) = with_lines(Keeps::Versions, 3).await;
        let text = storage.text(&line_place(2)).await;
        let changed = text.replace("auth_reader", "auth_staffs");
        assert_ne!(text, changed);
        storage.forge(&line_place(2), changed).await;
        assert_eq!(unreadable(&read_all(&journal).await), [line_place(2)]);
    });
    runs.spawn(async {
        // Somebody with a key of their own signs everything anew.
        let (storage, _) = with_lines(Keeps::Versions, 1).await;
        let keys = SigningKeys::one("k1", SecretString::from("x".repeat(32)));
        assert!(storage.destroy(&link(1)).await && storage.destroy(&line_place(1)).await);
        storage.with_keys(keys).append(&line(1)).await.unwrap();
        assert_eq!(unreadable(&read_all(&storage.journal()).await)[0], link(1));
    });
    runs.spawn(async {
        let (storage, journal) = with_lines(Keeps::Versions, 1).await;
        storage
            .overwrite("lines/notes.txt", "hello".to_owned())
            .await;
        assert_eq!(unreadable(&read_all(&journal).await), ["lines/notes.txt"]);
    });
    assert_eq!(runs.join_all().await.len(), 6);
}

/// Our own signature is not enough: an object has to belong to this very chain. A copy of the
/// bucket that went on by itself has such objects.
#[tokio::test]
async fn a_signed_object_of_another_chain_is_named() {
    let (storage, journal) = with_lines(Keeps::Versions, 3).await;
    let (copy, elsewhere) = with_lines(Keeps::Versions, 1).await;
    elsewhere.append(&line(7)).await.unwrap();

    let ours = storage.text(&link(2)).await;
    storage.forge(&link(2), copy.text(&link(2)).await).await;
    assert_eq!(unreadable(&read_all(&journal).await), [link(2)]);
    // The line that has lost its link gets no new one in a damaged chain.
    assert!(!storage.places().await.contains(&link(4)));
    storage.forge(&link(2), ours).await;
    assert_eq!(read_all(&journal).await, lines(1..=3));

    let other = json!({"after": 1, "line": line(7).to_json().unwrap()});
    let place = line_place(2);
    let other = sealed::seal(&storage.settings.keys, &place, &other).unwrap();
    storage.forge(&place, other).await;
    assert_eq!(unreadable(&read_all(&journal).await), [place]);
}

#[tokio::test]
async fn a_chain_that_was_cut_off_is_noticed_by_its_lines() {
    let (storage, _) = with_lines(Keeps::Versions, 4).await;
    // The last link only: its line gets a new one, nothing is lost.
    assert!(storage.destroy(&link(4)).await);
    assert_eq!(read_all(&storage.journal()).await, lines(1..=4));
    // Two of them: the last line remembers a longer chain.
    assert!(storage.destroy(&link(3)).await && storage.destroy(&link(4)).await);
    let read = read_all(&storage.journal()).await;
    assert_eq!(unreadable(&read), [link(3)]);
    let refused = storage.journal().append(&line(4)).await.unwrap_err();
    assert_eq!(refused.code.as_str(), "journal_damaged");
}

/// A line of a later version is not skipped, and its link is fine.
#[tokio::test]
async fn a_line_of_an_unknown_format_stops_the_reader() {
    let (storage, journal) = with_lines(Keeps::Versions, 1).await;
    let keys = &storage.settings.keys;
    let place = line_place(2);
    let later = json!({"format": 2, "erasure": super::storage::line(2).erasure()}).to_string();
    let stored = json!({"after": 1, "line": later});
    let text = sealed::seal(keys, &place, &stored).unwrap();
    storage.overwrite(&place, text).await;
    let read = read_all(&journal).await;
    assert_eq!(read[0], JournalEntry::Line(line(1)));
    let JournalEntry::Unreadable { place: found, why } = &read[1] else {
        panic!("{read:?}");
    };
    assert_eq!(found, &place);
    assert_eq!(
        why,
        &LineError::UnknownFormat {
            found: "2".to_owned()
        }
    );
}

#[tokio::test]
async fn the_objects_hold_what_the_readme_says() {
    let (storage, _) = with_lines(Keeps::Versions, 2).await;
    let object: Value = serde_json::from_str(&storage.text(&link(2)).await).unwrap();
    assert_eq!(object["key"], "k1");
    let body: Value = serde_json::from_str(object["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["seq"], 2);
    let first = storage.text(&link(1)).await;
    assert_eq!(body["former"], sealed::digest(&first));
    let stored: Value = serde_json::from_str(&storage.text(&line_place(2)).await).unwrap();
    let stored: Value = serde_json::from_str(stored["body"].as_str().unwrap()).unwrap();
    assert_eq!(stored["after"], 1);
    assert_eq!(
        body["line"],
        sealed::digest(stored["line"].as_str().unwrap())
    );
}
