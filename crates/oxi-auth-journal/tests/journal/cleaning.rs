//! Cleaning, and what the journal says afterwards.

use oxi_auth_core::erasure::{ErasureJournal, JournalEntry, JournalLine};
use serde_json::json;
use uuid::Uuid;

use super::faults::{Break, Faults};
use super::storage::{COMPLIANCE, Keeps, Storage, line, line_place, lines, link, moment, read_all};
use crate::cleaner::{CleanError, Cleaned, Cleaner, Stop};
use crate::sealed;

/// Erasures up to this one may go. Each was finished a hundred seconds after its line.
fn up_to(last: u128) -> impl FnMut(&JournalLine) -> Option<chrono::DateTime<chrono::Utc>> {
    move |line| {
        let n = line.erasure().as_u128();
        (n <= last).then(|| moment(100 + i64::try_from(n).unwrap()))
    }
}

fn anchor(seq: u64) -> String {
    format!("anchor/{seq:020}")
}

#[tokio::test]
async fn the_oldest_lines_go_and_the_chain_goes_on() {
    let storage = Storage::with(Keeps::Versions).await;
    let (journal, sleeper) = (storage.journal(), storage.journal());
    for n in 1..=5 {
        journal.append(&line(n)).await.unwrap();
        if n == 2 {
            sleeper.append(&line(2)).await.unwrap();
        }
    }
    let cleaner = Cleaner::of(storage.journal());
    let stopped = Some(Stop::Kept);
    let cleaned = cleaner.clean(up_to(3)).await.unwrap();
    assert_eq!(cleaned, Cleaned { lines: 3, stopped });
    let page = journal.read(None).await.unwrap();
    assert_eq!(page.entries, lines(4..=5));
    assert_eq!(page.complete_since, Some(moment(103)));
    let nothing = cleaner.clean(up_to(3)).await.unwrap();
    assert_eq!(nothing.lines, 0);

    // All of them. The number of the next link comes from the anchor, also for a server that last
    // looked before the cleaning.
    let all = cleaner.clean(up_to(5)).await.unwrap();
    assert_eq!((all.lines, all.stopped), (2, None));
    assert_eq!(storage.places().await, [anchor(5)]);
    sleeper.append(&line(6)).await.unwrap();
    journal.append(&line(7)).await.unwrap();
    assert_eq!(read_all(&storage.journal()).await, lines(6..=7));
    let places = [anchor(5), link(6), link(7), line_place(6), line_place(7)];
    assert_eq!(storage.places().await, places);
}

/// The moment since which the journal is complete never goes back.
#[tokio::test]
async fn the_latest_end_of_an_erasure_counts() {
    let storage = Storage::with(Keeps::Versions).await;
    let journal = storage.journal();
    for n in 1..=3 {
        journal.append(&line(n)).await.unwrap();
    }
    let cleaner = Cleaner::of(storage.journal());
    let long = |line: &JournalLine| {
        let first = line.erasure() == Uuid::from_u128(1);
        Some(moment(if first { 900 } else { 200 }))
    };
    let one = |line: &JournalLine| long(line).filter(|end| *end == moment(900));
    assert_eq!(cleaner.clean(one).await.unwrap().lines, 1);
    assert_eq!(cleaner.clean(long).await.unwrap().lines, 2);
    let page = journal.read(None).await.unwrap();
    assert_eq!(page.complete_since, Some(moment(900)));
}

/// Wherever a cleaning stops, a reader sees every line that stays, and the next one finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_break_of_a_cleaning_hides_nothing() {
    let mut runs = tokio::task::JoinSet::new();
    for how in [Break::Before, Break::After] {
        for part in 0..4 {
            runs.spawn(async move {
                let mut broken = 0;
                for whole in (part..200).step_by(4) {
                    if !break_cleaning(whole, how).await {
                        return broken;
                    }
                    broken += 1;
                }
                broken
            });
        }
    }
    let broken: usize = runs.join_all().await.iter().sum();
    assert!(broken > 20, "{broken}");
}

/// `false` when the cleaning finished before the break.
async fn break_cleaning(whole: usize, how: Break) -> bool {
    let storage = Storage::with(Keeps::Versions).await;
    let journal = storage.journal();
    for n in 1..=3 {
        journal.append(&line(n)).await.unwrap();
    }
    let faults = Faults::after(whole, how);
    let answer = Cleaner::of(storage.failing(&faults)).clean(up_to(2)).await;
    let page = storage.journal().read(None).await.unwrap();
    let all = page.entries == lines(1..=3) && page.complete_since.is_none();
    let rest = page.entries == lines([3]) && page.complete_since == Some(moment(102));
    assert!(all || rest, "{how:?} {whole}: {page:?}");
    let next = Cleaner::of(storage.journal()).clean(up_to(2)).await;
    assert_eq!(next.unwrap().stopped, Some(Stop::Kept));
    let places = storage.places().await;
    assert_eq!(
        places,
        [anchor(2), link(3), line_place(3)],
        "{how:?} {whole}"
    );
    answer.is_err()
}

#[tokio::test]
async fn the_bucket_and_a_damage_stop_a_cleaning() {
    let storage = Storage::with(COMPLIANCE).await;
    storage.journal().append(&line(1)).await.unwrap();
    let before = storage.places().await;
    let cleaned = Cleaner::of(storage.journal())
        .clean(up_to(1))
        .await
        .unwrap();
    assert_eq!(cleaned.lines, 0);
    let Some(Stop::Locked { until }) = cleaned.stopped else {
        panic!("{cleaned:?}");
    };
    assert!(until > chrono::Utc::now() + chrono::Duration::hours(47));
    assert_eq!(storage.places().await, before);

    let storage = Storage::with(Keeps::Versions).await;
    for n in 1..=3 {
        storage.journal().append(&line(n)).await.unwrap();
    }
    storage.overwrite(&line_place(2), "{}".to_owned()).await;
    let answer = Cleaner::of(storage.journal()).clean(up_to(3)).await;
    let Err(CleanError::Damaged { place, .. }) = answer else {
        panic!("{answer:?}");
    };
    assert_eq!(place, line_place(2));
    assert_eq!(storage.places().await.len(), 6);
}

/// After a cleaning, a forged first link whose former digest does not match the anchor stops
/// settling too: no waiting line gets a link behind it.
#[tokio::test]
async fn a_forged_link_after_an_anchor_stops_settling() {
    let storage = Storage::with(Keeps::Versions).await;
    let journal = storage.journal();
    journal.append(&line(1)).await.unwrap();
    journal.append(&line(2)).await.unwrap();
    let cleaned = Cleaner::of(storage.journal())
        .clean(up_to(1))
        .await
        .unwrap();
    assert_eq!(cleaned.lines, 1);

    let copy = Storage::with(Keeps::Versions).await;
    let elsewhere = copy.journal();
    elsewhere.append(&line(7)).await.unwrap();
    elsewhere.append(&line(2)).await.unwrap();
    storage.forge(&link(2), copy.text(&link(2)).await).await;

    let waiting = json!({"after": 2, "line": line(3).to_json().unwrap()});
    let place = line_place(3);
    let sealed = sealed::seal(&storage.settings.keys, &place, &waiting).unwrap();
    storage.overwrite(&place, sealed).await;

    let read = read_all(&storage.journal()).await;
    let broken = link(2);
    assert!(
        read.iter().any(|entry| matches!(
            entry,
            JournalEntry::Unreadable { place, .. } if *place == broken
        )),
        "{read:?}"
    );
    assert!(!storage.places().await.contains(&link(3)));
}
