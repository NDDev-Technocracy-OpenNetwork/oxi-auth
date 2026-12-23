//! Writing: breaks at every point, repeats, and several servers.

use oxi_auth_core::erasure::{ErasureJournal, ForeignLine, JournalEntry, JournalLine, Receipt};
use uuid::Uuid;

use super::faults::{Break, Faults};
use super::storage::{COMPLIANCE, Keeps, Storage, line, line_place, lines, link, read_all};

/// Wherever a server stops, the repeat of another one gives one line and one receipt, and a reader
/// that comes before the repeat changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_break_at_any_request_loses_and_doubles_nothing() {
    let mut runs = tokio::task::JoinSet::new();
    for how in [Break::Before, Break::After] {
        for reader_first in [false, true] {
            runs.spawn(break_everywhere(how, reader_first));
        }
    }
    for breaks in runs.join_all().await {
        // Anchor, chain, line, link: fewer means that the breaks missed the writes.
        assert!(breaks >= 4, "{breaks}");
    }
}

async fn break_everywhere(how: Break, reader_first: bool) -> usize {
    let storage = Storage::with(Keeps::Versions).await;
    let mut written = 1;
    storage.journal().append(&line(1)).await.unwrap();
    for whole in 0.. {
        let faults = Faults::after(whole, how);
        let answer = storage.failing(&faults).append(&line(written + 1)).await;
        written += 1;
        if reader_first {
            let read = read_all(&storage.journal()).await;
            let with = lines(1..=written);
            assert!(
                read == with || read[..] == with[..with.len() - 1],
                "{how:?} {whole}: {read:?}"
            );
        }
        let healthy = storage.journal();
        let receipt = healthy.append(&line(written)).await.unwrap();
        assert_eq!(receipt.line, line(written).digest().unwrap());
        assert_eq!(healthy.append(&line(written)).await.unwrap(), receipt);
        assert_eq!(
            read_all(&healthy).await,
            lines(1..=written),
            "{how:?} {whole}"
        );
        if let Ok(first) = answer {
            assert_eq!(first, receipt);
            return whole;
        }
    }
    unreachable!("an append without a break ends the loop")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn servers_that_write_at_once_share_one_chain() {
    let storage = Storage::with(COMPLIANCE).await;
    let servers = [storage.journal(), storage.journal(), storage.journal()];
    let mut writes = tokio::task::JoinSet::new();
    for n in 1..=20_u128 {
        for server in &servers {
            let server = server.clone();
            writes.spawn(async move { (n, server.append(&line(n)).await.unwrap()) });
        }
    }
    let mut receipts: Vec<(u128, Receipt)> = writes.join_all().await;
    receipts.sort_by_key(|(n, _)| *n);
    for same in receipts.chunks(servers.len()) {
        assert!(same.iter().all(|one| *one == same[0]), "{same:?}");
    }
    // Each line once, in the order of the chain, and the chain has no hole.
    let read = read_all(&servers[0]).await;
    assert_eq!(read.len(), 20);
    for n in 1..=20 {
        assert!(read.contains(&JournalEntry::Line(line(n))), "{n}");
    }
    let places = storage.places().await;
    assert_eq!(places.len(), 40, "{places:?}");
    assert!(places.contains(&link(1)) && places.contains(&link(20)));
}

/// One server stands still at a request while another one goes on, for every request in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_overtaken_at_any_request_agrees_with_the_other() {
    let mut runs = tokio::task::JoinSet::new();
    for slow_reads in [false, true] {
        runs.spawn(async move {
            let mut overtaken = 0;
            while overtake(overtaken, slow_reads).await {
                overtaken += 1;
            }
            overtaken
        });
    }
    for overtaken in runs.join_all().await {
        assert!(overtaken >= 4, "{overtaken}");
    }
}

/// `false` when the slow server finished before it came to the request number `whole`.
async fn overtake(whole: usize, slow_reads: bool) -> bool {
    let storage = Storage::with(Keeps::Versions).await;
    let quick = storage.journal();
    quick.append(&line(1)).await.unwrap();
    let faults = Faults::after(whole, Break::Pause);
    let slow = storage.failing(&faults);
    let work = tokio::spawn(async move {
        if slow_reads {
            return (None, Some(read_all(&slow).await));
        }
        (Some(slow.append(&line(3)).await), None)
    });
    while !faults.is_reached() && !work.is_finished() {
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    let paused = faults.is_reached();
    let mut receipts = Vec::new();
    for n in 2..=4 {
        receipts.push(quick.append(&line(n)).await.unwrap());
    }
    faults.release();
    let (answer, read) = work.await.unwrap();
    if let Some(answer) = answer {
        assert_eq!(answer.as_ref(), Ok(&receipts[1]), "{whole}");
    }
    if let Some(read) = read {
        // What it saw is a beginning of the chain, and nothing looks damaged.
        assert_eq!(read, lines(1..=4)[..read.len()], "{whole}");
    }
    let mut all = read_all(&quick).await;
    all.sort_by_key(|entry| format!("{entry:?}"));
    let mut expected = lines(1..=4);
    expected.sort_by_key(|entry| format!("{entry:?}"));
    assert_eq!(all, expected, "{whole}");
    assert_eq!(
        storage.places().await.len(),
        8,
        "{whole}: a line has two links"
    );
    paused
}

/// Two waiting lines, and the second gets its link from its writer while a reader is settling the
/// first: the reader notices it on the way and does not give it a second link.
#[tokio::test]
async fn a_reader_settling_several_lines_doubles_none() {
    let storage = Storage::with(Keeps::Versions).await;
    storage.journal().append(&line(1)).await.unwrap();

    let hold_a = Faults::pause_on("PUT", "/chain/");
    let server_a = storage.failing(&hold_a);
    let write_a = tokio::spawn(async move { server_a.append(&line(2)).await });
    hold_a.reached().await;

    let hold_b = Faults::pause_on("PUT", "/chain/");
    let server_b = storage.failing(&hold_b);
    let write_b = tokio::spawn(async move { server_b.append(&line(3)).await });
    hold_b.reached().await;

    let hold_reader = Faults::pause_on("PUT", "/chain/");
    let reader = storage.failing(&hold_reader);
    let reading = tokio::spawn(async move { read_all(&reader).await });
    hold_reader.reached().await;

    hold_b.release();
    let receipt_b = write_b.await.unwrap().unwrap();
    hold_reader.release();
    let read = reading.await.unwrap();
    hold_a.release();
    let receipt_a = write_a.await.unwrap().unwrap();

    assert_eq!(receipt_a.erasure, line(2).erasure());
    assert_eq!(receipt_b.erasure, line(3).erasure());
    assert_eq!(read, lines([1, 3, 2]));
    assert_eq!(storage.places().await.len(), 6);
}

#[tokio::test]
async fn a_server_that_has_not_looked_for_long_finds_the_end() {
    let storage = Storage::with(Keeps::Versions).await;
    let (one, other) = (storage.journal(), storage.journal());
    one.append(&line(1)).await.unwrap();
    for n in 2..=4 {
        other.append(&line(n)).await.unwrap();
    }
    one.append(&line(5)).await.unwrap();
    assert_eq!(read_all(&other).await, lines(1..=5));
}

#[tokio::test]
async fn another_line_about_the_same_erasure_gets_no_receipt() {
    let storage = Storage::with(Keeps::Versions).await;
    let journal = storage.journal();
    journal.append(&line(1)).await.unwrap();
    let one = line(1);
    let other: JournalLine = ForeignLine {
        erasure: one.erasure(),
        people: one.people().clone(),
        person: Uuid::from_u128(7),
        joined: None,
        sealed_at: one.sealed_at(),
        origin: one.origin().clone(),
        project: [].into(),
        rest: serde_json::Map::new(),
    }
    .into();
    let refused = journal.append(&other).await.unwrap_err();
    assert_eq!(refused.code.as_str(), "journal_has_another_line");
    assert_eq!(read_all(&journal).await, lines([1]));
    assert_eq!(storage.places().await, [link(1), line_place(1)]);
}

/// Under concurrent `PutObject` and `ListObjectVersions`, RustFS `scan_dir` can emit a key with a
/// transient trailing `/` while its metadata file is being renamed into place. Repeating the
/// listing recovers from both chain-head and line-lookup glitches, while a genuinely stored
/// trailing-slash object is still reported as damage.
#[tokio::test]
async fn transient_trailing_slash_in_listing_recovers_and_real_one_is_damaged() {
    let storage = Storage::with(COMPLIANCE).await;
    let writer = storage.journal();
    let first = writer.append(&line(1)).await.unwrap();
    let second = writer.append(&line(2)).await.unwrap();

    // 1. Transient trailing `/` on `chain/00000000000000000002` during `find_head` / `links_from`.
    let chain_key = storage.key(&link(2));
    let chain_glitch = Faults::rewrite_list_once(
        format!("<Key>{chain_key}</Key>"),
        format!("<Key>{chain_key}/</Key>"),
    );
    let third = storage
        .failing(&chain_glitch)
        .append(&line(3))
        .await
        .unwrap();
    assert_eq!(chain_glitch.fired(), 1);
    assert_eq!(third.erasure, line(3).erasure());

    // 2. Transient trailing `/` on `lines/<uuid>` during `bucket.find` after `Created::Exists`.
    let line_key = storage.key(&line_place(2));
    let line_glitch = Faults::rewrite_list_once(
        format!("<Key>{line_key}</Key>"),
        format!("<Key>{line_key}/</Key>"),
    );
    let repeated = storage
        .failing(&line_glitch)
        .append(&line(2))
        .await
        .unwrap();
    assert_eq!(line_glitch.fired(), 1);
    assert_eq!(repeated, second);
    assert_eq!(first.erasure, line(1).erasure());
    assert_eq!(read_all(&writer).await, lines(1..=3));

    // 3. A genuinely stored trailing-slash object in `chain/` is still rejected as damaged.
    let rogue = format!("{}/", link(3));
    storage.overwrite(&rogue, String::new()).await;
    let refused = storage.journal().append(&line(4)).await.unwrap_err();
    assert_eq!(refused.code.as_str(), "journal_damaged");
    let read = read_all(&storage.journal()).await;
    assert!(
        read.iter().any(
            |entry| matches!(entry, JournalEntry::Unreadable { place, .. } if *place == rogue)
        ),
        "{read:?}"
    );
}

/// A transient missing link in a single non-atomic `ListObjectVersions` pass is re-checked before
/// declaring damage; genuine chain damage is still reported by `whatever_a_stranger_changes_is_named`.
#[tokio::test]
async fn transient_gap_in_chain_listing_recovers_on_recheck() {
    let storage = Storage::with(Keeps::Versions).await;
    let writer = storage.journal();
    for n in 1..=3 {
        writer.append(&line(n)).await.unwrap();
    }
    // Rewriting link 2's key to link 4 produces a single-pass listing gap at link 2 while keeping
    // the XML well-formed; the re-check lists cleanly and recovers.
    let gap_glitch = Faults::rewrite_list_once(
        format!("<Key>{}</Key>", storage.key(&link(2))),
        format!("<Key>{}</Key>", storage.key(&link(4))),
    );
    let receipt = storage.failing(&gap_glitch).append(&line(4)).await.unwrap();
    assert_eq!(gap_glitch.fired(), 1);
    assert_eq!(receipt.erasure, line(4).erasure());
    assert_eq!(read_all(&writer).await, lines(1..=4));
}
