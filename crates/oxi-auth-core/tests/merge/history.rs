//! Random histories against the oracle, many at once, and the shortest one that fails.

use std::cell::Cell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

use super::life::{Life, Met, Step, steps};

thread_local! {
    static QUIET: Cell<bool> = const { Cell::new(false) };
}

/// A failure inside a history is told once, when the shortest one is found.
fn hush() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let loud = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !QUIET.get() {
                loud(info);
            }
        }));
    });
}

fn live(steps: &[Step]) -> Result<Met, String> {
    hush();
    let mut life = Life::new();
    QUIET.set(true);
    let lived = catch_unwind(AssertUnwindSafe(|| {
        steps.iter().for_each(|step| life.step(*step));
    }));
    QUIET.set(false);
    match lived {
        Ok(()) => Ok(life.met),
        Err(panic) => {
            let why = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()));
            Err(format!(
                "{}\n{}",
                life.story.join("\n"),
                why.unwrap_or_default()
            ))
        }
    }
}

/// Drops steps one by one while the history still fails, and tells why the shortest one does.
fn shortest(mut steps: Vec<Step>, why: impl Fn(&[Step]) -> Option<String>) -> String {
    let mut story = why(&steps).unwrap_or_default();
    let mut at = 0;
    while at < steps.len() {
        let mut fewer = steps.clone();
        fewer.remove(at);
        match why(&fewer) {
            Some(shorter) => {
                steps = fewer;
                story = shorter;
            }
            None => at += 1,
        }
    }
    story
}

fn setting(name: &str) -> Option<u64> {
    let text = std::env::var(name).ok()?;
    Some(text.parse().expect("the setting is a number"))
}

#[test]
fn random_histories_agree_with_the_oracle() {
    let count = setting("MERGE_CASES").unwrap_or(3_000);
    let first = setting("MERGE_SEED").unwrap_or_else(|| u64::from(rand::random::<u32>()));
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    let stop = AtomicBool::new(false);
    let mut met = Met::new();
    let mut failure = None;
    std::thread::scope(|scope| {
        let part = |thread: u64| {
            let mut met = Met::new();
            for seed in (first + thread..first + count).step_by(threads as usize) {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                match live(&steps(seed)) {
                    Ok(some) => {
                        for (kind, number) in some {
                            *met.entry(kind).or_default() += number;
                        }
                    }
                    Err(_) => {
                        stop.store(true, Ordering::Relaxed);
                        return Err(seed);
                    }
                }
            }
            Ok(met)
        };
        let parts: Vec<_> = (0..threads)
            .map(|thread| scope.spawn(move || part(thread)))
            .collect();
        for part in parts {
            match part.join().expect("a thread") {
                Ok(some) => {
                    for (kind, number) in some {
                        *met.entry(kind).or_default() += number;
                    }
                }
                Err(seed) => failure = Some(seed),
            }
        }
    });
    if let Some(seed) = failure {
        panic!(
            "Repeat with MERGE_SEED={seed} MERGE_CASES=1.\n{}",
            shortest(steps(seed), |steps| live(steps).err())
        );
    }
    println!("{count} histories from {first}, no disagreement");
    for (kind, number) in &met {
        println!("  {kind:<44}{number}");
    }
    if count < 1_000 {
        return;
    }
    // A run that never meets some answer proves nothing about it.
    for kind in [
        "merged",
        "merge refused: administrator_needed",
        "merge refused: entrance_weakens",
        "merge refused: outside_administration",
        "merge refused: owner_has_deny",
        "merge refused: record_closed",
        "merge refused: weaker_sign_in",
        "undone",
        "undone, some rows stay",
        "undone, a deny is copied",
        "undone, no way in",
        "undone, later roles are closed",
        "undo refused: administrator_needed",
        "undo refused: already_undone",
        "undo refused: expired",
        "undo refused: later_merge",
    ] {
        assert!(met.contains_key(kind), "no {kind} in {count}: {met:?}");
    }
}

#[test]
fn a_failure_is_reduced_to_the_steps_that_cause_it() {
    let kinds = |steps: &[Step]| steps.iter().map(|step| step.0[0]).collect::<Vec<_>>();
    let steps = (0..40).map(|kind| Step([kind, 0, 0, 0])).collect();
    let story = shortest(steps, |steps| {
        let kinds = kinds(steps);
        (kinds.contains(&7) && kinds.contains(&31)).then(|| format!("{kinds:?}"))
    });
    assert_eq!(story, "[7, 31]");
}
