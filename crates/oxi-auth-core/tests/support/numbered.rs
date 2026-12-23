//! Runs numbered random cases for the tests that compare a decision with an oracle.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};

use rand::SeedableRng;
use rand::rngs::StdRng;

/// How many answers of each kind were met.
pub type Met = BTreeMap<String, usize>;

pub fn setting(name: &str) -> Option<u64> {
    let text = std::env::var(name).ok()?;
    Some(text.parse().expect("the setting is a number"))
}

/// Runs numbered cases on all cores. A case makes its own random numbers from its number, so any
/// failure repeats alone. Of all failures met before the stop only the shortest one is printed.
pub fn run(
    what: &str,
    seed: &str,
    count: u64,
    case: impl Fn(&mut StdRng) -> Result<Vec<String>, String> + Sync,
) -> Met {
    let first = setting(seed).unwrap_or_else(|| u64::from(rand::random::<u32>()));
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    let share = count.div_ceil(threads);
    let stop = AtomicBool::new(false);
    let part = |numbers: Range<u64>| -> Result<Met, String> {
        let mut met = Met::new();
        for number in numbers {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let kinds = case(&mut StdRng::seed_from_u64(number)).map_err(|why| {
                stop.store(true, Ordering::Relaxed);
                format!("Repeat with {seed}={number} and one case.\n{why}")
            })?;
            for kind in kinds {
                *met.entry(kind).or_default() += 1;
            }
        }
        Ok(met)
    };
    let mut met = Met::new();
    let mut failures = vec![];
    std::thread::scope(|scope| {
        let parts: Vec<_> = (0..threads)
            .map(|thread| {
                let end = first + count.min((thread + 1) * share);
                let numbers = (first + thread * share).min(end)..end;
                scope.spawn(|| part(numbers))
            })
            .collect();
        for part in parts {
            match part.join() {
                Ok(Ok(some)) => {
                    for (kind, number) in some {
                        *met.entry(kind).or_default() += number;
                    }
                }
                Ok(Err(failure)) => failures.push(failure),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
    });
    if let Some(shortest) = failures.iter().min_by_key(|failure| failure.len()) {
        panic!("{what}: the code and the oracle disagree.\n{shortest}");
    }
    println!("{what}: {count} from {first}, no disagreement");
    for (kind, number) in &met {
        println!("  {kind:<44}{number}");
    }
    met
}

/// A run that never meets some answer proves nothing about it.
pub fn all_met(met: &Met, kinds: &[&str]) {
    for kind in kinds {
        assert!(met.contains_key(*kind), "no {kind}: {met:?}");
    }
}
