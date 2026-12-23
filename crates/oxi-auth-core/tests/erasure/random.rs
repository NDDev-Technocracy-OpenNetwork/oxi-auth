//! Random histories: failures of the journal, of steps, and of servers at any moment, copies,
//! restores, merges, and a new version next to the old one.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use oxi_auth_core::erasure::Stage;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

use super::actions::{Action, World};
use super::truth::Truth;
use super::world::{Journal, PEOPLE, Works, look};

type Met = BTreeMap<&'static str, usize>;

fn setting(name: &str) -> Option<u64> {
    let text = std::env::var(name).ok()?;
    Some(text.parse().expect("the setting is a number"))
}

fn action(rng: &mut StdRng) -> Action {
    let who = *PEOPLE.choose(rng).expect("people");
    let new = rng.r#gen();
    let stops_at = rng.gen_bool(0.5).then(|| rng.gen_range(0..25));
    let steps = ["notes", "search", "acme_erp", "contacts", "loyalty"];
    let step = *steps.choose(rng).expect("steps");
    match rng.gen_range(0..100) {
        0..=11 => Action::Ask {
            who,
            grace: *[0, 24, 72].choose(rng).expect("terms"),
        },
        12..=15 => Action::ComeBack { who },
        16..=17 => Action::EraseNow { who },
        18..=20 => Action::PlaceHold { who },
        21..=22 => Action::LiftHold { who },
        23..=29 => Action::Merge {
            kept: who,
            gone: *PEOPLE.choose(rng).expect("people"),
        },
        30..=33 => Action::Separate,
        34..=46 => Action::Hours(*[1, 6, 24, 80].choose(rng).expect("terms")),
        47..=65 => Action::Work { new, stops_at },
        66..=67 => Action::LateAnswer,
        68..=72 => Action::Copy,
        73..=77 => Action::Restore {
            copy: rng.gen_range(0..3),
        },
        78..=87 => Action::Recover { new, stops_at },
        88..=89 => Action::ConfirmHolds,
        90..=92 => Action::Journal(
            *[Journal::Answers, Journal::Down, Journal::LosesAnswers]
                .choose(rng)
                .expect("states"),
        ),
        93..=96 => Action::Step(
            step,
            if step == "contacts" {
                *[Works::Yes, Works::Fails].choose(rng).expect("states")
            } else {
                *[Works::Yes, Works::Fails, Works::HeldByLaw]
                    .choose(rng)
                    .expect("states")
            },
        ),
        97..=98 => Action::AcmeErpConfirms(new),
        _ => Action::Upgrade,
    }
}

/// Everything works again, and enough time passes.
fn heal() -> Vec<Action> {
    let steps = ["notes", "search", "acme_erp", "contacts", "loyalty"];
    let mut actions = vec![
        Action::Journal(Journal::Answers),
        Action::AcmeErpConfirms(true),
    ];
    actions.extend(steps.map(|step| Action::Step(step, Works::Yes)));
    let (new, stops_at) = (true, None);
    for _ in 0..6 {
        actions.extend([
            Action::Recover { new, stops_at },
            Action::ConfirmHolds,
            Action::Hours(30),
            Action::Work { new, stops_at },
        ]);
    }
    actions
}

/// Plays the history and then lets everything heal. Also tells what was met on the way.
fn play(history: &[Action]) -> Result<Met, String> {
    let mut world = World::new();
    let mut truth = Truth::default();
    let mut met = Met::new();
    let mut restored = false;
    for action in history.iter().copied().chain(heal()) {
        let merges = look(&world.shared).db.merges.len();
        truth
            .act(&mut world, action)
            .map_err(|why| format!("after {action:?}: {why}"))?;
        let state = look(&world.shared);
        let mut meet = |kind, holds: bool| {
            if holds {
                *met.entry(kind).or_default() += 1;
            }
        };
        let is_restore = matches!(action, Action::Restore { copy } if copy < world.copies.len());
        restored |= is_restore;
        let recovers = matches!(action, Action::Recover { .. });
        let stages = || state.db.erasures.values().map(|erasure| &erasure.stage);
        meet("restored", is_restore);
        meet(
            "restored with lines in the journal",
            is_restore && !state.lines.is_empty(),
        );
        meet(
            "closed after a stopped recovery",
            recovers && !state.serves(),
        );
        meet(
            "a merge undone by a replay",
            recovers && state.db.merges.len() < merges,
        );
        meet(
            "covered by another request",
            stages().any(|stage| matches!(stage, Stage::Covered { .. })),
        );
        meet(
            "came back",
            stages().any(|stage| matches!(stage, Stage::GivenBack { .. })),
        );
        meet(
            "line without an answer",
            stages().any(|stage| matches!(stage, Stage::Sending(_))),
        );
        meet(
            "erased",
            stages().any(|stage| matches!(stage, Stage::Erased { .. })),
        );
        meet(
            "erased after a restore",
            restored && stages().any(|stage| matches!(stage, Stage::Erased { .. })),
        );
        let joined = state
            .lines
            .iter()
            .any(|line| !line.contains(r#""joined":[]"#));
        meet("several records in one line", joined);
    }
    truth.at_the_end(&look(&world.shared))?;
    Ok(met)
}

/// Drops one action at a time while the failure stays.
fn shrink(mut history: Vec<Action>) -> Vec<Action> {
    let fails = |history: &[Action]| play(history).is_err();
    loop {
        let shorter = (0..history.len()).find_map(|at| {
            let mut candidate = history.clone();
            candidate.remove(at);
            fails(&candidate).then_some(candidate)
        });
        let simpler = || {
            (0..history.len()).find_map(|at| {
                let mut candidate = history.clone();
                match &mut candidate[at] {
                    Action::Work { stops_at, .. } | Action::Recover { stops_at, .. }
                        if stops_at.is_some() =>
                    {
                        *stops_at = None;
                    }
                    _ => return None,
                }
                fails(&candidate).then_some(candidate)
            })
        };
        match shorter.or_else(simpler) {
            Some(candidate) => history = candidate,
            None => return history,
        }
    }
}

#[test]
fn random_histories_never_erase_too_much_too_early_or_too_little() {
    let count = setting("ERASURE_HISTORIES").unwrap_or(20_000);
    let first = setting("ERASURE_SEED").unwrap_or_else(|| u64::from(rand::random::<u32>()));
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
    let stop = AtomicBool::new(false);
    let part = |thread: u64| -> Result<Met, String> {
        let mut met = Met::new();
        for number in (first..first + count)
            .skip(thread as usize)
            .step_by(threads as usize)
        {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let mut rng = StdRng::seed_from_u64(number);
            let history: Vec<Action> = (0..rng.gen_range(5..60))
                .map(|_| action(&mut rng))
                .collect();
            match play(&history) {
                Ok(some) => {
                    for (kind, _) in some {
                        *met.entry(kind).or_default() += 1;
                    }
                }
                Err(_) => {
                    stop.store(true, Ordering::Relaxed);
                    let small = shrink(history);
                    let why = play(&small).expect_err("still fails");
                    return Err(format!("ERASURE_SEED={number}\n{why}\n{small:#?}"));
                }
            }
        }
        Ok(met)
    };
    let mut met = Met::new();
    let mut failures = vec![];
    std::thread::scope(|scope| {
        let parts: Vec<_> = (0..threads)
            .map(|thread| scope.spawn(move || part(thread)))
            .collect();
        for part in parts {
            match part.join() {
                Ok(Ok(some)) => some.into_iter().for_each(|(kind, number)| {
                    *met.entry(kind).or_default() += number;
                }),
                Ok(Err(failure)) => failures.push(failure),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
    });
    if let Some(shortest) = failures.iter().min_by_key(|failure| failure.len()) {
        panic!("{shortest}");
    }
    println!("{count} histories from {first}: {met:#?}");
    if count >= 5_000 {
        assert_eq!(
            met.len(),
            10,
            "a history that never meets something proves nothing: {met:?}"
        );
    }
}
