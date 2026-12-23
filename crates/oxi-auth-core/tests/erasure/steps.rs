//! Steps: the order, long waits, holds, failures, repeats, and neighbouring versions.

use chrono::Duration;
use oxi_auth_core::erasure::{
    ALARM_AFTER_FAILURES, Acknowledged, Code, Effect, ErasureEvent, KnownStep, NotFinished,
    OrderError, PersonSees, StepAnswer, StepBook, StepFailure, StepOrder, StepOwner, StepState,
};

use super::support::{at, code, erasing, id, step};

const LEASE: Duration = Duration::hours(1);

fn known() -> Vec<KnownStep> {
    vec![
        step("search", StepOwner::Project),
        step("acme_erp", StepOwner::Project),
        step("contacts", StepOwner::Module),
    ]
}

fn names(steps: &[KnownStep]) -> Vec<Code> {
    steps.iter().map(|step| step.name.clone()).collect()
}

fn failed() -> Result<StepAnswer, StepFailure> {
    Err(StepFailure {
        reason: code("index_offline"),
    })
}

struct Bench {
    book: StepBook,
    line: Acknowledged,
    known: Vec<KnownStep>,
}

impl Bench {
    fn new() -> Self {
        let line = erasing(1, &[2]).1;
        Self {
            book: StepBook::new(&line),
            line,
            known: known(),
        }
    }

    fn ready(&self, hour: i64) -> Vec<String> {
        let ready = self
            .book
            .ready_to_start(&self.known, &names(&self.known), at(hour));
        ready.into_iter().map(String::from).collect()
    }

    fn start(&mut self, name: &str, hour: i64) -> StepOrder {
        self.book
            .start(&code(name), &self.line, &self.known, LEASE, at(hour))
            .unwrap()
    }

    fn answer(
        &mut self,
        name: &str,
        hour: i64,
        answer: Result<StepAnswer, StepFailure>,
    ) -> Vec<Effect> {
        let order = self.start(name, hour);
        self.book.record(&order, answer, at(hour))
    }
}

#[test]
fn the_module_starts_when_every_project_step_has_answered() {
    let mut bench = Bench::new();
    assert_eq!(bench.ready(25), ["search", "acme_erp"]);
    bench.answer("search", 25, Ok(StepAnswer::Done));
    assert!(!bench.ready(25).contains(&"contacts".to_owned()));
    // An external system may answer for weeks and keeps nobody.
    let ask_again_at = at(500);
    bench.answer("acme_erp", 25, Ok(StepAnswer::Waiting { ask_again_at }));
    assert_eq!(bench.ready(25), ["contacts"]);
    bench.answer("contacts", 25, Ok(StepAnswer::Done));
    assert!(bench.book.is_clean_inside(&bench.known));

    // But without it the erasure is not finished.
    let (mut erasure, _) = erasing(1, &[2]);
    let unfinished = erasure.finish(&bench.book, &bench.known, at(26));
    let Err(NotFinished::Steps(pending)) = unfinished else {
        panic!("{unfinished:?}");
    };
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].name, code("acme_erp"));
    assert_eq!(
        pending[0].state,
        Some(StepState::Waiting { ask_at: at(500) })
    );

    assert!(bench.ready(499).is_empty());
    bench.answer("acme_erp", 500, Ok(StepAnswer::Done));
    assert_eq!(
        erasure.finish(&bench.book, &bench.known, at(500)).unwrap(),
        [Effect::Tell(ErasureEvent::Erased {
            erasure: id(1001),
            person: id(1),
            joined: vec![id(2)]
        })]
    );
    assert_eq!(
        erasure.finish(&bench.book, &bench.known, at(501)),
        Ok(vec![])
    );
    assert_eq!(
        erasure.for_person(Some(&bench.book), &bench.known),
        PersonSees::Erased { at: at(500) }
    );
}

#[test]
fn a_held_step_shows_its_reason_and_keeps_only_itself() {
    let mut bench = Bench::new();
    let held = StepAnswer::Held {
        reason: code("unpaid_loans"),
        review_at: at(1000),
    };
    bench.answer("search", 25, Ok(StepAnswer::Done));
    bench.answer("acme_erp", 25, Ok(held));
    bench.answer("contacts", 25, Ok(StepAnswer::Done));
    let (mut erasure, _) = erasing(1, &[2]);
    assert!(erasure.finish(&bench.book, &bench.known, at(999)).is_err());
    assert_eq!(
        erasure.for_person(Some(&bench.book), &bench.known),
        PersonSees::BeingErased {
            held: vec![code("unpaid_loans")]
        }
    );
    assert_eq!(
        bench.ready(1000),
        ["acme_erp"],
        "asked again on the review date"
    );
}

#[test]
fn a_failing_step_waits_longer_each_time_and_raises_the_alarm_once() {
    let mut bench = Bench::new();
    let mut hour = 25;
    let mut alarms = vec![];
    for failure in 1..=12_u32 {
        alarms.extend(
            bench
                .answer("search", hour, failed())
                .into_iter()
                .map(|alarm| (failure, alarm)),
        );
        let StepState::Failed { retry_at, .. } = &bench.book.rows()[&code("search")].state else {
            panic!("not failed");
        };
        let pause = *retry_at - at(hour);
        assert!(pause >= Duration::minutes(1) && pause <= Duration::hours(6));
        hour += 7;
    }
    assert_eq!(
        alarms,
        [(
            ALARM_AFTER_FAILURES,
            Effect::Tell(ErasureEvent::StepKeepsFailing {
                erasure: id(1001),
                step: code("search"),
                failures: 3,
                reason: code("index_offline")
            })
        )]
    );
    bench.answer("acme_erp", hour, Ok(StepAnswer::Done));
    assert!(!bench.ready(hour).contains(&"contacts".to_owned()));
    let pending = bench.book.pending(&bench.known);
    assert_eq!(pending.iter().map(|step| step.failures).max(), Some(12));

    bench.answer("search", hour, Ok(StepAnswer::Done));
    assert_eq!(bench.ready(hour), ["contacts"]);
}

#[test]
fn a_step_whose_server_has_died_is_taken_again() {
    let mut bench = Bench::new();
    let first = bench.start("search", 25);
    assert_eq!(
        bench
            .book
            .start(&code("search"), &bench.line, &bench.known, LEASE, at(25)),
        Err(OrderError::NotNow),
        "somebody has it"
    );
    let second = bench.start("search", 26);
    assert_eq!((first.attempt(), second.attempt()), (1, 2));
    assert_eq!(second.people(), [id(1), id(2)]);

    // The first server was only slow. Its failure is old news, its success is still true.
    bench.book.record(&first, failed(), at(26));
    assert!(matches!(
        bench.book.rows()[&code("search")].state,
        StepState::Running { .. }
    ));
    bench.book.record(&first, Ok(StepAnswer::Done), at(26));
    let done = bench.book.clone();
    bench.book.record(&second, failed(), at(26));
    assert_eq!(bench.book, done, "what is erased stays erased");
}

#[test]
fn an_order_of_another_erasure_is_not_mixed_in() {
    let mut bench = Bench::new();
    let (_, foreign) = erasing(5, &[]);
    assert_eq!(
        bench
            .book
            .start(&code("search"), &foreign, &bench.known, LEASE, at(25)),
        Err(OrderError::AnotherErasure)
    );
    let order = bench.start("search", 25);
    let mut other = StepBook::new(&foreign);
    let before = other.clone();
    other.record(&order, Ok(StepAnswer::Done), at(25));
    assert_eq!(other, before);
}

#[test]
fn an_older_version_leaves_the_end_to_the_newer_one() {
    let mut bench = Bench::new();
    let old = names(&bench.known);
    // The new version has written its step down before it serves.
    bench.known.push(step("loyalty", StepOwner::Project));
    for name in ["search", "acme_erp"] {
        bench.answer(name, 25, Ok(StepAnswer::Done));
    }
    let ready = bench.book.ready_to_start(&bench.known, &old, at(25));
    assert!(
        ready.is_empty(),
        "the module waits for the unknown step: {ready:?}"
    );
    let (mut erasure, _) = erasing(1, &[2]);
    assert!(erasure.finish(&bench.book, &bench.known, at(25)).is_err());

    // Rolled back for good: the step is marked retired, and the old version finishes alone.
    let mut without = bench.known.clone();
    without[3].retired = true;
    assert_eq!(
        bench.book.ready_to_start(&without, &old, at(25)),
        [code("contacts")]
    );

    bench.answer("loyalty", 25, Ok(StepAnswer::Done));
    bench.answer("contacts", 25, Ok(StepAnswer::Done));
    assert!(erasure.finish(&bench.book, &bench.known, at(25)).is_ok());
}

#[test]
fn empty_or_retired_step_list_never_finishes_and_auth_profile_runs_last() {
    use oxi_auth_core::erasure::FINAL_MODULE_STEP;

    let (mut erasure, acknowledged) = erasing(1, &[]);
    let mut book = StepBook::new(&acknowledged);
    assert!(!book.is_clean_inside(&[]));
    assert_eq!(
        erasure.finish(&book, &[], at(25)),
        Err(NotFinished::NoSteps)
    );

    let mut retired = step("auth_credentials", StepOwner::Module);
    retired.retired = true;
    assert!(!book.is_clean_inside(std::slice::from_ref(&retired)));
    assert_eq!(
        erasure.finish(&book, std::slice::from_ref(&retired), at(25)),
        Err(NotFinished::NoSteps)
    );

    // `auth_profile` waits until both `auth_credentials` and `auth_consents` are Done.
    let known = vec![
        step("auth_credentials", StepOwner::Module),
        step("auth_consents", StepOwner::Module),
        step(FINAL_MODULE_STEP, StepOwner::Module),
    ];
    let mine = names(&known);
    let ready = book.ready_to_start(&known, &mine, at(25));
    assert_eq!(ready, [code("auth_credentials"), code("auth_consents")]);

    let ord_cred = book
        .start(
            &code("auth_credentials"),
            &acknowledged,
            &known,
            chrono::Duration::hours(1),
            at(25),
        )
        .unwrap();
    book.record(&ord_cred, Ok(StepAnswer::Done), at(25));
    // Still waiting on `auth_consents`.
    assert_eq!(
        book.ready_to_start(&known, &mine, at(25)),
        [code("auth_consents")]
    );

    let ord_consents = book
        .start(
            &code("auth_consents"),
            &acknowledged,
            &known,
            chrono::Duration::hours(1),
            at(25),
        )
        .unwrap();
    book.record(&ord_consents, Ok(StepAnswer::Done), at(25));
    // Now `auth_profile` is ready!
    assert_eq!(
        book.ready_to_start(&known, &mine, at(25)),
        [code(FINAL_MODULE_STEP)]
    );
}
