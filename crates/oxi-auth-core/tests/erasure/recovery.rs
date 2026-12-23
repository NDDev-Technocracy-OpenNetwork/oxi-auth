//! A database restored from a copy: what a copy may say otherwise.

use oxi_auth_core::erasure::{
    BaseMark, By, Effect, Erasure, ErasureEvent, Hold, JournalCheck, JournalEntry, JournalLine,
    JournalPage, LineError, NotReady, NotYet, Readiness, Recovery, RecoveryTask, Replay,
    ReplayStop, Stage, StageError, StepAnswer, StepBook, StepOwner, readiness, replay,
};
use oxi_auth_core::merge::MergeLink;
use uuid::Uuid;

use super::support::{at, code, erasing, id, seal_with, step, waiting};

fn recovery() -> Recovery {
    Recovery::begin(id(500), at(10), at(100))
}

fn merge(number: u32, kept: u32, gone: u32) -> MergeLink {
    MergeLink {
        merge: id(200 + number),
        number: u64::from(number),
        kept: id(kept),
        gone: id(gone),
        undone: false,
    }
}

fn line(person: u32, joined: &[u32]) -> JournalLine {
    erasing(person, joined).1.line().clone()
}

fn apply(line: &JournalLine, known: Option<&Erasure>, merges: &[MergeLink]) -> Replay {
    replay(line, known, None, merges, &recovery(), at(100))
        .expect("applied")
        .expect("not applied before")
}

fn page(entries: Vec<JournalEntry>) -> JournalPage {
    JournalPage {
        entries,
        next: None,
        complete_since: None,
    }
}

#[test]
fn the_service_stays_closed_until_the_whole_journal_is_replayed() {
    let mut recovery = recovery();
    let state = |recovery: &Recovery| {
        readiness(BaseMark::Changed, Some(recovery), None, JournalCheck::Known)
    };
    for (task, done) in [
        (RecoveryTask::CloseAllAccess, 0),
        (RecoveryTask::ReplaceSigningKeys, 1),
        (RecoveryTask::ReadJournal { after: None }, 2),
    ] {
        assert_eq!(recovery.next(), task);
        assert_eq!(
            state(&recovery),
            Readiness::NotReady(NotReady::Recovering(task))
        );
        assert!(!recovery.finish([], &[], at(100)), "too early");
        match done {
            0 => recovery.access_closed = true,
            1 => recovery.signing_keys_replaced = true,
            _ => {}
        }
    }
    let mut first = page(vec![JournalEntry::Line(line(1, &[]))]);
    first.next = Some("2".to_owned());
    recovery.page_applied(&first);
    let after = Some("2".to_owned());
    assert_eq!(recovery.next(), RecoveryTask::ReadJournal { after });
    assert!(!recovery.finish([], &[], at(100)));
    recovery.page_applied(&page(vec![]));
    assert_eq!(recovery.next(), RecoveryTask::RestartWaiting);
    assert!(!recovery.finish([], &[], at(100)));
    recovery.waiting_restarted = true;
    assert_eq!(recovery.next(), RecoveryTask::RunSteps);

    // One erasure has not been cleaned yet.
    let known = [step("contacts", StepOwner::Module)];
    let replayed = apply(&line(1, &[]), None, &[]);
    let mut book = replayed.book;
    assert!(!recovery.finish([&book], &known, at(100)));
    let Stage::Erasing(acknowledged) = replayed.erasure.stage else {
        panic!("not erasing");
    };
    let lease = chrono::Duration::hours(1);
    let order = book.start(&code("contacts"), &acknowledged, &known, lease, at(100));
    book.record(&order.unwrap(), Ok(StepAnswer::Done), at(100));
    assert!(recovery.finish([&book], &known, at(101)));
    assert_eq!(recovery.next(), RecoveryTask::Nothing);
    let mark = BaseMark::Same;
    assert_eq!(
        readiness(mark, Some(&recovery), None, JournalCheck::Known),
        Readiness::Ready
    );
}

#[test]
fn a_restored_database_is_noticed_and_an_ordinary_restart_is_not_punished() {
    let needed = Readiness::NotReady(NotReady::RecoveryNeeded);
    for (base, journal, expected) in [
        (BaseMark::Same, JournalCheck::Known, Readiness::Ready),
        (
            BaseMark::Same,
            JournalCheck::Unreachable,
            Readiness::ReadyWithoutJournal,
        ),
        (
            BaseMark::Same,
            JournalCheck::UnknownLines(1),
            needed.clone(),
        ),
        (BaseMark::Changed, JournalCheck::Known, needed.clone()),
        (BaseMark::Changed, JournalCheck::Unreachable, needed.clone()),
        (BaseMark::Unknown, JournalCheck::Known, needed),
    ] {
        assert_eq!(
            readiness(base, None, None, journal),
            expected,
            "{base:?} {journal:?}"
        );
    }
}

#[test]
fn a_line_that_cannot_be_read_stops_the_replay() {
    let recovery = recovery();
    let unreadable = JournalEntry::Unreadable {
        place: "line 7".to_owned(),
        why: LineError::UnknownFormat { found: "2".into() },
    };
    let stopped = page(vec![JournalEntry::Line(line(1, &[])), unreadable]);
    let stop = recovery.lines(&stopped).unwrap_err();
    assert!(stop.to_string().contains("line 7"));
    assert_eq!(
        readiness(
            BaseMark::Changed,
            Some(&recovery),
            Some(&stop),
            JournalCheck::Known
        ),
        Readiness::NotReady(NotReady::Stopped(stop))
    );
    let mut short = page(vec![]);
    short.complete_since = Some(at(11));
    assert_eq!(
        recovery.lines(&short),
        Err(ReplayStop::TooShort {
            complete_since: at(11),
            copy_made_at: at(10)
        })
    );
    short.complete_since = Some(at(10));
    assert_eq!(
        recovery.lines(&short),
        Err(ReplayStop::TooShort {
            complete_since: at(10),
            copy_made_at: at(10)
        })
    );
    short.complete_since = Some(at(9));
    assert_eq!(recovery.lines(&short), Ok(vec![]));
}

#[test]
fn a_waiting_request_begins_again_and_waits_for_the_operator() {
    let mut erasure = waiting(1);
    erasure.due_by = Some(at(110));
    let told = Effect::Tell(ErasureEvent::Restarted {
        erasure: id(1001),
        person: id(1),
        until: at(124),
    });
    assert_eq!(erasure.restart(id(500), at(100)), [told]);
    assert_eq!(
        erasure.restart(id(500), at(105)),
        [],
        "a repeat moves nothing"
    );
    let listed = erasure.after_restore().unwrap();
    assert_eq!((listed.asked_at, listed.until), (at(0), at(124)));
    assert!(listed.beyond_term && !listed.holds_confirmed);

    let seal = |erasure: &mut Erasure, hour| erasure.seal(seal_with(1, &[]), at(hour)).map(|_| ());
    let not_confirmed = NotYet::HoldsNotConfirmed { recovery: id(500) };
    assert_eq!(seal(&mut erasure, 500), Err(not_confirmed));
    let person = By::Themself { fresh: true };
    let admin = By::Administrator(id(7));
    for by in [person, admin] {
        assert_eq!(
            erasure.confirm_holds(id(500), by),
            Err(StageError::OnlyOperator)
        );
        assert_eq!(
            erasure.bring_forward(at(110), by, at(101)),
            Err(StageError::OnlyOperator)
        );
    }
    assert_eq!(
        erasure.confirm_holds(id(499), By::Operator),
        Err(StageError::AnotherRestore)
    );
    // The operator finds a hold that was placed after the copy.
    let hold = Hold {
        id: id(3),
        reason: code("court_case"),
        review_at: at(900),
        placed_at: at(50),
    };
    erasure.place_hold(hold, By::Operator).unwrap();
    erasure.confirm_holds(id(500), By::Operator).unwrap();
    assert_eq!(
        seal(&mut erasure, 500),
        Err(NotYet::Held { holds: vec![id(3)] })
    );
    erasure.lift_hold(id(3), By::Operator).unwrap();

    // The term of the law ends before the new date: only the operator may choose it.
    for date in [at(125), at(100)] {
        let moved = erasure.bring_forward(date, By::Operator, at(101));
        assert_eq!(moved, Err(StageError::DateNotAllowed));
    }
    erasure
        .bring_forward(at(110), By::Operator, at(101))
        .unwrap();
    assert_eq!(
        seal(&mut erasure, 109),
        Err(NotYet::CanComeBack { until: at(110) })
    );
    assert_eq!(seal(&mut erasure, 110), Ok(()));

    let mut ordinary = waiting(1);
    assert_eq!(ordinary.after_restore(), None);
    assert_eq!(
        ordinary.bring_forward(at(5), By::Operator, at(1)),
        Err(StageError::DateNotAllowed)
    );
    // A second restore from the same copy starts all over.
    let mut again = waiting(1);
    again.restart(id(500), at(100));
    again.confirm_holds(id(500), By::Operator).unwrap();
    assert_eq!(again.restart(id(501), at(200)).len(), 1);
    assert_eq!(
        seal(&mut again, 999),
        Err(NotYet::HoldsNotConfirmed { recovery: id(501) })
    );
}

#[test]
fn a_line_that_never_reached_the_journal_waits_again() {
    let mut sending = waiting(1);
    sending.seal(seal_with(1, &[2]), at(24)).unwrap();
    assert_eq!(sending.restart(id(500), at(100)).len(), 1);
    assert_eq!(
        sending.seal(seal_with(1, &[2]), at(124)),
        Err(NotYet::HoldsNotConfirmed { recovery: id(500) })
    );
    assert!(sending.give_back(at(101)).is_ok());

    // Erased by another request meanwhile: this one is over.
    let mut covered = waiting(1);
    covered.seal(seal_with(1, &[]), at(24)).unwrap();
    let mut other = waiting(1);
    other.id = id(7);
    let line = other.seal(seal_with(1, &[]), at(24)).unwrap().clone();
    covered.cover(&apply(&line, None, &[]).book);
    assert_eq!(covered.stage, Stage::Covered { by: id(7) });
    assert_eq!(covered.restart(id(500), at(100)), []);

    // What the journal has goes on.
    let (mut going, _) = erasing(1, &[]);
    let before = going.clone();
    assert_eq!(going.restart(id(500), at(100)), []);
    assert_eq!(going, before);
}

#[test]
fn a_person_who_is_not_in_the_copy_is_erased_everywhere_else() {
    let replayed = apply(&line(1, &[2]), None, &[]);
    assert_eq!(replayed.book.people(), [id(1), id(2)]);
    assert_eq!(replayed.book.round_id(), id(500));
    assert_eq!(replayed.undo_first, [] as [Uuid; 0]);
}

#[test]
fn a_copy_from_before_the_merge_loses_both_records() {
    // The prototype of the review erased one of two with a single number in the line.
    let replayed = apply(&line(1, &[2]), Some(&waiting(1)), &[]);
    assert_eq!(replayed.book.people(), [id(1), id(2)]);
    assert!(matches!(replayed.erasure.stage, Stage::Erasing(_)));
}

#[test]
fn a_merge_that_was_undone_after_the_copy_is_undone_again() {
    // Two was joined into one, separated, and erased alone. In the copy the address of two still
    // lies with one.
    assert_eq!(
        apply(&line(2, &[]), None, &[merge(1, 1, 2)]).undo_first,
        [id(201)]
    );
    // The other way round: one was erased alone, and two must stay alive.
    let replayed = apply(&line(1, &[]), None, &[merge(1, 1, 2)]);
    assert_eq!(replayed.undo_first, [id(201)]);
    assert_eq!(replayed.book.people(), [id(1)]);
    // Merges on one side of the border are left alone.
    let inside = [merge(1, 1, 2), merge(2, 8, 9)];
    assert_eq!(
        apply(&line(1, &[2]), None, &inside).undo_first,
        [] as [Uuid; 0]
    );
    // One that is undone in the copy already is history.
    let mut undone = merge(1, 1, 2);
    undone.undone = true;
    assert_eq!(
        apply(&line(2, &[]), None, &[undone]).undo_first,
        [] as [Uuid; 0]
    );
    // Later merges of the same people go first.
    let chain = [
        merge(1, 1, 2),
        merge(2, 1, 3),
        merge(3, 4, 1),
        merge(4, 8, 9),
    ];
    assert_eq!(
        apply(&line(2, &[]), None, &chain).undo_first,
        [id(203), id(202), id(201)]
    );
}

#[test]
fn a_line_that_knows_nothing_of_merges_asks_the_copy() {
    let foreign = oxi_auth_core::erasure::ForeignLine {
        erasure: id(1002),
        people: code("reader"),
        person: id(2),
        joined: None,
        sealed_at: at(30),
        origin: code("v1"),
        project: Default::default(),
        rest: Default::default(),
    };
    let merges = [merge(1, 1, 2), merge(2, 3, 1), merge(3, 8, 9)];
    let replayed = apply(&JournalLine::from(foreign), None, &merges);
    assert_eq!(replayed.book.people(), [id(1), id(2), id(3)]);
    assert_eq!(replayed.undo_first, [] as [Uuid; 0]);
}

#[test]
fn a_repeated_line_is_applied_once_and_the_journal_is_right() {
    let one = line(1, &[]);
    let replayed = apply(&one, None, &[]);
    let again = |line: &JournalLine, known: &Erasure, book: Option<&StepBook>| {
        replay(line, Some(known), book, &[], &recovery(), at(101))
    };
    assert_eq!(
        again(&one, &replayed.erasure, Some(&replayed.book)),
        Ok(None)
    );
    let erasure = id(1001);
    assert_eq!(
        again(&line(1, &[2]), &replayed.erasure, Some(&replayed.book)),
        Err(ReplayStop::TwoLines { erasure })
    );

    // The journal is right against any copy: the copies may come from different courses of events.
    let mut back = waiting(1);
    back.give_back(at(5)).unwrap();
    let mut other_people = waiting(1);
    other_people.seal(seal_with(1, &[3]), at(24)).unwrap();
    for copy in [back, other_people] {
        let replayed = again(&one, &copy, None).unwrap().unwrap();
        assert_eq!(replayed.book.people(), [id(1)]);
        assert!(matches!(replayed.erasure.stage, Stage::Erasing(_)));
    }

    // The copy was made after the end: marks of the copy are not trusted, all steps run again.
    let (mut finished, acknowledged) = erasing(1, &[]);
    let mut book = StepBook::new(&acknowledged);
    let known = [step("contacts", StepOwner::Module)];
    let order = book
        .start(
            &code("contacts"),
            &acknowledged,
            &known,
            chrono::Duration::hours(1),
            at(25),
        )
        .unwrap();
    book.record(&order, Ok(StepAnswer::Done), at(26));
    finished.finish(&book, &known, at(30)).unwrap();
    let fresh = again(&one, &finished, Some(&book)).unwrap().unwrap();
    assert!(fresh.book.rows().is_empty() && fresh.book.round_id() == id(500));
    assert!(matches!(fresh.erasure.stage, Stage::Erasing(_)));
}

#[test]
fn an_answer_from_before_the_restore_does_not_count() {
    // A slow step has erased the person in the database that is gone. The copy has them again.
    let known = [step("contacts", StepOwner::Module)];
    let name = code("contacts");
    let lease = chrono::Duration::hours(1);
    let (_, acknowledged) = erasing(1, &[]);
    let mut before = StepBook::new(&acknowledged);
    let old = before
        .start(&name, &acknowledged, &known, lease, at(99))
        .unwrap();

    let mut book = apply(acknowledged.line(), None, &[]).book;
    book.start(&name, &acknowledged, &known, lease, at(100))
        .unwrap();
    let running = book.clone();
    book.record(&old, Ok(StepAnswer::Done), at(100));
    assert_eq!(book, running);
    assert!(!book.is_clean_inside(&known));
}

#[test]
fn another_request_of_an_erased_person_is_over() {
    let replayed = apply(&line(1, &[2]), None, &[]);
    let mut forgotten = waiting(2);
    forgotten.cover(&replayed.book);
    assert_eq!(forgotten.stage, Stage::Covered { by: id(1001) });
    let mut stranger = waiting(3);
    stranger.cover(&replayed.book);
    assert_eq!(stranger, waiting(3));
}

#[test]
fn replay_stops_when_known_request_names_another_person_and_zero_grace_lasts_is_refused() {
    use oxi_auth_core::erasure::{Ask, Grace, RequestRefusal};
    use oxi_auth_core::rights::PersonStatus;

    let known = waiting(2);
    let conflicting_line = line(1, &[]);
    assert_eq!(
        replay(
            &conflicting_line,
            Some(&known),
            None,
            &[],
            &recovery(),
            at(100)
        ),
        Err(ReplayStop::TwoLines {
            erasure: conflicting_line.erasure()
        })
    );

    for bad_grace in [
        Grace::Lasts(chrono::Duration::zero()),
        Grace::Lasts(chrono::Duration::seconds(-1)),
    ] {
        let ask = Ask {
            id: id(2001),
            person: id(1),
            status: PersonStatus::Active,
            by: By::Administrator(id(99)),
            grace: bad_grace,
            due_by: None,
            last_owner_of: vec![],
        };
        assert_eq!(
            Erasure::request(ask, at(100)),
            Err(RequestRefusal::ReturnBeforeRequest)
        );
    }
}
