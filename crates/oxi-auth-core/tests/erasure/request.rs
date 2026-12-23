//! The request: who may ask, coming back, holds, and the point of no return.

use chrono::Duration;
use oxi_auth_core::erasure::{
    Acknowledged, Ask, By, Closing, Effect, Erasure, ErasureEvent, Grace, Hold, ImportedWaiting,
    NotYet, OrganizationSees, PersonSees, Reach, ReceiptError, RequestRefusal, Stage, StageError,
};
use oxi_auth_core::rights::PersonStatus;

use super::support::{acknowledged, ask, at, code, erasing, id, receipt, seal_with, waiting};

const ADMIN: By = By::Administrator(uuid::Uuid::from_u128(77));
const FRESH: By = By::Themself { fresh: true };

fn hold(number: u32) -> Hold {
    Hold {
        id: id(number),
        reason: code("court_case"),
        review_at: at(500),
        placed_at: at(1),
    }
}

#[test]
fn three_commands_do_three_different_things() {
    let person = id(1);
    let everywhere = Effect::CloseAccess {
        person,
        reach: Reach::Everywhere,
    };
    assert_eq!(
        Closing::SignIn { person }.effects(),
        [Effect::BlockPerson(person), everywhere.clone()]
    );
    let organization = id(50);
    assert_eq!(
        Closing::Membership {
            person,
            organization
        }
        .effects(),
        [
            Effect::EndMembership {
                person,
                organization
            },
            Effect::CloseAccess {
                person,
                reach: Reach::Organization(organization)
            }
        ]
    );
    let (_, effects) = Erasure::request(ask(1), at(0)).unwrap();
    assert_eq!(
        effects,
        [
            Effect::MarkLeaving(person),
            everywhere,
            Effect::Tell(ErasureEvent::Requested {
                erasure: id(1001),
                person,
                until: at(24)
            })
        ]
    );
}

#[test]
fn who_may_ask_and_when() {
    let refused = |change: &dyn Fn(&mut Ask)| {
        let mut ask = ask(1);
        change(&mut ask);
        Erasure::request(ask, at(0)).map(|_| ()).unwrap_err()
    };
    let owner = RequestRefusal::LastOwner {
        organizations: vec![id(50)],
    };
    assert_eq!(
        refused(&|ask| ask.status = PersonStatus::Merged),
        RequestRefusal::Joined
    );
    assert_eq!(
        refused(&|ask| ask.status = PersonStatus::Erased),
        RequestRefusal::AlreadyErased
    );
    assert_eq!(
        refused(&|ask| ask.status = "leaving".into()),
        RequestRefusal::AlreadyAsked
    );
    assert_eq!(refused(&|ask| ask.last_owner_of = vec![id(50)]), owner);
    assert_eq!(
        refused(&|ask| ask.by = By::Themself { fresh: false }),
        RequestRefusal::NeedsConfirmation
    );
    assert_eq!(
        refused(&|ask| (ask.by, ask.grace) = (ADMIN, Grace::None)),
        RequestRefusal::NeedsConfirmation,
        "an administrator leaves the person time to come back"
    );
    assert_eq!(
        refused(&|ask| ask.due_by = Some(at(23))),
        RequestRefusal::GraceBeyondTerm
    );

    let mut by_operator = ask(1);
    by_operator.last_owner_of = vec![id(50)];
    by_operator.by = By::Operator;
    by_operator.grace = Grace::None;
    let (mut erasure, _) = Erasure::request(by_operator, at(0)).unwrap();
    assert!(erasure.seal(seal_with(1, &[]), at(0)).is_ok());
}

#[test]
fn the_person_comes_back_until_the_line_is_written_down() {
    let mut early = waiting(1);
    assert_eq!(
        early.give_back(at(1)).unwrap(),
        [
            Effect::TakeBack {
                person: id(1),
                blocked: false
            },
            Effect::Tell(ErasureEvent::GivenBack {
                erasure: id(1001),
                person: id(1)
            })
        ]
    );
    assert_eq!(early.give_back(at(2)), Err(StageError::Over));
    assert_eq!(
        early.seal(seal_with(1, &[]), at(99)),
        Err(NotYet::NotWaiting)
    );

    // The date has passed, but nobody has started: still possible.
    assert!(waiting(1).give_back(at(100)).is_ok());

    // The line is written down, the journal is silent: too late, it may have arrived.
    let mut sealed = waiting(1);
    sealed.seal(seal_with(1, &[]), at(24)).unwrap();
    assert_eq!(sealed.give_back(at(24)), Err(StageError::TooLate));
    assert_eq!(sealed.place_hold(hold(1), ADMIN), Err(StageError::TooLate));
}

#[test]
fn a_blocked_person_comes_back_blocked() {
    let mut ask = ask(1);
    ask.status = PersonStatus::Blocked;
    let (mut erasure, _) = Erasure::request(ask, at(0)).unwrap();
    let back = erasure.give_back(at(1)).unwrap();
    assert_eq!(
        back[0],
        Effect::TakeBack {
            person: id(1),
            blocked: true
        }
    );
}

#[test]
fn erasing_at_once_needs_the_person_themselves() {
    let mut erasure = waiting(1);
    assert_eq!(
        erasure.erase_now(ADMIN, at(1)),
        Err(StageError::NeedsConfirmation)
    );
    assert_eq!(
        erasure.erase_now(By::Themself { fresh: false }, at(1)),
        Err(StageError::NeedsConfirmation)
    );
    erasure.erase_now(FRESH, at(1)).unwrap();
    assert!(erasure.seal(seal_with(1, &[]), at(1)).is_ok());
    assert_eq!(erasure.erase_now(FRESH, at(2)), Err(StageError::TooLate));
}

#[test]
fn a_hold_stops_the_erasure_but_not_the_way_back() {
    let mut erasure = waiting(1);
    assert_eq!(erasure.place_hold(hold(1), FRESH), Err(StageError::OwnHold));
    erasure.place_hold(hold(1), ADMIN).unwrap();
    erasure.place_hold(hold(2), By::Operator).unwrap();
    erasure.place_hold(hold(2), By::Operator).unwrap();
    assert_eq!(
        erasure.seal(seal_with(1, &[]), at(1000)),
        Err(NotYet::Held {
            holds: vec![id(1), id(2)]
        }),
        "also long after the review date"
    );
    assert_eq!(
        erasure.for_person(None, &[]),
        PersonSees::CanComeBack {
            until: at(24),
            held: vec![code("court_case"), code("court_case")]
        }
    );
    assert!(erasure.clone().give_back(at(1000)).is_ok());

    assert_eq!(erasure.lift_hold(id(1), FRESH), Err(StageError::OwnHold));
    assert_eq!(erasure.lift_hold(id(9), ADMIN), Err(StageError::NoSuchHold));
    erasure.lift_hold(id(1), ADMIN).unwrap();
    erasure.lift_hold(id(2), ADMIN).unwrap();
    assert!(erasure.seal(seal_with(1, &[]), at(1000)).is_ok());
}

#[test]
fn the_line_names_everybody_who_is_the_same_person() {
    let mut erasure = waiting(1);
    assert_eq!(
        erasure.seal(seal_with(1, &[2]), at(23)),
        Err(NotYet::CanComeBack { until: at(24) })
    );
    assert_eq!(
        erasure.seal(seal_with(5, &[1]), at(24)),
        Err(NotYet::Joined { kept: id(5) })
    );
    let line = erasure.seal(seal_with(1, &[3, 2, 1, 3]), at(24)).unwrap();
    assert_eq!(line.person(), id(1));
    assert_eq!(line.joined(), Some([id(2), id(3)].as_slice()));
    let named: Vec<_> = line.project().keys().copied().collect();
    assert_eq!(named, [id(1), id(2), id(3)]);

    let mut forgotten = seal_with(1, &[2]);
    forgotten.project.remove(&id(2));
    assert_eq!(
        waiting(1).seal(forgotten, at(24)).map(|_| ()),
        Err(NotYet::NumbersMissing { person: id(2) }),
        "a joined record had its own numbers"
    );
}

#[test]
fn a_receipt_for_another_line_permits_nothing() {
    let mut one = waiting(1);
    let mut other = waiting(2);
    let one = one.seal(seal_with(1, &[]), at(24)).unwrap().clone();
    let other = other.seal(seal_with(2, &[]), at(24)).unwrap().clone();
    let refused = |receipt| Acknowledged::new(one.clone(), receipt).unwrap_err();
    assert_eq!(refused(receipt(&other)), ReceiptError::AnotherLine);
    let mut mixed = receipt(&one);
    mixed.line = receipt(&other).line;
    assert_eq!(refused(mixed), ReceiptError::AnotherLine);
}

#[test]
fn an_answer_that_comes_twice_changes_nothing() {
    let mut early = waiting(1);
    let (mut erasure, line) = erasing(1, &[]);
    let before = erasure.clone();
    erasure.acknowledge(line.clone()).unwrap();
    assert_eq!(erasure, before);
    assert_eq!(early.acknowledge(line), Err(StageError::NotSent));
    let (_, other) = erasing(2, &[]);
    assert_eq!(erasure.acknowledge(other), Err(StageError::Over));
}

#[test]
fn an_organization_learns_that_a_person_leaves_and_nothing_more() {
    let mut erasure = waiting(1);
    erasure.place_hold(hold(1), ADMIN).unwrap();
    assert_eq!(
        erasure.for_organization(),
        OrganizationSees::Leaving { since: at(0) }
    );
    let (gone, _) = erasing(1, &[]);
    assert_eq!(
        gone.for_organization(),
        OrganizationSees::Removed { person: id(1) }
    );
    erasure.give_back(at(1)).unwrap();
    assert_eq!(erasure.for_organization(), OrganizationSees::Member);
    assert_eq!(erasure.for_person(None, &[]), PersonSees::CameBack);
}

#[test]
fn a_line_survives_the_way_through_the_storage() {
    let mut erasure = waiting(1);
    // The clock is finer than the journals people already have.
    let moment = at(24) + Duration::nanoseconds(123_456_789);
    let line = erasure.seal(seal_with(1, &[2]), moment).unwrap().clone();
    let text = line.to_json().unwrap();
    let back = oxi_auth_core::erasure::JournalLine::from_json(&text).unwrap();
    assert_eq!(back, line);
    assert_eq!(acknowledged(&back).receipt(), acknowledged(&line).receipt());
    assert!(matches!(&erasure.stage, Stage::Sending(sent) if *sent == back));
}

#[test]
fn imported_waiting_preserves_original_asked_at_and_until() {
    let imported = ImportedWaiting {
        id: id(1010),
        person: id(1),
        status: PersonStatus::Active,
        asked_at: at(5),
        until: at(77),
        due_by: Some(at(100)),
    };
    let (mut erasure, effects) = Erasure::import_waiting(imported.clone()).unwrap();
    assert_eq!(erasure.asked_at, at(5));
    assert_eq!(erasure.grace, Grace::Lasts(Duration::hours(72)));
    assert_eq!(
        erasure.stage,
        Stage::Waiting {
            until: at(77),
            restart: None
        }
    );
    assert_eq!(
        effects,
        [
            Effect::MarkLeaving(id(1)),
            Effect::CloseAccess {
                person: id(1),
                reach: Reach::Everywhere
            },
        ]
    );
    assert!(erasure.give_back(at(10)).is_ok());

    let mut invalid_dates = imported.clone();
    invalid_dates.until = at(4);
    assert_eq!(
        Erasure::import_waiting(invalid_dates),
        Err(RequestRefusal::ReturnBeforeRequest)
    );

    let mut beyond_due = imported;
    beyond_due.due_by = Some(at(50));
    assert_eq!(
        Erasure::import_waiting(beyond_due),
        Err(RequestRefusal::GraceBeyondTerm)
    );
}

#[test]
fn extreme_grace_period_never_panics_on_request_or_restart() {
    let mut huge = ask(1);
    huge.grace = Grace::Lasts(Duration::MAX);
    huge.due_by = None;
    assert_eq!(
        Erasure::request(huge, at(0)),
        Err(RequestRefusal::GraceBeyondTerm)
    );

    let mut erasure = waiting(1);
    erasure.grace = Grace::Lasts(Duration::MAX);
    let effects = erasure.restart(id(500), at(1));
    assert_eq!(effects.len(), 1);
}
