//! The plan somebody saw, the consent, and the rule of the project.

use oxi_auth_core::merge::{
    ConfirmFrom, Consent, Draft, DynMergePolicy, Fingerprint, Judged, MergeRuling, Moved,
    PersonsMerged, PersonsSeparated, Unsettled,
};
use oxi_auth_core::rights::PersonStatus;

use super::deal::{Always, By, draft, merge, themself, ticket, undo, undo_plan, wait};
use super::merging::two;
use super::world::{ADMIN, Id, World, uuid};

const ANNA: Id = 1;
const OLD: Id = 2;

fn full() -> World {
    let mut world = two();
    for person in [ANNA, OLD] {
        for _ in 0..3 {
            world.email(person);
        }
        let member = world.join(person, 100);
        for (role, spot) in [(51, 101), (52, 103), (53, 100)] {
            world.give(member, role, spot);
        }
        world.deny(member, "cases.view", 100 + person);
        world.join(person, 200);
    }
    world.join(OLD, 300);
    world
}

fn plan(world: &World) -> Draft {
    draft(world, ANNA, OLD, &By::Admin(ADMIN)).expect("a plan")
}

fn judged(world: &World, ruling: Result<MergeRuling, String>) -> Judged {
    wait(plan(world).judge(&Always(ruling)))
}

#[test]
fn a_plan_does_not_get_old_by_itself() {
    let mut world = full();
    let shown = plan(&world);
    world.later(3);
    // An unrelated person and a dead row decide nothing.
    world.person(9);
    world.email(9);
    assert_eq!(plan(&world).fingerprint(), shown.fingerprint());
    assert_ne!(
        draft(&world, OLD, ANNA, &By::Admin(ADMIN))
            .expect("a plan")
            .fingerprint(),
        shown.fingerprint()
    );
}

#[test]
fn every_change_that_matters_makes_a_new_plan() {
    let world = full();
    let shown = plan(&world);
    let changes: [fn(&mut World); 6] = [
        |world| {
            world.email(OLD);
        },
        |world| world.status(ANNA, PersonStatus::Blocked),
        |world| {
            world.rows.roles.retain(|_, row| row.role != 53);
        },
        |world| {
            let row = world.rows.roles.values_mut().rfind(|row| row.role == 51);
            row.expect("a role").spot = 100;
        },
        |world| {
            let id = world.member_of(ANNA, 100);
            world.deny(id, "staff.list", 100);
        },
        |world| {
            world.join(ANNA, 300);
        },
    ];
    for (number, change) in changes.into_iter().enumerate() {
        let mut world = world.clone();
        change(&mut world);
        let ticket = ticket(&mut world);
        let fresh = judged(&world, Ok(MergeRuling::Allowed));
        let expected = fresh.draft().clone();
        let answer = fresh.settle(shown.fingerprint(), &[], ticket);
        assert_eq!(
            answer,
            Err(Unsettled::Outdated(Box::new(expected))),
            "change {number}"
        );
    }
}

#[test]
fn an_undo_plan_gets_old_too() {
    let mut world = full();
    merge(&mut world, ANNA, OLD, &By::Admin(ADMIN)).expect("a merge");
    let shown = undo_plan(&world, 0, &By::Admin(ADMIN)).expect("a plan");
    world.later(1);
    let same = undo_plan(&world, 0, &By::Admin(ADMIN)).expect("a plan");
    assert_eq!(same.fingerprint(), shown.fingerprint());
    world.status(ANNA, PersonStatus::Blocked);
    let fresh = undo_plan(&world, 0, &By::Admin(ADMIN)).expect("a plan");
    assert_eq!(
        fresh.clone().settle(shown.fingerprint()),
        Err(Box::new(fresh))
    );
}

#[test]
fn the_project_refuses_and_its_failure_is_a_refusal() {
    let mut world = full();
    let ticket = ticket(&mut world);
    let shown: Fingerprint = plan(&world).fingerprint().clone();
    let refused = MergeRuling::Refused {
        rule: "library.debt".to_owned(),
        reason: "books are not returned".to_owned(),
    };
    let failed = Err("no answer".to_owned());
    for (ruling, expected) in [
        (
            Ok(refused),
            Unsettled::RefusedByRule {
                rule: "library.debt".to_owned(),
                reason: "books are not returned".to_owned(),
            },
        ),
        (
            failed,
            Unsettled::RuleFailed {
                error: "no answer".to_owned(),
            },
        ),
    ] {
        let judged = judged(&world, ruling);
        assert_eq!(judged.verdict(), Err(expected.clone()));
        let everybody = [ANNA, OLD].map(|record| Consent {
            record: uuid(record),
            plan: shown.clone(),
        });
        assert_eq!(judged.settle(&shown, &everybody, ticket), Err(expected));
    }
}

#[test]
fn a_consent_counts_only_for_the_plan_and_the_record_it_names() {
    let mut world = full();
    let ticket = ticket(&mut world);
    let shown = plan(&world).fingerprint().clone();
    let other = {
        let mut world = world.clone();
        world.email(OLD);
        plan(&world).fingerprint().clone()
    };
    let consent = |record: Id, plan: &Fingerprint| Consent {
        record: uuid(record),
        plan: plan.clone(),
    };
    let (anna, old) = (consent(ANNA, &shown), consent(OLD, &shown));
    let both = [anna.clone(), old.clone()];
    for (from, given, fine) in [
        (ConfirmFrom::Gone, &[][..], false),
        (ConfirmFrom::Gone, &both[..1], false),
        (ConfirmFrom::Gone, &[consent(OLD, &other)][..], false),
        (ConfirmFrom::Gone, &both[1..], true),
        (ConfirmFrom::Kept, &both[..1], true),
        (ConfirmFrom::Kept, &both[1..], false),
        (ConfirmFrom::Both, &both[1..], false),
        (ConfirmFrom::Both, &both[..], true),
    ] {
        let judged = judged(&world, Ok(MergeRuling::NeedsConfirmation(from)));
        assert_eq!(judged.verdict(), Err(Unsettled::NeedsConfirmation(from)));
        let answer = judged.settle(&shown, given, ticket);
        assert_eq!(answer.is_ok(), fine, "{from:?} {given:?}");
    }
}

#[test]
fn the_rule_can_be_chosen_while_running() {
    let world = full();
    let boxed = DynMergePolicy::new_box(Always(Ok(MergeRuling::Allowed)));
    let judged = wait(plan(&world).judge(&*boxed));
    assert_eq!(judged.verdict(), Ok(()));
}

#[test]
fn events_carry_numbers_only() {
    let mut world = full();
    let merged = merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    let separated = undo(&mut world, 0, &themself()).expect("an undo");
    let text = serde_json::to_string(&merged.event).expect("text");
    let again: PersonsMerged = serde_json::from_str(&text).expect("an event");
    assert_eq!(again, merged.event);
    let text = serde_json::to_string(&separated.event).expect("text");
    let again: PersonsSeparated = serde_json::from_str(&text).expect("an event");
    assert_eq!(again, separated.event);
    assert_eq!(merged.event.merge, separated.event.merge);
    assert!(separated.event.stayed.is_empty());
    assert_eq!(merged.event.bindings, separated.event.returned);
    assert!(!text.contains("cases.view") && !text.contains('@'));
}

/// A project keeps its own fields with the same pairs.
#[test]
fn a_pair_returns_only_what_nobody_changed() {
    let name = Moved {
        before: "Before",
        after: "After",
    };
    let back = name.undo(&"After").expect("untouched");
    assert_eq!(back.after, "Before");
    assert_eq!(name.undo(&"Changed"), None);
}
