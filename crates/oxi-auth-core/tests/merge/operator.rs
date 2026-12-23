//! Operator merges and separates without anybody's consent. What keeps the data whole holds for it.

use oxi_auth_core::access_key::Warning;
use oxi_auth_core::merge::{MembershipState, MergeRuling, MergedBy, RefusalCause};
use oxi_auth_core::rights::PersonStatus;

use super::deal::{Always, By, draft, merge, ticket, undo, undo_plan, wait, why};
use super::world::{Id, OWNER, World, uuid};

const ANNA: Id = 1;
const OLD: Id = 2;
const KEY: By = By::Operator(77);

fn two() -> World {
    let mut world = World::new();
    for person in [ANNA, OLD] {
        world.person(person);
        world.email(person);
    }
    world
}

#[test]
fn it_merges_people_no_administrator_reaches() {
    // Neither is a member anywhere.
    let mut world = two();
    let done = merge(&mut world, ANNA, OLD, &KEY).expect("a merge");
    assert_eq!(done.record.by, MergedBy::Operator { key: uuid(77) });
    undo(&mut world, 0, &KEY).expect("an undo");
    assert_eq!(world.rows.people[&OLD].status, PersonStatus::Active);
}

#[test]
fn neither_the_rules_of_giving_nor_the_last_owner_hold_it() {
    let mut world = two();
    // The only owner of an organization of their own, blocked together with the other record.
    let org = super::world::ORGS[2];
    for owner in [super::world::ADMIN, super::world::SPARE] {
        let member = world.member_of(owner, org);
        world.state(member, MembershipState::Ended);
    }
    let member = world.join(OLD, org);
    world.give(member, OWNER, org);
    world.status(ANNA, PersonStatus::Blocked);
    let administrator = By::Admin(super::world::ADMIN);
    draft(&world, ANNA, OLD, &administrator).expect_err("an administrator is refused");
    // It is told what it has done.
    let warning = vec![Warning::NoOwnerLeft {
        organization: uuid(org),
    }];
    let done = merge(&mut world, ANNA, OLD, &KEY).expect("a merge");
    assert_eq!(done.warnings, warning);
    // The owner comes back with the undo, so there is nothing to warn about.
    let done = undo(&mut world, 0, &KEY).expect("an undo");
    assert_eq!(done.warnings, []);
    // An owner next to them is enough.
    let member = world.member_of(super::world::SPARE, org);
    world.state(member, MembershipState::Active);
    world.give(member, OWNER, org);
    let done = merge(&mut world, ANNA, OLD, &KEY).expect("a merge");
    assert_eq!(done.warnings, []);
}

/// Somebody was made the only owner while the records were joined, and then they were blocked: with
/// the undo nobody works any more, but that was so before it.
#[test]
fn an_undo_warns_about_what_it_does_itself() {
    let mut world = two();
    let org = super::world::ORGS[2];
    for owner in [super::world::ADMIN, super::world::SPARE] {
        let member = world.member_of(owner, org);
        world.state(member, MembershipState::Ended);
    }
    let [own, theirs] = [ANNA, OLD].map(|person| world.join(person, org));
    world.state(own, MembershipState::Ended);
    merge(&mut world, ANNA, OLD, &KEY).expect("a merge");
    // The membership of Anna is open now and ends again with the undo, together with this role.
    world.give(own, OWNER, org);
    let done = undo(&mut world, 0, &KEY).expect("an undo");
    assert_eq!(
        done.warnings,
        vec![Warning::NoOwnerLeft {
            organization: uuid(org)
        }]
    );
    assert_eq!(world.rows.members[&theirs].state, MembershipState::Active);
}

#[test]
fn the_rule_of_the_project_is_not_asked() {
    let mut world = two();
    for ruling in [
        Ok(MergeRuling::Refused {
            rule: "no".to_owned(),
            reason: "never".to_owned(),
        }),
        Err("the rule is broken".to_owned()),
    ] {
        let plan = draft(&world, ANNA, OLD, &KEY).expect("a plan");
        let shown = plan.fingerprint().clone();
        let ticket = ticket(&mut world);
        let judged = wait(plan.judge(&Always(ruling)));
        judged.settle(&shown, &[], ticket).expect("settled");
    }
}

#[test]
fn an_erased_person_does_not_come_back() {
    let mut world = two();
    world.status(OLD, PersonStatus::Erased);
    for (kept, gone) in [(ANNA, OLD), (OLD, ANNA)] {
        assert_eq!(
            why(draft(&world, kept, gone, &KEY)),
            RefusalCause::RecordClosed {
                record: uuid(OLD),
                status: PersonStatus::Erased
            }
        );
    }
    // Erased after the merge: the undo does not bring them back either.
    let mut world = two();
    merge(&mut world, ANNA, OLD, &KEY).expect("a merge");
    for person in [ANNA, OLD] {
        world.status(person, PersonStatus::Erased);
    }
    assert!(matches!(
        why(undo_plan(&world, 0, &KEY)),
        RefusalCause::RecordClosed { .. }
    ));
}

#[test]
fn a_restriction_made_after_the_merge_stays_on_both() {
    let mut world = two();
    let org = super::world::ORGS[0];
    for person in [ANNA, OLD] {
        world.join(person, org);
    }
    merge(&mut world, ANNA, OLD, &KEY).expect("a merge");
    world.status(ANNA, PersonStatus::Blocked);
    let member = world.member_of(ANNA, org);
    world.state(member, MembershipState::Suspended);
    world.deny(member, "cases.view", org);
    undo(&mut world, 0, &KEY).expect("an undo");
    for person in [ANNA, OLD] {
        assert_eq!(world.rows.people[&person].status, PersonStatus::Blocked);
        let member = world.member_of(person, org);
        assert_eq!(
            world.rows.members[&member].state,
            MembershipState::Suspended
        );
        let mut own = world.rows.own.values();
        assert!(own.any(|row| row.member == member && row.deny), "{person}");
    }
}
