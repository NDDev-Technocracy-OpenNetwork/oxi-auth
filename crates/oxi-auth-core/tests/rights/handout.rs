//! Known ways around the rule of handing out, each by hand.

use oxi_auth_core::rights::{
    MemberRows, MembershipStatus, PersonStatus, Refusal, Rights, RoleEdit, Term,
};

use super::adapter::{lacking, now, refused, uuid};
use super::oracle_changes::{Attempt, Change};
use super::world::{ENDLESS, Id, REVOKED, State, Until, World, until};

const ROOT: Id = 1;
const BRANCH: Id = 2;
const POINT: Id = 3;
const NEXT: Id = 4;
const ACTOR: Id = 8;

/// Root > branch > point, and a neighbour branch.
fn places() -> World {
    let mut world = World::new();
    world.spot(ROOT, None);
    world.spot(BRANCH, Some(ROOT));
    world.spot(POINT, Some(BRANCH));
    world.spot(NEXT, Some(ROOT));
    world.role(1, &["cases.view"]);
    world.role(2, &["cases.edit"]);
    world.role(3, &["cases.approve"]);
    world.role(4, &["queue.view"]);
    world
}

/// The answer of the calculation; the oracle must agree on every case of this file.
fn attempt(world: &World, change: Change) -> Result<(), Refusal> {
    let attempt = Attempt {
        actor: ACTOR,
        task: None,
        root: ROOT,
        change,
    };
    let (answer, broken) = (world.attempt(&attempt), world.broken_rules(&attempt));
    match &answer {
        Ok(()) => assert!(broken.rules.is_empty(), "{attempt:?}: {broken:?}"),
        Err(refusal) => assert!(
            broken.rules.contains(refused(refusal)),
            "{attempt:?}: {broken:?}"
        ),
    }
    answer
}

fn exceeds(result: Result<(), Refusal>) -> Vec<(Id, Id, String)> {
    let refusal = result.expect_err("must be refused");
    assert_eq!(refused(&refusal), "exceeds");
    lacking(&refusal)
}

fn lack(person: Id, spot: Id, codes: &[&str]) -> Vec<(Id, Id, String)> {
    codes
        .iter()
        .map(|code| (person, spot, (*code).to_owned()))
        .collect()
}

fn give(person: Id, role: Id, spot: Id) -> Change {
    Change::Give {
        person,
        role,
        spot,
        until: ENDLESS,
    }
}

fn newcomer(world: &mut World, person: Id) {
    world.give(person, 4, ROOT, REVOKED);
}

#[test]
fn first_way_around_a_deny_below_the_place_of_the_role() {
    let mut world = places();
    world.give(ACTOR, 2, BRANCH, ENDLESS);
    world.deny(ACTOR, "cases.edit", POINT, ENDLESS);
    newcomer(&mut world, 7);
    let result = attempt(&world, give(7, 2, BRANCH));
    assert_eq!(exceeds(result), lack(7, POINT, &["cases.edit"]));
    assert_eq!(
        attempt(&world, give(7, 1, BRANCH)),
        Ok(()),
        "he may view at the point"
    );
}

#[test]
fn second_way_around_lifting_a_deny_of_view_returns_approve() {
    let mut world = places();
    world.give(ACTOR, 1, BRANCH, ENDLESS);
    world.give(7, 3, BRANCH, ENDLESS);
    let deny = world.deny(7, "cases.view", BRANCH, ENDLESS);
    let lift = Change::SetPersonal {
        row: deny,
        until: REVOKED,
    };
    let lacks = lack(7, BRANCH, &["cases.edit", "cases.approve"]);
    assert_eq!(exceeds(attempt(&world, lift.clone())), lacks);
    world.give(ACTOR, 3, BRANCH, ENDLESS);
    assert_eq!(attempt(&world, lift), Ok(()));
}

#[test]
fn third_way_around_a_tick_in_a_role_worn_next_door() {
    let mut world = places();
    world.role(5, &["books.view"]);
    world.give(ACTOR, 1, BRANCH, ENDLESS);
    world.give(9, 5, NEXT, ENDLESS);
    let tick = Change::EditRole {
        role: 5,
        add: vec!["cases.view".to_owned()],
        remove: vec![],
    };
    assert_eq!(
        exceeds(attempt(&world, tick.clone())),
        lack(9, NEXT, &["cases.view"])
    );
    world.give(ACTOR, 1, NEXT, ENDLESS);
    assert_eq!(attempt(&world, tick), Ok(()));
}

#[test]
fn fourth_way_around_a_longer_role_or_a_shorter_deny() {
    let mut world = places();
    world.give(ACTOR, 1, BRANCH, ENDLESS);
    let role = world.give(7, 2, BRANCH, until(1));
    let longer = |end: Until| Change::SetGiven {
        row: role,
        until: end,
    };
    for end in [ENDLESS, until(2)] {
        assert_eq!(
            exceeds(attempt(&world, longer(end))),
            lack(7, BRANCH, &["cases.edit"])
        );
    }
    for end in [REVOKED, until(0)] {
        assert_eq!(attempt(&world, longer(end)), Ok(()), "taking back is free");
    }

    let mut world = places();
    world.give(ACTOR, 1, BRANCH, ENDLESS);
    world.give(7, 2, BRANCH, ENDLESS);
    let deny = world.deny(7, "cases.edit", BRANCH, ENDLESS);
    let shorter = Change::SetPersonal {
        row: deny,
        until: until(2),
    };
    assert_eq!(
        exceeds(attempt(&world, shorter)),
        lack(7, BRANCH, &["cases.edit"])
    );
}

#[test]
fn a_tick_waits_for_a_temporary_deny_to_end() {
    let mut world = places();
    world.role(5, &[]);
    world.give(ACTOR, 1, BRANCH, ENDLESS);
    world.deny(ACTOR, "cases.view", POINT, ENDLESS);
    world.give(7, 5, BRANCH, ENDLESS);
    world.deny(7, "cases.view", POINT, until(1));
    let tick = Change::EditRole {
        role: 5,
        add: vec!["cases.view".to_owned()],
        remove: vec![],
    };
    assert_eq!(
        exceeds(attempt(&world, tick)),
        lack(7, POINT, &["cases.view"])
    );
}

#[test]
fn a_temporary_actor_may_give_for_good() {
    let mut world = places();
    world.give(ACTOR, 2, BRANCH, until(1));
    newcomer(&mut world, 7);
    assert_eq!(attempt(&world, give(7, 2, BRANCH)), Ok(()));
}

#[test]
fn an_organization_permission_needs_the_whole_organization() {
    let mut world = places();
    world.give(ACTOR, 1, BRANCH, ENDLESS);
    newcomer(&mut world, 7);
    let lacks = exceeds(attempt(&world, give(7, 4, BRANCH)));
    assert!(lacks.iter().all(|lack| lack.2 == "queue.view"));
    world.give(ACTOR, 4, NEXT, ENDLESS);
    assert_eq!(attempt(&world, give(7, 4, BRANCH)), Ok(()));
}

#[test]
fn nobody_changes_themselves_or_the_role_they_have() {
    let mut world = places();
    let own = world.give(ACTOR, 3, ROOT, ENDLESS);
    let edit = |role| Change::EditRole {
        role,
        add: vec![],
        remove: vec!["cases.view".to_owned()],
    };
    let told = |change| attempt(&world, change).map_err(|refusal| refused(&refusal));
    assert_eq!(told(give(ACTOR, 1, POINT)), Err("own_rights"));
    let drop_own = Change::SetGiven {
        row: own,
        until: REVOKED,
    };
    assert_eq!(told(drop_own), Err("own_rights"));
    assert_eq!(told(edit(3)), Err("own_role"));
    assert_eq!(told(edit(2)), Ok(()));
}

#[test]
fn a_move_must_not_bring_the_branch_to_the_actor_or_to_others() {
    let mut world = places();
    let to = |under| Change::Move { spot: POINT, under };
    world.give(ACTOR, 2, NEXT, ENDLESS);
    let lacks = exceeds(attempt(&world, to(NEXT)));
    assert_eq!(
        lacks,
        lack(ACTOR, POINT, &["cases.view", "cases.edit"]),
        "to the actor"
    );

    world.give(ACTOR, 2, POINT, ENDLESS);
    assert_eq!(attempt(&world, to(NEXT)), Ok(()));
    world.give(7, 3, NEXT, ENDLESS);
    assert_eq!(
        exceeds(attempt(&world, to(NEXT))),
        lack(7, POINT, &["cases.approve"])
    );

    let mut world = places();
    world.give(ACTOR, 1, ROOT, ENDLESS);
    world.give(7, 2, ROOT, ENDLESS);
    world.deny(7, "cases.edit", BRANCH, ENDLESS);
    let lacks = exceeds(attempt(&world, to(NEXT)));
    assert_eq!(
        lacks,
        lack(7, POINT, &["cases.edit"]),
        "the branch leaves a deny behind"
    );
}

#[test]
fn suspended_people_and_places_are_compared_as_if_they_worked() {
    let mut world = places();
    world.give(ACTOR, 1, BRANCH, ENDLESS);
    world.give(7, 2, BRANCH, ENDLESS);
    let deny = world.deny(7, "cases.edit", BRANCH, ENDLESS);
    let lift = Change::SetPersonal {
        row: deny,
        until: REVOKED,
    };
    let lacks = lack(7, BRANCH, &["cases.edit"]);
    world.member_mut(7, ROOT).state = State::Suspended;
    assert_eq!(exceeds(attempt(&world, lift.clone())), lacks);
    world.member_mut(7, ROOT).state = State::Active;
    world.spots[1].open = false;
    assert_eq!(exceeds(attempt(&world, lift)), lacks);
}

#[test]
fn a_returned_membership_is_a_gain() {
    let mut world = places();
    world.give(ACTOR, 1, ROOT, ENDLESS);
    world.give(7, 2, BRANCH, ENDLESS);
    world.member_mut(7, ROOT).state = State::Suspended;
    let back = Change::SetState {
        person: 7,
        state: State::Active,
    };
    assert_eq!(
        exceeds(attempt(&world, back.clone())),
        lack(7, BRANCH, &["cases.edit"])
    );
    world.give(ACTOR, 2, BRANCH, ENDLESS);
    assert_eq!(attempt(&world, back), Ok(()));
}

#[test]
fn a_merge_is_compared_with_both_records() {
    for strong in [7, 9] {
        let mut world = places();
        world.give(ACTOR, 1, ROOT, ENDLESS);
        world.give(16 - strong, 1, BRANCH, ENDLESS);
        world.give(strong, 2, BRANCH, ENDLESS);
        let merge = Change::Merge {
            kept: 7,
            gone: 9,
            state: State::Active,
        };
        let weak = 16 - strong;
        assert_eq!(
            exceeds(attempt(&world, merge.clone())),
            lack(weak, BRANCH, &["cases.edit"])
        );
        world.give(ACTOR, 2, BRANCH, ENDLESS);
        assert_eq!(attempt(&world, merge), Ok(()));
    }
}

#[test]
fn what_this_version_does_not_know_is_neither_given_nor_lifted() {
    let mut world = places();
    world.owner_role(50);
    world.role(6, &["cases.view", "new.one"]);
    world.give(ACTOR, 50, ROOT, ENDLESS);
    world.give(9, 50, ROOT, ENDLESS);
    newcomer(&mut world, 7);
    let deny = world.deny(7, "new.two", BRANCH, ENDLESS);
    let told = |change| attempt(&world, change).map_err(|refusal| refused(&refusal));
    let personal = |code: &str, deny| Change::Personal {
        person: 7,
        code: code.to_owned(),
        deny,
        spot: BRANCH,
        until: ENDLESS,
    };
    let edit = |add: &[&str], remove: &[&str]| Change::EditRole {
        role: 6,
        add: add.iter().map(|code| (*code).to_owned()).collect(),
        remove: remove.iter().map(|code| (*code).to_owned()).collect(),
    };
    let lift = Change::SetPersonal {
        row: deny,
        until: REVOKED,
    };
    assert_eq!(told(give(7, 6, BRANCH)), Err("unknown_permissions"));
    assert_eq!(told(personal("new.one", false)), Err("unknown_permissions"));
    assert_eq!(told(personal("new.one", true)), Err("unknown_permissions"));
    assert_eq!(told(lift), Err("unknown_permissions"));
    assert_eq!(told(edit(&["new.two"], &[])), Err("unknown_permissions"));
    assert_eq!(
        told(edit(&["cases.edit"], &["cases.view"])),
        Ok(()),
        "the rest is editable"
    );
}

#[test]
fn an_open_invitation_counts_as_a_wearer() {
    let mut world = places();
    world.role(5, &[]);
    world.give(ACTOR, 1, ROOT, ENDLESS);
    world.give(7, 5, BRANCH, ENDLESS);
    let catalog = world.catalog();
    let actor = world.rows(ACTOR, ROOT);
    let rights = Rights::of_member(&catalog, &actor, now());
    let mut invited: MemberRows = world.rows(7, ROOT);
    invited.membership = oxi_auth_core::rights::MembershipStatus::Absent;
    let tick = |wearers: &[MemberRows]| {
        rights.may_edit_role(&world.role_row(5), &["cases.edit".to_owned()], &[], wearers)
    };
    assert_eq!(tick(&[]), Ok(()), "nobody has the role");
    assert_eq!(exceeds(tick(&[invited])), lack(7, BRANCH, &["cases.edit"]));
}

#[test]
fn rows_of_another_organization_or_person_are_refused() {
    let mut world = places();
    world.spot(20, None);
    world.give(ACTOR, 3, ROOT, ENDLESS);
    newcomer(&mut world, 7);
    world.give(7, 1, 20, ENDLESS);
    let catalog = world.catalog();
    let actor = world.rows(ACTOR, ROOT);
    let rights = Rights::of_member(&catalog, &actor, now());
    let before = world.rows(7, ROOT);
    let foreign_row = world.mixed_rows(7, ROOT);
    let not_found = Err(Refusal::PlaceNotFound { place: uuid(20) });
    assert_eq!(
        rights.may_change_member(&before, &foreign_row, &[]),
        not_found
    );
    let elsewhere = world.rows(7, 20);
    assert_eq!(
        rights.may_change_member(&elsewhere, &elsewhere, &[]),
        not_found
    );
    let other = world.rows(9, ROOT);
    assert_eq!(
        rights.may_change_member(&before, &other, &[]),
        Err(Refusal::DifferentPeople)
    );
    let mut longer = before.clone();
    longer.assignments[0].term = Term::default();
    longer.assignments[0].role = world.role_row(3);
    assert_eq!(rights.may_change_member(&before, &longer, &[]), Ok(()));
}

#[test]
fn a_role_changed_under_an_old_row_is_a_new_handout() {
    let mut world = places();
    world.give(ACTOR, 1, ROOT, ENDLESS);
    world.give(7, 1, BRANCH, ENDLESS);
    let catalog = world.catalog();
    let actor = world.rows(ACTOR, ROOT);
    let rights = Rights::of_member(&catalog, &actor, now());
    let before = world.rows(7, ROOT);
    let mut after = before.clone();
    after.assignments[0].role = world.role_row(3);
    let result = rights.may_change_member(&before, &after, &[]);
    assert_eq!(
        exceeds(result),
        lack(7, BRANCH, &["cases.edit", "cases.approve"])
    );
}

#[test]
fn a_role_with_a_retired_permission_is_handed_out_and_the_permission_is_not() {
    let mut world = places();
    world.retired.push("cases.print".to_owned());
    world.role(6, &["cases.view", "cases.print"]);
    world.give(ACTOR, 2, ROOT, ENDLESS);
    newcomer(&mut world, 7);
    assert_eq!(attempt(&world, give(7, 6, BRANCH)), Ok(()));
    world.give(7, 6, BRANCH, ENDLESS);
    assert!(world.allows(7, "cases.view", BRANCH));
    assert!(!world.allows(7, "cases.print", BRANCH), "it gives nothing");

    let anew = Change::Personal {
        person: 7,
        code: "cases.print".to_owned(),
        deny: false,
        spot: BRANCH,
        until: ENDLESS,
    };
    let edit = |add: &[&str], remove: &[&str]| Change::EditRole {
        role: 6,
        add: add.iter().map(|code| (*code).to_owned()).collect(),
        remove: remove.iter().map(|code| (*code).to_owned()).collect(),
    };
    let told = |change| attempt(&world, change).map_err(|refusal| refused(&refusal));
    assert_eq!(told(anew), Err("unknown_permissions"));
    assert_eq!(
        told(edit(&["cases.print"], &[])),
        Err("unknown_permissions")
    );
    assert_eq!(told(edit(&["cases.edit"], &["cases.print"])), Ok(()));
}

#[test]
fn a_common_role_is_edited_without_reading_who_has_it() {
    let mut world = places();
    world.owner_role(50);
    world.role(5, &["cases.view"]);
    world.give(7, 50, ROOT, ENDLESS);
    world.give(8, 3, ROOT, ENDLESS);
    world.give(9, 3, BRANCH, ENDLESS);
    world.give(10, 3, ROOT, ENDLESS);
    world.deny(10, "cases.edit", POINT, ENDLESS);
    let catalog = world.catalog();
    let ask = |person: Id, add: &[&str]| {
        let rows = world.rows(person, ROOT);
        let add: Vec<String> = add.iter().map(|code| (*code).to_owned()).collect();
        Rights::of_member(&catalog, &rows, now()).may_edit_role_unread(&world.role_row(5), &add)
    };
    assert_eq!(
        ask(7, &["cases.edit", "queue.view"]),
        Ok(RoleEdit::Allowed),
        "an owner"
    );
    assert_eq!(
        ask(8, &["cases.edit"]),
        Ok(RoleEdit::Allowed),
        "has it everywhere"
    );
    assert_eq!(
        ask(8, &["queue.view"]),
        Ok(RoleEdit::CompareWearers),
        "does not have it"
    );
    assert_eq!(
        ask(9, &["cases.edit"]),
        Ok(RoleEdit::CompareWearers),
        "only on a branch"
    );
    assert_eq!(
        ask(10, &["cases.edit"]),
        Ok(RoleEdit::CompareWearers),
        "denied at a point"
    );
    assert_eq!(ask(10, &["cases.view"]), Ok(RoleEdit::Allowed));
    assert_eq!(
        ask(9, &[]),
        Ok(RoleEdit::Allowed),
        "taking away needs no comparison"
    );
    let own = world.role_row(3);
    let rows = world.rows(8, ROOT);
    let rights = Rights::of_member(&catalog, &rows, now());
    assert_eq!(
        rights.may_edit_role_unread(&own, &[]),
        Err(Refusal::OwnRole { role: uuid(3) })
    );
}

/// Whoever helps a person back into the account could keep it.
#[test]
fn an_employee_recovers_only_whom_they_could_give_everything() {
    let mut world = places();
    world.owner_role(5);
    world.give(ACTOR, 1, ROOT, ENDLESS);
    world.give(6, 1, BRANCH, ENDLESS);
    world.give(7, 1, BRANCH, ENDLESS);
    world.add(7, "cases.approve", POINT, ENDLESS);
    world.give(9, 5, ROOT, ENDLESS);
    world.give(10, 5, ROOT, ENDLESS);
    let catalog = world.catalog();
    let may_recover = |actor: Id, person: Id| {
        let actor = world.rows(actor, ROOT);
        Rights::of_member(&catalog, &actor, now()).may_recover(&world.rows(person, ROOT))
    };
    assert_eq!(may_recover(ACTOR, 6), Ok(()));
    let more = may_recover(ACTOR, 7).unwrap_err();
    assert_eq!(refused(&more), "exceeds", "{more:?}");
    assert_eq!(may_recover(ACTOR, 9), Err(Refusal::OnlyOwner));
    assert_eq!(may_recover(10, 9), Ok(()), "one owner helps another");
    assert_eq!(may_recover(6, 6), Err(Refusal::OwnRights));
}

#[test]
fn a_move_checks_what_the_actor_holds_after_the_move() {
    let mut world = places();
    let to = |under| Change::Move { spot: POINT, under };
    // Actor has `cases.edit` at BRANCH (inherited at POINT), but NOT at NEXT.
    world.give(ACTOR, 2, BRANCH, ENDLESS);
    world.give(7, 2, NEXT, ENDLESS);
    assert_eq!(
        exceeds(attempt(&world, to(NEXT))),
        lack(7, POINT, &["cases.view", "cases.edit"]),
        "actor loses the right at POINT after moving it under NEXT"
    );

    // Actor has `cases.edit` at ROOT, but a personal deny of `cases.edit` at NEXT.
    let mut world = places();
    world.give(ACTOR, 2, ROOT, ENDLESS);
    world.deny(ACTOR, "cases.edit", NEXT, ENDLESS);
    world.give(7, 2, NEXT, ENDLESS);
    assert_eq!(
        exceeds(attempt(&world, to(NEXT))),
        lack(7, POINT, &["cases.edit"]),
        "actor's personal deny at NEXT closes cases.edit after the move"
    );
}

#[test]
fn returning_a_blocked_or_leaving_member_still_requires_their_roles() {
    let mut world = places();
    world.give(ACTOR, 1, ROOT, ENDLESS);
    world.give(7, 2, BRANCH, ENDLESS);
    world.member_mut(7, ROOT).blocked = true;
    world.member_mut(7, ROOT).state = State::Suspended;
    let back = Change::SetState {
        person: 7,
        state: State::Active,
    };
    assert_eq!(
        exceeds(attempt(&world, back)),
        lack(7, BRANCH, &["cases.edit"]),
        "returning a blocked suspended member still checks their roles"
    );

    let catalog = world.catalog();
    let actor = world.rows(ACTOR, ROOT);
    let rights = Rights::of_member(&catalog, &actor, now());
    let mut before = world.rows(7, ROOT);
    before.person = PersonStatus::Leaving;
    before.membership = MembershipStatus::Suspended;
    let mut after = before.clone();
    after.membership = MembershipStatus::Active;
    assert_eq!(
        exceeds(rights.may_change_member(&before, &after, &[])),
        lack(7, BRANCH, &["cases.edit"]),
        "returning a leaving suspended member still checks their roles"
    );
}
