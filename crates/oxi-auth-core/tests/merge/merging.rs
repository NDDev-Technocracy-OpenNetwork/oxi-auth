//! What goes over to the record that stays.

use oxi_auth_core::merge::{
    Change, Closing, EntranceKind, FormerEntrances, MembershipState, RefusalAnswer, RefusalCause,
};
use oxi_auth_core::rights::PersonStatus;

use super::deal::{By, draft, merge, themself, why};
use super::world::{ADMIN, ENDLESS, OWNER, Term, World, allowed, uuid};

const ANNA: u128 = 1;
const OLD: u128 = 2;

pub fn two() -> World {
    let mut world = World::new();
    world.person(ANNA);
    world.person(OLD);
    world
}

#[test]
fn addresses_and_accounts_go_over_as_former_ones() {
    let mut world = two();
    let main = world.email(ANNA);
    let moved = [
        world.email(OLD),
        world.entrance(OLD, EntranceKind::Phone, true),
        world.entrance(OLD, EntranceKind::External, true),
    ];
    let guess = world.entrance(OLD, EntranceKind::Email, false);
    let plan = draft(&world, ANNA, OLD, &themself()).expect("a plan");
    assert_eq!(plan.left_behind(), [uuid(guess)]);
    merge(&mut world, ANNA, OLD, &themself()).expect("a merge");

    for id in moved {
        let row = &world.rows.entrances[&id];
        assert!(row.owner == ANNA && row.former && !row.primary, "{row:?}");
    }
    assert!(world.rows.entrances[&main].primary);
    // An address nobody has proven may be a stranger's: it is not reserved for this person.
    assert_eq!(world.rows.entrances[&guess].owner, OLD);
    assert_eq!(world.rows.people[&OLD].status, PersonStatus::Merged);

    let kept = world.record(ANNA);
    let lets_in = |rule: FormerEntrances| {
        let rows = kept.entrances.iter().filter(|row| rule.lets_in(row));
        rows.count()
    };
    assert_eq!(lets_in(FormerEntrances::default()), 1);
    assert_eq!(lets_in(FormerEntrances::SignIn), 4);
}

#[test]
fn only_what_was_proven_right_now_may_stay_an_entrance() {
    for kind in [
        EntranceKind::Email,
        EntranceKind::Phone,
        EntranceKind::External,
    ] {
        let mut world = two();
        world.email(ANNA);
        let (open, other) = (world.entrance(OLD, kind, true), world.email(OLD));
        let keep = By::Themself { keep: vec![open] };
        merge(&mut world, ANNA, OLD, &keep).expect("a merge");
        assert!(!world.rows.entrances[&open].former);
        assert!(world.rows.entrances[&other].former);
    }
    let mut world = two();
    let (own, guess) = (
        world.email(ANNA),
        world.entrance(OLD, EntranceKind::Phone, false),
    );
    for entrance in [own, guess, 77] {
        let keep = By::Themself {
            keep: vec![entrance],
        };
        let refusal = draft(&world, ANNA, OLD, &keep).expect_err("not theirs or not proven");
        assert_eq!(refusal.for_caller(), RefusalAnswer::EntranceNotAllowed);
        let entrance = uuid(entrance);
        assert_eq!(
            *refusal.for_journal(),
            RefusalCause::EntranceNotProven { entrance }
        );
    }
}

#[test]
fn a_former_entrance_does_not_become_open_again_in_a_chain() {
    let mut world = two();
    world.person(3);
    let first = world.email(3);
    merge(&mut world, OLD, 3, &themself()).expect("a merge");
    let keep = By::Themself { keep: vec![first] };
    assert_eq!(
        why(draft(&world, ANNA, OLD, &keep)),
        RefusalCause::EntranceNotProven {
            entrance: uuid(first)
        }
    );
    merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    let row = &world.rows.entrances[&first];
    assert!(row.owner == ANNA && row.former);
}

#[test]
fn a_membership_only_one_record_had_goes_over_whole() {
    let mut world = two();
    let member = world.join(OLD, 200);
    world.give(member, 52, 201);
    let deny = world.deny(member, "cases.view", 202);
    merge(&mut world, ANNA, OLD, &By::Admin(ADMIN)).expect_err("Anna is nowhere");
    world.join(ANNA, 100);
    merge(&mut world, ANNA, OLD, &By::Admin(ADMIN)).expect("a merge");
    assert_eq!(world.rows.members[&member].person, ANNA);
    assert_eq!(world.rows.own[&deny].member, member);
    assert!(allowed(&world, ANNA, 201, "cases.edit"));
    assert!(!allowed(&world, ANNA, 202, "cases.edit"));
    assert!(world.may(OLD).is_empty());
}

#[test]
fn in_a_shared_organization_roles_add_up_and_no_deny_is_lost() {
    let mut world = two();
    let (kept, gone) = (world.join(ANNA, 100), world.join(OLD, 100));
    world.give(kept, 52, 100);
    world.give(gone, 53, 100);
    let same = [world.give(kept, 51, 101), world.give(gone, 51, 101)];
    world.deny(gone, "cases.edit", 101);
    let plan = draft(&world, ANNA, OLD, &By::Admin(ADMIN)).expect("a plan");
    let [lost] = plan.narrowed() else {
        panic!("{:?}", plan.narrowed());
    };
    assert_eq!((lost.record, lost.place), (uuid(ANNA), uuid(101)));
    assert_eq!(lost.permissions, ["cases.edit"]);

    merge(&mut world, ANNA, OLD, &By::Admin(ADMIN)).expect("a merge");
    assert!(allowed(&world, ANNA, 103, "cases.edit"));
    assert!(!allowed(&world, ANNA, 101, "cases.edit"));
    assert!(allowed(&world, ANNA, 102, "cases.view"));
    assert!(allowed(&world, ANNA, 100, "staff.list"));
    // Equal roles are not glued together: each has a term of its own to go back with.
    assert!(same.iter().all(|id| world.rows.roles[id].member == kept));
    assert_eq!(world.rows.members[&gone].state, MembershipState::Ended);
}

#[test]
fn states_of_a_shared_membership() {
    use MembershipState::{Active, Ended, Suspended};
    for (kept_state, gone_state, result) in [
        (Active, Active, Active),
        (Active, Suspended, Suspended),
        (Active, Ended, Active),
        (Suspended, Active, Suspended),
        (Suspended, Suspended, Suspended),
        (Suspended, Ended, Suspended),
        (Ended, Active, Active),
        (Ended, Suspended, Suspended),
        (Ended, Ended, Ended),
    ] {
        let mut world = two();
        for person in [ANNA, OLD] {
            world.join(person, 200);
        }
        let (kept, gone) = (world.join(ANNA, 100), world.join(OLD, 100));
        world.give(kept, 51, 100);
        world.give(gone, 53, 100);
        let deny = world.deny(gone, "money.pay", 100);
        world.state(kept, kept_state);
        world.state(gone, gone_state);
        merge(&mut world, ANNA, OLD, &By::Admin(ADMIN)).expect("a merge");
        assert_eq!(world.rows.members[&kept].state, result);
        world.state(kept, Active);
        // Roles of an ended membership were closed with it and do not come alive.
        let works = |code| allowed(&world, ANNA, 100, code);
        let states = format!("{kept_state:?} and {gone_state:?}");
        assert_eq!(works("cases.view"), kept_state != Ended, "{states}");
        assert_eq!(works("staff.list"), gone_state != Ended, "{states}");
        let home = if gone_state == Ended { gone } else { kept };
        assert_eq!(world.rows.own[&deny].member, home, "{states}");
    }
}

#[test]
fn a_block_of_either_record_blocks_the_result() {
    for blocked in [ANNA, OLD] {
        let mut world = two();
        for person in [ANNA, OLD] {
            world.join(person, 100);
        }
        world.status(blocked, PersonStatus::Blocked);
        let plan = draft(&world, ANNA, OLD, &By::Admin(ADMIN)).expect("a plan");
        assert_eq!(plan.status(), PersonStatus::Blocked);
        assert!(
            plan.closes()
                .contains(&Closing::Sessions { person: uuid(ANNA) })
        );
        assert_eq!(
            why(draft(&world, ANNA, OLD, &themself())),
            RefusalCause::AdministratorNeeded
        );
        merge(&mut world, ANNA, OLD, &By::Admin(ADMIN)).expect("a merge");
        assert_eq!(world.rows.people[&ANNA].status, PersonStatus::Blocked);
    }
}

#[test]
fn closed_records_are_not_merged() {
    let mut world = two();
    assert_eq!(
        why(draft(&world, ANNA, ANNA, &themself())),
        RefusalCause::SameRecord
    );
    for status in [
        PersonStatus::Erased,
        PersonStatus::Merged,
        PersonStatus::Unrecognized,
    ] {
        for record in [ANNA, OLD] {
            world.status(record, status);
            let refusal = draft(&world, ANNA, OLD, &themself()).expect_err("closed");
            assert_eq!(refusal.for_caller(), RefusalAnswer::NotPossible);
            let record_id = uuid(record);
            assert_eq!(
                *refusal.for_journal(),
                RefusalCause::RecordClosed {
                    record: record_id,
                    status
                }
            );
            world.status(record, PersonStatus::Active);
        }
    }
}

#[test]
fn an_owner_and_a_deny_are_not_joined() {
    for owner in [ANNA, OLD] {
        for by in [themself(), By::Admin(ADMIN)] {
            let mut world = two();
            let (kept, gone) = (world.join(ANNA, 100), world.join(OLD, 100));
            let (strong, weak) = if owner == ANNA {
                (kept, gone)
            } else {
                (gone, kept)
            };
            world.give(strong, OWNER, 100);
            let deny = world.deny(weak, "money.pay", 101);
            let refusal = draft(&world, ANNA, OLD, &by).expect_err("an owner with a deny");
            assert_eq!(refusal.for_caller(), RefusalAnswer::OwnerWithDeny);
            world.rows.own.remove(&deny);
            merge(&mut world, ANNA, OLD, &by).expect("a merge");
            assert!(allowed(&world, ANNA, 102, "money.pay"));
        }
    }
}

#[test]
fn everything_of_the_joined_record_is_closed() {
    let mut world = two();
    let suspended = world.join(OLD, 100);
    world.join(ANNA, 100);
    world.state(suspended, MembershipState::Suspended);
    let plan = draft(&world, ANNA, OLD, &By::Admin(ADMIN)).expect("a plan");
    let (anna, old) = (uuid(ANNA), uuid(OLD));
    for closing in [
        Closing::Sessions { person: old },
        Closing::Codes { person: old },
        Closing::Delegations {
            person: old,
            organization: None,
        },
        // Suspended together with the other record, so the work of agents stops there.
        Closing::Delegations {
            person: anna,
            organization: Some(uuid(100)),
        },
    ] {
        assert!(plan.closes().contains(&closing), "{closing:?}");
    }
    assert_eq!(plan.closes().len(), 4);
}

#[test]
fn rows_that_no_longer_work_stay_where_they_are() {
    let mut world = two();
    let (kept, gone) = (world.join(ANNA, 100), world.join(OLD, 100));
    let expired = Term {
        expires_at: Some(world.clock()),
        ..ENDLESS
    };
    let revoked = Term {
        revoked_at: Some(world.clock()),
        ..ENDLESS
    };
    let dead = [expired, revoked].map(|term| world.give_for(gone, 51, 100, term));
    let merge = merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    assert!(dead.iter().all(|id| world.rows.roles[id].member == gone));
    let rows = merge.record.changes.iter();
    let roles = rows.filter(|change| matches!(change, Change::AssignmentOwner { .. }));
    assert_eq!(roles.count(), 0);
    assert!(world.may(ANNA).is_empty() && world.rows.members[&kept].person == ANNA);
}

/// Whoever ends a membership closes its rows. If that was forgotten, a merge would open them.
#[test]
fn working_rows_of_an_ended_membership_stop_the_merge() {
    let mut world = two();
    let (kept, _) = (world.join(ANNA, 100), world.join(OLD, 100));
    world.state(kept, MembershipState::Ended);
    world.give(kept, OWNER, 100);
    let record = uuid(ANNA);
    assert_eq!(
        why(draft(&world, ANNA, OLD, &themself())),
        RefusalCause::BrokenRows { record }
    );
}
