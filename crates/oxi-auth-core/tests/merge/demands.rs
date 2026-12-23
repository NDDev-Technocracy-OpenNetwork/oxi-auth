//! What an organization demands of its member goes over with the rights it guards.

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::merge::{Closing, MembershipState};
use oxi_auth_core::rights::PersonStatus;

use super::deal::{By, merge, themself, undo};
use super::merging::two;
use super::world::{ADMIN, Id, World, uuid};

const ANNA: Id = 1;
const OLD: Id = 2;

fn admin() -> By {
    By::Admin(ADMIN)
}

/// Both in one organization with these demands.
fn asked(kept_strict: bool, gone_strict: bool) -> (World, Id, Id) {
    let mut world = two();
    let (kept, gone) = (world.join(ANNA, 100), world.join(OLD, 100));
    world.give(gone, 51, 101);
    demand(&mut world, kept, kept_strict);
    demand(&mut world, gone, gone_strict);
    (world, kept, gone)
}

fn demand(world: &mut World, member: Id, strict: bool) {
    world
        .rows
        .members
        .get_mut(&member)
        .expect("a member")
        .strict = strict;
}

fn demands(world: &World, members: [Id; 2]) -> [bool; 2] {
    members.map(|member| world.rows.members[&member].strict)
}

#[test]
fn the_stricter_demand_of_two_stays_and_comes_back() {
    for (kept_strict, gone_strict) in [(false, false), (false, true), (true, false), (true, true)] {
        let (mut world, kept, gone) = asked(kept_strict, gone_strict);
        let before = world.rows.clone();
        let merged = merge(&mut world, ANNA, OLD, &admin()).expect("a merge");
        let strict = kept_strict || gone_strict;
        assert_eq!(demands(&world, [kept, gone]), [strict, gone_strict]);
        // A session opened with one step does not get the role that wants two.
        let person = uuid(ANNA);
        let signs_out = merged.closes.contains(&Closing::Sessions { person });
        assert_eq!(signs_out, strict != kept_strict);
        undo(&mut world, 0, &admin()).expect("an undo");
        assert_eq!(world.rows, before);
    }
}

#[test]
fn a_demand_made_after_the_merge_stays_on_both() {
    let (mut world, kept, gone) = asked(false, false);
    merge(&mut world, ANNA, OLD, &admin()).expect("a merge");
    demand(&mut world, kept, true);
    undo(&mut world, 0, &admin()).expect("an undo");
    assert_eq!(demands(&world, [kept, gone]), [true, true]);
}

#[test]
fn a_demand_lifted_after_the_merge_is_not_made_again() {
    let (mut world, kept, gone) = asked(true, true);
    merge(&mut world, ANNA, OLD, &admin()).expect("a merge");
    demand(&mut world, kept, false);
    undo(&mut world, 0, &admin()).expect("an undo");
    // The other membership was not touched by anybody.
    assert_eq!(demands(&world, [kept, gone]), [false, true]);
}

#[test]
fn a_demand_moves_with_the_membership() {
    let mut world = two();
    let moved = world.join(OLD, 200);
    demand(&mut world, moved, true);
    merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    let row = &world.rows.members[&moved];
    assert_eq!((row.person, row.strict), (ANNA, true));
}

/// Also when the one who stays was let go of: the rights of the other bring their demand along.
#[test]
fn a_demand_comes_back_with_an_ended_membership() {
    let (mut world, kept, _) = asked(false, true);
    world.state(kept, MembershipState::Ended);
    merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    let row = &world.rows.members[&kept];
    assert_eq!((row.state, row.strict), (MembershipState::Active, true));
    assert_eq!(world.rows.people[&ANNA].status, PersonStatus::Active);
}

fn set_trusted(world: &mut World, member: Id, trusted: bool) {
    world
        .rows
        .members
        .get_mut(&member)
        .expect("a member")
        .only_from_trusted = trusted;
}

fn trusted_flags(world: &World, members: [Id; 2]) -> [bool; 2] {
    members.map(|member| world.rows.members[&member].only_from_trusted)
}

fn set_pending(world: &mut World, member: Id, since: Option<DateTime<Utc>>) {
    world
        .rows
        .members
        .get_mut(&member)
        .expect("a member")
        .recovery_pending_since = since;
}

fn pending_values(world: &World, members: [Id; 2]) -> [Option<DateTime<Utc>>; 2] {
    members.map(|member| world.rows.members[&member].recovery_pending_since)
}

#[test]
fn only_from_trusted_takes_stricter_on_merge_and_restores_each_on_undo() {
    for (kept_trusted, gone_trusted) in [(false, false), (false, true), (true, false), (true, true)]
    {
        let (mut world, kept, gone) = asked(false, false);
        set_trusted(&mut world, kept, kept_trusted);
        set_trusted(&mut world, gone, gone_trusted);
        let before = world.rows.clone();

        let merged = merge(&mut world, ANNA, OLD, &admin()).expect("a merge");
        let expected = kept_trusted || gone_trusted;
        assert_eq!(
            trusted_flags(&world, [kept, gone]),
            [expected, gone_trusted]
        );
        let signs_out = merged
            .closes
            .contains(&Closing::Sessions { person: uuid(ANNA) });
        assert_eq!(signs_out, expected != kept_trusted);

        undo(&mut world, 0, &admin()).expect("an undo");
        assert_eq!(world.rows, before);
    }
}

#[test]
fn only_from_trusted_changed_after_merge_follows_later_change() {
    // Enabled after merge -> stays on both after undo.
    let (mut world, kept, gone) = asked(false, false);
    merge(&mut world, ANNA, OLD, &admin()).expect("a merge");
    set_trusted(&mut world, kept, true);
    undo(&mut world, 0, &admin()).expect("an undo");
    assert_eq!(trusted_flags(&world, [kept, gone]), [true, true]);

    // Lifted after merge -> stays lifted on kept, restored/untouched on gone.
    let (mut world, kept, gone) = asked(false, false);
    set_trusted(&mut world, kept, true);
    set_trusted(&mut world, gone, true);
    merge(&mut world, ANNA, OLD, &admin()).expect("a merge");
    set_trusted(&mut world, kept, false);
    undo(&mut world, 0, &admin()).expect("an undo");
    assert_eq!(trusted_flags(&world, [kept, gone]), [false, true]);
}

#[test]
fn recovery_pending_since_takes_earlier_non_null_on_merge_and_restores_each_on_undo() {
    let base = two().clock();
    let earlier = base - Duration::hours(3);
    let later = base - Duration::hours(1);

    let cases = [
        (None, None, None),
        (None, Some(later), Some(later)),
        (Some(later), None, Some(later)),
        (Some(earlier), Some(later), Some(earlier)),
        (Some(later), Some(earlier), Some(earlier)),
        (Some(earlier), Some(earlier), Some(earlier)),
    ];
    for (kept_pending, gone_pending, expected) in cases {
        let (mut world, kept, gone) = asked(false, false);
        set_pending(&mut world, kept, kept_pending);
        set_pending(&mut world, gone, gone_pending);
        let before = world.rows.clone();

        let merged = merge(&mut world, ANNA, OLD, &admin()).expect("a merge");
        assert_eq!(
            pending_values(&world, [kept, gone]),
            [expected, gone_pending],
            "merge ({kept_pending:?}, {gone_pending:?})"
        );
        let signs_out = merged
            .closes
            .contains(&Closing::Sessions { person: uuid(ANNA) });
        assert_eq!(
            signs_out,
            expected != kept_pending,
            "session close ({kept_pending:?}, {gone_pending:?})"
        );

        undo(&mut world, 0, &admin()).expect("an undo");
        assert_eq!(
            world.rows, before,
            "undo ({kept_pending:?}, {gone_pending:?})"
        );
    }
}

#[test]
fn recovery_pending_since_changed_after_merge_follows_later_change() {
    let base = two().clock();
    let earlier = base - Duration::hours(2);
    let post_merge = base + Duration::minutes(10);

    // Recovery started after merge -> stays on both on undo.
    let (mut world, kept, gone) = asked(false, false);
    merge(&mut world, ANNA, OLD, &admin()).expect("a merge");
    set_pending(&mut world, kept, Some(post_merge));
    undo(&mut world, 0, &admin()).expect("an undo");
    assert_eq!(
        pending_values(&world, [kept, gone]),
        [Some(post_merge), Some(post_merge)]
    );

    // Recovery confirmed after merge -> kept stays None, gone retains its original timestamp.
    let (mut world, kept, gone) = asked(false, false);
    set_pending(&mut world, gone, Some(earlier));
    merge(&mut world, ANNA, OLD, &admin()).expect("a merge");
    assert_eq!(
        pending_values(&world, [kept, gone]),
        [Some(earlier), Some(earlier)]
    );
    set_pending(&mut world, kept, None);
    undo(&mut world, 0, &admin()).expect("an undo");
    assert_eq!(pending_values(&world, [kept, gone]), [None, Some(earlier)]);
}
