//! An owner against a role with every permission.

use oxi_auth_core::erasure::LEAVING_STATUS;
use oxi_auth_core::rights::{
    AssignmentRow, PlacePath, Refusal, Rights, RoleRow, Term, is_last_permanent_owner,
};

use super::adapter::{now, refused, told, uuid};
use super::oracle_changes::{Attempt, Change};
use super::world::{ENDLESS, Id, REVOKED, State, Until, Who, World, until};

const OWNER: Id = 50;
const EVERYTHING: Id = 51;

/// Root 1 with branch 2. Person 7 is an owner, person 8 has a role with every permission.
fn world() -> World {
    let mut world = World::new();
    world.spot(1, None);
    world.spot(2, Some(1));
    world.owner_role(OWNER);
    let all = ["cases.approve", "books.approve", "queue.approve"];
    world.role(EVERYTHING, &all);
    world.give(7, OWNER, 1, ENDLESS);
    world.give(8, EVERYTHING, 1, ENDLESS);
    world.give(9, EVERYTHING, 1, REVOKED);
    world
}

fn attempt(world: &World, actor: Id, change: Change) -> Result<(), &'static str> {
    let attempt = Attempt {
        actor,
        task: None,
        root: 1,
        change,
    };
    let answer = world.attempt(&attempt).map_err(|refusal| refused(&refusal));
    let broken = world.broken_rules(&attempt).rules;
    match answer {
        Ok(()) => assert!(broken.is_empty(), "{attempt:?}: {broken:?}"),
        Err(rule) => assert!(broken.contains(rule), "{attempt:?}: {rule}, {broken:?}"),
    }
    answer
}

fn give(person: Id, role: Id, spot: Id, until: Until) -> Change {
    Change::Give {
        person,
        role,
        spot,
        until,
    }
}

fn row_of(world: &World, person: Id) -> Id {
    let mut rows = world.given.iter();
    rows.find(|row| row.person == person).expect("a role").id
}

#[test]
fn a_permission_of_the_next_version_belongs_to_the_owner_at_once() {
    let mut world = world();
    world.perms.push(super::world::Perm {
        code: "reports.view".to_owned(),
        wide: false,
        gives: vec![],
        confirm: false,
        by: vec![Who::Person],
    });
    assert!(world.allows(7, "reports.view", 2));
    assert!(!world.allows(8, "reports.view", 2));
    let tick = Change::EditRole {
        role: EVERYTHING,
        add: vec!["reports.view".to_owned()],
        remove: vec![],
    };
    world.role(52, &["reports.view"]);
    assert_eq!(attempt(&world, 8, give(9, 52, 2, ENDLESS)), Err("exceeds"));
    assert_eq!(attempt(&world, 7, tick), Ok(()), "only an owner can start");
}

#[test]
fn an_unknown_permission_is_nobodys_but_ownership_is_still_given() {
    let mut world = world();
    assert_eq!(told(&world.can(7, "new.one", 2)).0, "unknown_permission");
    world.role(52, &["cases.view", "new.one"]);
    assert_eq!(
        attempt(&world, 7, give(9, 52, 2, ENDLESS)),
        Err("unknown_permissions")
    );
    assert_eq!(attempt(&world, 7, give(9, OWNER, 1, ENDLESS)), Ok(()));
}

#[test]
fn an_owner_has_no_denies() {
    let mut world = world();
    world.give(6, OWNER, 1, ENDLESS);
    let deny = |person| Change::Personal {
        person,
        code: "cases.view".to_owned(),
        deny: true,
        spot: 2,
        until: ENDLESS,
    };
    assert_eq!(attempt(&world, 7, deny(6)), Err("owner_has_deny"));
    assert_eq!(attempt(&world, 7, deny(9)), Ok(()));
    world.deny(9, "cases.view", 2, ENDLESS);
    assert_eq!(
        attempt(&world, 7, give(9, OWNER, 1, ENDLESS)),
        Err("owner_has_deny")
    );
    world.deny(7, "cases.view", 2, ENDLESS);
    assert!(
        world.allows(7, "cases.edit", 2),
        "a row past the rule is not read"
    );
}

#[test]
fn only_an_owner_makes_and_removes_owners() {
    let mut world = world();
    let second = world.give(6, OWNER, 1, ENDLESS);
    let remove = Change::SetGiven {
        row: second,
        until: REVOKED,
    };
    let suspend = Change::SetState {
        person: 6,
        state: State::Suspended,
    };
    for (change, by_owner) in [
        (give(9, OWNER, 1, ENDLESS), Ok(())),
        (remove, Ok(())),
        (suspend, Ok(())),
    ] {
        assert_eq!(attempt(&world, 8, change.clone()), Err("only_owner"));
        assert_eq!(attempt(&world, 7, change), by_owner);
    }
    assert_eq!(
        attempt(&world, 7, give(9, OWNER, 2, ENDLESS)),
        Err("owner_only_at_root")
    );
    let list = Change::EditRole {
        role: OWNER,
        add: vec!["cases.view".to_owned()],
        remove: vec![],
    };
    assert_eq!(attempt(&world, 7, list), Err("owner_role_has_no_list"));
}

#[test]
fn an_owner_role_below_the_root_gives_nothing() {
    let mut world = world();
    world.give(9, OWNER, 2, ENDLESS);
    assert_eq!(told(&world.can(9, "cases.view", 2)).0, "not_granted");
}

#[test]
fn the_last_permanent_owner_stays() {
    // The actor is an owner for a while, so there is nobody permanent left after person 7.
    let mut world = world();
    world.give(6, OWNER, 1, until(2));
    let row = row_of(&world, 7);
    let end = |until| Change::SetGiven { row, until };
    let state = |state| Change::SetState { person: 7, state };
    for change in [
        end(REVOKED),
        end(until(2)),
        state(State::Suspended),
        state(State::Ended),
    ] {
        assert_eq!(attempt(&world, 6, change), Err("last_owner"));
    }
    world.give(5, OWNER, 1, ENDLESS);
    assert_eq!(attempt(&world, 6, end(REVOKED)), Ok(()));
    world.member_mut(5, 1).state = State::Suspended;
    assert_eq!(
        attempt(&world, 6, end(REVOKED)),
        Err("last_owner"),
        "a suspended one does not count"
    );
    world.member_mut(5, 1).state = State::Active;
    world.member_mut(5, 1).blocked = true;
    assert_eq!(
        attempt(&world, 6, end(REVOKED)),
        Err("last_owner"),
        "a blocked one does not count"
    );
}

/// Hana owns the organization for a while, and the only permanent owner is blocked. Nobody would be
/// left once she is gone.
#[test]
fn a_blocked_owner_is_the_last_one_when_nobody_else_is_permanent() {
    let mut world = world();
    world.give(6, OWNER, 1, until(2));
    world.member_mut(7, 1).blocked = true;
    let owned = world
        .given
        .iter()
        .find(|row| row.person == 7 && row.role == OWNER);
    let row = owned.expect("an owner").id;
    let end = Change::SetGiven {
        row,
        until: REVOKED,
    };
    assert_eq!(attempt(&world, 6, end.clone()), Err("last_owner"));
    let suspend = Change::SetState {
        person: 7,
        state: State::Suspended,
    };
    assert_eq!(attempt(&world, 6, suspend.clone()), Err("last_owner"));
    assert_eq!(attempt(&world, 8, suspend), Err("only_owner"));
    world.give(5, OWNER, 1, ENDLESS);
    assert_eq!(attempt(&world, 6, end), Ok(()));
}

/// Erasing a person asks the same question without an actor.
#[test]
fn who_leaves_the_organization_without_an_owner() {
    let mut world = world();
    let left_alone = |world: &World, person| {
        let owners = [5, 6, 7].map(|owner| world.rows(owner, 1));
        is_last_permanent_owner(&world.rows(person, 1), &owners, now())
    };
    world.give(6, OWNER, 1, until(2));
    assert!(left_alone(&world, 7));
    assert!(
        !left_alone(&world, 6),
        "an owner for a while is not permanent"
    );
    assert!(!left_alone(&world, 5), "not an owner");
    world.give(5, OWNER, 1, ENDLESS);
    assert!(!left_alone(&world, 7));
    world.member_mut(5, 1).blocked = true;
    assert!(left_alone(&world, 7), "a blocked one does not count");

    // Neither does one who is leaving: the status is unknown to the rights and gives nothing.
    world.member_mut(5, 1).blocked = false;
    let mut leaving = world.rows(5, 1);
    leaving.person = LEAVING_STATUS.into();
    assert!(is_last_permanent_owner(
        &world.rows(7, 1),
        &[leaving],
        now()
    ));
}

#[test]
fn two_owners_become_one_when_they_are_one_person() {
    let mut world = world();
    world.give(6, OWNER, 1, until(2));
    world.give(5, OWNER, 1, ENDLESS);
    let merge = |state| Change::Merge {
        kept: 7,
        gone: 5,
        state,
    };
    assert_eq!(attempt(&world, 6, merge(State::Active)), Ok(()));
    assert_eq!(
        attempt(&world, 6, merge(State::Suspended)),
        Err("last_owner")
    );
    let into_a_worker = Change::Merge {
        kept: 9,
        gone: 5,
        state: State::Active,
    };
    assert_eq!(attempt(&world, 8, into_a_worker), Err("only_owner"));
}

#[test]
fn non_owner_cannot_hand_duplicate_owner_role_to_existing_owner() {
    let mut world = world();
    let second_owner_role: Id = 59;
    world.owner_role(second_owner_role);

    let catalog = world.catalog();
    let actor_rows = world.rows(8, 1);
    let actor = Rights::of_member(&catalog, &actor_rows, now());
    let before = world.rows(7, 1);
    let mut after = before.clone();
    after.assignments.push(AssignmentRow {
        id: uuid(999),
        role: RoleRow {
            id: uuid(second_owner_role),
            is_owner: true,
            permissions: Vec::new(),
        },
        place: PlacePath::of_root(uuid(1)),
        term: Term::default(),
    });
    assert_eq!(
        actor.may_change_member(&before, &after, std::slice::from_ref(&before)),
        Err(Refusal::OnlyOwner)
    );
    assert_eq!(
        attempt(&world, 8, give(9, OWNER, 2, ENDLESS)),
        Err("only_owner")
    );
    assert_eq!(
        attempt(&world, 7, give(9, OWNER, 2, ENDLESS)),
        Err("owner_only_at_root")
    );
}
