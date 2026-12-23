//! An agent has the common part of the live rights of the person and of the delegation.

use oxi_auth_core::rights::{Access, DelegationRow, Rights};

use super::adapter::{now, told, uuid};
use super::oracle::Asked;
use super::oracle_changes::{Attempt, Change};
use super::world::{ENDLESS, Id, REVOKED, State, Until, Who, World, until};

/// Root 1 > branch 2 > point 3; branch 4. Person 7 edits cases everywhere and sees the queue.
fn world() -> World {
    let mut world = World::new();
    for (id, above) in [(1, None), (2, Some(1)), (3, Some(2)), (4, Some(1))] {
        world.spot(id, above);
    }
    world.role(1, &["cases.approve", "queue.view"]);
    world.give(7, 1, 1, ENDLESS);
    world
}

fn ask(world: &World, task: Id, code: &str, spot: Id) -> Access {
    world.ask(&Asked {
        person: 7,
        root: 1,
        task: Some(task),
        code: code.to_owned(),
        spot,
        fresh: false,
    })
}

#[test]
fn a_delegation_narrows_by_permission_and_place() {
    let mut world = world();
    let task = world.task(7, &["cases.edit", "queue.view"], 2, ENDLESS);
    for (code, spot, kind) in [
        ("cases.edit", 2, "granted"),
        ("cases.view", 3, "granted"),
        ("cases.approve", 2, "not_delegated"),
        ("cases.edit", 1, "not_delegated"),
        ("cases.edit", 4, "not_delegated"),
        ("queue.view", 4, "granted"),
    ] {
        assert_eq!(
            told(&ask(&world, task, code, spot)).0,
            kind,
            "{code} at {spot}"
        );
    }
}

#[test]
fn the_agent_loses_what_the_person_loses_at_once() {
    let mut world = world();
    let task = world.task(7, &["cases.edit"], 1, ENDLESS);
    world.deny(7, "cases.view", 3, ENDLESS);
    assert_eq!(told(&ask(&world, task, "cases.edit", 3)).0, "forbidden");
    assert_eq!(told(&ask(&world, task, "cases.edit", 2)).0, "granted");
    world.member_mut(7, 1).state = State::Suspended;
    assert_eq!(
        told(&ask(&world, task, "cases.edit", 2)).0,
        "membership_inactive"
    );
}

#[test]
fn a_dead_or_foreign_delegation_gives_nothing() {
    let dead: [Until; 2] = [REVOKED, until(0)];
    for ended in dead {
        let mut world = world();
        let task = world.task(7, &["cases.edit"], 1, ended);
        assert_eq!(
            told(&ask(&world, task, "cases.edit", 2)).0,
            "delegation_inactive"
        );
    }
    let mut world = world();
    let task = world.task(8, &["cases.edit"], 1, ENDLESS);
    let of_another_person = ask(&world, task, "cases.edit", 2);
    assert_eq!(told(&of_another_person).0, "delegation_inactive");
}

#[test]
fn what_an_agent_may_not_use_does_not_come_along() {
    let mut world = world();
    world.perm("cases.view").by = vec![Who::Person];
    let task = world.task(7, &["cases.edit"], 1, ENDLESS);
    assert_eq!(told(&ask(&world, task, "cases.edit", 2)).0, "granted");
    assert_eq!(
        told(&ask(&world, task, "cases.view", 2)).0,
        "not_for_performer"
    );
    let (catalog, rows, tree) = (world.catalog(), world.rows(7, 1), world.tree(1));
    let row: DelegationRow = world.delegation_row(task);
    let rights = Rights::of_agent(&catalog, &rows, &row, now());
    assert_eq!(rights.permissions_at(&tree, uuid(2)), ["cases.edit"]);
}

#[test]
fn an_agent_hands_out_no_more_than_was_delegated_and_never_ownership() {
    let mut world = world();
    world.owner_role(50);
    world.role(2, &["cases.edit"]);
    world.role(3, &["cases.approve"]);
    world.give(7, 50, 1, ENDLESS);
    world.give(9, 2, 4, ENDLESS);
    let task = world.task(7, &["cases.edit"], 2, ENDLESS);
    let give = |person, role, spot| {
        world.attempt(&Attempt {
            actor: 7,
            task: Some(task),
            root: 1,
            change: Change::Give {
                person,
                role,
                spot,
                until: ENDLESS,
            },
        })
    };
    let told = |result: Result<(), _>| result.map_err(|refusal| super::adapter::refused(&refusal));
    assert_eq!(told(give(9, 2, 3)), Ok(()));
    assert_eq!(told(give(9, 3, 3)), Err("exceeds"));
    assert_eq!(told(give(9, 2, 1)), Err("exceeds"));
    assert_eq!(told(give(9, 50, 1)), Err("only_owner"));
    assert_eq!(
        told(give(7, 2, 3)),
        Err("own_rights"),
        "the person behind the agent"
    );
}
