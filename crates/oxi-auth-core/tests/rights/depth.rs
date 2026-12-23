//! A grant and a deny at every pair of depths: the table of the module documentation.

use super::world::{ENDLESS, Id, World};

const ROOT: Id = 1;
const BRANCH: Id = 2;
const POINT: Id = 3;
const NEXT: Id = 4;
const EVERYWHERE: [Id; 4] = [ROOT, BRANCH, POINT, NEXT];
const DENIED_AT: [Option<Id>; 4] = [None, Some(ROOT), Some(BRANCH), Some(POINT)];

/// Where the permission works, by the place of the grant and then by the place of the deny.
const TABLE: [(Id, [&[Id]; 4]); 3] = [
    (
        ROOT,
        [&EVERYWHERE, &[], &[ROOT, NEXT], &[ROOT, BRANCH, NEXT]],
    ),
    (BRANCH, [&[BRANCH, POINT], &[], &[], &[BRANCH]]),
    (POINT, [&[POINT], &[], &[], &[]]),
];

fn places() -> World {
    let mut world = World::new();
    world.spot(ROOT, None);
    world.spot(BRANCH, Some(ROOT));
    world.spot(POINT, Some(BRANCH));
    world.spot(NEXT, Some(ROOT));
    world.role(1, &["cases.edit"]);
    world.role(2, &["queue.edit"]);
    world
}

fn works_at(world: &World, code: &str) -> Vec<Id> {
    let spots = EVERYWHERE.iter().copied();
    spots.filter(|spot| world.allows(7, code, *spot)).collect()
}

#[test]
fn a_role_and_an_addition_meet_a_deny_at_every_depth() {
    for (given_at, row) in TABLE {
        for (denied_at, expected) in DENIED_AT.into_iter().zip(row) {
            for by_role in [true, false] {
                let mut world = places();
                if by_role {
                    world.give(7, 1, given_at, ENDLESS);
                } else {
                    world.add(7, "cases.edit", given_at, ENDLESS);
                }
                // The deny names what comes with the granted permission, not the permission itself.
                if let Some(spot) = denied_at {
                    world.deny(7, "cases.view", spot, ENDLESS);
                }
                let name = format!("given at {given_at}, role {by_role}, denied at {denied_at:?}");
                assert_eq!(works_at(&world, "cases.edit"), expected, "{name}");
                assert_eq!(works_at(&world, "cases.view"), expected, "{name}");
            }
        }
    }
}

#[test]
fn a_role_and_an_addition_together_are_their_union_minus_the_deny() {
    let cell = |given_at: Id, denied: usize| -> &[Id] {
        let row = TABLE.iter().find(|(at, _)| *at == given_at).expect("a row");
        row.1[denied]
    };
    for (role_at, _) in TABLE {
        for (added_at, _) in TABLE {
            for (denied, denied_at) in DENIED_AT.into_iter().enumerate() {
                let mut world = places();
                world.give(7, 1, role_at, ENDLESS);
                world.add(7, "cases.edit", added_at, ENDLESS);
                if let Some(spot) = denied_at {
                    world.deny(7, "cases.edit", spot, ENDLESS);
                }
                let (by_role, by_self) = (cell(role_at, denied), cell(added_at, denied));
                let mut expected = EVERYWHERE.to_vec();
                expected.retain(|spot| by_role.contains(spot) || by_self.contains(spot));
                let name = format!("role {role_at}, addition {added_at}, denied {denied_at:?}");
                assert_eq!(works_at(&world, "cases.edit"), expected, "{name}");
            }
        }
    }
}

#[test]
fn an_organization_permission_works_everywhere_until_denied_at_the_root() {
    for given_at in [ROOT, BRANCH, POINT] {
        let mut world = places();
        world.give(7, 2, given_at, ENDLESS);
        assert_eq!(works_at(&world, "queue.view"), EVERYWHERE);
        world.deny(7, "queue.view", ROOT, ENDLESS);
        assert!(works_at(&world, "queue.edit").is_empty());
    }
}
