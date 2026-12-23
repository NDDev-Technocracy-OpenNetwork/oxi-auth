//! Makes the world of a failure smaller while the failure stays.

use super::world::{ENDLESS, World};

/// Drops and simplifies one thing at a time until nothing can go. `fails` must answer `false`
/// for a world in which the question itself lost its place, role or person.
pub fn shrink(mut world: World, fails: impl Fn(&World) -> bool) -> World {
    loop {
        let smaller = simpler(&world)
            .into_iter()
            .find(|candidate| fails(candidate));
        match smaller {
            Some(candidate) => world = candidate,
            None => return world,
        }
    }
}

/// Every world that is simpler by one step. Each of them is still a correct one.
fn simpler(world: &World) -> Vec<World> {
    let mut worlds = vec![];
    let mut push = |change: &dyn Fn(&mut World)| {
        let mut candidate = world.clone();
        change(&mut candidate);
        worlds.push(candidate);
    };
    for member in &world.members {
        let root = member.root;
        let here = world.spots_of(root);
        push(&|w| {
            w.members
                .retain(|m| (m.person, m.root) != (member.person, root));
            w.given
                .retain(|row| row.person != member.person || !here.contains(&row.spot));
            w.own
                .retain(|row| row.person != member.person || !here.contains(&row.spot));
            w.tasks
                .retain(|row| row.person != member.person || !here.contains(&row.spot));
        });
    }
    for role in &world.roles {
        push(&|w| {
            w.roles.retain(|known| known.id != role.id);
            w.given.retain(|row| row.role != role.id);
        });
        for at in 0..role.codes.len() {
            push(&|w| {
                for known in w.roles.iter_mut().filter(|known| known.id == role.id) {
                    known.codes.remove(at);
                }
            });
        }
    }
    for spot in &world.spots {
        if world.spots.iter().any(|below| below.above == Some(spot.id)) {
            continue;
        }
        push(&|w| {
            w.spots.retain(|known| known.id != spot.id);
            w.given.retain(|row| row.spot != spot.id);
            w.own.retain(|row| row.spot != spot.id);
            w.tasks.retain(|row| row.spot != spot.id);
            w.members.retain(|member| member.root != spot.id);
        });
    }
    for perm in &world.perms {
        push(&|w| {
            w.perms.retain(|known| known.code != perm.code);
            w.own.retain(|row| row.code != perm.code);
            for known in &mut w.perms {
                known.gives.retain(|code| *code != perm.code);
            }
            for role in &mut w.roles {
                role.codes.retain(|code| *code != perm.code);
            }
            for task in &mut w.tasks {
                task.codes.retain(|code| *code != perm.code);
            }
        });
        for at in 0..perm.gives.len() {
            push(&|w| {
                for known in w.perms.iter_mut().filter(|known| known.code == perm.code) {
                    known.gives.remove(at);
                }
            });
        }
    }
    for row in &world.given {
        push(&|w| w.given.retain(|known| known.id != row.id));
        if row.until != ENDLESS {
            push(&|w| {
                for known in w.given.iter_mut().filter(|known| known.id == row.id) {
                    known.until = ENDLESS;
                }
            });
        }
    }
    for row in &world.own {
        push(&|w| w.own.retain(|known| known.id != row.id));
        if row.until != ENDLESS {
            push(&|w| {
                for known in w.own.iter_mut().filter(|known| known.id == row.id) {
                    known.until = ENDLESS;
                }
            });
        }
    }
    for row in &world.tasks {
        push(&|w| w.tasks.retain(|known| known.id != row.id));
    }
    for spot in world.spots.iter().filter(|spot| !spot.open) {
        push(&|w| {
            for known in w.spots.iter_mut().filter(|known| known.id == spot.id) {
                known.open = true;
            }
        });
    }
    worlds
}

#[test]
fn a_failure_is_reduced_to_what_causes_it() {
    use rand::SeedableRng;
    let mut rng = rand::rngs::StdRng::seed_from_u64(1);
    let mut world = super::generate::world(&mut rng);
    world.give(3, 51, 101, ENDLESS);
    let small = shrink(world, |world| {
        let strong = world
            .given
            .iter()
            .find(|row| row.person == 3 && row.role == 51);
        strong.is_some_and(|row| world.member(3, 100).is_some() && row.spot == 101)
    });
    let sizes = [small.given.len(), small.own.len(), small.members.len()];
    assert_eq!(sizes, [1, 0, 1], "{}", small.describe());
    assert_eq!(small.spots.len(), 2, "{}", small.describe());
    assert!(small.perms.is_empty() && small.tasks.is_empty());
}
