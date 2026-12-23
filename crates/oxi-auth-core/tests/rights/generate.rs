//! Random small worlds, questions and changes.

use rand::Rng;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;

use super::oracle::Asked;
use super::oracle_changes::{Attempt, Change};
use super::world::{ENDLESS, Id, Member, Perm, REVOKED, State, Until, Who, World, until};

pub const NEW_CODES: [&str; 2] = ["new.one", "new.two"];
const RETIRED_CODE: &str = "old.one";
const NOWHERE: Id = 9;
const PEOPLE: std::ops::RangeInclusive<Id> = 1..=4;

fn one<T: Clone>(rng: &mut StdRng, items: &[T]) -> T {
    items.choose(rng).expect("something to choose from").clone()
}

fn some_until(rng: &mut StdRng) -> Until {
    match rng.gen_range(0..10) {
        0 => REVOKED,
        1 => until(rng.gen_range(-1..=0)),
        2 | 3 => until(rng.gen_range(1..=2)),
        _ => ENDLESS,
    }
}

fn some_code(rng: &mut StdRng, world: &World) -> String {
    if rng.gen_ratio(1, 15) {
        one(rng, &NEW_CODES).to_owned()
    } else if rng.gen_ratio(1, 15) {
        RETIRED_CODE.to_owned()
    } else {
        one(rng, &world.perms).code
    }
}

fn some_state(rng: &mut StdRng) -> State {
    match rng.gen_range(0..20) {
        0 => State::Suspended,
        1 => State::Ended,
        _ => State::Active,
    }
}

fn catalog(rng: &mut StdRng, world: &mut World) {
    for number in 0..rng.gen_range(2..=7) {
        let wide = rng.gen_ratio(1, 4);
        let mut by = vec![];
        for who in [Who::Person, Who::Service, Who::Agent] {
            if rng.gen_ratio(5, 6) {
                by.push(who);
            }
        }
        if by.is_empty() {
            by.push(Who::Person);
        }
        let gives = world
            .perms
            .iter()
            .filter(|below| below.wide || !wide)
            .filter(|_| rng.gen_ratio(1, 3))
            .map(|below| below.code.clone())
            .collect();
        world.perms.push(Perm {
            code: format!("p{number}"),
            wide,
            gives,
            confirm: rng.gen_ratio(1, 8),
            by,
        });
    }
    world.perms.shuffle(rng);
}

fn places(rng: &mut StdRng, world: &mut World) {
    for (root, most) in [(100, 6), (200, 2)] {
        world.spot(root, None);
        for number in 1..=rng.gen_range(1..=most) {
            let above = root + rng.gen_range(0..number);
            world.spot(root + number, Some(above));
        }
    }
    for spot in &mut world.spots {
        spot.open = !rng.gen_ratio(1, 20);
    }
}

pub fn world(rng: &mut StdRng) -> World {
    let mut world = World::default();
    catalog(rng, &mut world);
    world.retired.push(RETIRED_CODE.to_owned());
    places(rng, &mut world);
    let every: Vec<String> = world.perms.iter().map(|perm| perm.code.clone()).collect();
    let every: Vec<&str> = every.iter().map(String::as_str).collect();
    world.owner_role(50);
    world.role(51, &every);
    for role in 52..=55 {
        let codes: Vec<String> = (0..rng.gen_range(0..=3))
            .map(|_| some_code(rng, &world))
            .collect();
        let codes: Vec<&str> = codes.iter().map(String::as_str).collect();
        world.role(role, &codes);
    }
    for person in PEOPLE {
        for root in [100, 200] {
            if root == 200 && rng.gen_ratio(1, 2) {
                continue;
            }
            world.members.push(Member {
                person,
                root,
                service: rng.gen_ratio(1, 10),
                blocked: rng.gen_ratio(1, 40),
                state: some_state(rng),
            });
            let spots = world.spots_of(root);
            for _ in 0..rng.gen_range(0..=3) {
                let (role, spot) = match rng.gen_range(0..12) {
                    0 | 1 => (50, root),
                    2 => (50, one(rng, &spots)),
                    3 => (51, one(rng, &spots)),
                    _ => (rng.gen_range(52..=55), one(rng, &spots)),
                };
                let until = some_until(rng);
                world.give(person, role, spot, until);
            }
            for _ in 0..rng.gen_range(0..=3) {
                let (code, until) = (some_code(rng, &world), some_until(rng));
                let spot = one(rng, &spots);
                world.personal(person, &code, rng.gen_ratio(1, 2), spot, until);
            }
        }
        if rng.gen_ratio(2, 3) {
            let codes: Vec<String> = (0..rng.gen_range(1..=4))
                .map(|_| some_code(rng, &world))
                .collect();
            let codes: Vec<&str> = codes.iter().map(String::as_str).collect();
            let spots = world.spots_of(if rng.gen_ratio(1, 10) { 200 } else { 100 });
            let (spot, until) = (one(rng, &spots), some_until(rng));
            world.task(person, &codes, spot, until);
        }
    }
    world
}

fn some_task(rng: &mut StdRng, world: &World, person: Id) -> Option<Id> {
    let ids: Vec<Id> = if rng.gen_ratio(1, 20) {
        world.tasks.iter().map(|task| task.id).collect()
    } else {
        let own = world.tasks.iter().filter(|task| task.person == person);
        own.map(|task| task.id).collect()
    };
    ids.choose(rng).copied()
}

pub fn question(rng: &mut StdRng, world: &World) -> Asked {
    let person = rng.gen_range(PEOPLE);
    let root = if rng.gen_ratio(1, 5) { 200 } else { 100 };
    let spots: Vec<Id> = match rng.gen_range(0..25) {
        0 => vec![NOWHERE],
        1 => world.spots.iter().map(|spot| spot.id).collect(),
        _ => world.spots_of(root),
    };
    Asked {
        person,
        root,
        task: if rng.gen_ratio(1, 3) {
            some_task(rng, world, person)
        } else {
            None
        },
        code: some_code(rng, world),
        spot: one(rng, &spots),
        fresh: rng.gen_ratio(1, 2),
    }
}

/// A change by somebody who is often strong enough: otherwise nearly everything is refused.
pub fn attempt(rng: &mut StdRng, world: &mut World) -> Attempt {
    let root = 100;
    let mut people: Vec<Id> = PEOPLE.collect();
    people.shuffle(rng);
    let (actor, person, other) = (people[0], people[1], people[2]);
    if !rng.gen_ratio(1, 12) {
        let member = world.member_mut(actor, root);
        member.state = State::Active;
        member.blocked = false;
    }
    let spots = world.spots_of(root);
    match rng.gen_range(0..6) {
        0 => {
            world.give(actor, 50, root, ENDLESS);
        }
        1 => {
            world.give(actor, 51, root, ENDLESS);
        }
        2 => {
            world.give(actor, 51, one(rng, &spots), ENDLESS);
        }
        3 => {
            world.give(actor, rng.gen_range(52..=55), root, ENDLESS);
            world.give(actor, rng.gen_range(52..=55), root, ENDLESS);
        }
        _ => {}
    }
    if rng.gen_ratio(1, 12) {
        return about_the_last_owner(rng, world, root, (actor, person));
    }
    let person = if rng.gen_ratio(1, 15) { actor } else { person };
    let task = if rng.gen_ratio(1, 8) {
        some_task(rng, world, actor)
    } else {
        None
    };
    let given: Vec<Id> = rows_here(world, &spots, person, true);
    let own: Vec<Id> = rows_here(world, &spots, person, false);
    let change = match rng.gen_range(0..16) {
        0..=2 => Change::Give {
            person,
            role: rng.gen_range(50..=55),
            spot: if rng.gen_ratio(1, 3) {
                root
            } else {
                one(rng, &spots)
            },
            until: some_until(rng),
        },
        3 | 4 if !given.is_empty() => Change::SetGiven {
            row: one(rng, &given),
            until: some_until(rng),
        },
        5..=7 if !own.is_empty() => Change::SetPersonal {
            row: one(rng, &own),
            until: some_until(rng),
        },
        8 => {
            world.member_mut(person, root).state = some_state(rng);
            if rng.gen_ratio(1, 2) {
                world.member_mut(person, root).state = State::Suspended;
            }
            Change::SetState {
                person,
                state: one(
                    rng,
                    &[State::Active, State::Active, State::Suspended, State::Ended],
                ),
            }
        }
        9..=11 => Change::EditRole {
            role: worn(rng, world, person).unwrap_or_else(|| rng.gen_range(50..=55)),
            add: (0..rng.gen_range(0..=3))
                .map(|_| some_code(rng, world))
                .collect(),
            remove: (0..rng.gen_range(0..=2))
                .map(|_| some_code(rng, world))
                .collect(),
        },
        12 | 13 => Change::Move {
            spot: one(rng, &spots),
            under: if rng.gen_ratio(1, 20) {
                200
            } else {
                one(rng, &spots)
            },
        },
        14 => Change::Merge {
            kept: person,
            gone: if rng.gen_ratio(1, 15) && person != actor {
                actor
            } else {
                other
            },
            state: some_state(rng),
        },
        _ => Change::Personal {
            person,
            code: some_code(rng, world),
            deny: rng.gen_ratio(1, 2),
            spot: if rng.gen_ratio(1, 3) {
                root
            } else {
                one(rng, &spots)
            },
            until: some_until(rng),
        },
    };
    Attempt {
        actor,
        task,
        root,
        change,
    }
}

/// The actor owns the organization for a while, and the other owner, maybe the last one, leaves.
fn about_the_last_owner(
    rng: &mut StdRng,
    world: &mut World,
    root: Id,
    (actor, person): (Id, Id),
) -> Attempt {
    if rng.gen_ratio(2, 3) {
        world.given.retain(|row| row.role != 50 || row.spot != root);
    }
    world.own.retain(|row| row.person != person || !row.deny);
    world
        .given
        .retain(|row| row.person != person || row.role != 50);
    world.give(actor, 50, root, until(2));
    let row = world.give(person, 50, root, ENDLESS);
    let change = if rng.gen_ratio(1, 2) {
        Change::SetGiven {
            row,
            until: some_until(rng),
        }
    } else {
        Change::SetState {
            person,
            state: some_state(rng),
        }
    };
    Attempt {
        actor,
        task: None,
        root,
        change,
    }
}

/// Often a role the person has: editing a role nobody has changes nothing.
fn worn(rng: &mut StdRng, world: &World, person: Id) -> Option<Id> {
    let rows = world.given.iter().filter(|row| row.person == person);
    let roles: Vec<Id> = rows
        .map(|row| row.role)
        .filter(|role| *role != 50)
        .collect();
    roles.choose(rng).copied().filter(|_| rng.gen_ratio(2, 3))
}

fn rows_here(world: &World, spots: &[Id], person: Id, given: bool) -> Vec<Id> {
    if given {
        let rows = world.given.iter().filter(|row| row.person == person);
        rows.filter(|row| spots.contains(&row.spot))
            .map(|row| row.id)
            .collect()
    } else {
        let rows = world.own.iter().filter(|row| row.person == person);
        rows.filter(|row| spots.contains(&row.spot))
            .map(|row| row.id)
            .collect()
    }
}
