//! Administrators with random rights: whatever they are allowed, nobody gets more than they have.

use std::collections::BTreeSet;

use oxi_auth_core::merge::MembershipState;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

use super::deal::{By, merge, undo};
use super::oracle::holds;
use super::world::{CODES, Id, ORGS, OWNER, World, spots};

const ANNA: Id = 1;
const OLD: Id = 2;
const CHIEFS: [Id; 2] = [7, 8];

fn world(random: &mut StdRng) -> World {
    let mut world = World::new();
    for person in [ANNA, OLD].into_iter().chain(CHIEFS) {
        world.person(person);
        let chief = CHIEFS.contains(&person);
        for org in &ORGS[..2] {
            if !chief && random.gen_ratio(1, 3) {
                continue;
            }
            let member = world.join(person, *org);
            if chief && random.gen_ratio(1, 4) {
                world.give(member, OWNER, *org);
                continue;
            }
            for _ in 0..random.gen_range(0..if chief { 5 } else { 3 }) {
                let spot = if chief && random.gen_ratio(1, 2) {
                    *org
                } else {
                    *spots(*org).choose(random).expect("a place")
                };
                world.give(member, random.gen_range(51..=54), spot);
            }
            if random.gen_ratio(1, 3) {
                later_row(&mut world, random, member, *org);
            }
            if !chief && random.gen_ratio(1, 6) {
                let states = [MembershipState::Suspended, MembershipState::Ended];
                world.state(member, *states.choose(random).expect("a state"));
            }
        }
    }
    world
}

fn later_row(world: &mut World, random: &mut StdRng, member: Id, org: Id) {
    let code = *CODES.choose(random).expect("a permission");
    let spot = if code == "staff.list" {
        org
    } else {
        *spots(org).choose(random).expect("a place")
    };
    world.personal(member, code, random.gen_ratio(2, 3), spot);
}

/// Everything `person` has or gets back when a suspended membership is opened.
fn all_of(world: &World, person: Id) -> BTreeSet<(Id, String)> {
    let ended = |org: Id| {
        let mut rows = world.rows.members.values();
        !rows.any(|row| {
            row.person == person && row.org == org && row.state != MembershipState::Ended
        })
    };
    let orgs = ORGS.into_iter().filter(|org| !ended(*org));
    orgs.flat_map(|org| holds(world, person, org))
        .flat_map(|(spot, codes)| codes.into_iter().map(move |code| (spot, code)))
        .collect()
}

#[test]
fn nobody_gets_more_than_the_administrator_has() {
    let first = u64::from(rand::random::<u32>());
    let (mut merged, mut undone, mut refused) = (0, 0, 0);
    for seed in first..first + 3_000 {
        let mut random = StdRng::seed_from_u64(seed);
        let mut world = world(&mut random);
        let [chief, other] = CHIEFS;
        let everything = |world: &World| -> BTreeSet<_> {
            [ANNA, OLD]
                .iter()
                .flat_map(|person| all_of(world, *person))
                .collect()
        };
        let before = everything(&world);
        if merge(&mut world, ANNA, OLD, &By::Admin(chief)).is_err() {
            refused += 1;
            continue;
        }
        merged += 1;
        let theirs = all_of(&world, chief);
        for right in before.iter().chain(&everything(&world)) {
            assert!(theirs.contains(right), "seed {seed}: merged past {right:?}");
        }
        let members: Vec<(Id, Id)> = world
            .rows
            .members
            .iter()
            .filter(|(_, row)| row.person == ANNA && row.state != MembershipState::Ended)
            .map(|(id, row)| (*id, row.org))
            .collect();
        if let Some((member, org)) = members.choose(&mut random).copied()
            && !world
                .rows
                .roles
                .values()
                .any(|row| row.role == OWNER && row.member == member)
        {
            later_row(&mut world, &mut random, member, org);
        }
        let joined = everything(&world);
        if undo(&mut world, 0, &By::Admin(other)).is_ok() {
            undone += 1;
            let theirs = all_of(&world, other);
            for right in joined.iter().chain(&everything(&world)) {
                assert!(theirs.contains(right), "seed {seed}: undone past {right:?}");
            }
        }
    }
    println!("from {first}: merged {merged}, undone {undone}, refused {refused}");
    assert!(merged > 100 && undone > 30 && refused > 100);
}
