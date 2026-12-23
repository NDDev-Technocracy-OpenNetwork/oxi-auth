//! Time of one answer on the data of the review: 300 employees, 19 roles, 94 places, 60 permissions.
//!
//! `cargo test --release -p oxi-auth-core --test rights speed -- --ignored --nocapture`

use std::hint::black_box;
use std::time::Instant;

use oxi_auth_core::rights::{Confirmation, MemberRows, PlaceTree, Question, Rights};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

use super::adapter::{now, uuid};
use super::world::{ENDLESS, Id, Perm, Who, World};

const ROOT: Id = 1;
const PEOPLE: Id = 300;

fn staff(rng: &mut StdRng) -> World {
    let mut world = World::default();
    for object in 0..20 {
        for (verb, below) in [
            ("view", None),
            ("edit", Some("view")),
            ("approve", Some("edit")),
        ] {
            world.perms.push(Perm {
                code: format!("o{object}.{verb}"),
                wide: object < 3,
                gives: below
                    .map(|below| format!("o{object}.{below}"))
                    .into_iter()
                    .collect(),
                confirm: false,
                by: vec![Who::Person],
            });
        }
    }
    world.spot(ROOT, None);
    for branch in 0..31 {
        world.spot(100 + branch, Some(ROOT));
        for point in 0..2 {
            world.spot(1000 + branch * 2 + point, Some(100 + branch));
        }
    }
    let codes: Vec<String> = world.perms.iter().map(|perm| perm.code.clone()).collect();
    world.owner_role(50);
    for role in 1..=19 {
        let count = rng.gen_range(4..24);
        let some: Vec<&str> = codes
            .choose_multiple(rng, count)
            .map(String::as_str)
            .collect();
        world.role(role, &some);
    }
    world.give(1, 50, ROOT, ENDLESS);
    for person in 2..=PEOPLE {
        for _ in 0..rng.gen_range(1..=3) {
            let spot = match rng.gen_range(0..20) {
                0 => ROOT,
                1..=14 => 100 + rng.gen_range(0..31),
                _ => 1000 + rng.gen_range(0..62),
            };
            world.give(person, rng.gen_range(1..=19), spot, ENDLESS);
        }
        for deny in [true, false] {
            if rng.gen_ratio(1, 5) {
                let code = codes.choose(rng).expect("a permission");
                let spot = if world.wide(code) {
                    ROOT
                } else {
                    100 + rng.gen_range(0..31)
                };
                world.personal(person, code, deny, spot, ENDLESS);
            }
        }
    }
    world
}

/// Median and 99th percentile of one call, in microseconds.
fn measure(name: &str, times: usize, mut call: impl FnMut(usize)) {
    let mut spent: Vec<f64> = (0..times)
        .map(|number| {
            let start = Instant::now();
            call(number);
            start.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    spent.sort_by(f64::total_cmp);
    let (middle, slow) = (spent[times / 2], spent[times * 99 / 100]);
    println!("{name:<58} median {middle:>9.2} us, p99 {slow:>9.2} us");
}

#[test]
#[ignore = "measures time, proves nothing"]
fn speed_on_the_data_of_the_review() {
    let mut rng = StdRng::seed_from_u64(1);
    let world = staff(&mut rng);
    let (catalog, tree) = (world.catalog(), world.tree(ROOT));
    let people: Vec<MemberRows> = (1..=PEOPLE)
        .map(|person| world.rows(person, ROOT))
        .collect();
    let codes: Vec<String> = world.perms.iter().map(|perm| perm.code.clone()).collect();
    let spots = world.spots_of(ROOT);
    let ways: Vec<_> = spots
        .iter()
        .map(|spot| world.place_rows(&world.ups(*spot)))
        .collect();
    let of = |person: usize| Rights::of_member(&catalog, &people[person], now());
    let question = |number: usize| Question {
        permission: &codes[number % codes.len()],
        place: uuid(spots[number % spots.len()]),
        confirmation: Confirmation::Absent,
    };
    measure(
        "one request: rows of the person and the way to the place",
        100_000,
        |n| {
            let way = PlaceTree::new(ways[n % ways.len()].clone()).expect("a way");
            let _access = black_box(of(n % people.len()).check(&way, question(n)));
        },
    );
    measure("permissions at a place", 100_000, |n| {
        black_box(of(n % people.len()).permissions_at(&tree, uuid(spots[n % spots.len()])));
    });
    measure("places with a permission, 94 places", 20_000, |n| {
        black_box(of(n % people.len()).places_with(&tree, &codes[n % codes.len()]));
    });

    let owner = of(0);
    let role = world.role_row(1);
    measure("give a role to one person", 20_000, |n| {
        let before = &people[1 + n % (people.len() - 1)];
        let mut after = before.clone();
        after
            .assignments
            .push(oxi_auth_core::rights::AssignmentRow {
                id: uuid(9_999_999),
                role: role.clone(),
                place: world.path(spots[n % spots.len()]),
                term: Default::default(),
            });
        black_box(owner.may_change_member(before, &after, &people[..1])).expect("an owner may");
    });
    let mut everybody = people[1..].to_vec();
    for rows in &mut everybody {
        rows.assignments[0].role = role.clone();
    }
    let add = ["o19.approve".to_owned()];
    measure("edit a role worn by 299 people", 200, |_| {
        black_box(owner.may_edit_role(&role, &add, &[], &everybody)).expect("an owner may");
    });
    let (moved, under) = (world.path(100), world.path(101));
    measure("move a branch, 300 people", 200, |_| {
        black_box(owner.may_move_place(&moved, &under, &people)).expect("an owner may");
    });
}
