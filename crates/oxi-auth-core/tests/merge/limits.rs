//! Large records: what is refused and how long the rest takes.

use std::time::{Duration, Instant};

use chrono::Duration as Days;
use oxi_auth_core::merge::{MAX_MERGE_ROWS, MAX_ROWS_IN_ORGANIZATION, RefusalAnswer, RefusalCause};

use super::deal::{By, draft, merge, themself, undo};
use super::merging::two;
use super::world::{ADMIN, CODES, Id, Term, World, spots};

const ANNA: Id = 1;
const OLD: Id = 2;

/// How long the lock may be held. Measured in an optimized build.
const PATIENCE: Duration = Duration::from_secs(2);

/// `count` roles and personal rows in one organization, each with a term of its own.
fn crowded(count: usize) -> World {
    let mut world = two();
    let members = [world.join(ANNA, 100), world.join(OLD, 100)];
    for number in 0..count {
        let member = members[number % 2];
        let spot = spots(100)[number / 2 % 4];
        let term = Term {
            expires_at: Some(world.now + Days::hours(number as i64 + 1)),
            revoked_at: None,
        };
        if number % 5 == 0 {
            let id = world.personal(member, CODES[1], number % 2 == 0, spot);
            world.rows.own.get_mut(&id).expect("a row").term = term;
        } else {
            world.give_for(member, 51 + number as Id % 2, spot, term);
        }
    }
    world
}

#[test]
fn a_thousand_rows_in_one_organization_go_there_and_back() {
    for (count, by) in [
        (MAX_ROWS_IN_ORGANIZATION, themself()),
        // Without optimization the rights of a thousand rows take too long for every run.
        (150, By::Admin(ADMIN)),
    ] {
        let mut world = crowded(count);
        let before = world.rows.clone();
        merge(&mut world, ANNA, OLD, &by).expect("a merge");
        assert_eq!(world.merges[0].record.shared[0].rows.len(), count);
        undo(&mut world, 0, &by).expect("an undo");
        assert_eq!(world.rows, before);
    }
}

#[test]
fn more_rows_than_the_limit_are_refused_as_a_whole() {
    let refused = |world: &World| {
        let refusal = draft(world, ANNA, OLD, &themself()).expect_err("one too many");
        assert_eq!(refusal.for_caller(), RefusalAnswer::TooLarge);
        refusal.for_journal().clone()
    };
    let mut world = two();
    for _ in 0..MAX_MERGE_ROWS {
        world.email(OLD);
    }
    draft(&world, ANNA, OLD, &themself()).expect("exactly the limit");
    world.email(ANNA);
    let (rows, most) = (MAX_MERGE_ROWS + 1, MAX_MERGE_ROWS);
    assert_eq!(refused(&world), RefusalCause::TooLarge { rows, most });

    let mut world = crowded(MAX_ROWS_IN_ORGANIZATION);
    draft(&world, ANNA, OLD, &themself()).expect("exactly the limit");
    let elsewhere = world.join(ANNA, 200);
    world.give(elsewhere, 51, 200);
    draft(&world, ANNA, OLD, &themself()).expect("another organization");
    let here = world.member_of(ANNA, 100);
    world.give(here, 51, 100);
    let (rows, most) = (MAX_ROWS_IN_ORGANIZATION + 1, MAX_ROWS_IN_ORGANIZATION);
    assert_eq!(refused(&world), RefusalCause::TooLarge { rows, most });
}

/// A service record: hundreds of memberships, a few rows in each.
#[test]
fn hundreds_of_memberships() {
    let mut world = two();
    for number in 1..=500 {
        for person in [ANNA, OLD] {
            let member = world.join(person, number * 1_000);
            world.give(member, 51, number * 1_000);
            world.deny(member, "money.pay", number * 1_000);
        }
    }
    let before = world.rows.clone();
    merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    undo(&mut world, 0, &themself()).expect("an undo");
    assert_eq!(world.rows, before);
}

#[test]
fn a_person_grown_after_the_merge_is_still_separated() {
    let mut world = two();
    let member = world.join(ANNA, 100);
    merge(&mut world, ANNA, OLD, &themself()).expect("a merge");
    for _ in 0..=MAX_MERGE_ROWS {
        world.give(member, 51, 100);
    }
    undo(&mut world, 0, &themself()).expect("an undo has no limit");
}

/// `cargo test --release -p oxi-auth-core --test merge how_long -- --ignored --nocapture`
#[test]
#[ignore = "measures time, needs an optimized build"]
fn how_long_it_takes_under_the_lock() {
    let shape = |name: &str, mut world: World, by: &By| {
        let rows = world.rows.roles.len() + world.rows.own.len() + world.rows.members.len();
        let started = Instant::now();
        let plan = draft(&world, ANNA, OLD, by).expect("a plan");
        let merged = started.elapsed();
        drop(plan);
        merge(&mut world, ANNA, OLD, by).expect("a merge");
        let started = Instant::now();
        super::deal::undo_plan(&world, 0, by).expect("a plan");
        let undone = started.elapsed();
        println!("{name:<48}{rows:>6} rows, merge {merged:>12.1?}, undo {undone:>12.1?}");
        assert!(merged < PATIENCE && undone < PATIENCE, "{name}");
    };
    for count in [100, 300, 1_000] {
        for by in [themself(), By::Admin(ADMIN)] {
            let who = if by == themself() {
                "themself"
            } else {
                "admin"
            };
            shape(
                &format!("one organization, own terms, {who}"),
                crowded(count),
                &by,
            );
            let mut endless = crowded(count);
            for row in endless.rows.roles.values_mut() {
                row.term = Term::default();
            }
            for row in endless.rows.own.values_mut() {
                row.term = Term::default();
            }
            shape(&format!("one organization, no terms, {who}"), endless, &by);
        }
    }
}
