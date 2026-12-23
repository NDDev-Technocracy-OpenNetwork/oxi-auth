//! The 34 cases of the review of ready-made engines, one to one.

use oxi_auth_core::rights::Refusal;

use super::oracle::Asked;
use super::oracle_changes::{Attempt, Change};
use super::world::{ENDLESS, Id, World};

const UNKNOWN: &str = "new.one";
const NEWCOMER: Id = 77;

/// Root 1 with branches 2 and 3, point 4 under 2 and point 5 under 3; another organization 10 with 11.
fn places() -> World {
    let mut world = World::new();
    for (id, above) in [
        (1, None),
        (2, Some(1)),
        (3, Some(1)),
        (4, Some(2)),
        (5, Some(3)),
    ] {
        world.spot(id, above);
    }
    world.spot(10, None);
    world.spot(11, Some(10));
    world.role(1, &["cases.edit", "queue.view"]);
    world.role(2, &["books.view"]);
    world
}

fn may_hand(world: &World, actor: Id, codes: &[&str], spot: Id) -> Result<(), Refusal> {
    let mut world = world.clone();
    world.role(99, codes);
    let nothing = world.add(NEWCOMER, "cases.view", spot, super::world::REVOKED);
    world.own.retain(|row| row.id != nothing);
    let attempt = Attempt {
        actor,
        task: None,
        root: world.root_of(spot),
        change: Change::Give {
            person: NEWCOMER,
            role: 99,
            spot,
            until: ENDLESS,
        },
    };
    let answer = world.attempt(&attempt);
    let by_oracle = world.broken_rules(&attempt).rules.is_empty();
    assert_eq!(answer.is_ok(), by_oracle, "the oracle on {attempt:?}");
    answer
}

#[test]
fn all_cases_of_the_review() {
    let mut seen = 0;
    let mut case = |name: &str, got: bool, want: bool| {
        seen += 1;
        assert_eq!(got, want, "{name}");
    };
    let mut w = places();
    w.give(7, 1, 2, ENDLESS);
    w.give(7, 2, 10, ENDLESS);
    case(
        "branch role works on the branch",
        w.allows(7, "cases.edit", 2),
        true,
    );
    case(
        "branch role works below",
        w.allows(7, "cases.edit", 4),
        true,
    );
    case("edit gives view", w.allows(7, "cases.view", 4), true);
    case(
        "edit does not give approve",
        w.allows(7, "cases.approve", 4),
        false,
    );
    case("not next door", w.allows(7, "cases.edit", 3), false);
    case("not next door below", w.allows(7, "cases.edit", 5), false);
    case("not above", w.allows(7, "cases.edit", 1), false);
    case(
        "not in the other organization",
        w.allows(7, "cases.edit", 11),
        false,
    );
    case(
        "role of the other organization stays there",
        w.allows(7, "books.view", 4),
        false,
    );
    case(
        "role of the other organization works there",
        w.allows(7, "books.view", 11),
        true,
    );
    case(
        "organization scope from a branch, next door",
        w.allows(7, "queue.view", 5),
        true,
    );
    case(
        "organization scope from a branch, root",
        w.allows(7, "queue.view", 1),
        true,
    );
    case(
        "organization scope stays in it",
        w.allows(7, "queue.view", 10),
        false,
    );
    case("stranger", w.allows(8, "cases.view", 2), false);
    case("unknown permission asked", w.allows(7, UNKNOWN, 2), false);

    w.deny(7, "cases.view", 4, ENDLESS);
    case("deny beats role", w.allows(7, "cases.view", 4), false);
    case(
        "denied view closes edit",
        w.allows(7, "cases.edit", 4),
        false,
    );
    case("deny only there", w.allows(7, "cases.edit", 2), true);
    let below = may_hand(&w, 7, &["cases.edit"], 2);
    case("handing out sees a deny below", below.is_ok(), false);
    let missing = |refusal: Refusal| super::adapter::lacking(&refusal);
    let lacks = below.map_err(missing).expect_err("refused");
    case(
        "and names the place of the deny",
        lacks.iter().all(|lack| lack.1 == 4),
        true,
    );
    w.deny(7, "queue.view", 1, ENDLESS);
    case(
        "deny of organization scope at the root",
        w.allows(7, "queue.view", 2),
        false,
    );

    w.role(50, &["books.view"]);
    w.give(9, 50, 3, ENDLESS);
    case("new role works", w.allows(9, "books.view", 5), true);
    w.role(50, &["cases.view"]);
    case(
        "unticked permission is gone",
        w.allows(9, "books.view", 5),
        false,
    );
    case(
        "ticked permission works",
        w.allows(9, "cases.view", 5),
        true,
    );
    case(
        "cannot hand out more",
        may_hand(&w, 9, &["cases.edit"], 3).is_ok(),
        false,
    );
    case(
        "can hand out what he has",
        may_hand(&w, 9, &["cases.view"], 3).is_ok(),
        true,
    );
    case(
        "cannot hand out above",
        may_hand(&w, 9, &["cases.view"], 1).is_ok(),
        false,
    );

    let task = w.task(9, &["cases.view", "books.view"], 1, ENDLESS);
    let agent = |w: &World, code: &str| {
        let access = w.ask(&Asked {
            person: 9,
            root: 1,
            task: Some(task),
            code: code.to_owned(),
            spot: 5,
            fresh: false,
        });
        matches!(access, oxi_auth_core::rights::Access::Allowed(_))
    };
    case("agent gets the common part", agent(&w, "cases.view"), true);
    case(
        "agent lacks what the person lacks",
        agent(&w, "books.view"),
        false,
    );
    w.given.retain(|row| (row.person, row.role) != (9, 50));
    case(
        "revoked role closes the person",
        w.allows(9, "cases.view", 5),
        false,
    );
    case(
        "revoked role closes the agent",
        agent(&w, "cases.view"),
        false,
    );

    w.role(50, &["cases.view", UNKNOWN]);
    w.give(9, 50, 3, ENDLESS);
    case(
        "known part of a newer role works",
        w.allows(9, "cases.view", 5),
        true,
    );
    case(
        "unknown permission gives nothing",
        w.allows(9, UNKNOWN, 5),
        false,
    );
    let newer = may_hand(&w, 9, &["cases.view", UNKNOWN], 3);
    case(
        "a role with an unknown permission stays",
        newer.is_ok(),
        false,
    );
    assert_eq!(seen, 34);
}
