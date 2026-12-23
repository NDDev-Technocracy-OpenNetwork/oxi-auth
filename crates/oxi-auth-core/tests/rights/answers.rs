//! What the refused one sees and what the journal keeps.

use oxi_auth_core::rights::{
    Access, Confirmation, DenialAnswer, DenialCause, PlaceTree, Question, Rights, Source,
};

use super::adapter::{now, uuid};
use super::oracle::Asked;
use super::world::{ENDLESS, State, Who, World, until};

fn denied(access: Access) -> (DenialAnswer, DenialCause) {
    match access {
        Access::Denied(denial) => (denial.for_caller(), denial.for_journal().clone()),
        Access::Allowed(source) => panic!("allowed by {source:?}"),
    }
}

/// Organization 1 with branch 2, organization 10. Person 7 works in the first one.
fn world() -> World {
    let mut world = World::new();
    world.spot(1, None);
    world.spot(2, Some(1));
    world.spot(10, None);
    world.role(1, &["cases.edit"]);
    world.give(7, 1, 2, ENDLESS);
    world
}

#[test]
fn a_foreign_place_looks_like_no_place_at_all() {
    let mut world = world();
    world.give(8, 1, 10, ENDLESS);
    world.member_mut(8, 10).state = State::Ended;
    let ask = |person, root, spot| {
        denied(world.ask(&Asked {
            person,
            root,
            task: None,
            code: "cases.view".to_owned(),
            spot,
            fresh: false,
        }))
    };
    let answers = [
        ask(7, 1, 10),  // a place of another organization with the rights of this one
        ask(7, 10, 10), // the same place, and the person has never been there
        ask(8, 10, 10), // the person was there once
        ask(7, 1, 99),  // no such place
    ];
    for (answer, cause) in &answers {
        assert_eq!(*answer, DenialAnswer::PlaceNotFound, "{cause:?}");
        let seen = serde_json::to_string(answer).expect("an answer");
        assert_eq!(seen, r#""place_not_found""#);
    }
    let causes: Vec<_> = answers.iter().map(|(_, cause)| cause).collect();
    assert!(matches!(causes[0], DenialCause::OtherOrganization { .. }));
    assert!(matches!(causes[1], DenialCause::NotMember { .. }));
    assert!(matches!(causes[2], DenialCause::NotMember { .. }));
    assert!(matches!(causes[3], DenialCause::UnknownPlace { .. }));
}

#[test]
fn a_whole_foreign_tree_does_not_help() {
    let world = world();
    let (catalog, rows) = (world.catalog(), world.rows(7, 1));
    let rights = Rights::of_member(&catalog, &rows, now());
    let question = Question {
        permission: "cases.view",
        place: uuid(10),
        confirmation: Confirmation::Fresh,
    };
    let (_, foreign) = denied(rights.check(&world.tree(10), question));
    assert_eq!(foreign, DenialCause::OtherOrganization { place: uuid(10) });
    let (_, empty) = denied(rights.check(&PlaceTree::default(), question));
    assert_eq!(empty, DenialCause::UnknownPlace { place: uuid(10) });
    assert!(rights.places_with(&world.tree(10), "cases.view").is_empty());

    // Neither ownership nor an organization-wide permission crosses the border.
    let mut world = world;
    world.owner_role(50);
    world.role(2, &["queue.view"]);
    world.give(5, 50, 1, ENDLESS);
    world.give(6, 2, 1, ENDLESS);
    for person in [5, 6] {
        let rows = world.rows(person, 1);
        let rights = Rights::of_member(&catalog, &rows, now());
        assert_eq!(rights.places_with(&world.tree(1), "queue.view").len(), 2);
        assert!(rights.places_with(&world.tree(10), "queue.view").is_empty());
        assert!(rights.permissions_at(&world.tree(10), uuid(10)).is_empty());
    }
}

#[test]
fn the_journal_names_the_row_and_the_missing_permission() {
    let mut world = world();
    let given = world.given[0].id;
    let by_role = Access::Allowed(Source::Role {
        assignment: uuid(given),
        role: uuid(1),
    });
    assert_eq!(world.can(7, "cases.view", 2), by_role);
    let added = world.add(7, "books.view", 1, ENDLESS);
    let by_self = Access::Allowed(Source::Personal { row: uuid(added) });
    assert_eq!(world.can(7, "books.view", 2), by_self);

    let missing = denied(world.can(7, "cases.approve", 2));
    let permission = "cases.approve".to_owned();
    assert_eq!(
        missing,
        (
            DenialAnswer::PermissionMissing,
            DenialCause::NotGranted { permission }
        )
    );

    let deny = world.deny(7, "cases.view", 2, ENDLESS);
    let (answer, cause) = denied(world.can(7, "cases.edit", 2));
    assert_eq!(answer, DenialAnswer::PermissionMissing);
    let expected = DenialCause::Forbidden {
        row: uuid(deny),
        denied: "cases.view".to_owned(),
    };
    assert_eq!(cause, expected);
    let kept = serde_json::to_value(&cause).expect("a journal entry");
    assert_eq!(kept["cause"], "forbidden");
    assert_eq!(kept["denied"], "cases.view");
}

#[test]
fn a_row_ends_exactly_at_its_moment() {
    let mut world = world();
    for (end, works) in [(-1, false), (0, false), (1, true)] {
        world.given[0].until = until(end);
        assert_eq!(
            world.allows(7, "cases.view", 2),
            works,
            "ends in {end} hours"
        );
    }
    world.given[0].until = ENDLESS;
    let deny = world.deny(7, "cases.view", 2, until(0));
    assert!(world.allows(7, "cases.view", 2), "the deny is over");
    world
        .own
        .iter_mut()
        .filter(|row| row.id == deny)
        .for_each(|row| row.until = until(1));
    assert!(!world.allows(7, "cases.view", 2));
}

#[test]
fn a_confirmation_is_asked_only_when_it_would_help() {
    let mut world = world();
    world.perm("cases.edit").confirm = true;
    world.perm("cases.approve").confirm = true;
    let ask = |code: &str, fresh| {
        world.ask(&Asked {
            person: 7,
            root: 1,
            task: None,
            code: code.to_owned(),
            spot: 2,
            fresh,
        })
    };
    assert_eq!(
        denied(ask("cases.edit", false)).0,
        DenialAnswer::ConfirmationRequired
    );
    assert!(matches!(ask("cases.edit", true), Access::Allowed(_)));
    assert!(matches!(ask("cases.view", false), Access::Allowed(_)));
    assert_eq!(
        denied(ask("cases.approve", false)).0,
        DenialAnswer::PermissionMissing
    );
}

#[test]
fn a_permission_not_for_people_is_refused_to_a_person_and_works_for_a_service() {
    let mut world = world();
    world.perm("cases.view").by = vec![Who::Service];
    let (_, cause) = denied(world.can(7, "cases.view", 2));
    assert!(matches!(cause, DenialCause::NotForPerformer { .. }));
    assert!(
        world.allows(7, "cases.edit", 2),
        "the rest of the role works"
    );
    world.member_mut(7, 1).service = true;
    assert!(world.allows(7, "cases.view", 2));
}
