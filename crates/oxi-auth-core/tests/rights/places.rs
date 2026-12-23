//! Paths and trees that must not be accepted, and closed branches.

use oxi_auth_core::rights::{
    MembershipStatus, PersonStatus, PlaceError, PlacePath, PlaceRow, PlaceStatus, PlaceTree, Rights,
};
use uuid::Uuid;

use super::adapter::{now, told, uuid};
use super::world::{ENDLESS, Id, State, World};

fn row(ids: &[Id], status: PlaceStatus) -> PlaceRow {
    let ids: Vec<Uuid> = ids.iter().copied().map(uuid).collect();
    PlaceRow {
        path: PlacePath::try_from(ids).expect("a correct path"),
        status,
    }
}

fn open(ids: &[Id]) -> PlaceRow {
    row(ids, PlaceStatus::Active)
}

fn wrong(rows: Vec<PlaceRow>) -> PlaceError {
    PlaceTree::new(rows).expect_err("a wrong tree")
}

#[test]
fn a_path_is_never_empty_and_never_repeats() {
    assert_eq!(PlacePath::try_from(vec![]), Err(PlaceError::EmptyPath));
    let twice = PlacePath::try_from(vec![uuid(1), uuid(2), uuid(1)]);
    assert_eq!(twice, Err(PlaceError::RepeatedInPath { place: uuid(1) }));
}

#[test]
fn a_tree_needs_everything_above() {
    let lost = PlaceError::ParentMissing { place: uuid(3) };
    assert_eq!(wrong(vec![open(&[1]), open(&[1, 2, 3])]), lost);
    let elsewhere = vec![
        open(&[1]),
        open(&[1, 4]),
        open(&[1, 2]),
        open(&[1, 2, 4, 3]),
    ];
    assert_eq!(wrong(elsewhere), lost, "the parent stands on another path");
    let two = wrong(vec![open(&[1]), open(&[2])]);
    assert!(matches!(two, PlaceError::TwoRoots { .. }));
    let twice = wrong(vec![open(&[1]), open(&[1])]);
    assert_eq!(twice, PlaceError::Duplicate { place: uuid(1) });
    assert!(
        PlaceTree::new(vec![open(&[1, 2]), open(&[1])]).is_ok(),
        "any order is good"
    );
}

/// Root 1 > branch 2 > point 3, and branch 4. Person 7 has a role at the root.
fn working() -> World {
    let mut world = World::new();
    for (id, above) in [(1, None), (2, Some(1)), (3, Some(2)), (4, Some(1))] {
        world.spot(id, above);
    }
    world.role(1, &["cases.view", "queue.view"]);
    world.give(7, 1, 1, ENDLESS);
    world
}

#[test]
fn a_suspended_branch_closes_everything_below_and_names_itself() {
    let mut world = working();
    world.spots[1].open = false;
    world.spots[2].open = false;
    for spot in [2, 3] {
        assert_eq!(
            told(&world.can(7, "cases.view", spot)),
            ("place_closed", Some(2))
        );
    }
    assert!(world.allows(7, "cases.view", 4));
    let (catalog, rows, tree) = (world.catalog(), world.rows(7, 1), world.tree(1));
    let rights = Rights::of_member(&catalog, &rows, now());
    assert_eq!(rights.places_with(&tree, "cases.view"), [uuid(1), uuid(4)]);
    assert!(rights.permissions_at(&tree, uuid(3)).is_empty());
    assert_eq!(
        rights.permissions_at(&tree, uuid(4)),
        ["cases.view", "queue.view"]
    );
    assert!(rights.permissions_at(&tree, uuid(99)).is_empty());
    assert!(rights.places_with(&tree, "new.one").is_empty());
}

#[test]
fn a_suspended_or_ended_membership_gives_nothing() {
    for (state, kind) in [
        (State::Suspended, "membership_inactive"),
        (State::Ended, "not_member"),
    ] {
        let mut world = working();
        world.member_mut(7, 1).state = state;
        assert_eq!(told(&world.can(7, "cases.view", 2)).0, kind);
        let (catalog, rows, tree) = (world.catalog(), world.rows(7, 1), world.tree(1));
        let rights = Rights::of_member(&catalog, &rows, now());
        assert!(rights.permissions_at(&tree, uuid(2)).is_empty());
        assert!(rights.places_with(&tree, "cases.view").is_empty());
    }
}

#[test]
fn a_status_of_a_newer_version_is_read_as_closed() {
    assert_eq!(PlaceStatus::from("active"), PlaceStatus::Active);
    assert_eq!(PlaceStatus::from("archived"), PlaceStatus::Unrecognized);
    assert_eq!(PersonStatus::from("active"), PersonStatus::Active);
    assert_eq!(PersonStatus::from("frozen"), PersonStatus::Unrecognized);
    assert_eq!(MembershipStatus::from("active"), MembershipStatus::Active);
    assert_eq!(
        MembershipStatus::from("trial"),
        MembershipStatus::Unrecognized
    );

    let world = working();
    let (catalog, tree) = (world.catalog(), world.tree(1));
    let strange = PlaceTree::new(vec![row(&[1], PlaceStatus::Unrecognized)]).expect("a tree");
    let rows = world.rows(7, 1);
    let rights = Rights::of_member(&catalog, &rows, now());
    assert!(rights.places_with(&strange, "cases.view").is_empty());
    let mut unknown_membership = rows.clone();
    unknown_membership.membership = MembershipStatus::Unrecognized;
    let mut unknown_person = rows.clone();
    unknown_person.person = PersonStatus::Unrecognized;
    let mut leaving = rows;
    leaving.person = PersonStatus::from("leaving");
    assert_eq!(leaving.person, PersonStatus::Leaving);
    for rows in [unknown_membership, unknown_person, leaving] {
        let rights = Rights::of_member(&catalog, &rows, now());
        assert!(rights.places_with(&tree, "cases.view").is_empty());
    }
}
