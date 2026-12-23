//! The stored record: read by later versions, never half understood, and enough for erasure.

use oxi_auth_core::merge::{
    Change, MERGE_RECORD_FORMAT, MergeLink, MergeRecord, RefusalAnswer, RefusalCause,
    joined_records,
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::deal::{By, merge, themself, undo_plan, why};
use super::merging::two;
use super::world::{ADMIN, World, uuid};

fn merged() -> World {
    let mut world = two();
    for person in [1, 2] {
        world.email(person);
        let member = world.join(person, 100);
        world.give(member, 51, 100);
        world.deny(member, "money.pay", 101);
    }
    world.join(2, 200);
    merge(&mut world, 1, 2, &By::Admin(ADMIN)).expect("a merge");
    world
}

/// The first version of the format, word for word. Rows like this one stay in databases: a change
/// of the text here means that they cannot be read any more.
const FIRST_FORMAT: &str = include_str!("record_v1.json");

#[test]
fn the_first_format_is_read_and_written_the_same() {
    let record: MergeRecord = serde_json::from_str(FIRST_FORMAT).expect("a record");
    assert_eq!(record.format, MERGE_RECORD_FORMAT);
    assert_eq!(record.changes.len(), 8);
    let unread = |change: &&Change| matches!(change, Change::Unrecognized(_));
    assert_eq!(record.changes.iter().filter(unread).count(), 0);
    let text: Value = serde_json::from_str(FIRST_FORMAT).expect("text");
    assert_eq!(serde_json::to_value(&record).expect("a value"), text);
}

#[test]
fn a_change_of_another_version_is_kept_and_stops_the_undo() {
    let mut value = serde_json::to_value(&merged().merges[0].record).expect("a value");
    let known = value["changes"][0].clone();
    let unknown = json!({"change": "avatar", "id": 7, "url": {"before": 1, "after": 2}});
    // A known change with a field this version does not know is not understood either.
    let mut extended = known.clone();
    extended["why"] = json!("because");
    let mut strange_state = known;
    strange_state["status"]["after"] = json!("frozen");
    for (change, name) in [
        (unknown, Some("avatar")),
        (extended, Some("person_status")),
        (strange_state, Some("person_status")),
        (json!(12), None),
    ] {
        value["changes"][0] = change;
        let record: MergeRecord = serde_json::from_value(value.clone()).expect("a record");
        assert_eq!(serde_json::to_value(&record).expect("a value"), value);
        let mut world = merged();
        world.merges[0].record = record;
        let refusal = undo_plan(&world, 0, &By::Admin(ADMIN)).expect_err("not understood");
        assert_eq!(refusal.for_caller(), RefusalAnswer::UpdateNeeded);
        assert_eq!(
            *refusal.for_journal(),
            RefusalCause::UnknownChange {
                change: name.map(str::to_owned)
            }
        );
    }
}

#[test]
fn an_actor_of_another_version_is_kept_and_stops_the_undo() {
    let mut value = serde_json::to_value(&merged().merges[0].record).expect("a value");
    let unknown = json!({"by": "future_robot", "bot": 7});
    let extended = json!({"by": "themself", "via": "passkey"});
    for (actor, name) in [
        (unknown, Some("future_robot")),
        (extended, Some("themself")),
        (json!(42), None),
    ] {
        value["by"] = actor;
        let record: MergeRecord = serde_json::from_value(value.clone()).expect("a record");
        assert_eq!(serde_json::to_value(&record).expect("a value"), value);
        let mut world = merged();
        world.merges[0].record = record;
        let refusal = undo_plan(&world, 0, &By::Admin(ADMIN)).expect_err("not understood");
        assert_eq!(refusal.for_caller(), RefusalAnswer::UpdateNeeded);
        assert_eq!(
            *refusal.for_journal(),
            RefusalCause::UnknownActor {
                by: name.map(str::to_owned)
            }
        );
    }
}

#[test]
fn another_format_stops_the_undo() {
    for format in [0, MERGE_RECORD_FORMAT + 1] {
        let mut world = merged();
        world.merges[0].record.format = format;
        assert_eq!(
            why(undo_plan(&world, 0, &By::Admin(ADMIN))),
            RefusalCause::UnknownFormat { format }
        );
    }
}

#[test]
fn a_record_of_other_people_is_not_undone() {
    let mut world = merged();
    let foreign = world.merges[0].record.clone();
    world.person(3);
    world.person(4);
    merge(&mut world, 3, 4, &themself()).expect("a merge");
    world.merges[1].record.changes = foreign.changes;
    // The rows of the other pair are in nobody's hands here, so nothing of them is written.
    let plan = undo_plan(&world, 1, &themself()).expect("a plan");
    assert!(plan.changes().is_empty());
}

#[test]
fn everybody_joined_is_erased_together() {
    let link = |number: u64, kept: u128, gone: u128, undone| MergeLink {
        merge: uuid(1000 + u128::from(number)),
        number,
        kept: uuid(kept),
        gone: uuid(gone),
        undone,
    };
    let links = [
        link(1, 2, 1, false),
        link(2, 3, 2, false),
        link(3, 3, 4, false),
        link(4, 3, 5, true),
        link(5, 8, 9, false),
    ];
    for person in 1..=4 {
        let joined = joined_records(uuid(person), &links);
        assert_eq!(joined.kept, uuid(3));
        assert_eq!(joined.absorbed, [1, 2, 4].map(uuid));
    }
    assert_eq!(joined_records(uuid(5), &links).absorbed, Vec::<Uuid>::new());
    // Damaged links do not hang the erasure.
    let circle = [link(1, 1, 2, false), link(2, 2, 1, false)];
    let joined = joined_records(uuid(1), &circle);
    assert_eq!(joined.absorbed.len(), 1);
}
