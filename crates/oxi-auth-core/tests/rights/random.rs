//! Random questions and changes: the calculation against the oracle.

use oxi_auth_core::rights::{Access, Rights};

use super::adapter::{agree, lacking, now, refused, told, uuid};
use super::numbered::{all_met, run, setting};
use super::oracle::Asked;
use super::oracle_changes::{Attempt, Change};
use super::shrink::shrink;
use super::world::World;
use super::{generate, oracle::Verdict};

fn wrong_answer(world: &World, asked: &Asked) -> Option<(Access, Verdict)> {
    let known_task = asked
        .task
        .is_none_or(|id| world.tasks.iter().any(|task| task.id == id));
    let known_root = world.spots.iter().any(|spot| spot.id == asked.root);
    if !known_task || !known_root {
        return None;
    }
    let (access, expected) = (world.ask(asked), world.answer(asked));
    (!agree(&access, &expected)).then_some((access, expected))
}

/// Both lists must say the same as the oracle asked about every pair, also in a foreign tree.
fn wrong_list(world: &World, asked: &Asked) -> Option<String> {
    let known_task = asked
        .task
        .is_none_or(|id| world.tasks.iter().any(|task| task.id == id));
    if !known_task || !world.spots.iter().any(|spot| spot.id == asked.root) {
        return None;
    }
    let catalog = world.catalog();
    let rows = world.rows(asked.person, asked.root);
    let task = asked.task.map(|task| world.delegation_row(task));
    let rights = match &task {
        Some(task) => Rights::of_agent(&catalog, &rows, task, now()),
        None => Rights::of_member(&catalog, &rows, now()),
    };
    for spot in world.spots.iter().map(|spot| spot.id) {
        let tree = world.tree(world.root_of(spot));
        let listed = rights.permissions_at(&tree, uuid(spot));
        for perm in &world.perms {
            let expected = world.answer(&Asked {
                code: perm.code.clone(),
                spot,
                fresh: true,
                ..asked.clone()
            });
            let allowed = matches!(expected.kind, "owner" | "granted");
            let places = rights.places_with(&tree, &perm.code);
            if listed.contains(&perm.code) != allowed || places.contains(&uuid(spot)) != allowed {
                return Some(format!(
                    "list of {} at {spot}, expected {expected:?}",
                    perm.code
                ));
            }
        }
    }
    None
}

#[test]
fn random_questions_agree_with_the_oracle() {
    let count = setting("RIGHTS_QUESTIONS").unwrap_or(10_000);
    let met = run("questions", "RIGHTS_SEED", count, |rng| {
        let world = generate::world(rng);
        let asked = generate::question(rng, &world);
        if wrong_answer(&world, &asked).is_some() {
            let small = shrink(world, |world| wrong_answer(world, &asked).is_some());
            let (access, expected) = wrong_answer(&small, &asked).expect("still wrong");
            return Err(format!(
                "{asked:?}\nanswer {access:?}\noracle {expected:?}\n{}",
                small.describe()
            ));
        }
        if wrong_list(&world, &asked).is_some() {
            let small = shrink(world, |world| wrong_list(world, &asked).is_some());
            let why = wrong_list(&small, &asked);
            return Err(format!("{asked:?}\n{why:?}\n{}", small.describe()));
        }
        let agent = if asked.task.is_some() {
            "agent"
        } else {
            "self"
        };
        Ok(vec![format!("{agent} {}", told(&world.ask(&asked)).0)])
    });
    let kinds = [
        "self owner",
        "self granted",
        "self forbidden",
        "self not_granted",
        "self confirmation_required",
        "self unknown_permission",
        "self unknown_place",
        "self other_organization",
        "self not_member",
        "self person_inactive",
        "self membership_inactive",
        "self place_closed",
        "self not_for_performer",
        "agent owner",
        "agent granted",
        "agent forbidden",
        "agent not_granted",
        "agent not_delegated",
        "agent delegation_inactive",
        "agent not_for_performer",
    ];
    if count >= 5_000 {
        all_met(&met, &kinds);
    }
}

fn kind_of(change: &Change) -> &'static str {
    match change {
        Change::Give { .. } => "give role",
        Change::SetGiven { .. } => "term of role",
        Change::Personal { deny: false, .. } => "add permission",
        Change::Personal { deny: true, .. } => "deny permission",
        Change::SetPersonal { .. } => "term of personal",
        Change::SetState { .. } => "membership",
        Change::EditRole { .. } => "edit role",
        Change::Move { .. } => "move place",
        Change::Merge { .. } => "merge people",
    }
}

/// The world still has everything the change names.
fn can_be_tried(world: &World, attempt: &Attempt) -> bool {
    let spot = |id| world.spots.iter().any(|spot| spot.id == id);
    let role = |id| world.roles.iter().any(|role| role.id == id);
    let person = |id| world.member(id, attempt.root).is_some();
    let task = |id| world.tasks.iter().any(|task| task.id == id);
    spot(attempt.root)
        && person(attempt.actor)
        && attempt.task.is_none_or(task)
        && match &attempt.change {
            Change::Give {
                person: whom,
                role: which,
                spot: at,
                ..
            } => person(*whom) && role(*which) && spot(*at),
            Change::Personal {
                person: whom,
                spot: at,
                ..
            } => person(*whom) && spot(*at),
            Change::SetState { person: whom, .. } => person(*whom),
            Change::SetGiven { .. } | Change::SetPersonal { .. } => {
                world.target(&attempt.change).is_some()
            }
            Change::EditRole { role: which, .. } => role(*which),
            Change::Move { spot: at, under } => spot(*at) && spot(*under),
            Change::Merge { kept, gone, .. } => person(*kept) && person(*gone),
        }
}

fn wrong_refusal(world: &World, attempt: &Attempt) -> Option<String> {
    if !can_be_tried(world, attempt) {
        return None;
    }
    let (told, broken) = (world.attempt(attempt), world.broken_rules(attempt));
    let agree = match &told {
        Ok(()) => broken.rules.is_empty(),
        Err(refusal) => {
            broken.rules.contains(refused(refusal))
                && lacking(refusal)
                    .iter()
                    .all(|lack| broken.exceeds.contains(lack))
        }
    };
    (!agree).then(|| format!("answer {told:?}\noracle {broken:?}"))
}

#[test]
fn random_changes_agree_with_the_oracle() {
    let count = setting("RIGHTS_CHANGES").unwrap_or(5_000);
    let met = run("changes", "RIGHTS_SEED", count, |rng| {
        let mut world = generate::world(rng);
        let attempt = generate::attempt(rng, &mut world);
        if wrong_refusal(&world, &attempt).is_some() {
            let small = shrink(world, |world| wrong_refusal(world, &attempt).is_some());
            let why = wrong_refusal(&small, &attempt).expect("still wrong");
            return Err(format!("{attempt:?}\n{why}\n{}", small.describe()));
        }
        let kind = kind_of(&attempt.change);
        Ok(vec![match world.attempt(&attempt) {
            Ok(()) => format!("{kind}: allowed"),
            Err(refusal) => format!("{kind}: {}", refused(&refusal)),
        }])
    });
    let kinds = [
        "give role: allowed",
        "give role: exceeds",
        "give role: only_owner",
        "give role: owner_only_at_root",
        "give role: own_rights",
        "give role: unknown_permissions",
        "term of role: allowed",
        "term of role: exceeds",
        "term of role: last_owner",
        "add permission: allowed",
        "add permission: exceeds",
        "deny permission: allowed",
        "deny permission: deny_only_at_root",
        "deny permission: owner_has_deny",
        "term of personal: allowed",
        "term of personal: exceeds",
        "membership: allowed",
        "membership: exceeds",
        "edit role: allowed",
        "edit role: exceeds",
        "edit role: own_role",
        "edit role: owner_role_has_no_list",
        "edit role: unknown_permissions",
        "move place: allowed",
        "move place: exceeds",
        "move place: place_under_itself",
        "move place: root_does_not_move",
        "move place: place_not_found",
        "merge people: allowed",
        "merge people: exceeds",
        "merge people: own_rights",
    ];
    if count >= 5_000 {
        all_met(&met, &kinds);
    }
}
