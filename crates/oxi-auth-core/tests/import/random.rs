//! Many random moves: both systems change at will between the portions.

use oxi_auth_core::import::{
    ImportResult, ImportedName, ImportedPassword, ImportedPerson, ImportedState, Part,
};
use oxi_auth_core::rights::PersonStatus;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

use super::world::{HASHES, World, email, former, proved, typed};

const MOVES: u64 = 500;
const NAMES: [&str; 4] = ["a", "b", "c", "d"];

/// Changed here since the last import, and never by an import.
#[derive(Default, Clone, Copy)]
struct Ours {
    name: bool,
    password: bool,
    blocked: bool,
}

fn change_there(dice: &mut StdRng, record: &mut ImportedPerson) {
    match dice.gen_range(0..5) {
        0 => record.display_name = Some(ImportedName(format!("there {}", dice.r#gen::<u16>()))),
        1 => {
            record.password = HASHES
                .choose(dice)
                .and_then(|h| ImportedPassword::from_hash(h))
        }
        2 => {
            record.contacts = NAMES
                .choose_multiple(dice, 2)
                .map(|name| {
                    let made = [proved, proved, typed, former].choose(dice).unwrap();
                    made(name)
                })
                .collect();
        }
        3 => record.memberships.clear(),
        _ => {
            record.state = if dice.gen_bool(0.5) {
                ImportedState::Blocked
            } else {
                ImportedState::Active
            };
        }
    }
}

#[test]
fn no_portion_takes_back_what_was_changed_here() {
    for seed in 0..MOVES {
        let mut dice = StdRng::seed_from_u64(seed);
        let mut world = World::new();
        let mut records: Vec<ImportedPerson> = (1..=3)
            .map(|n| world.record(n, NAMES[n as usize - 1]))
            .collect();
        let mut ours = [Ours::default(); 3];
        for _ in 0..12 {
            let who = dice.gen_range(0..3);
            if dice.gen_bool(0.6) {
                change_there(&mut dice, &mut records[who]);
            } else if world.people.contains_key(&records[who].id) {
                let mine = &mut ours[who];
                let here = world.here(&records[who]);
                match dice.gen_range(0..4) {
                    0 => {
                        here.display_name = Some(format!("here {}", dice.r#gen::<u16>()));
                        mine.name = true;
                    }
                    1 => {
                        here.password_version = Some(here.password_version.unwrap_or(0) + 1);
                        mine.password = true;
                    }
                    2 if here.status == PersonStatus::Active => {
                        here.status = PersonStatus::Blocked;
                        mine.blocked = true;
                    }
                    _ => {
                        let name = NAMES.choose(&mut dice).unwrap();
                        world.forget(&records[who], name);
                    }
                }
            }
            for index in 0..3 {
                let record = &records[index];
                let before = world.people.get(&record.id).cloned();
                let Ok(first) = world.import(record) else {
                    let after = world.people.get(&record.id);
                    assert_eq!(format!("{before:?}"), format!("{after:?}"), "seed {seed}");
                    continue;
                };
                let after = world.here(record).clone();
                if let Some(before) = before {
                    let mine = ours[index];
                    if mine.name {
                        assert_eq!(after.display_name, before.display_name, "seed {seed}");
                    }
                    if mine.password {
                        assert_eq!(after.password_version, before.password_version);
                        assert!(first.kept.contains(&Part::Password), "seed {seed}");
                    }
                    if mine.blocked && record.state == ImportedState::Active {
                        assert_eq!(after.status, PersonStatus::Blocked, "seed {seed}");
                    }
                } else {
                    ours[index] = Ours::default();
                }
                let again = world.import(record).unwrap();
                assert_eq!(again.result, ImportResult::Unchanged, "seed {seed}");
                assert!(again.written.is_none(), "seed {seed}");
                assert_eq!(again.kept, first.kept, "seed {seed}");
                assert_eq!(again.outlook, first.outlook, "seed {seed}");
                assert_one_main_address(&world, record, seed);
            }
            assert_one_owner(&world, seed);
        }
    }
}

fn assert_one_main_address(world: &World, record: &ImportedPerson, seed: u64) {
    let rows = &world.people[&record.id].contacts;
    let main = rows.iter().filter(|row| row.is_primary);
    assert!(main.clone().count() <= 1, "seed {seed}: {rows:?}");
    assert!(main.clone().all(|row| row.verified_at.is_some()));
}

/// The unique indexes of the database.
fn assert_one_owner(world: &World, seed: u64) {
    for name in NAMES {
        for is_proved in [true, false] {
            let rows = world.people.values().flat_map(|here| &here.contacts);
            let owners = rows
                .filter(|row| row.contact == email(name))
                .filter(|row| row.verified_at.is_some() == is_proved);
            assert!(owners.count() <= 1, "seed {seed}: {name}");
        }
    }
}
