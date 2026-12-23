use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::access_key::{
    Door, Holder, HolderKeys, HolderStatus, IssuedKey, KeyChange, KeyChangeError, KeyEnd,
    KeyEndReason, KeyRow, StoredKey, check_key,
};
use oxi_auth_core::delegation::Actor;
use rand::Rng;
use rand::rngs::StdRng;

use super::numbered::{all_met, run, setting};
use super::world::{AGENT, HOLDERS, OWNER, SERVICE, at, issue, shown, uuid};

fn keys(holder: Holder, rows: Vec<KeyRow>) -> HolderKeys {
    HolderKeys::new(holder, HolderStatus::Active, rows).unwrap()
}

fn door(holder: Holder) -> Door {
    if holder == Holder::Operator {
        Door::Operator
    } else {
        Door::Public
    }
}

#[test]
fn old_and_new_key_work_together_until_the_overlap_is_over() {
    for holder in HOLDERS {
        let first = issue(holder);
        let replaced = keys(holder, vec![first.row.clone()])
            .replace(uuid(1), uuid(2), None, Duration::hours(1), OWNER, at(10))
            .unwrap();
        let opens = |issued: &IssuedKey, row: &KeyRow, now: DateTime<Utc>| {
            let stored = StoredKey {
                row: row.clone(),
                digest: issued.key.digest,
                holder_status: HolderStatus::Active,
            };
            check_key(&shown(issued), Some(&stored), door(holder), now).is_ok()
        };
        let old = first.row.clone().ended(&replaced.old_end);
        for second in 10..3610 {
            assert!(opens(&first, &old, at(second)), "{second}");
            assert!(opens(&replaced.new, &replaced.new.row, at(second)));
        }
        assert!(!opens(&first, &old, at(3610)));
        assert!(opens(&replaced.new, &replaced.new.row, at(3610)));
        assert_eq!(replaced.old_end.reason, KeyEndReason::Replaced);
        assert_eq!(
            replaced.new.event.change,
            KeyChange::Replaced {
                expires_at: None,
                old: uuid(1),
                old_works_until: Some(at(3610)),
            }
        );
    }
}

#[test]
fn leaked_key_is_replaced_at_once() {
    let first = issue(SERVICE);
    // Another key works too, for another copy of the service.
    let mut second = issue(SERVICE).row;
    second.id = uuid(2);
    let both = keys(SERVICE, vec![first.row, second]);
    let replaced = both
        .replace(uuid(1), uuid(3), None, Duration::zero(), OWNER, at(10))
        .unwrap();
    let end = KeyEnd {
        key: uuid(1),
        works_until: at(10),
        reason: KeyEndReason::Revoked,
    };
    assert_eq!(replaced.old_end, end);
    let revoked = both.revoke(uuid(1), OWNER, at(10)).unwrap().unwrap();
    assert_eq!(revoked.end, end);
}

/// Whatever is written later and in whatever order it is read, a key only loses time.
#[test]
fn ends_only_shorten_the_life_of_a_key() {
    let mut row = issue(SERVICE).row;
    row.expires_at = Some(at(100));
    let end = |seconds, reason| KeyEnd {
        key: row.id,
        works_until: at(seconds),
        reason,
    };
    let ends = [
        end(50, KeyEndReason::Revoked),
        end(70, KeyEndReason::Replaced),
        end(300, KeyEndReason::Replaced),
        end(400, KeyEndReason::Revoked),
    ];
    let forward = ends.iter().fold(row.clone(), KeyRow::ended);
    let backward = ends.iter().rev().fold(row.clone(), KeyRow::ended);
    assert_eq!(forward, backward);
    assert_eq!(
        (forward.expires_at, forward.revoked_at),
        (Some(at(70)), Some(at(50)))
    );
}

#[test]
fn replacement_never_gives_the_old_key_more_time() {
    let mut old = issue(SERVICE).row;
    old.expires_at = Some(at(60));
    let replaced = keys(SERVICE, vec![old.clone()])
        .replace(uuid(1), uuid(2), None, Duration::days(1), OWNER, at(10))
        .unwrap();
    assert_eq!(old.ended(&replaced.old_end).expires_at, Some(at(60)));
}

#[test]
fn wrong_changes_are_refused() {
    let row = issue(SERVICE).row;
    let one = keys(SERVICE, vec![row.clone()]);
    let disabled = HolderKeys::new(SERVICE, HolderStatus::Disabled, vec![row.clone()]).unwrap();
    let replace = |keys: &HolderKeys, old, expires, overlap| {
        keys.replace(uuid(old), uuid(9), expires, overlap, OWNER, at(10))
            .err()
    };
    let hour = Duration::hours(1);
    assert_eq!(
        disabled.issue(uuid(9), None, OWNER, at(10)).err(),
        Some(KeyChangeError::HolderDisabled)
    );
    // A disabled holder still loses its keys.
    assert!(disabled.revoke(uuid(1), OWNER, at(10)).unwrap().is_some());
    assert_eq!(
        one.issue(uuid(9), Some(at(10)), OWNER, at(10)).err(),
        Some(KeyChangeError::TermIsOver)
    );
    assert_eq!(
        replace(&one, 7, None, hour),
        Some(KeyChangeError::NoSuchKey)
    );
    for overlap in [
        Duration::seconds(-1),
        Duration::days(30) + Duration::seconds(1),
    ] {
        assert_eq!(
            replace(&one, 1, None, overlap),
            Some(KeyChangeError::WrongOverlap)
        );
    }
    let mut over = row.clone();
    over.expires_at = Some(at(10));
    assert_eq!(
        replace(&keys(SERVICE, vec![over]), 1, None, hour),
        Some(KeyChangeError::KeyIsOver)
    );
    assert_eq!(
        HolderKeys::new(AGENT, HolderStatus::Active, vec![row]).err(),
        Some(KeyChangeError::MixedHolders)
    );
}

/// What happened to one key, and nothing else.
struct Life {
    revoked: Option<i64>,
    end: Option<i64>,
}

/// A random history of one holder, against a list of what was done to each key.
fn history(rng: &mut StdRng) -> Result<Vec<String>, String> {
    let holder = HOLDERS[rng.gen_range(0..3)];
    let mut rows: Vec<KeyRow> = vec![];
    let mut lives: Vec<Life> = vec![];
    let mut met = vec![];
    let mut now = 0;
    for step in 0..rng.gen_range(1..30) {
        now += rng.gen_range(0..40);
        let live = |life: &Life| life.revoked.is_none() && life.end.is_none_or(|end| now < end);
        let live_before = lives.iter().filter(|life| live(life)).count();
        let set = keys(holder, rows.clone());
        let term = rng.gen_bool(0.5).then(|| now + rng.gen_range(-5..60));
        let target = rng.gen_range(0..=rows.len());
        let id = uuid(rows.len() as u32);
        let by = Actor::System;
        let what = match rng.gen_range(0..3) {
            0 => {
                let expected = term.is_none_or(|end| end > now) && live_before < 2;
                let answer = set.issue(id, term.map(at), by, at(now));
                if answer.is_ok() != expected {
                    return Err(format!("step {step}: issue {answer:?}"));
                }
                if let Ok(issued) = answer {
                    rows.push(issued.row);
                    lives.push(Life {
                        revoked: None,
                        end: term,
                    });
                }
                if expected { "issued" } else { "not issued" }
            }
            1 => {
                let overlap = rng.gen_range(0..3) * 20;
                let old_lives = lives.get(target).is_some_and(live);
                let after = live_before - usize::from(old_lives && overlap == 0);
                let expected = old_lives && term.is_none_or(|end| end > now) && after < 2;
                let length = Duration::seconds(overlap);
                let answer =
                    set.replace(uuid(target as u32), id, term.map(at), length, by, at(now));
                if answer.is_ok() != expected {
                    return Err(format!("step {step}: replace {answer:?}"));
                }
                if let Ok(replaced) = answer {
                    rows[target] = rows[target].clone().ended(&replaced.old_end);
                    rows.push(replaced.new.row);
                    if overlap == 0 {
                        lives[target].revoked = Some(now);
                    } else {
                        let end = now + overlap;
                        lives[target].end = Some(lives[target].end.map_or(end, |old| old.min(end)));
                    }
                    lives.push(Life {
                        revoked: None,
                        end: term,
                    });
                }
                if expected { "replaced" } else { "not replaced" }
            }
            _ => {
                let answer = set.revoke(uuid(target as u32), by, at(now));
                let expected = lives.get(target).map(|life| life.revoked.is_none());
                if answer.as_ref().ok().map(Option::is_some) != expected {
                    return Err(format!("step {step}: revoke {answer:?}"));
                }
                if let Ok(Some(revoked)) = answer {
                    rows[target] = rows[target].clone().ended(&revoked.end);
                    lives[target].revoked = Some(now);
                    "revoked"
                } else {
                    "nothing to revoke"
                }
            }
        };
        met.push(what.to_owned());
        for moment in [now, now + 1, now + 30, now + 100] {
            let mut together = 0;
            for (row, life) in rows.iter().zip(&lives) {
                let expected = life.revoked.is_none() && life.end.is_none_or(|end| moment < end);
                if row.is_live(at(moment)) != expected {
                    return Err(format!("step {step}: at {moment} {row:?}"));
                }
                together += usize::from(expected);
            }
            if together > 2 {
                return Err(format!("step {step}: {together} keys work together"));
            }
        }
    }
    Ok(met)
}

#[test]
fn random_histories_never_revive_a_key_and_never_leave_three() {
    let count = setting("KEY_HISTORIES").unwrap_or(20_000);
    let met = run("Keys", "KEY_SEED", count, history);
    if count >= 1000 {
        all_met(
            &met,
            &[
                "issued",
                "not issued",
                "replaced",
                "not replaced",
                "revoked",
                "nothing to revoke",
            ],
        );
    }
}
