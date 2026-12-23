//! One random history: merges, changes between them and undos, step by step against the oracle.
//!
//! A storage repeats it by its [`Told`] steps and has to come to the same rows.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::merge::{
    Draft, EntranceKind, MembershipState, Merge, RefusalCause, Separation, SignIn,
};
use oxi_auth_core::rights::{PersonStatus, Refusal as RightsRefusal};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::deal::{By, draft, merge, undo, undo_plan};
use super::oracle::{Picture, apart, forbids_merge, forbids_undo, holds, joined};
use super::world::{ADMIN, CODES, Id, ORGS, OWNER, Rows, Term, World, spots, uuid};

const PEOPLE: std::ops::RangeInclusive<Id> = 1..=4;
/// The key Operator comes with.
const KEY: Id = 77;

pub type Met = BTreeMap<String, usize>;

/// One step as four numbers. Every combination means something, so steps can be dropped freely.
#[derive(Debug, Clone, Copy)]
pub struct Step(pub [u32; 4]);

/// What was done in a step. A refusal is told by its name.
#[derive(Debug, Clone)]
pub enum Act {
    /// People and administrators changed something.
    Change,
    Merge {
        kept: Id,
        gone: Id,
        by: By,
        done: Result<Box<Merge>, String>,
    },
    /// `number` counts the merges of this history from zero.
    Undo {
        number: usize,
        by: By,
        done: Result<Box<Separation>, String>,
    },
}

/// A step, its moment, and all rows after it.
#[derive(Debug, Clone)]
pub struct Told {
    pub act: Act,
    pub at: DateTime<Utc>,
    pub rows: Rows,
    pub factors: BTreeMap<Id, (bool, bool)>,
}

pub struct Life {
    pub world: World,
    pictures: Vec<Picture>,
    pub met: Met,
    pub story: Vec<String>,
    done: Act,
    /// Steps for a storage, if it asked for them.
    pub told: Option<Vec<Told>>,
}

fn pick<T: Copy>(items: &[T], number: u32) -> Option<T> {
    items.get(number as usize % items.len().max(1)).copied()
}

pub fn code(cause: &RefusalCause) -> String {
    if let RefusalCause::Rights { refusal, .. } = cause {
        assert!(
            matches!(refusal, RightsRefusal::OwnerHasDeny { .. }),
            "an owner was refused: {refusal:?}"
        );
        return "owner_has_deny".to_owned();
    }
    let value = serde_json::to_value(cause).expect("a value");
    value["cause"].as_str().expect("a name").to_owned()
}

impl Default for Life {
    fn default() -> Self {
        Self::new()
    }
}

impl Life {
    pub fn new() -> Self {
        Self::in_world(World::new())
    }

    /// A history whose every row fits into the tables.
    pub fn stored() -> Self {
        let mut life = Self::in_world(World::stored());
        life.world.derive_sign_in();
        let start = Told {
            act: Act::Change,
            at: life.world.now,
            rows: life.world.rows.clone(),
            factors: BTreeMap::new(),
        };
        life.told = Some(vec![start]);
        life
    }

    fn in_world(mut world: World) -> Self {
        for person in PEOPLE {
            world.person(person);
            world.email(person);
        }
        for person in 1..=3 {
            world.join(person, ORGS[0]);
        }
        Self {
            world,
            pictures: vec![],
            met: Met::new(),
            story: vec![],
            done: Act::Change,
            told: None,
        }
    }

    fn note(&mut self, kind: &str) {
        *self.met.entry(kind.to_owned()).or_default() += 1;
    }

    fn people_with(&self, wanted: impl Fn(PersonStatus) -> bool) -> Vec<Id> {
        PEOPLE
            .filter(|person| wanted(self.world.rows.people[person].status))
            .collect()
    }

    fn members(&self) -> Vec<Id> {
        let members = self.world.rows.members.iter();
        members
            .filter(|(_, row)| PEOPLE.contains(&row.person))
            // Nobody works with a record that is joined into another one.
            .filter(|(_, row)| self.world.rows.people[&row.person].status != PersonStatus::Merged)
            .map(|(id, _)| *id)
            .collect()
    }

    fn has(&self, member: Id, owner: bool) -> bool {
        let rows = &self.world.rows;
        if owner {
            let mut roles = rows.roles.values();
            roles.any(|row| row.member == member && row.role == OWNER)
        } else {
            let mut own = rows.own.values();
            own.any(|row| row.member == member && row.deny)
        }
    }

    fn term(&self, number: u32) -> Term {
        Term {
            expires_at: (number.is_multiple_of(4))
                .then(|| self.world.clock() + Duration::days(i64::from(number % 23))),
            revoked_at: None,
        }
    }

    pub fn step(&mut self, step: Step) {
        let [kind, a, b, c] = step.0;
        let at = self.world.now;
        self.done = Act::Change;
        let told = match kind % 24 {
            0..=3 => self.try_merge(a, b, c),
            4..=7 => self.try_undo(a, b),
            other => {
                let told = self.change(other, a, b, c);
                self.world.one_primary_each();
                told
            }
        };
        self.story.push(told);
        if let Some(steps) = &mut self.told {
            self.world.derive_sign_in();
            steps.push(Told {
                act: self.done.clone(),
                at,
                rows: self.world.rows.clone(),
                factors: self.world.factors.clone(),
            });
        }
    }

    /// What people and administrators do between merges.
    fn change(&mut self, kind: u32, a: u32, b: u32, c: u32) -> String {
        let now = self.world.clock();
        let open = self.people_with(|status| status != PersonStatus::Merged);
        let person = pick(&open, a).expect("somebody is never merged");
        let member = pick(&self.members(), a);
        // Nothing is given on a membership that has ended.
        let open_member =
            member.filter(|member| self.world.rows.members[member].state != MembershipState::Ended);
        match kind {
            8 => {
                let status = if b.is_multiple_of(3) {
                    PersonStatus::Blocked
                } else {
                    PersonStatus::Active
                };
                self.world.status(person, status);
                format!("{person} becomes {status:?}")
            }
            9 | 10 => {
                let org = ORGS[b as usize % 3];
                let rows = self.world.rows.members.values();
                let mut rows = rows.filter(|row| row.person == person);
                if rows.any(|row| row.org == org) {
                    return "nothing".to_owned();
                }
                let member = self.world.join(person, org);
                format!("{person} joins {org} as {member}")
            }
            11 | 12 => {
                let Some(member) = member else {
                    return "nothing".to_owned();
                };
                let state = [
                    MembershipState::Active,
                    MembershipState::Active,
                    MembershipState::Suspended,
                    MembershipState::Ended,
                ][b as usize % 4];
                let gone = self.world.rows.members[&member].person;
                let merged = self.world.rows.people[&gone].status == PersonStatus::Merged;
                if merged || (self.has(member, true) && self.has(member, false)) {
                    return "nothing".to_owned();
                }
                self.world.state(member, state);
                format!("membership {member} becomes {state:?}")
            }
            13 | 14 => {
                let Some(member) = open_member else {
                    return "nothing".to_owned();
                };
                let org = self.world.rows.members[&member].org;
                let owner = b.is_multiple_of(9) && !self.has(member, false);
                let (role, spot) = if owner {
                    (OWNER, org)
                } else {
                    (51 + Id::from(b % 4), spots(org)[c as usize % 4])
                };
                let term = self.term(c);
                let id = self.world.give_for(member, role, spot, term);
                format!("role {role} at {spot} to {member} as {id}, {term:?}")
            }
            15 | 16 => {
                let Some(member) = open_member.filter(|member| !self.has(*member, true)) else {
                    return "nothing".to_owned();
                };
                let org = self.world.rows.members[&member].org;
                let code = CODES[b as usize % 4];
                let deny = !c.is_multiple_of(3);
                let spot = if code == "staff.list" {
                    org
                } else {
                    spots(org)[c as usize % 4]
                };
                let term = self.term(c);
                let id = self.world.personal(member, code, deny, spot);
                self.world.rows.own.get_mut(&id).expect("a row").term = term;
                format!("deny={deny} {code} at {spot} for {member} as {id}, {term:?}")
            }
            17 => {
                let members = self.members();
                let own = self.world.rows.own.iter();
                let ids: Vec<Id> = own
                    .filter(|(_, row)| members.contains(&row.member))
                    .map(|(id, _)| *id)
                    .collect();
                let Some(id) = pick(&ids, a) else {
                    return "nothing".to_owned();
                };
                // The tables keep `expires_at` immutable, so a stored history only revokes.
                let term = if self.told.is_some() || b.is_multiple_of(3) {
                    Term {
                        revoked_at: Some(now),
                        ..self.world.rows.own[&id].term
                    }
                } else {
                    self.term(c)
                };
                let member = self.world.rows.own[&id].member;
                let ended = self.world.rows.members[&member].state == MembershipState::Ended;
                if ended || self.has(member, true) {
                    return "nothing".to_owned();
                }
                self.world.rows.own.get_mut(&id).expect("a row").term = term;
                format!("personal row {id} gets {term:?}")
            }
            18 => {
                let roles = self.world.rows.roles.iter();
                let ids: Vec<Id> = roles
                    .filter(|(_, row)| self.members().contains(&row.member))
                    .map(|(id, _)| *id)
                    .collect();
                let Some(id) = pick(&ids, a) else {
                    return "nothing".to_owned();
                };
                // The tables keep every row of a role, so a stored history only revokes.
                if b.is_multiple_of(2) && self.told.is_none() {
                    self.world.rows.roles.remove(&id);
                    return format!("role row {id} is deleted");
                }
                self.world
                    .rows
                    .roles
                    .get_mut(&id)
                    .expect("a row")
                    .term
                    .revoked_at = Some(now);
                format!("role row {id} is revoked")
            }
            19 | 20 => {
                let ids: Vec<Id> = self.world.rows.entrances.keys().copied().collect();
                let id = pick(&ids, b).filter(|_| !b.is_multiple_of(5));
                let Some(id) = id else {
                    let kind = [
                        EntranceKind::Email,
                        EntranceKind::Phone,
                        EntranceKind::External,
                    ][c as usize % 3];
                    let id = self.world.entrance(person, kind, !c.is_multiple_of(4));
                    return format!("{person} adds {kind:?} {id}");
                };
                if c.is_multiple_of(4) {
                    self.world.rows.entrances.remove(&id);
                    return format!("entrance {id} is deleted");
                }
                let row = self.world.rows.entrances.get_mut(&id).expect("a row");
                match c % 4 {
                    1 => row.former = false,
                    2 => row.primary = !row.primary,
                    _ => row.owner = person,
                }
                format!("entrance {id} becomes {row:?}")
            }
            21 if a.is_multiple_of(3) => {
                let Some(member) = member else {
                    return "nothing".to_owned();
                };
                match c % 3 {
                    0 => {
                        let strict = !b.is_multiple_of(3);
                        let row = self.world.rows.members.get_mut(&member);
                        row.expect("a member").strict = strict;
                        format!("membership {member} demands a second step: {strict}")
                    }
                    1 => {
                        let trusted = !b.is_multiple_of(3);
                        let row = self.world.rows.members.get_mut(&member);
                        row.expect("a member").only_from_trusted = trusted;
                        format!("membership {member} only_from_trusted: {trusted}")
                    }
                    _ => {
                        let pending = (!b.is_multiple_of(3)).then(|| self.world.clock());
                        let row = self.world.rows.members.get_mut(&member);
                        row.expect("a member").recovery_pending_since = pending;
                        format!("membership {member} recovery_pending_since: {pending:?}")
                    }
                }
            }
            21 => {
                let sign_in = SignIn {
                    one_step: !b.is_multiple_of(3),
                    two_steps: b % 5 < 2,
                    passkey: b % 7 < 2,
                };
                let known = self.world.rows.people.get_mut(&person);
                known.expect("a person").sign_in = sign_in;
                let factors = (sign_in.two_steps, sign_in.passkey);
                self.world.factors.insert(person, factors);
                format!("{person} signs in with {sign_in:?}")
            }
            _ => {
                let days = i64::from(a % 9);
                self.world.later(days);
                format!("{days} days pass")
            }
        }
    }

    fn who(&self, number: u32, gone: Option<Id>) -> By {
        if number.is_multiple_of(7) {
            return By::Operator(KEY);
        }
        if number.is_multiple_of(2) {
            return By::Admin(ADMIN);
        }
        let entrances = self.world.rows.entrances.iter();
        let open = entrances.filter(|(id, row)| {
            Some(row.owner) == gone && row.verified && !row.former && **id % 3 == 0
        });
        By::Themself {
            keep: open.map(|(id, _)| *id).collect(),
        }
    }

    fn try_merge(&mut self, a: u32, b: u32, c: u32) -> String {
        let people: Vec<Id> = if c.is_multiple_of(11) {
            PEOPLE.collect()
        } else {
            self.people_with(|status| status != PersonStatus::Merged)
        };
        let (Some(kept), Some(gone)) = (pick(&people, a), pick(&people, b)) else {
            return "nothing".to_owned();
        };
        if kept == gone {
            return "nothing".to_owned();
        }
        let by = self.who(c, Some(gone));
        let told = format!("{gone} into {kept} by {by:?}");
        self.story.push(format!("trying {told}"));
        let mut broken = forbids_merge(&self.world, kept, gone, &by);
        let keeps = matches!(&by, By::Themself { keep } if !keep.is_empty());
        let known = self.world.rows.people[&kept].sign_in;
        if keeps && known.passkey && !known.one_step && !known.two_steps {
            broken.insert("entrance_weakens");
        }
        let before = self.world.clone();
        self.order_does_not_matter(kept, gone, &by, u64::from(c));
        match merge(&mut self.world, kept, gone, &by) {
            Err(refusal) => {
                let code = code(refusal.for_journal());
                assert!(
                    broken.contains(code.as_str()),
                    "refused by {code}, the oracle: {broken:?}"
                );
                self.note(&format!("merge refused: {code}"));
                self.done = Act::Merge {
                    kept,
                    gone,
                    by,
                    done: Err(code.clone()),
                };
                format!("refused {told}: {code}")
            }
            Ok(done) => {
                assert!(broken.is_empty(), "allowed, the oracle: {broken:?}");
                // The storage keeps microseconds, and so does the record.
                let at = done.record.merged_at;
                let expected = joined(&before.rows, kept, gone, &by, at);
                assert_eq!(self.world.rows, expected, "rows after the merge");
                self.narrowed_is_told(&before, kept, gone, &by);
                self.pictures.push(Picture {
                    before: before.rows,
                    after: expected,
                    kept,
                    gone,
                    by: by.clone(),
                    at,
                    number: done.record.number,
                    undone: false,
                });
                self.note("merged");
                self.at_once_back(&by);
                self.done = Act::Merge {
                    kept,
                    gone,
                    by,
                    done: Ok(Box::new(done)),
                };
                format!("merged {told}")
            }
        }
    }

    /// Whatever the order of the rows, the plan is the same to the last letter.
    fn order_does_not_matter(&self, kept: Id, gone: Id, by: &By, seed: u64) {
        let plan = draft(&self.world, kept, gone, by);
        let mut random = StdRng::seed_from_u64(seed);
        let mut mixed = self.world.clone();
        mixed.mix = Some(random.r#gen());
        let again: Result<Draft, _> = draft(&mixed, kept, gone, by);
        if plan.is_ok() || again.is_ok() {
            assert_eq!(plan, again, "the order of the rows matters");
        }
    }

    /// The list for the screen, spread over all places, is the real difference.
    fn narrowed_is_told(&self, before: &World, kept: Id, gone: Id, by: &By) {
        let plan = draft(before, kept, gone, by).expect("it was allowed");
        for org in ORGS {
            let member = |person: Id| {
                let mut rows = before.rows.members.values();
                rows.find(|row| row.person == person && row.org == org)
            };
            let new = holds(&self.world, kept, org);
            for person in [kept, gone] {
                let works = member(person).is_some_and(|row| row.state != MembershipState::Ended);
                let old = holds(before, person, org);
                for spot in spots(org) {
                    let lost: BTreeSet<String> = if works {
                        old[&spot].difference(&new[&spot]).cloned().collect()
                    } else {
                        BTreeSet::new()
                    };
                    let path = super::world::path(spot);
                    let told = path.ids().iter().rev().find_map(|place| {
                        let mut rows = plan.narrowed().iter();
                        rows.find(|row| row.record == uuid(person) && row.place == *place)
                    });
                    let told = told.map_or(BTreeSet::new(), |row| {
                        row.permissions.iter().cloned().collect()
                    });
                    assert_eq!(told, lost, "what {person} loses at {spot}");
                }
            }
        }
    }

    /// An undo right after the merge returns every row.
    fn at_once_back(&self, by: &By) {
        let mut world = self.world.clone();
        let last = self.pictures.len() - 1;
        if undo(&mut world, last, by).is_ok() {
            assert_eq!(world.rows, self.pictures[last].before, "an undo at once");
        } else {
            let broken = forbids_undo(&world, &self.pictures, last, by);
            assert!(!broken.is_empty(), "an undo at once is refused");
        }
    }

    fn try_undo(&mut self, a: u32, b: u32) -> String {
        if self.pictures.is_empty() {
            return "nothing".to_owned();
        }
        let last = self.pictures.len() - 1;
        let number = if a.is_multiple_of(4) {
            b as usize % self.pictures.len()
        } else {
            let live = self.pictures.iter().rposition(|picture| !picture.undone);
            live.unwrap_or(last)
        };
        let by = match b % 7 {
            0 | 3 | 6 => super::deal::themself(),
            1 => By::Operator(KEY),
            _ => By::Admin(ADMIN),
        };
        self.story
            .push(format!("trying to undo {number} by {by:?}"));
        let broken = forbids_undo(&self.world, &self.pictures, number, &by);
        let before = self.world.clone();
        let plan = undo_plan(&self.world, number, &by);
        match undo(&mut self.world, number, &by) {
            Err(refusal) => {
                let code = code(refusal.for_journal());
                assert!(
                    broken.contains(code.as_str()),
                    "refused by {code}, the oracle: {broken:?}"
                );
                self.note(&format!("undo refused: {code}"));
                self.done = Act::Undo {
                    number,
                    by,
                    done: Err(code.clone()),
                };
                format!("refused to undo {number}: {code}")
            }
            Ok(done) => {
                assert!(broken.is_empty(), "allowed, the oracle: {broken:?}");
                let picture = &self.pictures[number];
                let (mut expected, copies) = apart(&before, picture);
                let made: BTreeSet<(Id, Id)> = done
                    .copies
                    .iter()
                    .map(|copy| (copy.row.as_u128(), copy.to_membership.as_u128()))
                    .collect();
                assert_eq!(made, copies, "copied denies");
                let mut found = self.world.rows.clone();
                found.own.retain(|id, _| before.rows.own.contains_key(id));
                expected
                    .own
                    .retain(|id, _| before.rows.own.contains_key(id));
                assert_eq!(found, expected, "rows after the undo");
                self.nobody_gains(&before, picture);
                let plan = plan.expect("the same plan");
                let kinds = [
                    ("undone", true),
                    ("undone, some rows stay", !plan.stays().is_empty()),
                    ("undone, a deny is copied", !copies.is_empty()),
                    ("undone, no way in", plan.gone_cannot_sign_in()),
                    ("undone, later roles are closed", !done.revokes.is_empty()),
                ];
                for (kind, _) in kinds.iter().filter(|(_, met)| *met) {
                    self.note(kind);
                }
                self.pictures[number].undone = true;
                self.done = Act::Undo {
                    number,
                    by,
                    done: Ok(Box::new(done)),
                };
                format!("undone {number}")
            }
        }
    }

    /// Nobody can do after the undo what neither they before the merge nor the joined record just
    /// now could. A block that came with the merge does not count: it goes back with it.
    fn nobody_gains(&self, before: &World, picture: &Picture) {
        let mut then = before.clone();
        then.rows = picture.before.clone();
        for person in [picture.kept, picture.gone] {
            let had: BTreeSet<_> = then.may(person).into_iter().collect();
            for right in self.world.may(person) {
                let (spot, code) = &right;
                let joined = holds(before, picture.kept, spot / 100 * 100);
                assert!(
                    had.contains(&right) || joined[spot].contains(code),
                    "{person} gains {right:?}"
                );
            }
        }
    }
}

pub fn steps(seed: u64) -> Vec<Step> {
    let mut random = StdRng::seed_from_u64(seed);
    let count = random.gen_range(10..70);
    (0..count).map(|_| Step(random.r#gen())).collect()
}
