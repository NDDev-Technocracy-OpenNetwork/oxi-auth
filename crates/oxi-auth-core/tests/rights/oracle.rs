//! The definition of the rules, word by word and without any thought of speed.
//!
//! It shares nothing with the calculation: it walks up by parents and compares codes.

use super::world::{Id, State, Until, Who, World};

/// One question to both the calculation and the oracle.
#[derive(Debug, Clone)]
pub struct Asked {
    pub person: Id,
    /// The organization whose rights of the person are used.
    pub root: Id,
    /// Set when an agent asks.
    pub task: Option<Id>,
    pub code: String,
    pub spot: Id,
    pub fresh: bool,
}

/// The kind of the answer, and the rows any of which may be named in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub kind: &'static str,
    pub rows: Vec<Id>,
}

fn verdict(kind: &'static str) -> Verdict {
    Verdict { kind, rows: vec![] }
}

pub fn works(until: Until, hour: i64) -> bool {
    !until.revoked && until.end.is_none_or(|end| hour < end)
}

impl World {
    /// Neither in the catalog nor given up: only a newer release knows what it means.
    pub fn foreign(&self, code: &str) -> bool {
        !self.known(code) && !self.retired.iter().any(|gone| gone == code)
    }

    pub fn known(&self, code: &str) -> bool {
        self.perms.iter().any(|perm| perm.code == code)
    }

    pub fn wide(&self, code: &str) -> bool {
        self.perms.iter().any(|perm| perm.code == code && perm.wide)
    }

    /// `having` is a known permission that is `wanted` or leads to it.
    pub fn brings(&self, having: &str, wanted: &str) -> bool {
        self.perms
            .iter()
            .filter(|perm| perm.code == having)
            .any(|perm| having == wanted || perm.gives.iter().any(|next| self.brings(next, wanted)))
    }

    fn usable(&self, code: &str, who: Who) -> bool {
        self.perms
            .iter()
            .any(|perm| perm.code == code && perm.by.contains(&who))
    }

    /// A row standing at `from` speaks about `code` at `spot`.
    fn touches(&self, from: Id, code: &str, spot: Id) -> bool {
        self.root_of(from) == self.root_of(spot)
            && (self.wide(code) || self.ups(spot).contains(&from))
    }

    fn owner_rows(&self, person: Id, root: Id, hour: i64) -> Vec<Id> {
        self.given
            .iter()
            .filter(|row| row.person == person && row.spot == root && works(row.until, hour))
            .filter(|row| {
                self.roles
                    .iter()
                    .any(|role| role.id == row.role && role.owner)
            })
            .map(|row| row.id)
            .collect()
    }

    pub fn is_owner(&self, person: Id, root: Id, hour: i64) -> bool {
        !self.owner_rows(person, root, hour).is_empty()
    }

    fn denying_rows(&self, person: Id, code: &str, spot: Id, hour: i64) -> Vec<Id> {
        self.own
            .iter()
            .filter(|row| row.deny && row.person == person && works(row.until, hour))
            .filter(|row| self.brings(code, &row.code) && self.touches(row.spot, &row.code, spot))
            .map(|row| row.id)
            .collect()
    }

    fn giving_rows(&self, person: Id, code: &str, spot: Id, hour: i64) -> Vec<Id> {
        let by_role = self
            .given
            .iter()
            .filter(|row| row.person == person && works(row.until, hour))
            .filter(|row| self.touches(row.spot, code, spot))
            .filter(|row| {
                self.roles.iter().any(|role| {
                    role.id == row.role
                        && !role.owner
                        && role.codes.iter().any(|having| self.brings(having, code))
                })
            })
            .map(|row| row.id);
        let by_self = self
            .own
            .iter()
            .filter(|row| !row.deny && row.person == person && works(row.until, hour))
            .filter(|row| self.touches(row.spot, code, spot) && self.brings(&row.code, code))
            .map(|row| row.id);
        by_role.chain(by_self).collect()
    }

    /// What the rows give, whatever the state of the person and the place.
    pub fn holds(&self, person: Id, code: &str, spot: Id, hour: i64) -> bool {
        self.known(code)
            && (self.is_owner(person, self.root_of(spot), hour)
                || (self.denying_rows(person, code, spot, hour).is_empty()
                    && !self.giving_rows(person, code, spot, hour).is_empty()))
    }

    /// The part of the delegation that an agent may use.
    pub fn delegated(&self, task: Id, code: &str, spot: Id) -> bool {
        self.tasks.iter().any(|row| {
            row.id == task
                && self.usable(code, Who::Agent)
                && self.touches(row.spot, code, spot)
                && row.codes.iter().any(|having| self.brings(having, code))
        })
    }

    /// The delegation works and belongs to this person in this organization.
    pub fn task_works(&self, task: Id, person: Id, root: Id) -> bool {
        self.tasks.iter().any(|row| {
            row.id == task
                && works(row.until, 0)
                && row.person == person
                && self.root_of(row.spot) == root
        })
    }

    pub fn active(&self, person: Id, root: Id) -> bool {
        self.member(person, root)
            .is_some_and(|member| !member.blocked && member.state == State::Active)
    }

    pub fn answer(&self, asked: &Asked) -> Verdict {
        let Asked {
            person,
            root,
            ref code,
            spot,
            ..
        } = *asked;
        if !self.known(code) {
            return verdict("unknown_permission");
        }
        if !self.spots.iter().any(|known| known.id == spot) {
            return verdict("unknown_place");
        }
        if self.root_of(spot) != root {
            return verdict("other_organization");
        }
        let member = self.member(person, root);
        let Some(member) = member.filter(|member| member.state != State::Ended) else {
            return verdict("not_member");
        };
        if member.blocked {
            return verdict("person_inactive");
        }
        if member.state == State::Suspended {
            return verdict("membership_inactive");
        }
        if asked
            .task
            .is_some_and(|task| !self.task_works(task, person, root))
        {
            return verdict("delegation_inactive");
        }
        let closed = |id: &&Id| self.spots.iter().any(|spot| spot.id == **id && !spot.open);
        if let Some(topmost) = self.ups(spot).iter().rev().find(closed) {
            return Verdict {
                kind: "place_closed",
                rows: vec![*topmost],
            };
        }
        let who = match (asked.task, member.service) {
            (Some(_), _) => Who::Agent,
            (None, true) => Who::Service,
            (None, false) => Who::Person,
        };
        if !self.usable(code, who) {
            return verdict("not_for_performer");
        }
        if asked
            .task
            .is_some_and(|task| !self.delegated(task, code, spot))
        {
            return verdict("not_delegated");
        }
        let owner = self.owner_rows(person, root, 0);
        let denying = self.denying_rows(person, code, spot, 0);
        let giving = self.giving_rows(person, code, spot, 0);
        if owner.is_empty() && !denying.is_empty() {
            return Verdict {
                kind: "forbidden",
                rows: denying,
            };
        }
        if owner.is_empty() && giving.is_empty() {
            return verdict("not_granted");
        }
        let confirm = self
            .perms
            .iter()
            .any(|perm| perm.code == *code && perm.confirm);
        if who == Who::Person && confirm && !asked.fresh {
            return verdict("confirmation_required");
        }
        if owner.is_empty() {
            Verdict {
                kind: "granted",
                rows: giving,
            }
        } else {
            Verdict {
                kind: "owner",
                rows: owner,
            }
        }
    }
}
