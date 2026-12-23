//! The definition of the rule of handing out: try the change, then look at every person,
//! place, permission and moment.

use std::collections::BTreeSet;

use super::oracle::works;
use super::world::{Given, Id, Own, State, Until, World};

#[derive(Debug, Clone)]
pub enum Change {
    Give {
        person: Id,
        role: Id,
        spot: Id,
        until: Until,
    },
    SetGiven {
        row: Id,
        until: Until,
    },
    Personal {
        person: Id,
        code: String,
        deny: bool,
        spot: Id,
        until: Until,
    },
    SetPersonal {
        row: Id,
        until: Until,
    },
    SetState {
        person: Id,
        state: State,
    },
    EditRole {
        role: Id,
        add: Vec<String>,
        remove: Vec<String>,
    },
    Move {
        spot: Id,
        under: Id,
    },
    Merge {
        kept: Id,
        gone: Id,
        state: State,
    },
}

/// Who changes what in the organization `root`.
#[derive(Debug, Clone)]
pub struct Attempt {
    pub actor: Id,
    pub task: Option<Id>,
    pub root: Id,
    pub change: Change,
}

/// Rules the change breaks, and everything gained that the actor does not have.
#[derive(Debug, Default)]
pub struct Broken {
    pub rules: BTreeSet<&'static str>,
    pub exceeds: BTreeSet<(Id, Id, String)>,
}

pub const MOMENTS: [i64; 4] = [0, 1, 2, 3];

impl World {
    /// The person the change is about, when it is about one person.
    pub fn target(&self, change: &Change) -> Option<Id> {
        match change {
            Change::Give { person, .. }
            | Change::Personal { person, .. }
            | Change::SetState { person, .. } => Some(*person),
            Change::SetGiven { row, .. } => self
                .given
                .iter()
                .find(|given| given.id == *row)
                .map(|given| given.person),
            Change::SetPersonal { row, .. } => self
                .own
                .iter()
                .find(|own| own.id == *row)
                .map(|own| own.person),
            Change::EditRole { .. } | Change::Move { .. } | Change::Merge { .. } => None,
        }
    }

    pub fn after(&self, attempt: &Attempt) -> World {
        let mut world = self.clone();
        match &attempt.change {
            Change::Give {
                person,
                role,
                spot,
                until,
            } => {
                world.give(*person, *role, *spot, *until);
            }
            Change::Personal {
                person,
                code,
                deny,
                spot,
                until,
            } => {
                world.personal(*person, code, *deny, *spot, *until);
            }
            Change::SetGiven { row, until } => {
                for given in world.given.iter_mut().filter(|given| given.id == *row) {
                    given.until = *until;
                }
            }
            Change::SetPersonal { row, until } => {
                for own in world.own.iter_mut().filter(|own| own.id == *row) {
                    own.until = *until;
                }
            }
            Change::SetState { person, state } => {
                world.member_mut(*person, attempt.root).state = *state;
            }
            Change::EditRole { role, add, remove } => {
                for role in world.roles.iter_mut().filter(|known| known.id == *role) {
                    role.codes.retain(|code| !remove.contains(code));
                    role.codes.extend(add.iter().cloned());
                }
            }
            Change::Move { spot, under } => {
                for moved in world.spots.iter_mut().filter(|known| known.id == *spot) {
                    moved.above = Some(*under);
                }
            }
            Change::Merge { kept, gone, state } => {
                let here: Vec<Id> = self.spots_of(attempt.root);
                for given in &mut world.given {
                    if given.person == *gone && here.contains(&given.spot) {
                        given.person = *kept;
                    }
                }
                for own in &mut world.own {
                    if own.person == *gone && here.contains(&own.spot) {
                        own.person = *kept;
                    }
                }
                world.member_mut(*gone, attempt.root).state = State::Ended;
                world.member_mut(*kept, attempt.root).state = *state;
            }
        }
        world
    }

    pub fn spots_of(&self, root: Id) -> Vec<Id> {
        let spots = self.spots.iter().map(|spot| spot.id);
        spots.filter(|spot| self.root_of(*spot) == root).collect()
    }

    pub fn broken_rules(&self, attempt: &Attempt) -> Broken {
        let Attempt {
            actor, task, root, ..
        } = *attempt;
        let mut broken = Broken::default();
        let task_dead = task.is_some_and(|task| !self.task_works(task, actor, root));
        if !self.active(actor, root) || task_dead {
            broken.rules.insert("actor_inactive");
            return broken;
        }
        if let Change::Move { spot, under } = attempt.change {
            if self.root_of(spot) != root || self.root_of(under) != root {
                broken.rules.insert("place_not_found");
                return broken;
            }
            if spot == root {
                broken.rules.insert("root_does_not_move");
                return broken;
            }
            if self.ups(under).contains(&spot) {
                broken.rules.insert("place_under_itself");
                return broken;
            }
        }
        let after = self.after(attempt);
        self.about_oneself(attempt, &mut broken);
        match &attempt.change {
            Change::EditRole { role, add, .. } => {
                if self
                    .roles
                    .iter()
                    .any(|known| known.id == *role && known.owner)
                {
                    broken.rules.insert("owner_role_has_no_list");
                    return broken;
                }
                if add.iter().any(|code| !self.known(code)) {
                    broken.rules.insert("unknown_permissions");
                }
            }
            Change::Merge { kept, gone, .. } => {
                self.about_owners(attempt, &after, &[*kept, *gone], *kept, &mut broken);
                self.gains(attempt, &after, *kept, *kept, &mut broken);
                self.gains(attempt, &after, *gone, *kept, &mut broken);
                return broken;
            }
            Change::Move { .. } => {}
            _ => {
                let person = self
                    .target(&attempt.change)
                    .expect("a change of one person");
                self.about_owners(attempt, &after, &[person], person, &mut broken);
                self.about_new_rows(attempt, &after, &mut broken);
            }
        }
        for member in self.members.iter().filter(|member| member.root == root) {
            self.gains(attempt, &after, member.person, member.person, &mut broken);
        }
        broken
    }

    fn actor_holds(&self, attempt: &Attempt, code: &str, spot: Id) -> bool {
        self.holds(attempt.actor, code, spot, 0)
            && attempt
                .task
                .is_none_or(|task| self.delegated(task, code, spot))
    }

    fn about_oneself(&self, attempt: &Attempt, broken: &mut Broken) {
        let touched = match &attempt.change {
            Change::Merge { kept, gone, .. } => vec![*kept, *gone],
            change => self.target(change).into_iter().collect(),
        };
        if touched.contains(&attempt.actor) {
            broken.rules.insert("own_rights");
        }
        if let Change::EditRole { role, .. } = &attempt.change {
            let here = self.spots_of(attempt.root);
            let worn = self.given.iter().any(|row| {
                row.person == attempt.actor
                    && row.role == *role
                    && here.contains(&row.spot)
                    && works(row.until, 0)
            });
            if worn {
                broken.rules.insert("own_role");
            }
        }
    }

    fn permanent_owner(&self, person: Id, root: Id) -> bool {
        self.active(person, root) && self.is_owner(person, root, i64::MAX)
    }

    /// Neither suspended nor gone. A block may be lifted.
    fn stays(&self, person: Id, root: Id) -> bool {
        self.member(person, root)
            .is_some_and(|member| member.state == State::Active)
    }

    fn returning_owner(&self, person: Id, root: Id) -> bool {
        self.stays(person, root) && self.is_owner(person, root, i64::MAX)
    }

    fn about_owners(
        &self,
        attempt: &Attempt,
        after: &World,
        before: &[Id],
        person: Id,
        broken: &mut Broken,
    ) {
        let root = attempt.root;
        let actor_is_owner = attempt.task.is_none() && self.is_owner(attempt.actor, root, 0);
        let changed = before.iter().any(|was| {
            MOMENTS.iter().chain([&i64::MAX]).any(|hour| {
                let owned = self.is_owner(*was, root, *hour);
                let owns = after.is_owner(person, root, *hour);
                owned != owns
                    || (owned && self.active(*was, root)) != (owns && after.active(person, root))
                    || (owned && self.stays(*was, root)) != (owns && after.stays(person, root))
            })
        });
        if changed && !actor_is_owner {
            broken.rules.insert("only_owner");
        }
        let denied = after.own.iter().any(|row| {
            row.deny
                && row.person == person
                && works(row.until, 0)
                && after.root_of(row.spot) == root
        });
        if after.is_owner(person, root, 0) && denied {
            broken.rules.insert("owner_has_deny");
        }
        let left = after
            .members
            .iter()
            .any(|member| member.root == root && after.permanent_owner(member.person, root));
        let kept = after
            .members
            .iter()
            .any(|member| member.root == root && after.returning_owner(member.person, root));
        let had = |of: fn(&World, Id, Id) -> bool| before.iter().any(|was| of(self, *was, root));
        if (had(World::permanent_owner) && !left) || (had(World::returning_owner) && !kept) {
            broken.rules.insert("last_owner");
        }
    }

    /// A row that works after the change and did not work, or worked for less time, before it.
    fn about_new_rows(&self, attempt: &Attempt, after: &World, broken: &mut Broken) {
        let longer = |old: Until, new: Until| {
            old.end.is_none()
                || new
                    .end
                    .is_some_and(|new| old.end.is_some_and(|old| new <= old))
        };
        for row in after.given.iter().filter(|row| works(row.until, 0)) {
            let had = self.given.iter().any(|old: &Given| {
                (old.person, old.role, old.spot) == (row.person, row.role, row.spot)
                    && works(old.until, 0)
                    && longer(old.until, row.until)
            });
            if had {
                continue;
            }
            let role = after
                .roles
                .iter()
                .find(|role| role.id == row.role)
                .expect("a role");
            if role.owner {
                let actor_is_owner =
                    attempt.task.is_none() && self.is_owner(attempt.actor, attempt.root, 0);
                if !actor_is_owner {
                    broken.rules.insert("only_owner");
                }
                if row.spot != attempt.root {
                    broken.rules.insert("owner_only_at_root");
                }
                continue;
            }
            // Retired codes may stay in a role, only a new addition must not name them.
            if role.codes.iter().any(|code| self.foreign(code)) {
                broken.rules.insert("unknown_permissions");
            }
            let mut alone = after.clone();
            alone.own.clear();
            alone.given.retain(|given| given.id == row.id);
            self.all_of_it(attempt, &alone, row.person, broken);
        }
        for row in after.own.iter().filter(|row| works(row.until, 0)) {
            let had = self.own.iter().any(|old: &Own| {
                (old.person, &old.code, old.deny, old.spot)
                    == (row.person, &row.code, row.deny, row.spot)
                    && works(old.until, 0)
                    && longer(old.until, row.until)
            });
            if had {
                continue;
            }
            if !self.known(&row.code) {
                broken.rules.insert("unknown_permissions");
            } else if row.deny {
                if self.wide(&row.code) && row.spot != attempt.root {
                    broken.rules.insert("deny_only_at_root");
                }
            } else {
                let mut alone = after.clone();
                alone.given.clear();
                alone.own.retain(|own| own.id == row.id);
                self.all_of_it(attempt, &alone, row.person, broken);
            }
        }
    }

    /// The actor must have everything that this row alone gives.
    fn all_of_it(&self, attempt: &Attempt, alone: &World, person: Id, broken: &mut Broken) {
        for spot in self.spots_of(attempt.root) {
            for perm in &self.perms {
                if alone.holds(person, &perm.code, spot, 0)
                    && !self.actor_holds(attempt, &perm.code, spot)
                {
                    broken.rules.insert("exceeds");
                    broken.exceeds.insert((person, spot, perm.code.clone()));
                }
            }
        }
    }

    /// What `is` has after the change and `was` did not have before it.
    fn gains(&self, attempt: &Attempt, after: &World, was: Id, is: Id, broken: &mut Broken) {
        let root = attempt.root;
        let returned = (after.active(is, root) && !self.active(was, root))
            || (after.stays(is, root) && !self.stays(was, root));
        for hour in MOMENTS {
            for spot in self.spots_of(root) {
                for perm in &self.perms {
                    let code = perm.code.as_str();
                    let actor_allowed = self.actor_holds(attempt, code, spot)
                        && (!matches!(attempt.change, Change::Move { .. })
                            || after.actor_holds(attempt, code, spot));
                    if after.holds(is, code, spot, hour)
                        && (returned || !self.holds(was, code, spot, hour))
                        && !actor_allowed
                    {
                        broken.rules.insert("exceeds");
                        broken.exceeds.insert((was, spot, code.to_owned()));
                    }
                }
                let was_owner = !returned && self.is_owner(was, root, hour);
                if was_owner || after.is_owner(is, root, hour) {
                    continue;
                }
                let had = |deny| self.unknown_at(was, deny, spot, hour);
                let has = |deny| after.unknown_at(is, deny, spot, hour);
                let gained = if returned {
                    !has(false).is_empty()
                } else {
                    !has(false).is_subset(&had(false)) || !had(true).is_subset(&has(true))
                };
                if gained {
                    broken.rules.insert("unknown_permissions");
                }
            }
        }
    }

    /// Codes nobody here knows, given to the person or denied to them at the place.
    fn unknown_at(&self, person: Id, deny: bool, spot: Id, hour: i64) -> BTreeSet<String> {
        let ups = self.ups(spot);
        let own = self
            .own
            .iter()
            .filter(|row| row.deny == deny && row.person == person)
            .filter(|row| works(row.until, hour) && ups.contains(&row.spot))
            .map(|row| row.code.clone());
        let given = self
            .given
            .iter()
            .filter(|row| !deny && row.person == person)
            .filter(|row| works(row.until, hour) && ups.contains(&row.spot))
            .flat_map(|row| {
                self.roles
                    .iter()
                    .filter(|role| role.id == row.role && !role.owner)
            })
            .flat_map(|role| role.codes.iter().cloned());
        own.chain(given).filter(|code| self.foreign(code)).collect()
    }
}
