//! Rows of both records by number: the one place where changes are applied.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::change::{Binding, Change, MembershipState, PersonState};
use super::record::{EntranceRow, Limits, PersonRecord};
use super::refusal::RefusalCause;
use crate::rights::{
    AssignmentRow, Holder, MemberRows, MembershipStatus, PersonStatus, PersonalRow, Term,
};

/// A row and what it hangs on: a person for entrances, a membership for roles and denies.
#[derive(Debug, Clone)]
pub(super) struct Owned<R> {
    pub(super) owner: Uuid,
    pub(super) row: R,
}

#[derive(Debug, Clone)]
pub(super) struct Membership {
    pub(super) person: Uuid,
    pub(super) organization: Uuid,
    pub(super) state: MembershipState,
    pub(super) changed_at: DateTime<Utc>,
    pub(super) limits: Limits,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Person {
    pub(super) status: PersonStatus,
    pub(super) changed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Flat {
    pub(super) people: BTreeMap<Uuid, Person>,
    pub(super) entrances: BTreeMap<Uuid, Owned<EntranceRow>>,
    pub(super) memberships: BTreeMap<Uuid, Membership>,
    pub(super) assignments: BTreeMap<Uuid, Owned<AssignmentRow>>,
    pub(super) personal: BTreeMap<Uuid, Owned<PersonalRow>>,
}

impl Flat {
    /// Fails when the rows contradict each other: then nothing may be decided by them.
    pub(super) fn new(
        records: [&PersonRecord; 2],
        now: DateTime<Utc>,
    ) -> Result<Self, RefusalCause> {
        let mut flat = Self::default();
        for record in records {
            let broken = RefusalCause::BrokenRows { record: record.id };
            let known = Person {
                status: record.status,
                changed_at: record.status_changed_at,
            };
            let mut whole = flat.people.insert(record.id, known).is_none();
            for row in &record.entrances {
                whole &= insert(&mut flat.entrances, row.id, record.id, row.clone());
            }
            let mut organizations = Vec::with_capacity(record.memberships.len());
            for membership in &record.memberships {
                let rows = &membership.rows;
                let Some(state) = MembershipState::of(rows.membership) else {
                    return Err(broken);
                };
                organizations.push(rows.root);
                whole &= rows.person_id == record.id
                    && rows.person == record.status
                    && rows.holder == Holder::Person;
                let known = Membership {
                    person: record.id,
                    organization: rows.root,
                    state,
                    changed_at: membership.status_changed_at,
                    limits: membership.limits,
                };
                whole &= flat.memberships.insert(membership.id, known).is_none();
                // The one who ends a membership closes its rows: a live one would come alive again.
                let open = |term: &Term| state != MembershipState::Ended || !term.is_live(now);
                for row in &rows.assignments {
                    whole &= open(&row.term)
                        && row.place.root() == rows.root
                        && insert(&mut flat.assignments, row.id, membership.id, row.clone());
                }
                for row in &rows.personal {
                    whole &= open(&row.term)
                        && row.place.root() == rows.root
                        && insert(&mut flat.personal, row.id, membership.id, row.clone());
                }
            }
            let count = organizations.len();
            organizations.sort_unstable();
            organizations.dedup();
            if !whole || organizations.len() != count {
                return Err(broken);
            }
        }
        Ok(flat)
    }

    pub(super) fn len(&self) -> usize {
        self.entrances.len() + self.memberships.len() + self.assignments.len() + self.personal.len()
    }

    /// Roles and personal rows of both records in the organization that has the most of them.
    pub(super) fn most_in_organization(&self) -> usize {
        let owners = self.assignments.values().map(|row| row.owner);
        let owners = owners.chain(self.personal.values().map(|row| row.owner));
        let mut counts: BTreeMap<Uuid, usize> = BTreeMap::new();
        for owner in owners {
            if let Some(membership) = self.memberships.get(&owner) {
                *counts.entry(membership.organization).or_default() += 1;
            }
        }
        counts.into_values().max().unwrap_or_default()
    }

    /// Writes the values `after`. A change of a missing row is not possible here: changes are
    /// made from these very rows.
    pub(super) fn apply(&mut self, change: &Change) {
        match change {
            Change::PersonStatus {
                person,
                status,
                changed_at,
            } => {
                let known = Person {
                    status: status.after.into(),
                    changed_at: changed_at.after,
                };
                self.people.insert(*person, known);
            }
            Change::Entrance {
                id,
                person,
                former,
                primary,
                ..
            } => {
                if let Some(entrance) = self.entrances.get_mut(id) {
                    entrance.owner = person.after;
                    entrance.row.former = former.after;
                    entrance.row.primary = primary.after;
                }
            }
            Change::MembershipOwner { id, person, .. } => {
                if let Some(membership) = self.memberships.get_mut(id) {
                    membership.person = person.after;
                }
            }
            Change::MembershipStatus {
                id,
                status,
                changed_at,
                ..
            } => {
                if let Some(membership) = self.memberships.get_mut(id) {
                    membership.state = status.after;
                    membership.changed_at = changed_at.after;
                }
            }
            Change::MembershipLimit { id, limit, .. } => {
                if let Some(membership) = self.memberships.get_mut(id) {
                    limit.apply(&mut membership.limits);
                }
            }
            Change::AssignmentOwner { id, membership, .. } => {
                if let Some(assignment) = self.assignments.get_mut(id) {
                    assignment.owner = membership.after;
                }
            }
            Change::PersonalOwner { id, membership, .. } => {
                if let Some(personal) = self.personal.get_mut(id) {
                    personal.owner = membership.after;
                }
            }
            Change::Unrecognized(_) => {}
        }
    }

    /// The storage gives the copy a number of its own. Here it only has to differ from the others.
    pub(super) fn copy_deny(&mut self, row: Uuid, membership: Uuid) {
        if let Some(original) = self.personal.get(&row) {
            let id = Uuid::from_u128(!row.as_u128());
            let mut copy = Owned {
                owner: membership,
                row: original.row.clone(),
            };
            copy.row.id = id;
            self.personal.insert(id, copy);
        }
    }

    /// Working rows of ended memberships.
    pub(super) fn open_rows_of_ended(&self, now: DateTime<Utc>) -> Vec<Binding> {
        let ended = |owner: &Uuid| {
            let membership = self.memberships.get(owner);
            membership
                .filter(|membership| membership.state == MembershipState::Ended)
                .map(|membership| membership.organization)
        };
        let roles = self.assignments.iter().filter_map(|(id, role)| {
            let organization = ended(&role.owner).filter(|_| role.row.term.is_live(now))?;
            Some(Binding::Assignment {
                id: *id,
                organization,
            })
        });
        let personal = self.personal.iter().filter_map(|(id, personal)| {
            let organization = ended(&personal.owner).filter(|_| personal.row.term.is_live(now))?;
            Some(Binding::Personal {
                id: *id,
                organization,
            })
        });
        roles.chain(personal).collect()
    }

    pub(super) fn revoke(&mut self, row: &Binding, now: DateTime<Utc>) {
        let term = match row {
            Binding::Assignment { id, .. } => {
                self.assignments.get_mut(id).map(|role| &mut role.row.term)
            }
            Binding::Personal { id, .. } => self.personal.get_mut(id).map(|row| &mut row.row.term),
            Binding::Entrance { .. } | Binding::Membership { .. } => None,
        };
        if let Some(term) = term {
            term.revoked_at = Some(now);
        }
    }

    pub(super) fn state_of(&self, person: Uuid) -> Option<PersonState> {
        self.people
            .get(&person)
            .and_then(|person| PersonState::of(person.status))
    }

    /// Rows of the person by organization, for the calculation of rights.
    pub(super) fn organizations_of(&self, person: Uuid) -> BTreeMap<Uuid, MemberRows> {
        let mut by_membership: BTreeMap<Uuid, MemberRows> = BTreeMap::new();
        for (id, membership) in &self.memberships {
            if membership.person == person {
                let mut rows = self.stranger(person, membership.organization);
                rows.membership = membership.state.into();
                by_membership.insert(*id, rows);
            }
        }
        for assignment in self.assignments.values() {
            if let Some(rows) = by_membership.get_mut(&assignment.owner) {
                rows.assignments.push(assignment.row.clone());
            }
        }
        for personal in self.personal.values() {
            if let Some(rows) = by_membership.get_mut(&personal.owner) {
                rows.personal.push(personal.row.clone());
            }
        }
        by_membership
            .into_values()
            .map(|rows| (rows.root, rows))
            .collect()
    }

    /// Rows of somebody who has never been a member of the organization.
    pub(super) fn stranger(&self, person: Uuid, organization: Uuid) -> MemberRows {
        MemberRows {
            person_id: person,
            holder: Holder::Person,
            root: organization,
            person: self
                .people
                .get(&person)
                .map_or(PersonStatus::Unrecognized, |person| person.status),
            membership: MembershipStatus::Absent,
            assignments: Vec::new(),
            personal: Vec::new(),
        }
    }
}

fn insert<R>(rows: &mut BTreeMap<Uuid, Owned<R>>, id: Uuid, owner: Uuid, row: R) -> bool {
    rows.insert(id, Owned { owner, row }).is_none()
}
