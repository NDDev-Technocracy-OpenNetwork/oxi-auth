//! A short name of a plan, to notice that the data changed after somebody saw it.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::change::Change;
use super::flat::Flat;
use crate::rights::PersonalEffect;
use crate::secret::domain_hash_hex;

const CONTEXT: &str = "oxi-auth.merge-plan.v1";

/// Equal for plans that do the same. It goes to the screen with the plan and comes back with the
/// consent. The order of rows and fields that decide nothing are not in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Fingerprint(String);

/// A role or a personal row that goes over, with everything it gives.
#[derive(Serialize)]
struct Carried<'a> {
    id: Uuid,
    role: Option<(Uuid, bool)>,
    denies: bool,
    permissions: Vec<&'a str>,
    place: &'a [Uuid],
    expires_at: Option<DateTime<Utc>>,
}

/// Lines of a plan in a fixed order, whatever the order of the rows was.
#[derive(Default)]
pub(super) struct Lines(Vec<String>);

impl Lines {
    pub(super) fn add<T: Serialize>(&mut self, kind: &str, value: &T) {
        // Values of these types always become JSON; a failure would still change the line.
        let text = serde_json::to_string(value).unwrap_or_else(|error| error.to_string());
        self.0.push(format!("{kind} {text}"));
    }

    /// The moment written with a new status is the moment of the plan itself, so it is left out.
    pub(super) fn add_change(&mut self, change: &Change) {
        match change {
            Change::PersonStatus {
                person,
                status,
                changed_at,
            } => self.add("person", &(person, status, changed_at.before)),
            Change::MembershipStatus {
                id,
                status,
                changed_at,
                ..
            } => self.add("membership", &(id, status, changed_at.before)),
            other => self.add("change", other),
        }
    }

    /// What the roles and personal rows of `person` give now.
    pub(super) fn add_rows_of(&mut self, flat: &Flat, person: Uuid, now: DateTime<Utc>) {
        let theirs = |membership: &Uuid| {
            let membership = flat.memberships.get(membership);
            membership.is_some_and(|membership| membership.person == person)
        };
        for (id, assignment) in &flat.assignments {
            if theirs(&assignment.owner) && assignment.row.term.is_live(now) {
                let role = &assignment.row.role;
                let mut permissions: Vec<&str> =
                    role.permissions.iter().map(String::as_str).collect();
                permissions.sort_unstable();
                permissions.dedup();
                self.add(
                    "row",
                    &Carried {
                        id: *id,
                        role: Some((role.id, role.is_owner)),
                        denies: false,
                        permissions,
                        place: assignment.row.place.ids(),
                        expires_at: assignment.row.term.expires_at,
                    },
                );
            }
        }
        for (id, personal) in &flat.personal {
            if theirs(&personal.owner) && personal.row.term.is_live(now) {
                self.add(
                    "row",
                    &Carried {
                        id: *id,
                        role: None,
                        denies: personal.row.effect == PersonalEffect::Deny,
                        permissions: vec![&personal.row.permission],
                        place: personal.row.place.ids(),
                        expires_at: personal.row.term.expires_at,
                    },
                );
            }
        }
    }

    pub(super) fn finish(mut self) -> Fingerprint {
        self.0.sort_unstable();
        Fingerprint(domain_hash_hex(CONTEXT, self.0.join("\n").as_bytes()))
    }
}
