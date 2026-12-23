//! Turns the test world into the rows the storage would return, and asks the calculation.

use chrono::{DateTime, Duration, TimeZone, Utc};
use oxi_auth_core::rights::{
    Access, AssignmentRow, Confirmation, ConfirmationRule, DelegationRow, DenialCause, Holder,
    MemberRows, MembershipStatus, Performer, PermissionCatalog, PermissionSpec, PersonStatus,
    PersonalEffect, PersonalRow, PlacePath, PlaceRow, PlaceStatus, PlaceTree, Question, Refusal,
    Rights, RoleRow, Scope, Source, Term,
};
use uuid::Uuid;

use super::oracle::{Asked, Verdict};
use super::oracle_changes::{Attempt, Change};
use super::world::{Id, State, Until, Who, World};

pub fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0)
        .single()
        .expect("a fixed moment")
}

pub fn uuid(id: Id) -> Uuid {
    Uuid::from_u128(u128::from(id))
}

fn number(id: Uuid) -> Id {
    Id::try_from(id.as_u128()).expect("a number of the test world")
}

fn term(until: Until) -> Term {
    Term {
        expires_at: until.end.map(|hours| now() + Duration::hours(hours)),
        revoked_at: until.revoked.then(|| now() - Duration::hours(1)),
    }
}

impl World {
    pub fn specs(&self) -> Vec<PermissionSpec> {
        let performer = |who: &Who| match who {
            Who::Person => Performer::Person,
            Who::Service => Performer::Service,
            Who::Agent => Performer::Agent,
        };
        self.perms
            .iter()
            .map(|perm| PermissionSpec {
                code: perm.code.clone(),
                scope: if perm.wide {
                    Scope::Organization
                } else {
                    Scope::Place
                },
                implies: perm.gives.clone(),
                confirmation: match (perm.confirm, perm.by.contains(&Who::Agent)) {
                    (false, _) => ConfirmationRule::NotNeeded,
                    (true, false) => ConfirmationRule::Person,
                    (true, true) => ConfirmationRule::PersonOrDelegation,
                },
                performers: perm.by.iter().map(performer).collect(),
            })
            .collect()
    }

    pub fn catalog(&self) -> PermissionCatalog {
        PermissionCatalog::of_project(self.specs(), self.retired.clone())
            .expect("a correct catalog")
    }

    pub fn path(&self, spot: Id) -> PlacePath {
        let ids: Vec<Uuid> = self.ups(spot).into_iter().rev().map(uuid).collect();
        PlacePath::try_from(ids).expect("a correct path")
    }

    pub fn place_rows(&self, spots: &[Id]) -> Vec<PlaceRow> {
        self.spots
            .iter()
            .filter(|spot| spots.contains(&spot.id))
            .map(|spot| PlaceRow {
                path: self.path(spot.id),
                status: if spot.open {
                    PlaceStatus::Active
                } else {
                    PlaceStatus::Suspended
                },
            })
            .collect()
    }

    /// All places of one organization.
    pub fn tree(&self, root: Id) -> PlaceTree {
        PlaceTree::new(self.place_rows(&self.spots_of(root))).expect("a correct tree")
    }

    pub fn role_row(&self, role: Id) -> RoleRow {
        let mut roles = self.roles.iter();
        let role = roles.find(|known| known.id == role).expect("a known role");
        RoleRow {
            id: uuid(role.id),
            is_owner: role.owner,
            permissions: role.codes.clone(),
        }
    }

    /// Rows of the person in all organizations at once: a storage that forgot to filter.
    pub fn mixed_rows(&self, person: Id, root: Id) -> MemberRows {
        let member = self.member(person, root);
        MemberRows {
            person_id: uuid(person),
            holder: if member.is_some_and(|member| member.service) {
                Holder::Service
            } else {
                Holder::Person
            },
            root: uuid(root),
            person: if member.is_some_and(|member| member.blocked) {
                PersonStatus::Blocked
            } else {
                PersonStatus::Active
            },
            membership: match member.map(|member| member.state) {
                None => MembershipStatus::Absent,
                Some(State::Active) => MembershipStatus::Active,
                Some(State::Suspended) => MembershipStatus::Suspended,
                Some(State::Ended) => MembershipStatus::Ended,
            },
            assignments: self
                .given
                .iter()
                .filter(|row| row.person == person)
                .map(|row| AssignmentRow {
                    id: uuid(row.id),
                    role: self.role_row(row.role),
                    place: self.path(row.spot),
                    term: term(row.until),
                })
                .collect(),
            personal: self
                .own
                .iter()
                .filter(|row| row.person == person)
                .map(|row| PersonalRow {
                    id: uuid(row.id),
                    permission: row.code.clone(),
                    effect: if row.deny {
                        PersonalEffect::Deny
                    } else {
                        PersonalEffect::Add
                    },
                    place: self.path(row.spot),
                    term: term(row.until),
                })
                .collect(),
        }
    }

    pub fn rows(&self, person: Id, root: Id) -> MemberRows {
        let mut rows = self.mixed_rows(person, root);
        rows.assignments
            .retain(|row| row.place.root() == uuid(root));
        rows.personal.retain(|row| row.place.root() == uuid(root));
        rows
    }

    pub fn delegation_row(&self, task: Id) -> DelegationRow {
        let mut tasks = self.tasks.iter();
        let task = tasks
            .find(|known| known.id == task)
            .expect("a known delegation");
        DelegationRow {
            id: uuid(task.id),
            person_id: uuid(task.person),
            place: self.path(task.spot),
            permissions: task.codes.clone(),
            term: term(task.until),
        }
    }

    /// Asks the calculation the way a request does: only the place and everything above it is loaded.
    pub fn ask(&self, asked: &Asked) -> Access {
        let catalog = self.catalog();
        let rows = self.mixed_rows(asked.person, asked.root);
        let way = if self.spots.iter().any(|spot| spot.id == asked.spot) {
            self.ups(asked.spot)
        } else {
            vec![]
        };
        let tree = PlaceTree::new(self.place_rows(&way)).expect("a correct tree");
        let question = Question {
            permission: &asked.code,
            place: uuid(asked.spot),
            confirmation: if asked.fresh {
                Confirmation::Fresh
            } else {
                Confirmation::Absent
            },
        };
        match asked.task.map(|task| self.delegation_row(task)) {
            Some(task) => Rights::of_agent(&catalog, &rows, &task, now()).check(&tree, question),
            None => Rights::of_member(&catalog, &rows, now()).check(&tree, question),
        }
    }

    /// A person asks without a fresh confirmation.
    pub fn can(&self, person: Id, code: &str, spot: Id) -> Access {
        self.ask(&Asked {
            person,
            root: self.root_of(spot),
            task: None,
            code: code.to_owned(),
            spot,
            fresh: false,
        })
    }

    pub fn allows(&self, person: Id, code: &str, spot: Id) -> bool {
        matches!(self.can(person, code, spot), Access::Allowed(_))
    }

    /// Asks the calculation about a change.
    pub fn attempt(&self, attempt: &Attempt) -> Result<(), Refusal> {
        let catalog = self.catalog();
        let root = attempt.root;
        let actor = self.rows(attempt.actor, root);
        let task = attempt.task.map(|task| self.delegation_row(task));
        let rights = match &task {
            Some(task) => Rights::of_agent(&catalog, &actor, task, now()),
            None => Rights::of_member(&catalog, &actor, now()),
        };
        let everybody = || -> Vec<MemberRows> {
            let here = self.members.iter().filter(|member| member.root == root);
            here.map(|member| self.rows(member.person, root)).collect()
        };
        let having = |wanted: &dyn Fn(&RoleRow) -> bool| -> Vec<MemberRows> {
            let mut people = everybody();
            people.retain(|rows| rows.assignments.iter().any(|row| wanted(&row.role)));
            people
        };
        let owners = || having(&|role| role.is_owner);
        match &attempt.change {
            Change::EditRole { role, add, remove } => {
                let wearers = having(&|known| known.id == uuid(*role));
                rights.may_edit_role(&self.role_row(*role), add, remove, &wearers)
            }
            Change::Move { spot, under } => {
                rights.may_move_place(&self.path(*spot), &self.path(*under), &everybody())
            }
            Change::Merge { kept, gone, .. } => rights.may_merge(
                &self.rows(*kept, root),
                &self.rows(*gone, root),
                &self.after(attempt).rows(*kept, root),
                &owners(),
            ),
            change => {
                let person = self.target(change).expect("a change of one person");
                let after = self.after(attempt).rows(person, root);
                rights.may_change_member(&self.rows(person, root), &after, &owners())
            }
        }
    }
}

/// The answer of the calculation in the words of the oracle, with the row it names.
pub fn told(access: &Access) -> (&'static str, Option<Id>) {
    let denial = match access {
        Access::Allowed(Source::Owner { assignment }) => {
            return ("owner", Some(number(*assignment)));
        }
        Access::Allowed(Source::Role { assignment, .. }) => {
            return ("granted", Some(number(*assignment)));
        }
        Access::Allowed(Source::Personal { row }) => return ("granted", Some(number(*row))),
        Access::Allowed(Source::Operator { .. }) => unreachable!("nobody here is Operator"),
        Access::Denied(denial) => denial,
    };
    match denial.for_journal() {
        DenialCause::UnknownPermission { .. } => ("unknown_permission", None),
        DenialCause::UnknownPlace { .. } => ("unknown_place", None),
        DenialCause::OtherOrganization { .. } => ("other_organization", None),
        DenialCause::NotMember { .. } => ("not_member", None),
        DenialCause::PersonInactive { .. } => ("person_inactive", None),
        DenialCause::MembershipInactive { .. } => ("membership_inactive", None),
        DenialCause::DelegationInactive { .. } => ("delegation_inactive", None),
        DenialCause::PlaceClosed { place } => ("place_closed", Some(number(*place))),
        DenialCause::NotForPerformer { .. } => ("not_for_performer", None),
        DenialCause::NotDelegated { .. } => ("not_delegated", None),
        DenialCause::Forbidden { row, .. } => ("forbidden", Some(number(*row))),
        DenialCause::NotGranted { .. } => ("not_granted", None),
        DenialCause::ConfirmationRequired { .. } => ("confirmation_required", None),
        DenialCause::RefusedByRule { .. } => ("refused_by_rule", None),
        DenialCause::RuleFailed { .. } => ("rule_failed", None),
    }
}

pub fn agree(access: &Access, expected: &Verdict) -> bool {
    let (kind, row) = told(access);
    kind == expected.kind && row.is_none_or(|row| expected.rows.contains(&row))
}

/// The refusal in the words of the oracle.
pub fn refused(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::ActorInactive => "actor_inactive",
        Refusal::OwnRights => "own_rights",
        Refusal::OwnRole { .. } => "own_role",
        Refusal::OnlyOwner => "only_owner",
        Refusal::LastOwner => "last_owner",
        Refusal::OwnerOnlyAtRoot => "owner_only_at_root",
        Refusal::OwnerHasDeny { .. } => "owner_has_deny",
        Refusal::OwnerRoleHasNoList => "owner_role_has_no_list",
        Refusal::DenyOnlyAtRoot { .. } => "deny_only_at_root",
        Refusal::UnknownPermissions { .. } => "unknown_permissions",
        Refusal::Exceeds { .. } => "exceeds",
        Refusal::PlaceNotFound { .. } => "place_not_found",
        Refusal::RootDoesNotMove => "root_does_not_move",
        Refusal::PlaceUnderItself => "place_under_itself",
        Refusal::DifferentPeople => "different_people",
        Refusal::TooManyWearers { .. } => "too_many_wearers",
    }
}

/// Everything the refusal says the actor lacks, as (person, place, permission).
pub fn lacking(refusal: &Refusal) -> Vec<(Id, Id, String)> {
    match refusal {
        Refusal::Exceeds {
            person,
            place,
            permissions,
        } => permissions
            .iter()
            .map(|code| (number(*person), number(*place), code.clone()))
            .collect(),
        _ => vec![],
    }
}
