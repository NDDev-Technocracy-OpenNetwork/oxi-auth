//! The calculation: roles and personal additions here and above, minus personal denies.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::access::{Access, Denial, DenialCause, Source};
use super::catalog::{Performer, PermissionCatalog};
use super::place::{KnownPlace, PlacePath, PlaceTree};
use super::rows::{DelegationRow, MemberRows, MembershipStatus, PersonStatus, PersonalEffect};
use super::set::PermissionSet;

/// Whether the person has just confirmed who they are. How fresh is fresh, the session decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    Fresh,
    Absent,
}

/// One permission at one place.
#[derive(Debug, Clone, Copy)]
pub struct Question<'q> {
    pub permission: &'q str,
    pub place: Uuid,
    pub confirmation: Confirmation,
}

/// Rights of one person, service or agent in one organization at one moment.
#[derive(Debug, Clone)]
pub struct Rights<'a> {
    pub(super) catalog: &'a PermissionCatalog,
    pub(super) rows: &'a MemberRows,
    pub(super) now: DateTime<Utc>,
    /// The assignment that makes the person an owner.
    pub(super) owner: Option<Uuid>,
    grants: Vec<Grant<'a>>,
    denies: Vec<Deny<'a>>,
    pub(super) delegation: Option<Delegated<'a>>,
}

#[derive(Debug, Clone)]
struct Grant<'a> {
    source: Source,
    place: &'a PlacePath,
    set: PermissionSet,
    /// Codes this version does not know: they give nothing and cannot be handed out.
    unknown: Vec<String>,
}

#[derive(Debug, Clone)]
struct Deny<'a> {
    id: Uuid,
    permission: &'a str,
    place: &'a PlacePath,
    /// A deny of an organization-wide permission closes it everywhere.
    everywhere: bool,
    /// `None` when this version does not know the permission.
    closes: Option<PermissionSet>,
}

#[derive(Debug, Clone)]
pub(super) struct Delegated<'a> {
    pub(super) id: Uuid,
    pub(super) place: &'a PlacePath,
    set: PermissionSet,
    pub(super) live: bool,
}

impl<'a> Rights<'a> {
    pub fn of_member(
        catalog: &'a PermissionCatalog,
        rows: &'a MemberRows,
        now: DateTime<Utc>,
    ) -> Self {
        let here = |place: &PlacePath| place.root() == rows.root;
        let mut grants = Vec::with_capacity(rows.assignments.len() + rows.personal.len());
        for row in &rows.assignments {
            if row.role.is_owner || !row.term.is_live(now) || !here(&row.place) {
                continue;
            }
            let (set, unknown) = catalog.expand(&row.role.permissions);
            grants.push(Grant {
                source: Source::Role {
                    assignment: row.id,
                    role: row.role.id,
                },
                place: &row.place,
                set,
                unknown,
            });
        }
        let mut denies = Vec::new();
        for row in &rows.personal {
            if !row.term.is_live(now) || !here(&row.place) {
                continue;
            }
            match row.effect {
                PersonalEffect::Add => {
                    let (set, unknown) = catalog.expand(std::slice::from_ref(&row.permission));
                    grants.push(Grant {
                        source: Source::Personal { row: row.id },
                        place: &row.place,
                        set,
                        unknown,
                    });
                }
                PersonalEffect::Deny => denies.push(Deny {
                    id: row.id,
                    permission: &row.permission,
                    place: &row.place,
                    everywhere: catalog.is_organization_wide(&row.permission),
                    closes: catalog.closed_by(&row.permission),
                }),
            }
        }
        Self {
            catalog,
            rows,
            now,
            owner: rows.owner_rows(now).map(|row| row.id).next(),
            grants,
            denies,
            delegation: None,
        }
    }

    /// The common part of what the person has now and what they delegated.
    pub fn of_agent(
        catalog: &'a PermissionCatalog,
        delegator: &'a MemberRows,
        delegation: &'a DelegationRow,
        now: DateTime<Utc>,
    ) -> Self {
        let (set, _) = catalog.expand(&delegation.permissions);
        Self {
            delegation: Some(Delegated {
                id: delegation.id,
                place: &delegation.place,
                set: set.and(catalog.usable_by(Performer::Agent)),
                live: delegation.term.is_live(now)
                    && delegation.person_id == delegator.person_id
                    && delegation.place.root() == delegator.root,
            }),
            ..Self::of_member(catalog, delegator, now)
        }
    }

    /// Re-evaluate this actor's rights against rows whose paths reflect a moved place.
    pub(super) fn after_move<'b>(
        &self,
        rows: &'b MemberRows,
        delegated_place: Option<&'b PlacePath>,
    ) -> Rights<'b>
    where
        'a: 'b,
    {
        let mut moved = Rights::of_member(self.catalog, rows, self.now);
        if let (Some(delegated), Some(place)) = (&self.delegation, delegated_place) {
            moved.delegation = Some(Delegated {
                id: delegated.id,
                place,
                set: delegated.set,
                live: delegated.live,
            });
        }
        moved
    }

    pub fn check(&self, tree: &PlaceTree, question: Question<'_>) -> Access {
        match self.decide(tree, question) {
            Ok(source) => Access::Allowed(source),
            Err(cause) => Access::Denied(Denial(cause)),
        }
    }

    /// Everything that may be used at the place, for the interface. Permissions that need
    /// a confirmation are listed too.
    pub fn permissions_at(&self, tree: &PlaceTree, place: Uuid) -> Vec<String> {
        tree.find(place).map_or_else(Vec::new, |known| {
            self.catalog.codes_of(self.usable_at(known))
        })
    }

    /// Places of the tree where the permission may be used, for filters of lists.
    pub fn places_with(&self, tree: &PlaceTree, permission: &str) -> Vec<Uuid> {
        let Some(position) = self.catalog.position(permission) else {
            return Vec::new();
        };
        let mut places: Vec<Uuid> = tree
            .all()
            .filter(|known| self.usable_at(known).has(position))
            .map(|known| known.path.place())
            .collect();
        places.sort_unstable();
        places
    }

    fn usable_at(&self, known: &KnownPlace) -> PermissionSet {
        let open = known.closed_by.is_none() && known.path.root() == self.rows.root;
        if open && self.standing().is_ok() {
            self.held_at(&known.path)
                .and(self.catalog.usable_by(self.performer()))
        } else {
            PermissionSet::default()
        }
    }

    /// Checks go from the outside in; the first one that fails is the reason.
    fn decide(&self, tree: &PlaceTree, question: Question<'_>) -> Result<Source, DenialCause> {
        let permission = || question.permission.to_owned();
        let Some(position) = self.catalog.position(question.permission) else {
            return Err(DenialCause::UnknownPermission {
                permission: permission(),
            });
        };
        let place = question.place;
        let known = tree
            .find(place)
            .ok_or(DenialCause::UnknownPlace { place })?;
        if known.path.root() != self.rows.root {
            return Err(DenialCause::OtherOrganization { place });
        }
        self.standing()?;
        if let Some(place) = known.closed_by {
            return Err(DenialCause::PlaceClosed { place });
        }
        let performer = self.performer();
        if !self.catalog.usable_by(performer).has(position) {
            return Err(DenialCause::NotForPerformer { performer });
        }
        if let Some(delegated) = &self.delegation
            && !self
                .reach(delegated.set, delegated.place, &known.path)
                .has(position)
        {
            return Err(DenialCause::NotDelegated {
                delegation: delegated.id,
                permission: permission(),
            });
        }
        let source = self.source(position, &known.path, question.permission)?;
        if performer == Performer::Person
            && question.confirmation == Confirmation::Absent
            && self.catalog.needs_confirmation(position)
        {
            return Err(DenialCause::ConfirmationRequired {
                permission: permission(),
            });
        }
        Ok(source)
    }

    fn source(
        &self,
        position: usize,
        path: &PlacePath,
        permission: &str,
    ) -> Result<Source, DenialCause> {
        if let Some(assignment) = self.owner {
            return Ok(Source::Owner { assignment });
        }
        if let Some(deny) = self
            .denies
            .iter()
            .find(|deny| deny.closes_at(path).has(position))
        {
            return Err(DenialCause::Forbidden {
                row: deny.id,
                denied: deny.permission.to_owned(),
            });
        }
        self.grants
            .iter()
            .find(|grant| self.reach(grant.set, grant.place, path).has(position))
            .map(|grant| grant.source)
            .ok_or_else(|| DenialCause::NotGranted {
                permission: permission.to_owned(),
            })
    }

    /// Whether the person, the membership and the delegation work at all.
    pub(super) fn standing(&self) -> Result<(), DenialCause> {
        let status = self.rows.membership;
        match status {
            MembershipStatus::Absent | MembershipStatus::Ended => {
                return Err(DenialCause::NotMember { status });
            }
            MembershipStatus::Active
            | MembershipStatus::Suspended
            | MembershipStatus::Unrecognized => {}
        }
        if self.rows.person != PersonStatus::Active {
            return Err(DenialCause::PersonInactive {
                status: self.rows.person,
            });
        }
        if status != MembershipStatus::Active {
            return Err(DenialCause::MembershipInactive { status });
        }
        match &self.delegation {
            Some(delegated) if !delegated.live => Err(DenialCause::DelegationInactive {
                delegation: delegated.id,
            }),
            _ => Ok(()),
        }
    }

    pub(super) fn performer(&self) -> Performer {
        match self.delegation {
            Some(_) => Performer::Agent,
            None => self.rows.holder.into(),
        }
    }

    /// Everything the rows give at a place of this organization. Looks neither at the state of the person and
    /// the place nor at who may use a permission: this is what rights are compared by.
    pub(super) fn held_at(&self, path: &PlacePath) -> PermissionSet {
        let own = if self.owner.is_some() {
            self.catalog.all()
        } else {
            let mut granted = PermissionSet::default();
            for grant in &self.grants {
                granted = granted.or(self.reach(grant.set, grant.place, path));
            }
            for deny in &self.denies {
                granted = granted.minus(deny.closes_at(path));
            }
            granted
        };
        match &self.delegation {
            Some(delegated) => own.and(self.reach(delegated.set, delegated.place, path)),
            None => own,
        }
    }

    /// The part of `set`, granted at `from`, that works at `path`.
    fn reach(&self, set: PermissionSet, from: &PlacePath, path: &PlacePath) -> PermissionSet {
        if from.contains(path) {
            set
        } else {
            set.and(self.catalog.organization_wide())
        }
    }

    /// Codes unknown to this version that are granted at the place.
    pub(super) fn unknown_granted_at(&self, path: &PlacePath) -> BTreeSet<&str> {
        self.grants
            .iter()
            .filter(|grant| grant.place.contains(path))
            .flat_map(|grant| grant.unknown.iter().map(String::as_str))
            .collect()
    }

    /// Codes unknown to this version that are denied at the place.
    pub(super) fn unknown_denied_at(&self, path: &PlacePath) -> BTreeSet<&str> {
        self.denies
            .iter()
            .filter(|deny| deny.closes.is_none() && deny.place.contains(path))
            .map(|deny| deny.permission)
            .collect()
    }

    /// Places where the rights may differ from the rights right above: every row stands at one.
    pub(super) fn turning_points(&self) -> impl Iterator<Item = &PlacePath> {
        self.grants
            .iter()
            .map(|grant| grant.place)
            .chain(self.denies.iter().map(|deny| deny.place))
            .chain(self.delegation.iter().map(|delegated| delegated.place))
    }
}

impl Deny<'_> {
    fn closes_at(&self, path: &PlacePath) -> PermissionSet {
        if self.everywhere || self.place.contains(path) {
            self.closes.unwrap_or_default()
        } else {
            PermissionSet::default()
        }
    }
}
