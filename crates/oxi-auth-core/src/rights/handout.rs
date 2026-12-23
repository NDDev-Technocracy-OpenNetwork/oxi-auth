//! The rule behind every change of rights: nobody gains anywhere what the actor does not have there.
//!
//! Rights are compared before and after the change, at every place and at every moment from now
//! on. They change only at places where some row stands and at moments when some row ends, so it
//! is enough to look there. Suspended places and people are compared as if they worked: they
//! come back, and the rights come back with them.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

use super::calc::Rights;
use super::place::PlacePath;
use super::rows::{
    AssignmentRow, MemberRows, MembershipStatus, PersonStatus, PersonalEffect, PersonalRow,
    RoleRow, Term,
};

/// Why a change of rights is not allowed.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize)]
#[serde(tag = "refusal", rename_all = "snake_case")]
pub enum Refusal {
    #[error("the actor has no rights in this organization now")]
    ActorInactive,
    #[error("nobody changes their own rights")]
    OwnRights,
    #[error("nobody changes a role they have")]
    OwnRole { role: Uuid },
    #[error("only an owner makes or removes an owner")]
    OnlyOwner,
    #[error("the last permanent owner stays")]
    LastOwner,
    #[error("the owner role is given only at the root of the organization")]
    OwnerOnlyAtRoot,
    #[error("an owner has no personal denies")]
    OwnerHasDeny { row: Uuid },
    #[error("the owner role gives everything and has no list to edit")]
    OwnerRoleHasNoList,
    #[error("permission {permission} works everywhere and is denied only at the root")]
    DenyOnlyAtRoot { permission: String },
    #[error("retired or not known to this version: {}", .permissions.join(", "))]
    UnknownPermissions { permissions: Vec<String> },
    /// `person` would gain at `place` what the actor does not have there.
    #[error("the actor does not have there: {}", .permissions.join(", "))]
    Exceeds {
        person: Uuid,
        place: Uuid,
        permissions: Vec<String>,
    },
    /// Also the answer about a place of another organization, on purpose.
    #[error("there is no such place")]
    PlaceNotFound { place: Uuid },
    #[error("the root of the organization does not move")]
    RootDoesNotMove,
    #[error("a place cannot go under itself")]
    PlaceUnderItself,
    #[error("the rows before and after belong to different people")]
    DifferentPeople,
    /// Comparing everybody would take too long. An owner, and whoever has the added permissions in
    /// the whole organization, edits the role without it.
    #[error("more than {limit} people have this role: ask an owner to change it")]
    TooManyWearers { limit: usize },
}

impl Refusal {
    /// Stable code for a response, the same as in its serialized form.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ActorInactive => "actor_inactive",
            Self::OwnRights => "own_rights",
            Self::OwnRole { .. } => "own_role",
            Self::OnlyOwner => "only_owner",
            Self::LastOwner => "last_owner",
            Self::OwnerOnlyAtRoot => "owner_only_at_root",
            Self::OwnerHasDeny { .. } => "owner_has_deny",
            Self::OwnerRoleHasNoList => "owner_role_has_no_list",
            Self::DenyOnlyAtRoot { .. } => "deny_only_at_root",
            Self::UnknownPermissions { .. } => "unknown_permissions",
            Self::Exceeds { .. } => "exceeds",
            Self::PlaceNotFound { .. } => "not_found",
            Self::RootDoesNotMove => "root_does_not_move",
            Self::PlaceUnderItself => "place_under_itself",
            Self::DifferentPeople => "different_people",
            Self::TooManyWearers { .. } => "too_many_wearers",
        }
    }
}

/// What is clear about an edit of a role before its wearers are read.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleEdit {
    Allowed,
    CompareWearers,
}

/// A place before and after the change. They differ only when a branch moves.
struct Spot {
    before: PlacePath,
    after: PlacePath,
}

impl Rights<'_> {
    /// May the actor replace the rows `before` of one person with `after`?
    ///
    /// Covers handing out and taking back roles, personal additions and denies, changing their
    /// terms, and suspending, ending or returning the membership. `owners` are rows of everybody
    /// who has the owner role in this organization.
    pub fn may_change_member(
        &self,
        before: &MemberRows,
        after: &MemberRows,
        owners: &[MemberRows],
    ) -> Result<(), Refusal> {
        self.may_act()?;
        if before.person_id != after.person_id
            || before.root != after.root
            || before.holder != after.holder
        {
            return Err(Refusal::DifferentPeople);
        }
        self.own_organization([before, after])?;
        if before.person_id == self.rows.person_id {
            return Err(Refusal::OwnRights);
        }
        self.check_owner(&[before], after, owners)?;
        for row in &after.assignments {
            if row.term.is_live(self.now) && !is_kept(row, &before.assignments, self.now) {
                self.may_hand_role(after, row)?;
            }
        }
        for row in &after.personal {
            if row.term.is_live(self.now) && !is_kept(row, &before.personal, self.now) {
                self.may_write_personal(after, row)?;
            }
        }
        self.compare(before, after, &self.spots([before, after]))
    }

    /// May the actor help this person back into their account, next to having
    /// [`MEMBERS_RECOVER`](super::auth::MEMBERS_RECOVER)? Whoever helps could keep the account for
    /// themselves, so the actor must be able to give everything the person has here.
    pub fn may_recover(&self, member: &MemberRows) -> Result<(), Refusal> {
        self.could_give_everything(member)
    }

    /// May the actor get a key of this service? Whoever has the key has everything the service has,
    /// so the actor must be able to give all of it.
    pub fn may_take_key_of(&self, service: &MemberRows) -> Result<(), Refusal> {
        self.could_give_everything(service)
    }

    fn could_give_everything(&self, holder: &MemberRows) -> Result<(), Refusal> {
        let mut bare = holder.clone();
        bare.assignments.clear();
        bare.personal
            .retain(|row| row.effect == PersonalEffect::Deny);
        self.may_change_member(&bare, holder, &[])
    }

    /// Is it already clear, without reading who has the role, that the actor may add `add` to it?
    ///
    /// A common role may be worn by everybody. When the actor has the added permissions in the
    /// whole organization, nobody can gain more than that, whoever they are. An owner always does.
    /// Otherwise the wearers have to be read and compared by [`Self::may_edit_role`].
    pub fn may_edit_role_unread(
        &self,
        role: &RoleRow,
        add: &[String],
    ) -> Result<RoleEdit, Refusal> {
        self.may_act()?;
        if role.is_owner {
            return Err(Refusal::OwnerRoleHasNoList);
        }
        let worn = |row: &AssignmentRow| row.role.id == role.id && row.term.is_live(self.now);
        if self.rows.assignments.iter().any(worn) {
            return Err(Refusal::OwnRole { role: role.id });
        }
        self.can_be_given(add)?;
        let (added, _) = self.catalog.expand(add);
        let everywhere = self
            .spots([])
            .iter()
            .all(|spot| added.minus(self.held_at(&spot.before)).is_empty());
        Ok(if everywhere {
            RoleEdit::Allowed
        } else {
            RoleEdit::CompareWearers
        })
    }

    /// May the actor add and remove permissions of a role?
    ///
    /// `wearers` are rows of everybody who has the role, also of suspended people and of open
    /// invitations. A new role is a role without permissions and without wearers.
    pub fn may_edit_role(
        &self,
        role: &RoleRow,
        add: &[String],
        remove: &[String],
        wearers: &[MemberRows],
    ) -> Result<(), Refusal> {
        if self.may_edit_role_unread(role, add)? == RoleEdit::Allowed {
            return Ok(());
        }
        let mut permissions = role.permissions.clone();
        permissions.retain(|code| !remove.contains(code));
        permissions.extend(add.iter().cloned());
        for before in wearers {
            self.own_organization([before])?;
            let mut after = before.clone();
            for row in &mut after.assignments {
                if row.role.id == role.id {
                    row.role.permissions.clone_from(&permissions);
                }
            }
            self.compare(before, &after, &self.spots([before, &after]))?;
        }
        Ok(())
    }

    /// May the actor move `place` with everything below it under `parent`?
    ///
    /// `members` are rows of everybody in the organization. The actor is always compared too: a
    /// move must not bring them a branch.
    pub fn may_move_place(
        &self,
        place: &PlacePath,
        parent: &PlacePath,
        members: &[MemberRows],
    ) -> Result<(), Refusal> {
        self.may_act()?;
        for path in [place, parent] {
            if path.root() != self.rows.root {
                return Err(Refusal::PlaceNotFound {
                    place: path.place(),
                });
            }
        }
        if place.is_root() {
            return Err(Refusal::RootDoesNotMove);
        }
        if place.contains(parent) {
            return Err(Refusal::PlaceUnderItself);
        }
        let mut actor_rows = self.rows.clone();
        for row in &mut actor_rows.assignments {
            row.place = row.place.after_move(place, parent);
        }
        for row in &mut actor_rows.personal {
            row.place = row.place.after_move(place, parent);
        }
        let delegated_place = self
            .delegation
            .as_ref()
            .map(|delegated| delegated.place.after_move(place, parent));
        let actor_after = self.after_move(&actor_rows, delegated_place.as_ref());
        for before in members.iter().chain([self.rows]) {
            self.own_organization([before])?;
            let mut after = before.clone();
            for row in &mut after.assignments {
                row.place = row.place.after_move(place, parent);
            }
            for row in &mut after.personal {
                row.place = row.place.after_move(place, parent);
            }
            // Outside the branch nothing changes; inside, the paths of `before` are the old ones.
            let mut inside: BTreeSet<&[Uuid]> = BTreeSet::from([place.ids()]);
            let mut spots = vec![Spot {
                before: place.clone(),
                after: place.after_move(place, parent),
            }];
            for path in self.turning_points().chain(row_places(before)) {
                if place.contains(path) && inside.insert(path.ids()) {
                    spots.push(Spot {
                        before: path.clone(),
                        after: path.after_move(place, parent),
                    });
                }
            }
            self.compare_with(&actor_after, before, &after, &spots)?;
        }
        Ok(())
    }

    /// May the actor join two records of one person into `result`?
    ///
    /// The sign-in of `gone` moves to `kept`, so either of the two may gain: both are compared.
    pub fn may_merge(
        &self,
        kept: &MemberRows,
        gone: &MemberRows,
        result: &MemberRows,
        owners: &[MemberRows],
    ) -> Result<(), Refusal> {
        self.may_act()?;
        if kept.person_id != result.person_id || kept.person_id == gone.person_id {
            return Err(Refusal::DifferentPeople);
        }
        self.own_organization([kept, gone, result])?;
        if [kept, gone]
            .iter()
            .any(|rows| rows.person_id == self.rows.person_id)
        {
            return Err(Refusal::OwnRights);
        }
        self.check_owner(&[kept, gone], result, owners)?;
        for before in [kept, gone] {
            self.compare(before, result, &self.spots([before, result]))?;
        }
        Ok(())
    }

    fn may_act(&self) -> Result<(), Refusal> {
        self.standing().map_err(|_| Refusal::ActorInactive)
    }

    fn is_owner(&self) -> bool {
        self.owner.is_some() && self.delegation.is_none()
    }

    fn own_organization<'r>(
        &self,
        people: impl IntoIterator<Item = &'r MemberRows>,
    ) -> Result<(), Refusal> {
        for rows in people {
            if rows.root != self.rows.root {
                return Err(Refusal::PlaceNotFound { place: rows.root });
            }
            if let Some(foreign) = row_places(rows).find(|path| path.root() != rows.root) {
                return Err(Refusal::PlaceNotFound {
                    place: foreign.place(),
                });
            }
        }
        Ok(())
    }

    /// For what is given anew: neither unknown to this version nor retired.
    fn can_be_given(&self, codes: &[String]) -> Result<(), Refusal> {
        let permissions = self.catalog.unknown(codes);
        if permissions.is_empty() {
            Ok(())
        } else {
            Err(Refusal::UnknownPermissions { permissions })
        }
    }

    /// For a role as it is: a retired permission in it is no obstacle.
    fn all_known(&self, codes: &[String]) -> Result<(), Refusal> {
        let (_, permissions) = self.catalog.expand(codes);
        if permissions.is_empty() {
            Ok(())
        } else {
            Err(Refusal::UnknownPermissions { permissions })
        }
    }

    /// The whole role must be the actor's in the whole branch, whatever the person has already.
    fn may_hand_role(&self, after: &MemberRows, row: &AssignmentRow) -> Result<(), Refusal> {
        if row.role.is_owner {
            if !self.is_owner() {
                return Err(Refusal::OnlyOwner);
            }
            return if row.place.is_root() {
                Ok(())
            } else {
                Err(Refusal::OwnerOnlyAtRoot)
            };
        }
        self.all_known(&row.role.permissions)?;
        let blank = without_rows(after);
        let mut only_this = blank.clone();
        only_this.assignments.push(row.clone());
        self.compare(&blank, &only_this, &self.spots([&only_this]))
    }

    fn may_write_personal(&self, after: &MemberRows, row: &PersonalRow) -> Result<(), Refusal> {
        self.can_be_given(std::slice::from_ref(&row.permission))?;
        match row.effect {
            PersonalEffect::Deny => {
                if self.catalog.is_organization_wide(&row.permission) && !row.place.is_root() {
                    return Err(Refusal::DenyOnlyAtRoot {
                        permission: row.permission.clone(),
                    });
                }
                Ok(())
            }
            PersonalEffect::Add => {
                let blank = without_rows(after);
                let mut only_this = blank.clone();
                only_this.personal.push(row.clone());
                self.compare(&blank, &only_this, &self.spots([&only_this]))
            }
        }
    }

    /// Being an owner is more than having every permission this version knows.
    fn check_owner(
        &self,
        before: &[&MemberRows],
        after: &MemberRows,
        owners: &[MemberRows],
    ) -> Result<(), Refusal> {
        let ownership = Ownership::of(after, self.now);
        if before
            .iter()
            .any(|rows| Ownership::of(rows, self.now) != ownership)
            && !self.is_owner()
        {
            return Err(Refusal::OnlyOwner);
        }
        if ownership.until.is_some()
            && let Some(deny) = after
                .personal
                .iter()
                .find(|row| row.effect == PersonalEffect::Deny && row.term.is_live(self.now))
        {
            return Err(Refusal::OwnerHasDeny { row: deny.id });
        }
        if leaves_no_owner(before, ownership, self.rows.root, owners, self.now) {
            return Err(Refusal::LastOwner);
        }
        Ok(())
    }

    /// Places where the rights of these people or of the actor may turn, and the root.
    fn spots<'r>(&'r self, people: impl IntoIterator<Item = &'r MemberRows>) -> Vec<Spot> {
        // Where no row stands on the way, only organization-wide permissions work: the same as
        // at the root, and whatever stands at the root works everywhere.
        let root = PlacePath::of_root(self.rows.root);
        let mut seen = BTreeSet::from([root.ids()]);
        let mut paths = vec![&root];
        for path in people
            .into_iter()
            .flat_map(row_places)
            .chain(self.turning_points())
        {
            if seen.insert(path.ids()) {
                paths.push(path);
            }
        }
        let same = |path: &PlacePath| Spot {
            before: path.clone(),
            after: path.clone(),
        };
        paths.into_iter().map(same).collect()
    }

    fn compare(
        &self,
        before: &MemberRows,
        after: &MemberRows,
        spots: &[Spot],
    ) -> Result<(), Refusal> {
        self.compare_with(self, before, after, spots)
    }

    fn compare_with(
        &self,
        actor_after: &Rights<'_>,
        before: &MemberRows,
        after: &MemberRows,
        spots: &[Spot],
    ) -> Result<(), Refusal> {
        // Whoever had no access and gets it back gains everything at once, also when the person is
        // blocked or leaving and will work again once that is lifted.
        let returning = (after.is_active() && !before.is_active())
            || (after.membership == MembershipStatus::Active
                && before.membership != MembershipStatus::Active
                && after.person != PersonStatus::Erased);
        let nothing;
        let before = if returning {
            nothing = without_rows(before);
            &nothing
        } else {
            before
        };
        for moment in moments(self.now, [before, after]) {
            let was = Rights::of_member(self.catalog, before, moment);
            let becomes = Rights::of_member(self.catalog, after, moment);
            for spot in spots {
                let actor_has = self
                    .held_at(&spot.before)
                    .and(actor_after.held_at(&spot.after));
                let gained = becomes
                    .held_at(&spot.after)
                    .minus(was.held_at(&spot.before))
                    .minus(actor_has);
                if !gained.is_empty() {
                    return Err(Refusal::Exceeds {
                        person: before.person_id,
                        place: spot.before.place(),
                        permissions: self.catalog.codes_of(gained),
                    });
                }
                let unknown = unknown_gained(&was, &becomes, spot);
                if !unknown.is_empty() {
                    return Err(Refusal::UnknownPermissions {
                        permissions: unknown,
                    });
                }
            }
        }
        Ok(())
    }
}

/// Codes this version does not know that the person gains, or whose deny they lose.
fn unknown_gained(was: &Rights<'_>, becomes: &Rights<'_>, spot: &Spot) -> Vec<String> {
    if was.owner.is_some() || becomes.owner.is_some() {
        return Vec::new();
    }
    let had = was.unknown_granted_at(&spot.before);
    let has = becomes.unknown_granted_at(&spot.after);
    let was_denied = was.unknown_denied_at(&spot.before);
    let is_denied = becomes.unknown_denied_at(&spot.after);
    has.difference(&had)
        .chain(was_denied.difference(&is_denied))
        .map(|code| (*code).to_owned())
        .collect()
}

/// Now and every later moment when a row of these people ends.
fn moments<'r>(
    now: DateTime<Utc>,
    people: impl IntoIterator<Item = &'r MemberRows>,
) -> BTreeSet<DateTime<Utc>> {
    let mut moments = BTreeSet::from([now]);
    for rows in people {
        let terms = rows.assignments.iter().map(|row| &row.term);
        moments.extend(
            terms
                .chain(rows.personal.iter().map(|row| &row.term))
                .filter(|term| term.is_live(now))
                .filter_map(|term| term.expires_at),
        );
    }
    moments
}

fn row_places(rows: &MemberRows) -> impl Iterator<Item = &PlacePath> {
    let assigned = rows.assignments.iter().map(|row| &row.place);
    assigned.chain(rows.personal.iter().map(|row| &row.place))
}

fn without_rows(rows: &MemberRows) -> MemberRows {
    MemberRows {
        assignments: Vec::new(),
        personal: Vec::new(),
        ..rows.clone()
    }
}

/// What a row gives, apart from how long.
trait HandedRow {
    fn term(&self) -> &Term;
    fn gives_the_same(&self, other: &Self) -> bool;
}

impl HandedRow for AssignmentRow {
    fn term(&self) -> &Term {
        &self.term
    }

    fn gives_the_same(&self, other: &Self) -> bool {
        self.role == other.role && self.place == other.place
    }
}

impl HandedRow for PersonalRow {
    fn term(&self) -> &Term {
        &self.term
    }

    fn gives_the_same(&self, other: &Self) -> bool {
        self.permission == other.permission
            && self.effect == other.effect
            && self.place == other.place
    }
}

/// The same was already given for at least as long, so nothing is handed out.
fn is_kept<R: HandedRow>(row: &R, before: &[R], now: DateTime<Utc>) -> bool {
    before.iter().any(|old| {
        old.gives_the_same(row) && old.term().is_live(now) && old.term().outlasts(row.term())
    })
}

/// Whether the organization is left without a permanent owner when this person goes away.
///
/// `owners` are rows of everybody who has the owner role there, this person may be among them.
/// While somebody works as an owner, someone blocked, suspended or leaving does not count. When all
/// of them are blocked or leaving, the last one of those is the last owner: they may come back.
pub fn is_last_permanent_owner(
    person: &MemberRows,
    owners: &[MemberRows],
    now: DateTime<Utc>,
) -> bool {
    let nothing = Ownership {
        active: false,
        may_return: false,
        until: None,
    };
    leaves_no_owner(&[person], nothing, person.root, owners, now)
}

/// Whether an organization that had a permanent owner in `before` has none after the change: neither
/// one who works, when one worked before, nor one who may come back.
pub(crate) fn leaves_no_owner_between(
    before: &[&MemberRows],
    after: &[&MemberRows],
    root: Uuid,
    owners: &[MemberRows],
    now: DateTime<Utc>,
) -> bool {
    let after: Vec<Ownership> = after.iter().map(|rows| Ownership::of(rows, now)).collect();
    leaves_no_owner_for(before, &after, root, owners, now)
}

fn leaves_no_owner(
    before: &[&MemberRows],
    after: Ownership,
    root: Uuid,
    owners: &[MemberRows],
    now: DateTime<Utc>,
) -> bool {
    leaves_no_owner_for(before, &[after], root, owners, now)
}

fn leaves_no_owner_for(
    before: &[&MemberRows],
    after: &[Ownership],
    root: Uuid,
    owners: &[MemberRows],
    now: DateTime<Utc>,
) -> bool {
    let others = owners.iter().filter(|owner| {
        owner.root == root && before.iter().all(|rows| rows.person_id != owner.person_id)
    });
    let others: Vec<Ownership> = others.map(|owner| Ownership::of(owner, now)).collect();
    [Ownership::is_permanent, Ownership::is_kept_for_return]
        .into_iter()
        .any(|counts| {
            let was = before.iter().any(|rows| counts(&Ownership::of(rows, now)));
            was && !after.iter().any(counts) && !others.iter().any(counts)
        })
}

/// How the person is an owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ownership {
    active: bool,
    /// Works, or will when a block is lifted or an erasure is called off.
    may_return: bool,
    /// `None`: not an owner. `Some(None)`: an owner without an end.
    until: Option<Option<DateTime<Utc>>>,
}

impl Ownership {
    fn of(rows: &MemberRows, now: DateTime<Utc>) -> Self {
        let mut until: Option<Option<DateTime<Utc>>> = None;
        for row in rows.owner_rows(now) {
            until = Some(match (until, row.term.expires_at) {
                (None, end) => end,
                (Some(None), _) | (_, None) => None,
                (Some(Some(known)), Some(end)) => Some(known.max(end)),
            });
        }
        Self {
            active: until.is_some() && rows.is_active(),
            may_return: until.is_some()
                && rows.membership == MembershipStatus::Active
                && matches!(
                    rows.person,
                    PersonStatus::Active | PersonStatus::Blocked | PersonStatus::Leaving
                ),
            until,
        }
    }

    fn is_permanent(&self) -> bool {
        self.active && self.until == Some(None)
    }

    fn is_kept_for_return(&self) -> bool {
        self.may_return && self.until == Some(None)
    }
}
