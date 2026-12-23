//! The undo of a merge: what goes back, what stays and why.

use std::collections::BTreeSet;

use chrono::{DateTime, SubsecRound, Utc};
use serde::Serialize;
use uuid::Uuid;

use super::authority::Authority;
use super::change::{
    Binding, Change, Closing, MERGE_RECORD_FORMAT, MembershipState, MergeRecord, MergedBy, Moved,
    PersonState, SharedOrganization,
};
use super::event::{PersonsSeparated, bindings};
use super::fingerprint::{Fingerprint, Lines};
use super::flat::Flat;
use super::record::{MergeLink, PersonRecord};
use super::refusal::{Refusal, RefusalCause};
use crate::access_key::Warning;
use crate::rights::{PersonStatus, PersonalEffect, Term};

/// A stored merge and both records as they are now.
#[derive(Debug, Clone, Copy)]
pub struct UndoRequest<'a> {
    pub record: &'a MergeRecord,
    pub kept: &'a PersonRecord,
    pub gone: &'a PersonRecord,
    /// The whole history of both records, this merge included.
    pub links: &'a [MergeLink],
    pub authority: Authority<'a>,
    pub now: DateTime<Utc>,
}

/// A stored merge and both records as they are now, for undoing a crossing merge during
/// post-restore erasure replay.
#[derive(Debug, Clone, Copy)]
pub struct ReplayUndoRequest<'a> {
    pub record: &'a MergeRecord,
    pub kept: &'a PersonRecord,
    pub gone: &'a PersonRecord,
    /// The whole history of both records, this merge included.
    pub links: &'a [MergeLink],
    pub now: DateTime<Utc>,
}

/// Why a row of the merge stays where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StayReason {
    /// The person does not have it any more: deleted, or already somebody else's.
    NotHere,
    /// Somebody changed it after the merge.
    ChangedLater,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Stayed {
    #[serde(flatten)]
    pub row: Binding,
    pub reason: StayReason,
}

/// A deny that both records keep. The storage writes the same row to the other membership too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct DenyCopy {
    /// The row to copy.
    pub row: Uuid,
    pub organization: Uuid,
    pub to_membership: Uuid,
}

/// What an undo would do. Only the calculation makes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Undo {
    changes: Vec<Change>,
    stays: Vec<Stayed>,
    copies: Vec<DenyCopy>,
    revokes: Vec<Binding>,
    closes: Vec<Closing>,
    gone_cannot_sign_in: bool,
    warnings: Vec<Warning>,
    fingerprint: Fingerprint,
    event: PersonsSeparated,
}

/// Everything to write in one transaction, and the merge itself is marked as undone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Separation {
    pub changes: Vec<Change>,
    /// Written after `changes`, from the rows as they are now.
    pub copies: Vec<DenyCopy>,
    /// Written last: rows given after the merge on a membership that is ended again. They are
    /// revoked at `event.separated_at`, as with every membership that ends.
    pub revokes: Vec<Binding>,
    pub closes: Vec<Closing>,
    pub event: PersonsSeparated,
    /// See [`Merge::warnings`](super::Merge::warnings).
    pub warnings: Vec<Warning>,
}

impl Separation {
    /// Distinct organizations touched by this separation, sorted.
    pub fn organizations(&self) -> Vec<Uuid> {
        separation_organizations(
            &self.changes,
            &self.event.stayed,
            &self.copies,
            &self.revokes,
            &self.closes,
        )
    }
}

fn separation_organizations(
    changes: &[Change],
    stayed: &[Binding],
    copies: &[DenyCopy],
    revokes: &[Binding],
    closes: &[Closing],
) -> Vec<Uuid> {
    let mut orgs: BTreeSet<Uuid> = changes.iter().filter_map(Change::organization).collect();
    orgs.extend(stayed.iter().filter_map(Binding::organization));
    orgs.extend(copies.iter().map(|copy| copy.organization));
    orgs.extend(revokes.iter().filter_map(Binding::organization));
    orgs.extend(closes.iter().filter_map(|closing| match *closing {
        Closing::Delegations { organization, .. } => organization,
        Closing::Sessions { .. } | Closing::Codes { .. } => None,
    }));
    orgs.into_iter().collect()
}

impl Undo {
    /// The plan of the undo, or why it is not possible.
    pub fn new(request: &UndoRequest<'_>) -> Result<Self, Refusal> {
        Ok(plan(request)?)
    }

    /// Compute and settle an undo for post-restore erasure replay.
    ///
    /// Runs the same row-restoration logic as [`Self::new`] without checking interactive authority
    /// or `record.undo_until`, and allows `kept` to be [`PersonStatus::Leaving`]
    /// in the restored copy.
    pub fn for_replay(request: &ReplayUndoRequest<'_>) -> Result<Separation, Refusal> {
        Ok(plan_for_replay(request)?)
    }

    /// Rows that will be written. `before` in them is the value that stands there now.
    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    pub fn stays(&self) -> &[Stayed] {
        &self.stays
    }

    pub fn copies(&self) -> &[DenyCopy] {
        &self.copies
    }

    /// Roles and personal rows that are revoked, because their membership is ended again.
    pub fn revokes(&self) -> &[Binding] {
        &self.revokes
    }

    pub fn closes(&self) -> &[Closing] {
        &self.closes
    }

    /// The separated record will have neither an address nor a passkey. A warning, not a refusal:
    /// an administrator can give it an address.
    pub fn gone_cannot_sign_in(&self) -> bool {
        self.gone_cannot_sign_in
    }

    /// See [`Merge::warnings`](super::Merge::warnings).
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }

    /// Distinct organizations touched by this separation plan, sorted.
    pub fn organizations(&self) -> Vec<Uuid> {
        separation_organizations(
            &self.changes,
            &self.event.stayed,
            &self.copies,
            &self.revokes,
            &self.closes,
        )
    }

    pub fn fingerprint(&self) -> &Fingerprint {
        &self.fingerprint
    }

    /// The last step, under the lock: `self` comes from fresh rows. If the data changed since
    /// `shown`, the plan comes back to be shown again.
    pub fn settle(self, shown: &Fingerprint) -> Result<Separation, Box<Self>> {
        if self.fingerprint != *shown {
            return Err(Box::new(self));
        }
        Ok(Separation {
            changes: self.changes,
            copies: self.copies,
            revokes: self.revokes,
            closes: self.closes,
            event: self.event,
            warnings: self.warnings,
        })
    }
}

/// What goes back and what stays, while the changes of the merge are looked through.
#[derive(Default)]
struct Way {
    changes: Vec<Change>,
    stays: BTreeSet<Stayed>,
}

impl Way {
    fn decide(&mut self, row: Binding, found: bool, back: Option<Change>) {
        match back {
            Some(change) => self.changes.push(change),
            None => {
                let reason = if found {
                    StayReason::ChangedLater
                } else {
                    StayReason::NotHere
                };
                self.stays.insert(Stayed { row, reason });
            }
        }
    }
}

struct ComputedUndo {
    changes: Vec<Change>,
    stays: Vec<Stayed>,
    copies: Vec<DenyCopy>,
    revokes: Vec<Binding>,
    closes: Vec<Closing>,
    event: PersonsSeparated,
    after: Flat,
}

fn compute_undo(record: &MergeRecord, before: &Flat, now: DateTime<Utc>) -> ComputedUndo {
    let mut way = Way::default();
    people_back(record, before, now, &mut way);
    memberships_back(record, before, now, &mut way);
    for change in &record.changes {
        row_back(change, before, &mut way);
    }

    let mut after = before.clone();
    for change in &way.changes {
        after.apply(change);
    }
    let mut copies = lasting_denies(record, before, now);
    copies.retain(|copy| {
        let to = after.memberships.get(&copy.to_membership);
        to.is_some_and(|membership| membership.state != MembershipState::Ended)
    });
    let revokes = after.open_rows_of_ended(now);
    revokes.iter().for_each(|row| after.revoke(row, now));
    for copy in &copies {
        after.copy_deny(copy.row, copy.to_membership);
    }

    let closes = closings(record, &way.changes);
    let stays: Vec<Stayed> = way.stays.into_iter().collect();
    let changes = way.changes;
    let event = PersonsSeparated {
        merge: record.id,
        number: record.number,
        kept: record.kept,
        gone: record.gone,
        absorbed: record.absorbed.clone(),
        returned: bindings(&changes),
        stayed: stays.iter().map(|stayed| stayed.row).collect(),
        separated_at: now,
    };

    ComputedUndo {
        changes,
        stays,
        copies,
        revokes,
        closes,
        event,
        after,
    }
}

fn plan(request: &UndoRequest<'_>) -> Result<Undo, RefusalCause> {
    let UndoRequest {
        record,
        kept,
        gone,
        links,
        authority,
        ..
    } = *request;
    let now = request.now.trunc_subsecs(6);
    if kept.id != record.kept || gone.id != record.gone || kept.id == gone.id {
        return Err(RefusalCause::WrongRecord);
    }
    let before = Flat::new([kept, gone], now)?;
    // Rights first: whoever has none learns nothing about the history.
    if matches!(authority, Authority::Themself { .. }) {
        authority.has_proven(kept.id, kept.sign_in.strength())?;
        // An administrator may have joined the records exactly to keep a deny on both.
        if record.by != MergedBy::Themself || kept.status == PersonStatus::Blocked {
            return Err(RefusalCause::AdministratorNeeded);
        }
    } else {
        authority.covers(&before, kept.id)?;
    }
    in_turn(record, links)?;
    readable(record)?;
    if now >= record.undo_until {
        return Err(RefusalCause::Expired {
            until: record.undo_until,
        });
    }
    for (person, open) in [
        (
            kept,
            matches!(kept.status, PersonStatus::Active | PersonStatus::Blocked),
        ),
        (gone, gone.status == PersonStatus::Merged),
    ] {
        if !open {
            return Err(RefusalCause::RecordClosed {
                record: person.id,
                status: person.status,
            });
        }
    }

    let computed = compute_undo(record, &before, now);
    authority.may_undo(&before, &computed.after, kept.id, gone.id)?;

    let warnings = authority.left_without_owner(&before, &computed.after, [kept.id, gone.id], now);
    let mut entrances = computed.after.entrances.values();
    let gone_cannot_sign_in = !gone.sign_in.passkey
        && !entrances.any(|entrance| {
            entrance.owner == gone.id && entrance.row.verified && !entrance.row.former
        });
    let mut lines = Lines::default();
    lines.add("undo", &record.id);
    lines.add("by", &authority.merged_by());
    computed
        .changes
        .iter()
        .for_each(|row| lines.add_change(row));
    computed
        .stays
        .iter()
        .for_each(|stayed| lines.add("stay", stayed));
    computed
        .copies
        .iter()
        .for_each(|copy| lines.add("copy", copy));
    computed
        .revokes
        .iter()
        .for_each(|row| lines.add("revoke", row));
    lines.add("cannot_sign_in", &gone_cannot_sign_in);
    lines.add_rows_of(&computed.after, gone.id, now);

    Ok(Undo {
        event: computed.event,
        changes: computed.changes,
        stays: computed.stays,
        copies: computed.copies,
        revokes: computed.revokes,
        closes: computed.closes,
        gone_cannot_sign_in,
        warnings,
        fingerprint: lines.finish(),
    })
}

fn plan_for_replay(request: &ReplayUndoRequest<'_>) -> Result<Separation, RefusalCause> {
    let ReplayUndoRequest {
        record,
        kept,
        gone,
        links,
        ..
    } = *request;
    let now = request.now.trunc_subsecs(6);
    if kept.id != record.kept || gone.id != record.gone || kept.id == gone.id {
        return Err(RefusalCause::WrongRecord);
    }
    let before = Flat::new([kept, gone], now)?;
    in_turn(record, links)?;
    readable(record)?;
    for (person, open) in [
        (
            kept,
            matches!(
                kept.status,
                PersonStatus::Active | PersonStatus::Blocked | PersonStatus::Leaving
            ),
        ),
        (gone, gone.status == PersonStatus::Merged),
    ] {
        if !open {
            return Err(RefusalCause::RecordClosed {
                record: person.id,
                status: person.status,
            });
        }
    }

    let computed = compute_undo(record, &before, now);
    Ok(Separation {
        changes: computed.changes,
        copies: computed.copies,
        revokes: computed.revokes,
        closes: computed.closes,
        event: computed.event,
        warnings: Vec::new(),
    })
}

/// Merges are undone from the last one.
fn in_turn(record: &MergeRecord, links: &[MergeLink]) -> Result<(), RefusalCause> {
    let own = links
        .iter()
        .find(|link| link.merge == record.id)
        .ok_or(RefusalCause::WrongRecord)?;
    if own.undone {
        return Err(RefusalCause::AlreadyUndone);
    }
    let pair = [record.kept, record.gone];
    let later = links
        .iter()
        .filter(|link| !link.undone && link.number > record.number)
        .filter(|link| pair.contains(&link.kept) || pair.contains(&link.gone))
        .max_by_key(|link| link.number);
    match later {
        Some(link) => Err(RefusalCause::LaterMerge { merge: link.merge }),
        None => Ok(()),
    }
}

/// A part that this version does not understand must not be skipped: it would never go back.
fn readable(record: &MergeRecord) -> Result<(), RefusalCause> {
    if record.format != MERGE_RECORD_FORMAT {
        return Err(RefusalCause::UnknownFormat {
            format: record.format,
        });
    }
    if let MergedBy::Unrecognized(value) = &record.by {
        let by = value.get("by").and_then(serde_json::Value::as_str);
        return Err(RefusalCause::UnknownActor {
            by: by.map(str::to_owned),
        });
    }
    for change in &record.changes {
        if let Change::Unrecognized(value) = change {
            let name = value.get("change").and_then(serde_json::Value::as_str);
            return Err(RefusalCause::UnknownChange {
                change: name.map(str::to_owned),
            });
        }
    }
    Ok(())
}

/// A block made after the merge stays on both records: otherwise the undo would open the second
/// record to somebody who was shut out.
fn people_back(record: &MergeRecord, flat: &Flat, now: DateTime<Utc>, way: &mut Way) {
    let mut blocked_later = false;
    for change in &record.changes {
        let Change::PersonStatus {
            person,
            status,
            changed_at,
        } = change
        else {
            continue;
        };
        let (Some(known), Some(current)) = (flat.people.get(person), flat.state_of(*person)) else {
            continue;
        };
        let back = status
            .undo(&current)
            .zip(changed_at.undo(&known.changed_at));
        if *person == record.kept {
            blocked_later = back.is_none() && current == PersonState::Blocked;
        }
        let Some((mut status, mut changed_at)) = back.filter(|(status, _)| status.is_changed())
        else {
            continue;
        };
        if *person == record.gone && blocked_later {
            status.after = PersonState::Blocked;
            changed_at.after = now;
        }
        way.changes.push(Change::PersonStatus {
            person: *person,
            status,
            changed_at,
        });
    }
}

/// The same for a shared organization: a membership suspended or ended after the merge is
/// suspended or ended at both.
fn memberships_back(record: &MergeRecord, flat: &Flat, now: DateTime<Utc>, way: &mut Way) {
    for shared in &record.shared {
        // `None` when somebody has set the status since, even to the same one.
        let back = |id: Uuid| {
            let (status, changed_at) = recorded(record, id)?;
            let known = flat.memberships.get(&id)?;
            status
                .undo(&known.state)
                .zip(changed_at.undo(&known.changed_at))
        };
        let closed_later = flat
            .memberships
            .get(&shared.kept_membership)
            .filter(|_| back(shared.kept_membership).is_none())
            .map(|known| known.state)
            .filter(|state| *state != MembershipState::Active);
        for id in [shared.kept_membership, shared.gone_membership] {
            let Some((status, _)) = recorded(record, id) else {
                continue;
            };
            let row = Binding::Membership {
                id,
                organization: shared.organization,
            };
            let Some(known) = flat.memberships.get(&id) else {
                way.decide(row, false, None);
                continue;
            };
            let (status, changed_at) = match (closed_later, back(id)) {
                (Some(closed), _) => (
                    Moved {
                        before: known.state,
                        after: status.before.max(closed),
                    },
                    Moved {
                        before: known.changed_at,
                        after: now,
                    },
                ),
                (None, Some(back)) => back,
                (None, None) => {
                    if known.state != status.before {
                        way.decide(row, true, None);
                    }
                    continue;
                }
            };
            if status.is_changed() {
                way.changes.push(Change::MembershipStatus {
                    id,
                    organization: shared.organization,
                    status,
                    changed_at,
                });
            }
        }
        limits_back(record, shared, flat, way);
    }
}

/// Every demand on its own: one that somebody has changed since does not keep the others.
fn limits_back(record: &MergeRecord, shared: &SharedOrganization, flat: &Flat, way: &mut Way) {
    let pair = [shared.kept_membership, shared.gone_membership];
    let [Some(kept), Some(gone)] = pair.map(|id| flat.memberships.get(&id)) else {
        return;
    };
    for change in &record.changes {
        let Change::MembershipLimit { id, limit, .. } = change else {
            continue;
        };
        if *id != shared.kept_membership {
            continue;
        }
        let back = limit.back(&kept.limits, &gone.limits);
        for (id, limit) in pair.into_iter().zip(back) {
            way.changes
                .extend(limit.map(|limit| Change::MembershipLimit {
                    id,
                    organization: shared.organization,
                    limit,
                }));
        }
    }
}

type RecordedState = (Moved<MembershipState>, Moved<DateTime<Utc>>);

fn recorded(record: &MergeRecord, membership: Uuid) -> Option<RecordedState> {
    record.changes.iter().find_map(|change| match change {
        Change::MembershipStatus {
            id,
            status,
            changed_at,
            ..
        } if *id == membership => Some((*status, *changed_at)),
        _ => None,
    })
}

/// Entrances, whole memberships and rows of shared organizations.
fn row_back(change: &Change, flat: &Flat, way: &mut Way) {
    let Some(row) = change.binding() else {
        return;
    };
    match change {
        Change::Entrance {
            id,
            kind,
            person,
            former,
            primary,
        } => {
            let current = flat.entrances.get(id);
            let back = current.and_then(|current| {
                Some(Change::Entrance {
                    id: *id,
                    kind: *kind,
                    person: person.undo(&current.owner)?,
                    former: former.undo(&current.row.former)?,
                    primary: primary.undo(&current.row.primary)?,
                })
            });
            way.decide(row, current.is_some(), back);
        }
        Change::MembershipOwner {
            id,
            organization,
            person,
        } => {
            let current = flat.memberships.get(id);
            let back = current.and_then(|current| person.undo(&current.person));
            let back = back.map(|person| Change::MembershipOwner {
                id: *id,
                organization: *organization,
                person,
            });
            way.decide(row, current.is_some(), back);
        }
        Change::AssignmentOwner {
            id,
            organization,
            membership,
        } => {
            let current = flat.assignments.get(id);
            let back = current.and_then(|current| membership.undo(&current.owner));
            let back = back.map(|membership| Change::AssignmentOwner {
                id: *id,
                organization: *organization,
                membership,
            });
            way.decide(row, current.is_some(), back);
        }
        Change::PersonalOwner {
            id,
            organization,
            membership,
        } => {
            let current = flat.personal.get(id);
            let back = current.and_then(|current| membership.undo(&current.owner));
            let back = back.map(|membership| Change::PersonalOwner {
                id: *id,
                organization: *organization,
                membership,
            });
            way.decide(row, current.is_some(), back);
        }
        // Decided together, by `people_back` and `memberships_back`.
        Change::PersonStatus { .. }
        | Change::MembershipStatus { .. }
        | Change::MembershipLimit { .. }
        | Change::Unrecognized(_) => {}
    }
}

/// Denies that both records keep: the row stays with one of them and is copied to the other.
///
/// A deny made or prolonged after the merge was meant for the whole person. An older one goes to
/// the other record too, if that record keeps something given after the merge: a new or prolonged
/// role, a lifted or shortened deny, a membership or a person that was closed before and is open
/// now. It was given to somebody who had this deny.
fn lasting_denies(record: &MergeRecord, flat: &Flat, now: DateTime<Utc>) -> Vec<DenyCopy> {
    let goes_back: BTreeSet<Uuid> = record
        .changes
        .iter()
        .filter_map(|change| match change {
            Change::AssignmentOwner { id, .. } | Change::PersonalOwner { id, .. } => Some(*id),
            _ => None,
        })
        .collect();
    let person_opened = record.changes.iter().any(|change| {
        matches!(change, Change::PersonStatus { person, status, .. }
            if *person == record.kept
                && status.before == PersonState::Blocked
                && flat.state_of(*person) == Some(PersonState::Active))
    });
    let mut copies = Vec::new();
    for shared in &record.shared {
        // Closed at this record before the merge. The merge itself could open it, a person later too.
        let membership_opened = recorded(record, shared.kept_membership)
            .zip(flat.memberships.get(&shared.kept_membership))
            .is_some_and(|((status, changed_at), known)| {
                status.before != MembershipState::Active
                    && known.state == MembershipState::Active
                    && known.changed_at != changed_at.after
            });
        let opened = person_opened || membership_opened;
        let home = |id: &Uuid| {
            if goes_back.contains(id) {
                shared.gone_membership
            } else {
                shared.kept_membership
            }
        };
        let here = |owner: Uuid, term: &Term| owner == shared.kept_membership && term.is_live(now);
        let roles = flat.assignments.iter();
        let roles = roles
            .filter(|(_, role)| here(role.owner, &role.row.term))
            .map(|(id, role)| (id, role.row.term.expires_at));
        let personal = flat.personal.iter();
        let personal = personal.filter(|(_, row)| here(row.owner, &row.row.term));
        let (denies, additions): (Vec<_>, Vec<_>) =
            personal.partition(|(_, row)| row.row.effect == PersonalEffect::Deny);
        let additions = additions
            .into_iter()
            .map(|(id, row)| (id, row.row.term.expires_at));
        let lifted = shared.rows.iter().filter(|known| {
            let term = flat.personal.get(&known.id).map(|row| row.row.term);
            let still = Term {
                expires_at: known.expires_at,
                revoked_at: None,
            };
            // A deny that ran out by itself was not lifted by anybody.
            let whole = term.is_some_and(|term| {
                term.revoked_at.is_none()
                    && match (term.expires_at, known.expires_at) {
                        (None, _) => true,
                        (Some(_), None) => false,
                        (Some(is), Some(was)) => is >= was,
                    }
            });
            known.deny && still.is_live(now) && !whole
        });
        let given_later: BTreeSet<Uuid> = roles
            .chain(additions)
            .filter(|(id, expires_at)| shared.is_later(**id, *expires_at))
            .map(|(id, _)| home(id))
            .chain(lifted.map(|known| home(&known.id)))
            .chain(opened.then_some(shared.kept_membership))
            .collect();
        for (id, deny) in denies {
            let other = if home(id) == shared.kept_membership {
                shared.gone_membership
            } else {
                shared.kept_membership
            };
            if shared.is_later(*id, deny.row.term.expires_at) || given_later.contains(&other) {
                copies.push(DenyCopy {
                    row: *id,
                    organization: shared.organization,
                    to_membership: other,
                });
            }
        }
    }
    copies.sort_unstable();
    copies
}

/// Both people sign in again. Work handed to agents stops where the rights were split.
fn closings(record: &MergeRecord, changes: &[Change]) -> Vec<Closing> {
    let mut closes = BTreeSet::new();
    for person in [record.kept, record.gone] {
        closes.insert(Closing::Sessions { person });
        closes.insert(Closing::Codes { person });
    }
    let moved = changes.iter().filter_map(|change| match change {
        Change::MembershipOwner { organization, .. } => Some(*organization),
        _ => None,
    });
    let shared = record.shared.iter().map(|shared| shared.organization);
    for organization in moved.chain(shared) {
        closes.insert(Closing::Delegations {
            person: record.kept,
            organization: Some(organization),
        });
    }
    closes.into_iter().collect()
}
