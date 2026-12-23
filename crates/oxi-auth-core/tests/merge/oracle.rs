//! The oracle. It knows no `MergeRecord`: it looks at three pictures of all rows, before the
//! merge, right after it and now, and says how the rows must become.

use std::cmp::max;
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use oxi_auth_core::merge::{MembershipState, Strength};
use oxi_auth_core::rights::{PersonStatus, Rights};

use super::deal::By;
use super::world::{Id, OWNER, Rows, Term, World, catalog, spots, tree, uuid};

/// Names of the rules that forbid the action. Empty means that it is allowed.
pub type Broken = BTreeSet<&'static str>;

/// The rows before and after one merge.
#[derive(Debug, Clone)]
pub struct Picture {
    pub before: Rows,
    pub after: Rows,
    pub kept: Id,
    pub gone: Id,
    pub by: By,
    pub at: DateTime<Utc>,
    pub number: u64,
    pub undone: bool,
}

fn member_of(rows: &Rows, person: Id, org: Id) -> Option<Id> {
    let mut members = rows.members.iter();
    members
        .find(|(_, row)| row.person == person && row.org == org)
        .map(|(id, _)| *id)
}

/// Both memberships in every organization where the two people meet.
fn meetings(rows: &Rows, kept: Id, gone: Id) -> Vec<(Id, Id)> {
    let own = rows.members.iter().filter(|(_, row)| row.person == kept);
    own.filter_map(|(id, row)| Some((*id, member_of(rows, gone, row.org)?)))
        .collect()
}

fn owner_and_deny(rows: &Rows, member: Id, now: DateTime<Utc>) -> bool {
    let mut roles = rows.roles.values();
    let mut own = rows.own.values();
    roles.any(|row| row.member == member && row.role == OWNER && row.term.is_live(now))
        && own.any(|row| row.member == member && row.deny && row.term.is_live(now))
}

fn single_step(world: &World, person: Id) -> Strength {
    let known = world.rows.people[&person].sign_in;
    match (known.one_step, known.two_steps || known.passkey) {
        (true, _) => Strength::OneStep,
        (false, true) => Strength::Strong,
        (false, false) => Strength::Closed,
    }
}

pub fn forbids_merge(world: &World, kept: Id, gone: Id, by: &By) -> Broken {
    let rows = &world.rows;
    let mut broken = Broken::new();
    let pair = [kept, gone];
    for person in pair {
        let status = rows.people[&person].status;
        if !matches!(status, PersonStatus::Active | PersonStatus::Blocked) {
            broken.insert("record_closed");
        }
        let mut members = rows.members.values().filter(|row| row.person == person);
        if matches!(by, By::Admin(_)) && members.all(|row| row.state == MembershipState::Ended) {
            broken.insert("outside_administration");
        }
        if matches!(by, By::Themself { .. }) && single_step(world, person) == Strength::Closed {
            broken.insert("proof_missing");
        }
    }
    if single_step(world, kept) < single_step(world, gone) {
        broken.insert("weaker_sign_in");
    }
    if matches!(by, By::Themself { .. }) {
        let blocked = |person: &Id| rows.people[person].status == PersonStatus::Blocked;
        let suspended = meetings(rows, kept, gone)
            .iter()
            .flat_map(|(kept, gone)| [*kept, *gone])
            .any(|member| rows.members[&member].state == MembershipState::Suspended);
        if pair.iter().any(blocked) || suspended {
            broken.insert("administrator_needed");
        }
    }
    let joined = joined(rows, kept, gone, by, world.now);
    if meetings(rows, kept, gone)
        .iter()
        .any(|(member, _)| owner_and_deny(&joined, *member, world.now))
    {
        broken.insert("owner_has_deny");
    }
    broken
}

/// Rows after the merge, said as plainly as possible.
pub fn joined(rows: &Rows, kept: Id, gone: Id, by: &By, now: DateTime<Utc>) -> Rows {
    use MembershipState::{Active, Ended, Suspended};
    let keep = match by {
        By::Themself { keep } => keep.clone(),
        By::Admin(_) | By::Operator(_) => vec![],
    };
    let mut new = rows.clone();
    for (id, row) in &mut new.entrances {
        if row.owner == gone && row.verified {
            row.owner = kept;
            row.former = !keep.contains(id);
            row.primary = false;
        }
    }
    let shut = [kept, gone]
        .iter()
        .any(|person| rows.people[person].status == PersonStatus::Blocked);
    new.set_status(gone, PersonStatus::Merged, now);
    if shut {
        new.set_status(kept, PersonStatus::Blocked, now);
    }
    let meetings = meetings(rows, kept, gone);
    for (id, row) in &mut new.members {
        if row.person == gone && meetings.iter().all(|(_, theirs)| theirs != id) {
            row.person = kept;
        }
    }
    for (own, theirs) in meetings {
        let states = [own, theirs].map(|member| rows.members[&member].state);
        let result = if states.contains(&Suspended) {
            Suspended
        } else if states.contains(&Active) {
            Active
        } else {
            Ended
        };
        new.set_state(own, result, now);
        new.set_state(theirs, Ended, now);
        // Whoever demands stricter conditions of one of them demands them of the person.
        if rows.members[&theirs].strict {
            new.members.get_mut(&own).expect("a member").strict = true;
        }
        if rows.members[&theirs].only_from_trusted {
            new.members
                .get_mut(&own)
                .expect("a member")
                .only_from_trusted = true;
        }
        let pending = match (
            rows.members[&own].recovery_pending_since,
            rows.members[&theirs].recovery_pending_since,
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(only), None) | (None, Some(only)) => Some(only),
            (None, None) => None,
        };
        new.members
            .get_mut(&own)
            .expect("a member")
            .recovery_pending_since = pending;
        for row in new.roles.values_mut().filter(|row| row.term.is_live(now)) {
            if row.member == theirs {
                row.member = own;
            }
        }
        for row in new.own.values_mut().filter(|row| row.term.is_live(now)) {
            if row.member == theirs {
                row.member = own;
            }
        }
    }
    new
}

pub fn forbids_undo(world: &World, pictures: &[Picture], number: usize, by: &By) -> Broken {
    let picture = &pictures[number];
    let mut broken = Broken::new();
    if picture.undone {
        broken.insert("already_undone");
    }
    let people = [picture.kept, picture.gone];
    let later = pictures.iter().filter(|other| !other.undone);
    if later
        .filter(|other| other.number > picture.number)
        .any(|other| people.contains(&other.kept) || people.contains(&other.gone))
    {
        broken.insert("later_merge");
    }
    if world.now >= picture.at + chrono::Duration::days(30) {
        broken.insert("expired");
    }
    let status = |person: Id| world.rows.people[&person].status;
    let kept_open = matches!(
        status(picture.kept),
        PersonStatus::Active | PersonStatus::Blocked
    );
    if !kept_open || status(picture.gone) != PersonStatus::Merged {
        broken.insert("record_closed");
    }
    match by {
        By::Themself { .. } => {
            if !matches!(picture.by, By::Themself { .. })
                || status(picture.kept) == PersonStatus::Blocked
            {
                broken.insert("administrator_needed");
            }
            if single_step(world, picture.kept) == Strength::Closed {
                broken.insert("proof_missing");
            }
        }
        // Nothing but the state of the records themselves holds Operator.
        By::Operator(_) => {}
        By::Admin(_) => {
            let members = world.rows.members.values();
            let mut members = members.filter(|row| row.person == picture.kept);
            if members.all(|row| row.state == MembershipState::Ended) {
                broken.insert("outside_administration");
            }
            let (apart, _) = apart(world, picture);
            let meetings = meetings(&picture.before, picture.kept, picture.gone);
            if meetings
                .iter()
                .flat_map(|(own, theirs)| [*own, *theirs])
                .any(|member| owner_and_deny(&apart, member, world.now))
            {
                broken.insert("owner_has_deny");
            }
        }
    }
    broken
}

/// Rows after the undo without copies of denies, and the copies as `(row, membership)`.
pub fn apart(world: &World, picture: &Picture) -> (Rows, BTreeSet<(Id, Id)>) {
    let Picture {
        before,
        after,
        kept,
        gone,
        ..
    } = picture;
    let now = &world.rows;
    let mut new = now.clone();
    for (id, was) in &before.entrances {
        let put = &after.entrances[id];
        if put != was && now.entrances.get(id) == Some(put) {
            new.entrances.insert(*id, was.clone());
        }
    }
    let status = |rows: &Rows, person: &Id| rows.people[person].status;
    let stamp = |rows: &Rows, person: &Id| (status(rows, person), rows.people[person].changed_at);
    let at = world.clock();
    // Whatever was set since, even to the same value, was set by somebody and not by the merge.
    let touched = stamp(now, kept) != stamp(after, kept);
    if !touched {
        new.people.insert(*kept, before.people[kept].clone());
    }
    let sign_in = now.people[kept].sign_in;
    new.people.get_mut(kept).expect("a person").sign_in = sign_in;
    let was = &before.people[gone];
    if touched && status(now, kept) == PersonStatus::Blocked {
        new.set_status(*gone, PersonStatus::Blocked, at);
    } else {
        let person = new.people.get_mut(gone).expect("a person");
        (person.status, person.changed_at) = (was.status, was.changed_at);
    }
    for (id, was) in &before.members {
        let put = &after.members[id];
        if put.person != was.person && now.members[id].person == put.person {
            new.members.get_mut(id).expect("a member").person = was.person;
        }
    }
    let meetings: BTreeMap<Id, Id> = meetings(before, *kept, *gone).into_iter().collect();
    let member_stamp = |rows: &Rows, id: &Id| (rows.members[id].state, rows.members[id].changed_at);
    for (own, theirs) in &meetings {
        let touched = member_stamp(now, own) != member_stamp(after, own);
        let state = now.members[own].state;
        for id in [own, theirs] {
            let was = member_stamp(before, id);
            if touched && state != MembershipState::Active {
                new.set_state(*id, max(was.0, state), at);
            } else if member_stamp(now, id) == member_stamp(after, id) {
                let row = new.members.get_mut(id).expect("a member");
                (row.state, row.changed_at) = was;
            }
        }
    }
    for (own, theirs) in &meetings {
        let demands = |rows: &Rows| rows.members[own].strict;
        if demands(now) == demands(after) {
            new.members.get_mut(own).expect("a member").strict = demands(before);
        } else if demands(now) {
            // Set since the merge, for the whole person.
            new.members.get_mut(theirs).expect("a member").strict = true;
        }
        let trusted = |rows: &Rows| rows.members[own].only_from_trusted;
        if trusted(now) == trusted(after) {
            new.members
                .get_mut(own)
                .expect("a member")
                .only_from_trusted = trusted(before);
        } else if trusted(now) {
            new.members
                .get_mut(theirs)
                .expect("a member")
                .only_from_trusted = true;
        }
        let pending = |rows: &Rows| rows.members[own].recovery_pending_since;
        if pending(now) == pending(after) {
            new.members
                .get_mut(own)
                .expect("a member")
                .recovery_pending_since = pending(before);
        } else if let Some(since) = pending(now) {
            let theirs_row = new.members.get_mut(theirs).expect("a member");
            theirs_row.recovery_pending_since = match theirs_row.recovery_pending_since {
                Some(existing) => Some(existing.min(since)),
                None => Some(since),
            };
        }
    }
    for (id, was) in &before.roles {
        let (Some(put), Some(is)) = (after.roles.get(id), now.roles.get(id)) else {
            continue;
        };
        if put.member != was.member && is.member == put.member {
            new.roles.get_mut(id).expect("a role").member = was.member;
        }
    }
    for (id, was) in &before.own {
        let (Some(put), Some(is)) = (after.own.get(id), now.own.get(id)) else {
            continue;
        };
        if put.member != was.member && is.member == put.member {
            new.own.get_mut(id).expect("a row").member = was.member;
        }
    }
    // A row is new when right after the merge it was not there, did not work or worked shorter.
    let is_new = |term: Term, old: Option<Term>| {
        let old = old.filter(|old| old.is_live(picture.at));
        old.is_none_or(|old| lasts_longer(term, old))
    };
    let mut copies = BTreeSet::new();
    for (own, theirs) in &meetings {
        // Closed before the merge, and somebody has opened it since.
        let person_opened = status(before, kept) == PersonStatus::Blocked
            && status(now, kept) != PersonStatus::Blocked;
        let member_opened = before.members[own].state != MembershipState::Active
            && now.members[own].state == MembershipState::Active
            && member_stamp(now, own) != member_stamp(after, own);
        let opened = person_opened || member_opened;
        let mut given: BTreeSet<Id> = {
            let roles = now.roles.iter().map(|(id, row)| {
                let old = after.roles.get(id).map(|old| old.term);
                (row.member, row.term, old, new.roles[id].member)
            });
            let additions = now.own.iter().filter(|(_, row)| !row.deny);
            let additions = additions.map(|(id, row)| {
                let old = after.own.get(id).map(|old| old.term);
                (row.member, row.term, old, new.own[id].member)
            });
            roles
                .chain(additions)
                .filter(|(member, term, ..)| member == own && term.is_live(world.now))
                .filter(|(_, term, old, _)| is_new(*term, *old))
                .map(|(.., home)| home)
                .collect()
        };
        if opened {
            given.insert(*own);
        }
        for (id, old) in after
            .own
            .iter()
            .filter(|(_, row)| row.deny && row.member == *own)
        {
            // It would still work if nobody had touched it, and it does not, or not for so long.
            let untouched = old.term.is_live(picture.at) && old.term.is_live(world.now);
            let is = now.own[id].term;
            if untouched && (!is.is_live(world.now) || lasts_longer(old.term, is)) {
                given.insert(new.own[id].member);
            }
        }
        for (id, row) in &now.own {
            if row.member != *own || !row.deny || !row.term.is_live(world.now) {
                continue;
            }
            let old = after.own.get(id).map(|old| old.term);
            let home = new.own[id].member;
            let other = if home == *own { *theirs } else { *own };
            if is_new(row.term, old) || given.contains(&other) {
                copies.insert((*id, other));
            }
        }
    }
    // Whatever is left on a membership that is ended again is closed, and nothing is copied there.
    let ended = |rows: &Rows, member: &Id| rows.members[member].state == MembershipState::Ended;
    copies.retain(|(_, member)| !ended(&new, member));
    for member in meetings.iter().flat_map(|(own, theirs)| [*own, *theirs]) {
        if ended(&new, &member) {
            new.revoke_all(member, world.clock());
        }
    }
    (new, copies)
}

fn lasts_longer(term: Term, old: Term) -> bool {
    match (term.expires_at, old.expires_at) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(is), Some(was)) => is > was,
    }
}

/// What `person` holds at every spot of `org` while everybody and everything works.
pub fn holds(world: &World, person: Id, org: Id) -> BTreeMap<Id, BTreeSet<String>> {
    let catalog = catalog();
    let mut rows = world.member_rows(person, org);
    rows.person = PersonStatus::Active;
    rows.membership = oxi_auth_core::rights::MembershipStatus::Active;
    let rights = Rights::of_member(&catalog, &rows, world.now);
    let at = |spot| rights.permissions_at(&tree(org), uuid(spot));
    spots(org)
        .map(|spot| (spot, at(spot).into_iter().collect()))
        .into()
}
