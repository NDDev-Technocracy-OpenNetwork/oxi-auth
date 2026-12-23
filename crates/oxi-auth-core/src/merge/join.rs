//! What goes over to the record that stays: entrances, memberships, roles and denies.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use uuid::Uuid;

use super::authority::Authority;
use super::change::{Change, KnownRow, Limit, MembershipState, Moved, SharedOrganization, stamped};
use super::flat::{Flat, Membership};
use super::record::{PersonRecord, Strength};
use super::refusal::RefusalCause;
use crate::rights::{MemberRows, PersonalEffect};

/// Two memberships in one organization.
pub(super) struct Pair<'f> {
    pub(super) kept: (Uuid, &'f Membership),
    pub(super) gone: (Uuid, &'f Membership),
}

impl Pair<'_> {
    /// Suspended at one record is suspended after the merge. Ended is not a punishment, the other
    /// membership goes on.
    pub(super) fn result(&self) -> MembershipState {
        match (self.kept.1.state, self.gone.1.state) {
            (MembershipState::Ended, other) | (other, MembershipState::Ended) => other,
            (kept, gone) => kept.max(gone),
        }
    }
}

/// Moves what was proven. Everything else stays behind: otherwise a merge would reserve an address
/// of a stranger that somebody has just typed in.
pub(super) fn move_entrances(
    kept: &PersonRecord,
    gone: &PersonRecord,
    authority: &Authority<'_>,
    changes: &mut Vec<Change>,
) -> Result<Vec<Uuid>, RefusalCause> {
    let (keep, proofs) = match *authority {
        Authority::Themself {
            proofs,
            keep_entrances,
        } => (keep_entrances, proofs),
        Authority::Administrator { .. } | Authority::Operator { .. } => (&[][..], &[][..]),
    };
    for entrance in keep {
        let known = gone.entrances.iter();
        let mut known = known.filter(|row| row.verified && !row.former);
        let proven = proofs
            .iter()
            .any(|proof| proof.record == gone.id && proof.entrances.contains(entrance));
        if !proven || !known.any(|row| row.id == *entrance) {
            return Err(RefusalCause::EntranceNotProven {
                entrance: *entrance,
            });
        }
        // The record is entered with a passkey only, a single step would be the easiest way.
        if kept.sign_in.strength() == Strength::Strong && !kept.sign_in.two_steps {
            return Err(RefusalCause::EntranceWeakens {
                entrance: *entrance,
            });
        }
    }
    let mut rows: Vec<_> = gone.entrances.iter().collect();
    rows.sort_unstable_by_key(|row| row.id);
    let mut left = Vec::new();
    for row in rows {
        if !row.verified {
            left.push(row.id);
            continue;
        }
        changes.push(Change::Entrance {
            id: row.id,
            kind: row.kind,
            person: Moved {
                before: gone.id,
                after: kept.id,
            },
            former: Moved {
                before: row.former,
                after: !keep.contains(&row.id),
            },
            primary: Moved {
                before: row.primary,
                after: false,
            },
        });
    }
    Ok(left)
}

/// Moves memberships of organizations where only the joined record was. Returns the shared ones.
pub(super) fn pair_memberships<'f>(
    flat: &'f Flat,
    kept: Uuid,
    gone: Uuid,
    changes: &mut Vec<Change>,
) -> Vec<Pair<'f>> {
    let of = |person: Uuid| -> BTreeMap<Uuid, (Uuid, &'f Membership)> {
        let all = flat.memberships.iter();
        all.filter(|(_, membership)| membership.person == person)
            .map(|(id, membership)| (membership.organization, (*id, membership)))
            .collect()
    };
    let theirs = of(kept);
    let mut pairs = Vec::new();
    for (organization, (id, membership)) in of(gone) {
        match theirs.get(&organization) {
            Some(own) => pairs.push(Pair {
                kept: *own,
                gone: (id, membership),
            }),
            None => changes.push(Change::MembershipOwner {
                id,
                organization,
                person: Moved {
                    before: gone,
                    after: kept,
                },
            }),
        }
    }
    pairs
}

/// Joins two memberships of one organization: the roles add up, no deny is lost.
pub(super) fn join_memberships(
    flat: &Flat,
    pair: &Pair<'_>,
    now: DateTime<Utc>,
    changes: &mut Vec<Change>,
) -> SharedOrganization {
    let organization = pair.kept.1.organization;
    let ((kept, kept_row), (gone, gone_row)) = (pair.kept, pair.gone);
    let result = pair.result();
    for (id, row, after) in [
        (kept, kept_row, result),
        (gone, gone_row, MembershipState::Ended),
    ] {
        let status = Moved {
            before: row.state,
            after,
        };
        changes.push(Change::MembershipStatus {
            id,
            organization,
            changed_at: stamped(&status, row.changed_at, now),
            status,
        });
    }
    for limit in Limit::joined(&kept_row.limits, &gone_row.limits) {
        changes.push(Change::MembershipLimit {
            id: kept,
            organization,
            limit,
        });
    }
    let over = Moved {
        before: gone,
        after: kept,
    };
    let mut rows = Vec::new();
    for (id, assignment) in &flat.assignments {
        if !assignment.row.term.is_live(now) || ![kept, gone].contains(&assignment.owner) {
            continue;
        }
        rows.push(KnownRow {
            id: *id,
            deny: false,
            expires_at: assignment.row.term.expires_at,
        });
        if assignment.owner == gone {
            changes.push(Change::AssignmentOwner {
                id: *id,
                organization,
                membership: over,
            });
        }
    }
    for (id, personal) in &flat.personal {
        if !personal.row.term.is_live(now) || ![kept, gone].contains(&personal.owner) {
            continue;
        }
        rows.push(KnownRow {
            id: *id,
            deny: personal.row.effect == PersonalEffect::Deny,
            expires_at: personal.row.term.expires_at,
        });
        if personal.owner == gone {
            changes.push(Change::PersonalOwner {
                id: *id,
                organization,
                membership: over,
            });
        }
    }
    SharedOrganization {
        organization,
        kept_membership: kept,
        gone_membership: gone,
        rows,
    }
}

/// An owner has no personal denies, and no deny is lost: such records are not joined.
pub(super) fn owner_without_denies(
    rows: &MemberRows,
    now: DateTime<Utc>,
) -> Result<(), RefusalCause> {
    let owner = rows
        .assignments
        .iter()
        .any(|row| row.role.is_owner && row.place.is_root() && row.term.is_live(now));
    let deny = rows
        .personal
        .iter()
        .find(|row| row.effect == PersonalEffect::Deny && row.term.is_live(now));
    match deny {
        Some(row) if owner => Err(RefusalCause::OwnerHasDeny {
            organization: rows.root,
            row: row.id,
        }),
        _ => Ok(()),
    }
}
