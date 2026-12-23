//! Projection of merge and separation plans into caller-scoped HTTP DTOs.

use oxi_auth_core::dto::{
    MergeConfirmFrom, MergeHistoryEntry, MergeNarrowedEntry, MergePlanResponse, MergeStayedEntry,
    SeparationPlanResponse,
};
use oxi_auth_core::merge::{Binding, Change, Draft, StayReason, Undo};
use oxi_auth_core::ports::StoredMerge;
use oxi_auth_core::rights::PersonStatus;
use uuid::Uuid;

use super::access::CallerRole;

pub(super) fn split_organizations(
    all: Vec<Uuid>,
    role: CallerRole,
    own_org: Uuid,
) -> (Vec<Uuid>, usize) {
    match role {
        CallerRole::Themself => (all, 0),
        CallerRole::Administrator => {
            let own: Vec<Uuid> = all.iter().copied().filter(|&org| org == own_org).collect();
            let other = all.len().saturating_sub(own.len());
            (own, other)
        }
    }
}

fn visible_org(role: CallerRole, own_org: Uuid, org: Uuid) -> bool {
    role == CallerRole::Themself || org == own_org
}

pub(super) fn plan_response(
    draft: &Draft,
    confirmation_needed: Option<MergeConfirmFrom>,
    role: CallerRole,
    own_org: Uuid,
) -> MergePlanResponse {
    let (organizations, other_organizations) =
        split_organizations(draft.organizations(), role, own_org);
    let entrances_moved = draft
        .changes()
        .filter(|change| matches!(change, Change::Entrance { .. }))
        .count();
    let narrowed = draft
        .narrowed()
        .iter()
        .filter(|entry| visible_org(role, own_org, entry.organization))
        .map(|entry| MergeNarrowedEntry {
            record: entry.record,
            organization: entry.organization,
            place: entry.place,
            permissions: entry.permissions.clone(),
        })
        .collect();
    MergePlanResponse {
        kept: draft.kept(),
        gone: draft.gone(),
        status: person_status_code(draft.status()).to_owned(),
        fingerprint: draft.fingerprint().clone(),
        confirmation_needed,
        entrances_moved,
        left_behind: draft.left_behind().to_vec(),
        organizations,
        other_organizations,
        narrowed,
    }
}

pub(super) fn separation_plan_response(
    merge_id: Uuid,
    undo: &Undo,
    role: CallerRole,
    own_org: Uuid,
) -> SeparationPlanResponse {
    let (organizations, other_organizations) =
        split_organizations(undo.organizations(), role, own_org);
    let stayed = undo
        .stays()
        .iter()
        .filter(|stayed| {
            stayed
                .row
                .organization()
                .is_none_or(|org| visible_org(role, own_org, org))
        })
        .map(|stayed| {
            let (row, id, organization) = binding_parts(stayed.row);
            MergeStayedEntry {
                row: row.to_owned(),
                id,
                organization,
                reason: stay_reason_code(stayed.reason).to_owned(),
            }
        })
        .collect();
    let denies_copied = undo
        .copies()
        .iter()
        .filter(|copy| visible_org(role, own_org, copy.organization))
        .count();
    let rows_revoked = undo
        .revokes()
        .iter()
        .filter(|binding| {
            binding
                .organization()
                .is_none_or(|org| visible_org(role, own_org, org))
        })
        .count();
    SeparationPlanResponse {
        merge_id,
        fingerprint: undo.fingerprint().clone(),
        gone_cannot_sign_in: undo.gone_cannot_sign_in(),
        organizations,
        other_organizations,
        stayed,
        denies_copied,
        rows_revoked,
    }
}

pub(super) fn history_entry(entry: StoredMerge) -> MergeHistoryEntry {
    MergeHistoryEntry {
        id: entry.id,
        number: entry.number,
        kept: entry.kept,
        gone: entry.gone,
        merged_at: entry.merged_at,
        undo_until: entry.undo_until,
        undone_at: entry.undone_at,
    }
}

const fn person_status_code(status: PersonStatus) -> &'static str {
    match status {
        PersonStatus::Active => "active",
        PersonStatus::Blocked => "blocked",
        PersonStatus::Merged => "merged",
        PersonStatus::Leaving => "leaving",
        PersonStatus::Erased => "erased",
        PersonStatus::Unrecognized => "unrecognized",
    }
}

const fn stay_reason_code(reason: StayReason) -> &'static str {
    match reason {
        StayReason::NotHere => "not_here",
        StayReason::ChangedLater => "changed_later",
    }
}

const fn binding_parts(binding: Binding) -> (&'static str, Uuid, Option<Uuid>) {
    match binding {
        Binding::Entrance { id, .. } => ("entrance", id, None),
        Binding::Membership { id, organization } => ("membership", id, Some(organization)),
        Binding::Assignment { id, organization } => ("assignment", id, Some(organization)),
        Binding::Personal { id, organization } => ("personal", id, Some(organization)),
    }
}
