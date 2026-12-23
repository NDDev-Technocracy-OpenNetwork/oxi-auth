//! What a merge leaves in the journals of the organizations.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{
    AuditActor, AuditCode, AuditEntry, AuditError, AuditResult, AuthAuditAction, Authorship, Detail,
};
use oxi_auth_core::delegation::Actor;
use oxi_auth_core::merge::{Change, MergeRecord};
use oxi_auth_core::ports::MergeAsker;
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use crate::db::{AuthTx, Identity};
use crate::store::record_audit_entry;

/// One entry for every organization where the joined record took part, about its own membership.
/// An organization that knew only the record that stays reads nothing: it would learn of the other.
pub(super) async fn journal(
    tx: &mut AuthTx<'_, Identity>,
    action: AuthAuditAction,
    by: &MergeAsker,
    record: &MergeRecord,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let acting = match by {
        MergeAsker::Themself { .. } => Actor::Person {
            person: record.kept,
        },
        MergeAsker::Administrator { actor, .. } => Actor::Person {
            person: actor.person_id,
        },
        MergeAsker::Operator { key } => Actor::Operator { key: *key },
    };
    let Authorship::Recorded(actor) = Authorship::from(&acting) else {
        return Ok(());
    };
    write_entries(tx, action, actor, record, now).await
}

/// System-authored entry written when post-restore erasure replay separates a crossing merge.
pub(super) async fn journal_system(
    tx: &mut AuthTx<'_, Identity>,
    action: AuthAuditAction,
    record: &MergeRecord,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    write_entries(tx, action, AuditActor::System, record, now).await
}

async fn write_entries(
    tx: &mut AuthTx<'_, Identity>,
    action: AuthAuditAction,
    actor: AuditActor,
    record: &MergeRecord,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    for (organization, membership) in memberships(record) {
        let entry = AuditEntry::new(organization, action.into(), AuditResult::Done, actor, now);
        let entry = detailed(entry, record, membership)
            .map_err(|err| AuthError::Serialization(err.to_string()))?;
        record_audit_entry(tx, &entry).await?;
    }
    Ok(())
}

/// Of the person who stays, by organization: the one that went over, or the one that took the
/// rights of the other.
fn memberships(record: &MergeRecord) -> BTreeMap<Uuid, Uuid> {
    let moved = record.changes.iter().filter_map(|change| match change {
        Change::MembershipOwner {
            id, organization, ..
        } => Some((*organization, *id)),
        _ => None,
    });
    let shared = record.shared.iter();
    moved
        .chain(shared.map(|shared| (shared.organization, shared.kept_membership)))
        .collect()
}

fn detailed(
    mut entry: AuditEntry,
    record: &MergeRecord,
    membership: Uuid,
) -> Result<AuditEntry, AuditError> {
    entry.target = Some(record.kept);
    entry
        .with_detail(AuditCode::try_from("merge")?, Detail::Id(record.id))?
        .with_detail(
            AuditCode::try_from("joined_record")?,
            Detail::Id(record.gone),
        )?
        .with_detail(AuditCode::try_from("membership")?, Detail::Id(membership))
}
