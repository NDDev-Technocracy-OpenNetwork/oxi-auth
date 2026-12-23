//! What the audit log says about work of agents. A command writes its entry in its own transaction,
//! so a project that embeds the module gets it without doing anything.

use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditCode, AuditEntry, AuditResult, AuditSubject, AuthAuditAction,
    Detail,
};
use oxi_auth_core::delegation::{Acting, Rejection};
use oxi_auth_core::rights::Access;
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use super::rows::{Found, find_delegation};
use crate::db::{AuthTx, Tenant};
use crate::store::record_audit_entry;

/// What somebody does with a subject, and the permission it needs.
#[derive(Debug, Clone, Copy)]
pub(super) struct Deed<'a> {
    pub action: AuthAuditAction,
    pub permission: &'a str,
    pub session: Option<Uuid>,
}

/// It was done. `None` for Operator: the log of a client does not know what our key does.
pub(super) async fn write_done(
    tx: &mut AuthTx<'_, Tenant>,
    found: &Found,
    deed: Deed<'_>,
    by: &Acting,
    details: impl IntoIterator<Item = (&'static str, Detail)>,
) -> AuthResult<()> {
    let Some(actor) = author(tx, found, by).await? else {
        return Ok(());
    };
    let mut entry = about(found, deed, actor, AuditResult::Done);
    if let Some(Access::Allowed(source)) = access(by) {
        entry = entry.on_ground(code(deed.permission), *source);
    }
    record_audit_entry(tx, &detailed(entry, details)).await
}

/// It was not done. The entry stays although the transaction is undone, and nobody waits for it.
pub(super) async fn refuse(
    tx: &mut AuthTx<'_, Tenant>,
    found: &Found,
    deed: Deed<'_>,
    by: &Acting,
    rejection: Rejection,
) -> AuthError {
    // The refusal matters more than who exactly is behind an agent.
    let actor = author(tx, found, by)
        .await
        .unwrap_or(Some(AuditActor::Anonymous));
    if let Some(actor) = actor {
        let cause = rejection.for_journal();
        let result = if cause.is_about_rights() {
            AuditResult::Refused
        } else {
            AuditResult::Failed
        };
        let mut entry = about(found, deed, actor, result).because(code(cause.code()));
        if cause.is_missing_permission() {
            entry = entry.without(code(deed.permission));
        }
        let mut details = vec![];
        if let Acting::Agent {
            agent, delegation, ..
        } = by
        {
            details.push(("agent", Detail::Id(*agent)));
            details.push(("delegation", Detail::Id(*delegation)));
        }
        tx.note_refusal(detailed(entry, details));
    }
    rejection.into()
}

fn about(found: &Found, deed: Deed<'_>, actor: AuditActor, result: AuditResult) -> AuditEntry {
    let subject = found.row.key();
    let action = ActionCode::from(deed.action);
    let entry = AuditEntry::new(subject.organization(), action, result, actor, found.now)
        .in_session(deed.session)
        .at_place(subject.place());
    match AuditSubject::new(subject.kind(), subject.id()) {
        Ok(named) => entry.with_subject(named),
        Err(_) => entry,
    }
}

/// An agent is written with the person behind it. One that names a delegation of somebody else, or
/// none at all, has nobody behind it and is written as unknown, with its number in the details.
async fn author(
    tx: &mut AuthTx<'_, Tenant>,
    found: &Found,
    by: &Acting,
) -> AuthResult<Option<AuditActor>> {
    Ok(Some(match by {
        Acting::Person { person, .. } => AuditActor::Person { person: *person },
        Acting::Service { service, .. } => AuditActor::Service { service: *service },
        Acting::System => AuditActor::System,
        Acting::Operator { .. } => return Ok(None),
        Acting::Agent {
            agent, delegation, ..
        } => find_delegation(tx, found.row.key().organization(), *delegation)
            .await?
            .filter(|known| known.agent == *agent)
            .map_or(AuditActor::Anonymous, |known| AuditActor::Agent {
                agent: *agent,
                delegator: known.delegator,
                delegation: *delegation,
            }),
    }))
}

const fn access(by: &Acting) -> Option<&Access> {
    match by {
        Acting::Person { access, .. } | Acting::Service { access, .. } => Some(access),
        Acting::Agent { access, .. } => access.as_ref(),
        Acting::Operator { .. } | Acting::System => None,
    }
}

pub(in crate::store) fn code(text: &str) -> AuditCode {
    AuditCode::try_from(text).unwrap_or_else(|_| AuditCode::unreadable())
}

/// A detail that does not fit is left out: the entry itself matters more.
pub(in crate::store) fn detailed(
    entry: AuditEntry,
    details: impl IntoIterator<Item = (&'static str, Detail)>,
) -> AuditEntry {
    details.into_iter().fold(entry, |entry, (name, value)| {
        let fuller = entry.clone().with_detail(code(name), value);
        fuller.unwrap_or(entry)
    })
}
