//! Work handed to agents and receipts for its results (`DelegationStore`).
//!
//! Every command goes the same way: the queue of the organization, the lock of the subject, and
//! only then the clock, the rights, and the earlier rows. What was read before a lock may be
//! outdated once the lock is there. The decision itself is made in
//! [`oxi_auth_core::delegation`], and everything it returns is written by one function.

use oxi_auth_core::AuthResult;
use oxi_auth_core::audit::{AuthAuditAction, Detail};
use oxi_auth_core::delegation::{
    Acceptance, AcceptedState, Acting, AgentRow, AgentStatus, Answered, Asker, Cause, Delegation,
    DelegationOrder, Issue, IssueRequest, Receipt, ReceiptPage, ResultCommand, Revocation,
    SubjectName,
};
use oxi_auth_core::ports::DelegationStore;
use oxi_auth_core::rights::{Access, Confirmation, Question, Rights, auth};
use uuid::Uuid;

use super::PgAuthStore;
use super::agents::find_agent;
use super::roles::{rights_of, rights_of_membership, rights_of_service};
use crate::db::{AuthTx, Tenant};

mod journal;
mod rows;

use journal::{Deed, refuse, write_done};
pub(super) use journal::{code, detailed};
use rows::{
    Found, find_receipt, find_subject, lock_subject, receipts_between, write_accepted, write_issued,
};
pub(super) use rows::{all_written, find_delegation, subjects_under, write_ended, write_events};

/// Maximum receipts returned by one [`DelegationStore::receipts_after`] call.
const MAX_RECEIPTS_PAGE: u16 = 500;

impl DelegationStore for PgAuthStore {
    async fn delegate(
        &self,
        tenant_id: Uuid,
        order: DelegationOrder,
    ) -> AuthResult<Answered<Delegation>> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = delegate(&mut tx, order).await;
        tx.finish(result).await
    }

    async fn revoke_delegation(
        &self,
        tenant_id: Uuid,
        subject: SubjectName,
        delegation_id: Uuid,
        generation: i64,
        by: Asker,
    ) -> AuthResult<Answered<()>> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let which = (delegation_id, generation);
        let result = revoke_delegation(&mut tx, &subject, which, by).await;
        tx.finish(result).await
    }

    async fn accept_result(
        &self,
        tenant_id: Uuid,
        subject: SubjectName,
        permission: &str,
        command: ResultCommand,
        by: Asker,
    ) -> AuthResult<Answered<Receipt>> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = accept_result(&mut tx, &subject, permission, command, by).await;
        tx.finish(result).await
    }

    async fn may_work(
        &self,
        tenant_id: Uuid,
        subject: SubjectName,
        permission: &str,
        by: Asker,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let result = may_work(&mut tx, &subject, permission, by).await;
        tx.finish(result).await
    }

    async fn receipts_after(
        &self,
        tenant_id: Uuid,
        subject: SubjectName,
        applied: Option<AcceptedState>,
        limit: u16,
        reader: Asker,
    ) -> AuthResult<ReceiptPage> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let result = receipts_after(&mut tx, tenant_id, &subject, applied, limit, reader).await;
        tx.finish(result).await
    }
}

/// Hand the subject to an agent and end the delegation before it.
pub async fn delegate(
    tx: &mut AuthTx<'_, Tenant>,
    order: DelegationOrder,
) -> AuthResult<Answered<Delegation>> {
    let tenant_id = tx.tenant_id();
    tx.rely_on_rights().await?;
    let found = lock_subject(tx, tenant_id, &order.subject).await?;
    let catalog = tx.catalog();
    let place = order.subject.place;
    let held = rights_of(tx, tenant_id, order.delegator, &[place], found.now).await?;
    let question = Question {
        permission: auth::WORK_DELEGATE,
        place,
        confirmation: order.confirmation,
    };
    let access = held.check(&catalog, question);
    let known = find_delegation(tx, tenant_id, order.id).await?;
    // Of an agent of somebody else only the id is known, the same as of one that never was.
    let agent = find_agent(tx, tenant_id, order.agent)
        .await?
        .map_or_else(|| nobody(tenant_id, order.agent), |agent| agent.row);
    let request = IssueRequest {
        id: order.id,
        delegator: order.delegator,
        access,
        agent,
        permissions: order.permissions,
        expires_at: order.expires_at,
        confirmation: order.confirmation,
    };
    let by = Acting::Person {
        person: order.delegator,
        access: request.access.clone(),
    };
    let deed = Deed {
        action: AuthAuditAction::WorkDelegated,
        permission: auth::WORK_DELEGATE,
        session: order.session,
    };
    let issue = match found
        .row
        .issue(&catalog, request, known.as_ref(), found.now)
    {
        Ok(issue) => issue,
        Err(rejection) => return Err(refuse(tx, &found, deed, &by, rejection).await),
    };
    match issue {
        Issue::Issued(issued) => {
            let value = issued.delegation.clone();
            write_issued(tx, found.id, held.membership_id, *issued).await?;
            let permissions = value.permissions.iter().map(|one| code(one)).collect();
            let details = [
                ("delegation", Detail::Id(value.id)),
                ("generation", Detail::Number(value.generation)),
                ("agent", Detail::Id(value.agent)),
                ("permissions", Detail::Codes(permissions)),
            ];
            write_done(tx, &found, deed, &by, details).await?;
            Ok(Answered {
                value,
                repeated: false,
            })
        }
        Issue::Repeated(delegation) => Ok(Answered {
            value: *delegation,
            repeated: true,
        }),
    }
}

const fn nobody(organization: Uuid, id: Uuid) -> AgentRow {
    AgentRow {
        id,
        organization,
        status: AgentStatus::Unrecognized,
        times_disabled: 0,
    }
}

/// Take a delegation back, named by its id and its generation.
pub async fn revoke_delegation(
    tx: &mut AuthTx<'_, Tenant>,
    subject: &SubjectName,
    (delegation_id, generation): (Uuid, i64),
    by: Asker,
) -> AuthResult<Answered<()>> {
    let tenant_id = tx.tenant_id();
    tx.rely_on_rights().await?;
    let found = lock_subject(tx, tenant_id, subject).await?;
    let deed = Deed {
        action: AuthAuditAction::DelegationRevoked,
        permission: auth::WORK_DELEGATE,
        session: by.session(),
    };
    let by = acting(tx, tenant_id, &found, auth::WORK_DELEGATE, by).await?;
    let known = find_delegation(tx, tenant_id, delegation_id).await?;
    let revocation =
        match found
            .row
            .revoke(delegation_id, generation, &by, known.as_ref(), found.now)
        {
            Ok(revocation) => revocation,
            Err(rejection) => return Err(refuse(tx, &found, deed, &by, rejection).await),
        };
    let repeated = match revocation {
        Revocation::Ended(ended) => {
            let details = [
                ("delegation", Detail::Id(delegation_id)),
                ("generation", Detail::Number(generation)),
                ("agent", Detail::Id(ended.delegation.agent)),
            ];
            write_ended(tx, vec![(found.id, *ended)]).await?;
            write_done(tx, &found, deed, &by, details).await?;
            false
        }
        Revocation::AlreadyEnded => true,
    };
    Ok(Answered {
        value: (),
        repeated,
    })
}

/// Accept a result that starts from the last accepted state.
///
/// In a transaction of the project the receipt appears together with what the project writes.
pub async fn accept_result(
    tx: &mut AuthTx<'_, Tenant>,
    subject: &SubjectName,
    permission: &str,
    command: ResultCommand,
    by: Asker,
) -> AuthResult<Answered<Receipt>> {
    let tenant_id = tx.tenant_id();
    tx.rely_on_rights().await?;
    let found = lock_subject(tx, tenant_id, subject).await?;
    let deed = Deed {
        action: AuthAuditAction::ResultAccepted,
        permission,
        session: by.session(),
    };
    let by = acting(tx, tenant_id, &found, permission, by).await?;
    let known = find_receipt(tx, &found, command.key).await?;
    let acceptance = match found.row.accept(command, &by, known.as_ref(), found.now) {
        Ok(acceptance) => acceptance,
        Err(rejection) => return Err(refuse(tx, &found, deed, &by, rejection).await),
    };
    match acceptance {
        Acceptance::Accepted(accepted) => {
            let value = accepted.receipt.clone();
            write_accepted(tx, found.id, *accepted).await?;
            let details = [("receipt", Detail::Number(value.number))];
            write_done(tx, &found, deed, &by, details).await?;
            Ok(Answered {
                value,
                repeated: false,
            })
        }
        Acceptance::Repeated(receipt) => Ok(Answered {
            value: *receipt,
            repeated: true,
        }),
    }
}

/// May they work on the subject at this moment? To write something that relies on the answer, call
/// it after [`AuthTx::rely_on_rights`] in the transaction of the change.
pub async fn may_work(
    tx: &mut AuthTx<'_, Tenant>,
    subject: &SubjectName,
    permission: &str,
    by: Asker,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    let found = find_subject(tx, tenant_id, subject).await?;
    let deed = Deed {
        action: AuthAuditAction::AccessDenied,
        permission,
        session: by.session(),
    };
    let by = acting(tx, tenant_id, &found, permission, by).await?;
    match found.row.may_act(&by, found.now) {
        Ok(()) => Ok(()),
        Err(rejection) => Err(refuse(tx, &found, deed, &by, rejection).await),
    }
}

async fn receipts_after(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    subject: &SubjectName,
    applied: Option<AcceptedState>,
    limit: u16,
    reader: Asker,
) -> AuthResult<ReceiptPage> {
    let found = find_subject(tx, tenant_id, subject).await?;
    let deed = Deed {
        action: AuthAuditAction::AccessDenied,
        permission: auth::RECEIPTS_VIEW,
        session: reader.session(),
    };
    let reader = acting(tx, tenant_id, &found, auth::RECEIPTS_VIEW, reader).await?;
    // Receipts accepted since the subject was read are left for the next call.
    let receipts = receipts_between(tx, &found, applied, limit.clamp(1, MAX_RECEIPTS_PAGE)).await?;
    let reached = match found.row.catch_up(&reader, applied, &receipts) {
        Ok(reached) => reached,
        Err(rejection) => return Err(refuse(tx, &found, deed, &reader, rejection).await),
    };
    Ok(ReceiptPage {
        receipts,
        reached,
        last: found.row.accepted(),
    })
}

/// The one who asks together with what they may do at the place of the subject.
async fn acting(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    found: &Found,
    permission: &str,
    asker: Asker,
) -> AuthResult<Acting> {
    let catalog = tx.catalog();
    let place = found.row.key().place();
    let question = |confirmation| Question {
        permission,
        place,
        confirmation,
    };
    Ok(match asker {
        Asker::Person {
            person,
            confirmation,
            session: _,
        } => {
            let held = rights_of(tx, tenant_id, person, &[place], found.now).await?;
            Acting::Person {
                person,
                access: held.check(&catalog, question(confirmation)),
            }
        }
        Asker::Service { client_id } => {
            let held = rights_of_service(tx, tenant_id, &client_id, &[place], found.now).await?;
            Acting::Service {
                service: held.rows.person_id,
                access: held.check(&catalog, question(Confirmation::Absent)),
            }
        }
        Asker::Agent {
            agent,
            delegation,
            generation,
        } => {
            let access: Option<Access> = match (found.membership_id, found.row.rights_row()) {
                (Some(delegator), Some(row)) => {
                    let held =
                        rights_of_membership(tx, tenant_id, delegator, &[place], found.now).await?;
                    let rights = Rights::of_agent(&catalog, &held.rows, &row, held.at);
                    Some(rights.check(&held.places, question(Confirmation::Absent)))
                }
                _ => None,
            };
            Acting::Agent {
                agent,
                delegation,
                generation,
                access,
            }
        }
        Asker::Operator { key } => Acting::Operator { key },
        Asker::System => Acting::System,
    })
}

/// End every delegation the cause concerns. It is called in the transaction that suspends, ends, or
/// blocks, after the change is written. That transaction is alone in the queues of all these
/// organizations, so nobody hands out work meanwhile.
pub(super) async fn end_work<M>(
    tx: &mut AuthTx<'_, M>,
    organizations: &[Uuid],
    cause: Cause,
) -> AuthResult<()> {
    let ended = subjects_under(tx, organizations, cause)
        .await?
        .into_iter()
        .filter_map(|found| Some((found.id, found.row.end_by(cause, found.now)?)))
        .collect();
    write_ended(tx, ended).await
}

/// Close work for a batch of people while holding all their organization queues.
pub(super) async fn end_work_for_people<M>(
    tx: &mut AuthTx<'_, M>,
    organizations: &[Uuid],
    people: &[Uuid],
) -> AuthResult<()> {
    let ended = rows::subjects_of_people(tx, organizations, people)
        .await?
        .into_iter()
        .filter_map(|found| {
            let person = found.row.active()?.delegator;
            let cause = Cause::PersonBlocked { person };
            Some((found.id, found.row.end_by(cause, found.now)?))
        })
        .collect();
    write_ended(tx, ended).await
}
