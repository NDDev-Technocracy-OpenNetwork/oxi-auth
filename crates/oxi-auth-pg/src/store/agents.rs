//! Agents of an organization (`AgentStore`).

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use oxi_auth_core::access_key::KeyRow;
use oxi_auth_core::audit::{AuditActor, AuditEntry, AuditResult, AuthAuditAction, Detail};
use oxi_auth_core::delegation::{AgentRow, Asker, Cause, DisabledAgent, SubjectKey, SubjectRow};
use oxi_auth_core::ports::{AgentStore, NewAgent, StoredAgent};
use oxi_auth_core::rights::{Access, Confirmation, Question, auth};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::access_keys::key_of_agent;
use super::delegations::{
    code, detailed, find_delegation, subjects_under, write_ended, write_events,
};
use super::roles::{rights_of, rights_of_service};
use super::{PgAuthStore, record_audit_entry};
use crate::db::{AuthTx, Tenant, map_pg_err};

/// Maximum agents permitted per organization.
const MAX_AGENTS_PER_ORG: i64 = 1_000;
impl AgentStore for PgAuthStore {
    async fn add_agent(&self, tenant_id: Uuid, agent: NewAgent, by: Asker) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = add_agent(&mut tx, agent, by).await;
        tx.finish(result).await
    }

    async fn disable_agent(&self, tenant_id: Uuid, agent_id: Uuid, by: Asker) -> AuthResult<bool> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = disable_agent(&mut tx, agent_id, by).await;
        tx.finish(result).await
    }

    async fn enable_agent(&self, tenant_id: Uuid, agent_id: Uuid, by: Asker) -> AuthResult<bool> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = enable_agent(&mut tx, agent_id, by).await;
        tx.finish(result).await
    }

    async fn agents_of(&self, tenant_id: Uuid) -> AuthResult<Vec<StoredAgent>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, name, status, times_disabled FROM agent
            WHERE tenant_id = $1 ORDER BY id
            "#,
        )
        .bind(tenant_id)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.iter().map(decode_agent).collect()
    }

    async fn agent_with_key(
        &self,
        tenant_id: Uuid,
        agent_id: Uuid,
        key_id: Uuid,
    ) -> AuthResult<Option<(AgentRow, KeyRow)>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        tx.rely_on_rights().await?;
        let found = match find_agent(&mut tx, tenant_id, agent_id).await? {
            Some(agent) => key_of_agent(&mut tx, agent_id, key_id)
                .await?
                .map(|key| (agent.row, key)),
            None => None,
        };
        tx.commit().await?;
        Ok(found)
    }
}

pub async fn add_agent(tx: &mut AuthTx<'_, Tenant>, agent: NewAgent, by: Asker) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    tx.rely_on_rights().await?;
    let now = clock(tx).await?;
    let entry = may_manage(tx, tenant_id, AuthAuditAction::AgentAdded, by, now).await?;
    let name = agent.validate()?;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM agent WHERE tenant_id = $1")
        .bind(tenant_id)
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)?;
    if count >= MAX_AGENTS_PER_ORG {
        return Err(AuthError::Conflict(format!(
            "maximum of {MAX_AGENTS_PER_ORG} agents per organization reached"
        )));
    }
    sqlx::query(
        r#"
        INSERT INTO agent (id, tenant_id, name, created_at, updated_at)
        VALUES ($1, $2, $3, $4, $4)
        "#,
    )
    .bind(agent.id)
    .bind(tenant_id)
    .bind(name)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    write_about(tx, entry, agent.id).await
}

/// Stop the agent and end everything it was doing. `false` when it was disabled before.
pub async fn disable_agent(
    tx: &mut AuthTx<'_, Tenant>,
    agent_id: Uuid,
    by: Asker,
) -> AuthResult<bool> {
    let tenant_id = tx.tenant_id();
    tx.change_rights().await?;
    let now = clock(tx).await?;
    let entry = may_manage(tx, tenant_id, AuthAuditAction::AgentDisabled, by, now).await?;
    let agent = find_agent(tx, tenant_id, agent_id)
        .await?
        .ok_or_else(missing)?;
    let cause = Cause::AgentDisabled { agent: agent_id };
    let (subjects, ids): (Vec<SubjectRow>, BTreeMap<SubjectKey, Uuid>) =
        subjects_under(tx, &[tenant_id], cause)
            .await?
            .into_iter()
            .map(|found| {
                let key = found.row.key().clone();
                (found.row, (key, found.id))
            })
            .unzip();
    let Some(disabled) = agent.row.disable(&subjects, now) else {
        return Ok(false);
    };
    let DisabledAgent {
        agent,
        event,
        ended,
    } = disabled;
    sqlx::query(
        r#"
        UPDATE agent SET status = $3, times_disabled = $4, updated_at = $5
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(tenant_id)
    .bind(agent.id)
    .bind(agent.status.code())
    .bind(agent.times_disabled)
    .bind(event.at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    write_events(tx, &[event]).await?;
    let ended: Option<Vec<_>> = ended
        .into_iter()
        .map(|one| Some((*ids.get(one.subject.key())?, one)))
        .collect();
    let ended = ended.ok_or_else(|| AuthError::NotFound("subject not found".to_owned()))?;
    write_ended(tx, ended).await?;
    write_about(tx, entry, agent_id).await?;
    Ok(true)
}

/// Let the agent work again. What it did before does not come back. `false` when it was not
/// disabled.
pub async fn enable_agent(
    tx: &mut AuthTx<'_, Tenant>,
    agent_id: Uuid,
    by: Asker,
) -> AuthResult<bool> {
    let tenant_id = tx.tenant_id();
    tx.change_rights().await?;
    let now = clock(tx).await?;
    let entry = may_manage(tx, tenant_id, AuthAuditAction::AgentEnabled, by, now).await?;
    find_agent(tx, tenant_id, agent_id)
        .await?
        .ok_or_else(missing)?;
    let result = sqlx::query(
        r#"
        UPDATE agent SET status = 'active', updated_at = $3
        WHERE tenant_id = $1 AND id = $2 AND status <> 'active'
        "#,
    )
    .bind(tenant_id)
    .bind(agent_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if result.rows_affected() == 0 {
        return Ok(false);
    }
    write_about(tx, entry, agent_id).await?;
    Ok(true)
}

/// Refuse whoever may not manage agents, and prepare the entry for the audit log. There is none for
/// Operator.
async fn may_manage(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    action: AuthAuditAction,
    by: Asker,
    now: DateTime<Utc>,
) -> AuthResult<Option<AuditEntry>> {
    let session = by.session();
    let done = |actor| AuditEntry::new(tenant_id, action.into(), AuditResult::Done, actor, now);
    // Agents belong to the whole organization, that is to its root.
    let places = [tenant_id];
    let (held, actor, confirmation) = match by {
        Asker::Person {
            person,
            confirmation,
            session: _,
        } => {
            let held = rights_of(tx, tenant_id, person, &places, now).await?;
            (held, AuditActor::Person { person }, confirmation)
        }
        Asker::Service { client_id } => {
            let held = rights_of_service(tx, tenant_id, &client_id, &places, now).await?;
            let service = held.rows.person_id;
            let actor = AuditActor::Service { service };
            (held, actor, Confirmation::Absent)
        }
        Asker::Agent {
            agent, delegation, ..
        } => {
            let actor = find_delegation(tx, tenant_id, delegation)
                .await?
                .filter(|known| known.agent == agent)
                .map_or(AuditActor::Anonymous, |known| AuditActor::Agent {
                    agent,
                    delegator: known.delegator,
                    delegation,
                });
            let entry = AuditEntry::new(
                tenant_id,
                AuthAuditAction::AccessDenied.into(),
                AuditResult::Refused,
                actor,
                now,
            )
            .without(code(auth::AGENTS_MANAGE))
            .because(code("not_for_agents"))
            .at_place(tenant_id);
            let entry = detailed(
                entry,
                [
                    ("agent", Detail::Id(agent)),
                    ("delegation", Detail::Id(delegation)),
                ],
            );
            tx.note_refusal(entry);
            return Err(AuthError::AccessDenied("not for agents".to_owned()));
        }
        Asker::Operator { .. } => return Ok(None),
        Asker::System => return Ok(Some(done(AuditActor::System))),
    };
    let permission = auth::AGENTS_MANAGE;
    let question = Question {
        permission,
        place: tenant_id,
        confirmation,
    };
    match held.check(&tx.catalog(), question) {
        Access::Allowed(source) => Ok(Some(
            done(actor)
                .in_session(session)
                .on_ground(code(permission), source),
        )),
        Access::Denied(denial) => {
            let entry =
                AuditEntry::right_refused(tenant_id, actor, permission, tenant_id, &denial, now);
            tx.note_refusal(entry.in_session(session));
            Err(AuthError::Denied(denial))
        }
    }
}

async fn write_about(
    tx: &mut AuthTx<'_, Tenant>,
    entry: Option<AuditEntry>,
    agent: Uuid,
) -> AuthResult<()> {
    match entry {
        Some(entry) => {
            let entry = detailed(entry, [("agent", Detail::Id(agent))]);
            record_audit_entry(tx, &entry).await
        }
        None => Ok(()),
    }
}

/// The clock of the database, read after the queue.
async fn clock(tx: &mut AuthTx<'_, Tenant>) -> AuthResult<DateTime<Utc>> {
    sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)
}

pub(super) async fn find_agent(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    agent_id: Uuid,
) -> AuthResult<Option<StoredAgent>> {
    let row = sqlx::query(
        r#"
        SELECT id, tenant_id, name, status, times_disabled FROM agent
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(tenant_id)
    .bind(agent_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    row.as_ref().map(decode_agent).transpose()
}

fn missing() -> AuthError {
    AuthError::NotFound("agent not found".to_owned())
}

fn decode_agent(row: &PgRow) -> AuthResult<StoredAgent> {
    let status: String = row.try_get("status").map_err(map_pg_err)?;
    Ok(StoredAgent {
        row: AgentRow {
            id: row.try_get("id").map_err(map_pg_err)?,
            organization: row.try_get("tenant_id").map_err(map_pg_err)?,
            status: status.as_str().into(),
            times_disabled: row.try_get("times_disabled").map_err(map_pg_err)?,
        },
        name: row.try_get("name").map_err(map_pg_err)?,
    })
}
