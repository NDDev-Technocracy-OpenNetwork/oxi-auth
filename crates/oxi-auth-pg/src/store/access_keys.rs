//! Keys of agents, services and Operator (`AccessKeyStore`).

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::access_key::{
    Holder, HolderKeys, HolderStatus, IssuedKey, KeyChange, KeyCode, KeyDigest, KeyEnd,
    KeyEndReason, KeyEvent, KeyRow, PresentedKey, Purpose, StoredKey,
};
use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditCode, AuditEntry, AuditResult, AuthAuditAction, Authorship, Detail,
};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::delegation;
use oxi_auth_core::ports::{AccessKeyStore, KeyActor, NewKeyRequest};
use oxi_auth_core::rights::{Question, Source, auth};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::roles::{rights_of, rights_of_service};
use super::{PgAuthStore, record_audit_entry};
use crate::db::{AuthTx, Identity, Tenant, map_pg_err};

/// A key with its holder and its ends. `$1` is the visible beginning.
const FIND_KEY: &str = r#"
    SELECT k.id, k.tenant_id, k.agent_id, k.service_client_id, k.code, k.digest, k.created_at,
           k.expires_at, k.last_used_at, e.replaced_until, e.revoked_at,
           COALESCE(a.status, s.status) AS holder_status
    FROM access_key k
    LEFT JOIN agent a ON a.tenant_id = k.tenant_id AND a.id = k.agent_id
    LEFT JOIN service_client s ON s.tenant_id = k.tenant_id AND s.id = k.service_client_id
    LEFT JOIN LATERAL (
        SELECT min(works_until) FILTER (WHERE reason = 'replaced') AS replaced_until,
               min(works_until) FILTER (WHERE reason = 'revoked') AS revoked_at
        FROM access_key_end WHERE key_id = k.id
    ) e ON TRUE
    WHERE k.code = $1
"#;

const FIND_OPERATOR_KEY: &str = r#"
    SELECT k.id, k.code, k.digest, k.created_at, k.expires_at, k.last_used_at,
           e.replaced_until, e.revoked_at
    FROM operator_key k
    LEFT JOIN LATERAL (
        SELECT min(works_until) FILTER (WHERE reason = 'replaced') AS replaced_until,
               min(works_until) FILTER (WHERE reason = 'revoked') AS revoked_at
        FROM operator_key_end WHERE key_id = k.id
    ) e ON TRUE
    WHERE k.code = $1
"#;

/// Without the digest: the tenant mode has no right to it. Either `$2` or `$3` is set.
const KEYS_OF_HOLDER: &str = r#"
    SELECT k.id, k.code, k.created_at, k.expires_at, k.last_used_at,
           e.replaced_until, e.revoked_at
    FROM access_key k
    LEFT JOIN LATERAL (
        SELECT min(works_until) FILTER (WHERE reason = 'replaced') AS replaced_until,
               min(works_until) FILTER (WHERE reason = 'revoked') AS revoked_at
        FROM access_key_end WHERE key_id = k.id
    ) e ON TRUE
    WHERE k.tenant_id = $1 AND (k.agent_id = $2 OR k.service_client_id = $3)
    ORDER BY k.created_at DESC, k.id DESC
"#;

/// One specific key of a service, without the digest.
const KEY_OF_SERVICE: &str = r#"
    SELECT k.id, k.code, k.created_at, k.expires_at, k.last_used_at,
           e.replaced_until, e.revoked_at
    FROM access_key k
    LEFT JOIN LATERAL (
        SELECT min(works_until) FILTER (WHERE reason = 'replaced') AS replaced_until,
               min(works_until) FILTER (WHERE reason = 'revoked') AS revoked_at
        FROM access_key_end WHERE key_id = k.id
    ) e ON TRUE
    WHERE k.tenant_id = $1 AND k.service_client_id = $2 AND k.id = $3
"#;

/// One specific key of an agent, without the digest.
const KEY_OF_AGENT: &str = r#"
    SELECT k.id, k.code, k.created_at, k.expires_at, k.last_used_at,
           e.replaced_until, e.revoked_at
    FROM access_key k
    LEFT JOIN LATERAL (
        SELECT min(works_until) FILTER (WHERE reason = 'replaced') AS replaced_until,
               min(works_until) FILTER (WHERE reason = 'revoked') AS revoked_at
        FROM access_key_end WHERE key_id = k.id
    ) e ON TRUE
    WHERE k.tenant_id = $1 AND k.agent_id = $2 AND k.id = $3
"#;

const KEYS_OF_OPERATOR: &str = r#"
    SELECT k.id, k.code, k.created_at, k.expires_at, k.last_used_at,
           e.replaced_until, e.revoked_at
    FROM operator_key k
    LEFT JOIN LATERAL (
        SELECT min(works_until) FILTER (WHERE reason = 'replaced') AS replaced_until,
               min(works_until) FILTER (WHERE reason = 'revoked') AS revoked_at
        FROM operator_key_end WHERE key_id = k.id
    ) e ON TRUE
    ORDER BY k.created_at DESC, k.id DESC
"#;

impl AccessKeyStore for PgAuthStore {
    async fn find_key(&self, presented: &PresentedKey) -> AuthResult<Option<StoredKey>> {
        let of_operator = presented.purpose() == Purpose::Operator;
        let mut tx = self.db.identity_read().await?;
        let row = sqlx::query(if of_operator {
            FIND_OPERATOR_KEY
        } else {
            FIND_KEY
        })
        .bind(presented.code().as_str())
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        let Some(row) = row else { return Ok(None) };
        let (holder, holder_status) = if of_operator {
            (Holder::Operator, HolderStatus::Active)
        } else {
            let status: String = row.try_get("holder_status").map_err(map_pg_err)?;
            (decode_holder(&row)?, status.as_str().into())
        };
        let digest: [u8; 32] = row
            .try_get::<Vec<u8>, _>("digest")
            .map_err(map_pg_err)?
            .try_into()
            .map_err(|_| AuthError::Serialization("a digest is 32 bytes long".to_owned()))?;
        Ok(Some(StoredKey {
            row: decode_key(&row, holder)?,
            digest: KeyDigest::from(digest),
            holder_status,
        }))
    }

    async fn operator_key_is_live(&self, key: Uuid, now: DateTime<Utc>) -> AuthResult<bool> {
        self.db.operator_key_is_live(key, now).await
    }

    async fn note_key_use(
        &self,
        purpose: Purpose,
        key: Uuid,
        used_at: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        sqlx::query(match purpose {
            Purpose::Agent | Purpose::Service => {
                "UPDATE access_key SET last_used_at = $2
                 WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $2)"
            }
            Purpose::Operator => {
                "UPDATE operator_key SET last_used_at = $2
                 WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $2)"
            }
        })
        .bind(key)
        .bind(used_at)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await
    }

    async fn keys_of(&self, holder: Holder) -> AuthResult<Vec<KeyRow>> {
        match organization_of(holder) {
            Some(tenant_id) => {
                let mut tx = self.db.tenant_read(tenant_id).await?;
                let keys = keys_of(&mut tx, holder).await?;
                tx.commit().await?;
                Ok(keys)
            }
            None => {
                let mut tx = self.db.identity_read().await?;
                let keys = keys_of(&mut tx, holder).await?;
                tx.commit().await?;
                Ok(keys)
            }
        }
    }

    async fn issue_access_key(
        &self,
        request: NewKeyRequest,
        clock: &dyn Clock,
    ) -> AuthResult<IssuedKey> {
        match organization_of(request.holder) {
            Some(tenant_id) => {
                let mut tx = self.db.tenant_write(tenant_id).await?;
                let result = issue_access_key(&mut tx, request, clock).await;
                tx.finish(result).await
            }
            None => {
                let mut tx = self.db.identity_write().await?;
                let result = issue_operator_key(&mut tx, request, clock).await;
                tx.finish(result).await
            }
        }
    }

    async fn replace_access_key(
        &self,
        old: Uuid,
        overlap: Duration,
        request: NewKeyRequest,
        clock: &dyn Clock,
    ) -> AuthResult<IssuedKey> {
        match organization_of(request.holder) {
            Some(tenant_id) => {
                let mut tx = self.db.tenant_write(tenant_id).await?;
                let result = replace_access_key(&mut tx, old, overlap, request, clock).await;
                tx.finish(result).await
            }
            None => {
                let mut tx = self.db.identity_write().await?;
                let result = replace_operator_key(&mut tx, old, overlap, request, clock).await;
                tx.finish(result).await
            }
        }
    }

    async fn revoke_access_key(
        &self,
        holder: Holder,
        key: Uuid,
        by: KeyActor,
        clock: &dyn Clock,
    ) -> AuthResult<bool> {
        match organization_of(holder) {
            Some(tenant_id) => {
                let mut tx = self.db.tenant_write(tenant_id).await?;
                let result = revoke_access_key(&mut tx, holder, key, by, clock).await;
                tx.finish(result).await
            }
            None => {
                let mut tx = self.db.identity_write().await?;
                let result = revoke_operator_key(&mut tx, key, by, clock).await;
                tx.finish(result).await
            }
        }
    }
}

/// Whoever changes keys and services, let in.
///
/// It enters the queue of the organization alone and reads the clock and the rights after that, so
/// nobody loses the right or shifts the cutoff while waiting in line.
pub(super) struct Desk {
    author: Authorship,
    ground: Option<(&'static str, Source)>,
    now: DateTime<Utc>,
}

impl Desk {
    pub(super) async fn open(
        tx: &mut AuthTx<'_, Tenant>,
        by: KeyActor,
        permission: &'static str,
        clock: &dyn Clock,
    ) -> AuthResult<Self> {
        tx.change_rights().await?;
        let now = clock.now();
        let ground = match by {
            KeyActor::Person(person) => {
                let organization = tx.tenant_id();
                let held =
                    rights_of(tx, organization, person.person_id, &[organization], now).await?;
                let question = Question {
                    permission,
                    place: organization,
                    confirmation: person.confirmation,
                };
                let answer = held.check(&tx.catalog(), question).granted();
                if let Err(AuthError::Denied(denial)) = &answer {
                    let actor = AuditActor::Person {
                        person: person.person_id,
                    };
                    tx.note_refusal(AuditEntry::right_refused(
                        organization,
                        actor,
                        permission,
                        organization,
                        denial,
                        now,
                    ));
                }
                Some((permission, answer?))
            }
            KeyActor::Operator { key } => {
                if !tx.operator_key_is_live(key, now).await? {
                    return Err(AuthError::KeyRefused);
                }
                None
            }
            KeyActor::System => None,
        };
        Ok(Self {
            author: Authorship::from(&delegation::Actor::from(by)),
            ground,
            now,
        })
    }

    pub(super) const fn now(&self) -> DateTime<Utc> {
        self.now
    }

    /// Write the change to the audit log of the organization, unless Operator made it.
    pub(super) async fn record(
        &self,
        tx: &mut AuthTx<'_, Tenant>,
        action: AuthAuditAction,
        about: impl IntoIterator<Item = (&'static str, Detail)>,
    ) -> AuthResult<()> {
        let Authorship::Recorded(actor) = self.author else {
            return Ok(());
        };
        let action = ActionCode::from(action);
        let mut entry = AuditEntry::new(tx.tenant_id(), action, AuditResult::Done, actor, self.now);
        if let Some((permission, source)) = self.ground {
            entry = entry.on_ground(code(permission)?, source);
        }
        for (name, value) in about {
            entry = entry
                .with_detail(code(name)?, value)
                .map_err(|err| AuthError::Serialization(err.to_string()))?;
        }
        record_audit_entry(tx, &entry).await
    }
}

fn code(text: &str) -> AuthResult<AuditCode> {
    AuditCode::try_from(text).map_err(|err| AuthError::Serialization(err.to_string()))
}

/// Issue a key for an agent or a service of this organization.
pub async fn issue_access_key(
    tx: &mut AuthTx<'_, Tenant>,
    request: NewKeyRequest,
    clock: &dyn Clock,
) -> AuthResult<IssuedKey> {
    let (desk, keys) = open_keys(tx, request.holder, request.by, Wanted::NewKey, clock).await?;
    let issued = keys.issue(
        Uuid::now_v7(),
        request.expires_at,
        request.by.into(),
        desk.now(),
    )?;
    insert_key(tx, &issued, request.by).await?;
    record_key(tx, &desk, &issued.event).await?;
    Ok(issued)
}

/// Issue a key instead of `old`, which works for `overlap` longer.
pub async fn replace_access_key(
    tx: &mut AuthTx<'_, Tenant>,
    old: Uuid,
    overlap: Duration,
    request: NewKeyRequest,
    clock: &dyn Clock,
) -> AuthResult<IssuedKey> {
    let (desk, keys) = open_keys(tx, request.holder, request.by, Wanted::NewKey, clock).await?;
    let (id, by) = (Uuid::now_v7(), request.by.into());
    let replaced = keys.replace(old, id, request.expires_at, overlap, by, desk.now())?;
    insert_end(tx, request.holder, &replaced.old_end).await?;
    insert_key(tx, &replaced.new, request.by).await?;
    record_key(tx, &desk, &replaced.new.event).await?;
    Ok(replaced.new)
}

/// The key stops working on the next call. `false` when it was revoked before.
pub async fn revoke_access_key(
    tx: &mut AuthTx<'_, Tenant>,
    holder: Holder,
    key: Uuid,
    by: KeyActor,
    clock: &dyn Clock,
) -> AuthResult<bool> {
    let (desk, keys) = open_keys(tx, holder, by, Wanted::End, clock).await?;
    let Some(revoked) = keys.revoke(key, by.into(), desk.now())? else {
        return Ok(false);
    };
    insert_end(tx, holder, &revoked.end).await?;
    record_key(tx, &desk, &revoked.event).await?;
    Ok(true)
}

async fn issue_operator_key(
    tx: &mut AuthTx<'_, Identity>,
    request: NewKeyRequest,
    clock: &dyn Clock,
) -> AuthResult<IssuedKey> {
    let (now, keys) = lock_operator_keys(tx, request.by, clock).await?;
    let issued = keys.issue(Uuid::now_v7(), request.expires_at, request.by.into(), now)?;
    insert_operator_key(tx, &issued).await?;
    tell_everybody(tx, &issued.event).await?;
    Ok(issued)
}

async fn replace_operator_key(
    tx: &mut AuthTx<'_, Identity>,
    old: Uuid,
    overlap: Duration,
    request: NewKeyRequest,
    clock: &dyn Clock,
) -> AuthResult<IssuedKey> {
    let (now, keys) = lock_operator_keys(tx, request.by, clock).await?;
    let (id, by) = (Uuid::now_v7(), request.by.into());
    let replaced = keys.replace(old, id, request.expires_at, overlap, by, now)?;
    insert_operator_end(tx, &replaced.old_end).await?;
    insert_operator_key(tx, &replaced.new).await?;
    tell_everybody(tx, &replaced.new.event).await?;
    Ok(replaced.new)
}

async fn revoke_operator_key(
    tx: &mut AuthTx<'_, Identity>,
    key: Uuid,
    by: KeyActor,
    clock: &dyn Clock,
) -> AuthResult<bool> {
    let (now, keys) = lock_operator_keys(tx, by, clock).await?;
    let Some(revoked) = keys.revoke(key, by.into(), now)? else {
        return Ok(false);
    };
    insert_operator_end(tx, &revoked.end).await?;
    tell_everybody(tx, &revoked.event).await?;
    Ok(true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wanted {
    NewKey,
    End,
}

/// Let the actor in and read what the holder has.
///
/// Whoever gets the key of a service gets everything the service may do, so they must be able to
/// give all of it. Taking a key away gives nobody anything.
async fn open_keys(
    tx: &mut AuthTx<'_, Tenant>,
    holder: Holder,
    by: KeyActor,
    wanted: Wanted,
    clock: &dyn Clock,
) -> AuthResult<(Desk, HolderKeys)> {
    let (organization, permission) = match holder {
        Holder::Agent { organization, .. } => (organization, auth::AGENTS_MANAGE),
        Holder::Service { organization, .. } => (organization, auth::SERVICES_MANAGE),
        Holder::Operator => return Err(AuthError::TenantIsolationViolation),
    };
    if organization != tx.tenant_id() {
        return Err(AuthError::TenantIsolationViolation);
    }
    let desk = Desk::open(tx, by, permission, clock).await?;
    let (status, client_id) = holder_of(tx, holder).await?;
    if let (KeyActor::Person(person), Some(client_id), Wanted::NewKey) = (by, client_id, wanted) {
        let now = desk.now();
        let service = rights_of_service(tx, organization, &client_id, &[], now).await?;
        let actor = rights_of(tx, organization, person.person_id, &[], now).await?;
        let catalog = tx.catalog();
        actor.rights(&catalog).may_take_key_of(&service.rows)?;
    }
    let keys = HolderKeys::new(holder, status, keys_of(tx, holder).await?)?;
    Ok((desk, keys))
}

/// Only a command on the server: a person of a project has no way to these keys.
async fn lock_operator_keys(
    tx: &mut AuthTx<'_, Identity>,
    by: KeyActor,
    clock: &dyn Clock,
) -> AuthResult<(DateTime<Utc>, HolderKeys)> {
    if !matches!(by, KeyActor::System) {
        return Err(AuthError::TenantIsolationViolation);
    }
    tx.change_operator_keys().await?;
    let now = clock.now();
    let keys = keys_of(tx, Holder::Operator).await?;
    Ok((
        now,
        HolderKeys::new(Holder::Operator, HolderStatus::Active, keys)?,
    ))
}

async fn record_key(tx: &mut AuthTx<'_, Tenant>, desk: &Desk, event: &KeyEvent) -> AuthResult<()> {
    let (_, agent, service) = numbers_of(event.holder);
    let holder = agent.map(|id| ("agent", Detail::Id(id)));
    let holder = holder.or(service.map(|id| ("service", Detail::Id(id))));
    let old_key = match event.change {
        KeyChange::Replaced { old, .. } => Some(("old_key", Detail::Id(old))),
        KeyChange::Issued { .. } | KeyChange::Revoked => None,
    };
    let key = [
        ("key", Detail::Id(event.key)),
        ("begins_with", Detail::Code(code(event.code.as_str())?)),
    ];
    desk.record(
        tx,
        event.action(),
        key.into_iter().chain(holder).chain(old_key),
    )
    .await
}

/// Our key opens every organization, so each of them sees that it is there. One statement: with
/// five thousand organizations it takes a tenth of a second.
async fn tell_everybody(tx: &mut AuthTx<'_, Identity>, event: &KeyEvent) -> AuthResult<()> {
    let old_key = match event.change {
        KeyChange::Replaced { old, .. } => Some(old),
        KeyChange::Issued { .. } | KeyChange::Revoked => None,
    };
    sqlx::query(
        r#"
        INSERT INTO audit_log (id, tenant_id, at, action, result, actor_kind, details)
        SELECT uuidv7(), tenant_id, $1, $2, $3, 'system',
               jsonb_strip_nulls(
                   jsonb_build_object('key', $4::uuid, 'begins_with', $5::text, 'old_key', $6::uuid)
               )
        FROM tenant_access
        "#,
    )
    .bind(event.at)
    .bind(ActionCode::from(event.action()).as_str())
    .bind(AuditResult::Done.as_str())
    .bind(event.key)
    .bind(event.code.as_str())
    .bind(old_key)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn insert_key(
    tx: &mut AuthTx<'_, Tenant>,
    issued: &IssuedKey,
    by: KeyActor,
) -> AuthResult<()> {
    let (tenant_id, agent_id, service_id) = numbers_of(issued.row.holder);
    let issued_by = match by {
        KeyActor::Person(person) => Some(person.person_id),
        KeyActor::Operator { .. } | KeyActor::System => None,
    };
    sqlx::query(
        r#"
        INSERT INTO access_key
            (id, tenant_id, agent_id, service_client_id, code, digest, issued_by, created_at,
             expires_at)
        VALUES ($1, $2, $3, $4, $5, $6,
                (SELECT m.id FROM membership m WHERE m.tenant_id = $2 AND m.person_id = $7), $8, $9)
        "#,
    )
    .bind(issued.row.id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(service_id)
    .bind(issued.row.code.as_str())
    .bind(issued.key.digest.as_bytes().as_slice())
    .bind(issued_by)
    .bind(issued.row.created_at)
    .bind(issued.row.expires_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn insert_operator_key(tx: &mut AuthTx<'_, Identity>, issued: &IssuedKey) -> AuthResult<()> {
    sqlx::query(
        r#"
        INSERT INTO operator_key (id, code, digest, created_at, expires_at)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(issued.row.id)
    .bind(issued.row.code.as_str())
    .bind(issued.key.digest.as_bytes().as_slice())
    .bind(issued.row.created_at)
    .bind(issued.row.expires_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn insert_end(tx: &mut AuthTx<'_, Tenant>, holder: Holder, end: &KeyEnd) -> AuthResult<()> {
    sqlx::query(
        r#"
        INSERT INTO access_key_end (key_id, tenant_id, works_until, reason)
        VALUES ($1, $2, $3, $4)
        "#,
    )
    .bind(end.key)
    .bind(organization_of(holder))
    .bind(end.works_until)
    .bind(end.reason.code())
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn insert_operator_end(tx: &mut AuthTx<'_, Identity>, end: &KeyEnd) -> AuthResult<()> {
    sqlx::query("INSERT INTO operator_key_end (key_id, works_until, reason) VALUES ($1, $2, $3)")
        .bind(end.key)
        .bind(end.works_until)
        .bind(end.reason.code())
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(())
}

/// Read one specific key of a service in the current tenant transaction.
pub(super) async fn key_of_service(
    tx: &mut AuthTx<'_, Tenant>,
    service_id: Uuid,
    key_id: Uuid,
) -> AuthResult<Option<KeyRow>> {
    let organization = tx.tenant_id();
    let row = sqlx::query(KEY_OF_SERVICE)
        .bind(organization)
        .bind(service_id)
        .bind(key_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
    let holder = Holder::Service {
        organization,
        service: service_id,
    };
    row.as_ref().map(|row| decode_key(row, holder)).transpose()
}

/// Read one specific key of an agent in the current tenant transaction.
pub(super) async fn key_of_agent(
    tx: &mut AuthTx<'_, Tenant>,
    agent_id: Uuid,
    key_id: Uuid,
) -> AuthResult<Option<KeyRow>> {
    let organization = tx.tenant_id();
    let row = sqlx::query(KEY_OF_AGENT)
        .bind(organization)
        .bind(agent_id)
        .bind(key_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
    let holder = Holder::Agent {
        organization,
        agent: agent_id,
    };
    row.as_ref().map(|row| decode_key(row, holder)).transpose()
}

async fn keys_of<M>(tx: &mut AuthTx<'_, M>, holder: Holder) -> AuthResult<Vec<KeyRow>> {
    let (tenant_id, agent_id, service_id) = numbers_of(holder);
    let query = match tenant_id {
        Some(_) => sqlx::query(KEYS_OF_HOLDER)
            .bind(tenant_id)
            .bind(agent_id)
            .bind(service_id),
        None => sqlx::query(KEYS_OF_OPERATOR),
    };
    query
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?
        .iter()
        .map(|row| decode_key(row, holder))
        .collect()
}

/// The status, and for a service its name in tokens.
async fn holder_of(
    tx: &mut AuthTx<'_, Tenant>,
    holder: Holder,
) -> AuthResult<(HolderStatus, Option<String>)> {
    let (tenant_id, agent_id, service_id) = numbers_of(holder);
    let found: Option<(String, Option<String>)> = sqlx::query_as(
        r#"
        SELECT status, NULL AS client_id FROM agent WHERE tenant_id = $1 AND id = $2
        UNION ALL
        SELECT status, client_id FROM service_client WHERE tenant_id = $1 AND id = $3
        "#,
    )
    .bind(tenant_id)
    .bind(agent_id)
    .bind(service_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let (status, client_id) =
        found.ok_or_else(|| AuthError::NotFound("agent or service not found".to_owned()))?;
    Ok((status.as_str().into(), client_id))
}

const fn organization_of(holder: Holder) -> Option<Uuid> {
    numbers_of(holder).0
}

/// The organization, the agent, the service.
const fn numbers_of(holder: Holder) -> (Option<Uuid>, Option<Uuid>, Option<Uuid>) {
    match holder {
        Holder::Agent {
            organization,
            agent,
        } => (Some(organization), Some(agent), None),
        Holder::Service {
            organization,
            service,
        } => (Some(organization), None, Some(service)),
        Holder::Operator => (None, None, None),
    }
}

fn decode_holder(row: &PgRow) -> AuthResult<Holder> {
    let organization = row.try_get("tenant_id").map_err(map_pg_err)?;
    let agent: Option<Uuid> = row.try_get("agent_id").map_err(map_pg_err)?;
    let service: Option<Uuid> = row.try_get("service_client_id").map_err(map_pg_err)?;
    match (agent, service) {
        (Some(agent), None) => Ok(Holder::Agent {
            organization,
            agent,
        }),
        (None, Some(service)) => Ok(Holder::Service {
            organization,
            service,
        }),
        _ => Err(AuthError::Serialization(
            "a key belongs to an agent or to a service".to_owned(),
        )),
    }
}

fn decode_key(row: &PgRow, holder: Holder) -> AuthResult<KeyRow> {
    let code: String = row.try_get("code").map_err(map_pg_err)?;
    let mut key = KeyRow {
        id: row.try_get("id").map_err(map_pg_err)?,
        code: KeyCode::try_from(code).map_err(|err| AuthError::Serialization(err.to_string()))?,
        holder,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        revoked_at: None,
        last_used_at: row.try_get("last_used_at").map_err(map_pg_err)?,
    };
    for (column, reason) in [
        ("replaced_until", KeyEndReason::Replaced),
        ("revoked_at", KeyEndReason::Revoked),
    ] {
        let until: Option<DateTime<Utc>> = row.try_get(column).map_err(map_pg_err)?;
        if let Some(works_until) = until {
            let end = KeyEnd {
                key: key.id,
                works_until,
                reason,
            };
            key = key.ended(&end);
        }
    }
    Ok(key)
}
