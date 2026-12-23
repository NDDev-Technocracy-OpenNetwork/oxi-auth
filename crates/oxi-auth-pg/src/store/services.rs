//! Services of an organization (`ServiceStore`).

use chrono::{DateTime, Utc};
use oxi_auth_core::access_key::{HolderStatus, KeyRow, ServiceRow};
use oxi_auth_core::audit::{AuthAuditAction, Detail};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::ports::{KeyActor, NewService, ServiceStore, StoredService};
use oxi_auth_core::rights::auth;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::PgAuthStore;
use super::access_keys::{Desk, key_of_service};
use crate::db::{AuthTx, Tenant, map_pg_err};

/// The last column comes from rows that are only added: no mistake lets old tokens in again.
/// Expired replacements (`reason = 'replaced' AND works_until <= $2`) count alongside revocations.
///
/// Because the frozen Service JWT contract carries no key identifier (`deny_unknown_fields`), the
/// `max(works_until)` cutoff is intentionally fail-closed: after a replaced key's overlap ends,
/// every token with `iat <= works_until` (including tokens minted by the replacement key during
/// overlap) is refused until the service obtains a fresh token with the new key.
macro_rules! services {
    ($which:literal) => {
        concat!(
            "SELECT s.id, s.tenant_id, s.client_id, s.name, s.status, s.audiences, s.token_secs,
                    (SELECT max(e.works_until)
                     FROM access_key k
                     JOIN access_key_end e ON e.key_id = k.id
                          AND (e.reason = 'revoked'
                               OR (e.reason = 'replaced' AND e.works_until <= $2))
                     WHERE k.tenant_id = s.tenant_id AND k.service_client_id = s.id
                    ) AS refuse_tokens_until
             FROM service_client s WHERE s.tenant_id = $1 ",
            $which
        )
    };
}

const LONGEST_NAME: usize = 100;
const LONGEST_CLIENT_ID: usize = 64;
const MOST_AUDIENCES: usize = 32;

impl ServiceStore for PgAuthStore {
    async fn add_service(
        &self,
        tenant_id: Uuid,
        by: KeyActor,
        service: NewService,
        clock: &dyn Clock,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = add_service(&mut tx, by, service, clock).await;
        tx.finish(result).await
    }

    async fn switch_service(
        &self,
        tenant_id: Uuid,
        by: KeyActor,
        service_id: Uuid,
        on: bool,
        clock: &dyn Clock,
    ) -> AuthResult<bool> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = switch_service(&mut tx, by, service_id, on, clock).await;
        tx.finish(result).await
    }

    async fn services_of(
        &self,
        tenant_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<StoredService>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let rows = sqlx::query(services!("ORDER BY s.client_id"))
            .bind(tenant_id)
            .bind(now)
            .fetch_all(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.iter()
            .map(|row| {
                Ok(StoredService {
                    row: decode_service(row)?,
                    name: row.try_get("name").map_err(map_pg_err)?,
                })
            })
            .collect()
    }

    async fn service_by_id(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<ServiceRow>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let row = sqlx::query(services!("AND s.id = $3"))
            .bind(tenant_id)
            .bind(now)
            .bind(service_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        row.as_ref().map(decode_service).transpose()
    }

    async fn service_with_key(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        key_id: Uuid,
        clock: &dyn Clock,
    ) -> AuthResult<Option<(ServiceRow, KeyRow, DateTime<Utc>)>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        tx.rely_on_rights().await?;
        let now = clock.now();
        let service_row = sqlx::query(services!("AND s.id = $3"))
            .bind(tenant_id)
            .bind(now)
            .bind(service_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
        let Some(service_row) = service_row else {
            tx.commit().await?;
            return Ok(None);
        };
        let service = decode_service(&service_row)?;
        let key = key_of_service(&mut tx, service_id, key_id).await?;
        tx.commit().await?;
        Ok(key.map(|key| (service, key, now)))
    }

    async fn service_by_client_id(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<ServiceRow>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let row = sqlx::query(services!("AND s.client_id = $3"))
            .bind(tenant_id)
            .bind(now)
            .bind(client_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        row.as_ref().map(decode_service).transpose()
    }
}

/// Add a service. It can do nothing until it gets a role and a key.
pub async fn add_service(
    tx: &mut AuthTx<'_, Tenant>,
    by: KeyActor,
    service: NewService,
    clock: &dyn Clock,
) -> AuthResult<()> {
    let desk = Desk::open(tx, by, auth::SERVICES_MANAGE, clock).await?;
    let name = service.name.trim();
    let plain = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let client_id = service.client_id.as_bytes();
    let is_client_id = client_id.len() <= LONGEST_CLIENT_ID
        && client_id.first().copied().is_some_and(plain)
        && client_id.iter().all(|b| plain(*b) || b"._-".contains(b));
    let is_audience = |text: &String| {
        !text.is_empty() && text.trim() == text && !text.chars().any(char::is_control)
    };
    if service.id.is_nil()
        || !is_client_id
        || name.is_empty()
        || name.chars().count() > LONGEST_NAME
        || service.audiences.len() > MOST_AUDIENCES
        || !service.audiences.iter().all(is_audience)
    {
        return Err(AuthError::InvalidConfig(format!(
            "a service has an id, a client_id of up to {LONGEST_CLIENT_ID} lowercase letters, \
             digits, '.', '_' or '-', a name of up to {LONGEST_NAME} characters, and up to \
             {MOST_AUDIENCES} audiences"
        )));
    }
    sqlx::query(
        r#"
        INSERT INTO service_client (id, tenant_id, client_id, name, audiences, created_at, updated_at)
        VALUES ($1, $2, $3, $4, $5, $6, $6)
        "#,
    )
    .bind(service.id)
    .bind(tx.tenant_id())
    .bind(&service.client_id)
    .bind(name)
    .bind(service.audiences.into_iter().collect::<Vec<_>>())
    .bind(desk.now())
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let about = [("service", Detail::Id(service.id))];
    desk.record(tx, AuthAuditAction::ServiceAdded, about).await
}

/// Switch a service on or off. `false` when it was so already.
pub async fn switch_service(
    tx: &mut AuthTx<'_, Tenant>,
    by: KeyActor,
    service_id: Uuid,
    on: bool,
    clock: &dyn Clock,
) -> AuthResult<bool> {
    let desk = Desk::open(tx, by, auth::SERVICES_MANAGE, clock).await?;
    let was: Option<String> = sqlx::query_scalar(
        r#"
        UPDATE service_client SET status = $3, updated_at = $4
        WHERE tenant_id = $1 AND id = $2
        RETURNING old.status
        "#,
    )
    .bind(tx.tenant_id())
    .bind(service_id)
    .bind(if on { "active" } else { "disabled" })
    .bind(desk.now())
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let was = was.ok_or_else(|| AuthError::NotFound("service not found".to_owned()))?;
    if on == (HolderStatus::from(was.as_str()) == HolderStatus::Active) {
        return Ok(false);
    }
    let action = if on {
        AuthAuditAction::ServiceSwitchedOn
    } else {
        AuthAuditAction::ServiceSwitchedOff
    };
    desk.record(tx, action, [("service", Detail::Id(service_id))])
        .await?;
    Ok(true)
}

fn decode_service(row: &PgRow) -> AuthResult<ServiceRow> {
    let status: String = row.try_get("status").map_err(map_pg_err)?;
    let audiences: Vec<String> = row.try_get("audiences").map_err(map_pg_err)?;
    let token_secs: i64 = row.try_get("token_secs").map_err(map_pg_err)?;
    Ok(ServiceRow {
        id: row.try_get("id").map_err(map_pg_err)?,
        organization: row.try_get("tenant_id").map_err(map_pg_err)?,
        client_id: row.try_get("client_id").map_err(map_pg_err)?,
        status: status.as_str().into(),
        audiences: audiences.into_iter().collect(),
        token_secs,
        refuse_tokens_until: row.try_get("refuse_tokens_until").map_err(map_pg_err)?,
    })
}
