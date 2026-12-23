//! Trusted networks and revocable trusted computers (`TrustedPlaceStore`).

use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::audit::{
    AuditActor, AuditCode, AuditEntry, AuditResult, AuthAuditAction, Detail,
};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::ports::TrustedPlaceStore;
use oxi_auth_core::sign_in::{
    MAX_TRUSTED_COMPUTER_IDLE_DAYS, Network, TrustedComputerRecord, TrustedNetworkRecord,
};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::PgAuthStore;
use super::audit::record_audit_entry;
use crate::db::{AuthTx, Identity, Tenant, map_pg_err};

/// How many idle trusted computers are revoked in one transaction.
const REVOKE_IDLE_AT_ONCE: u32 = 500;

/// Maximum retry delay after a failed background idle-expiration pass, so a transient database
/// hiccup retries within a minute rather than waiting the full hourly sweep interval.
const IDLE_SWEEP_ERROR_BACKOFF: StdDuration = StdDuration::from_secs(60);

pub(crate) fn idle_sweep_sleep_after(succeeded: bool, every: StdDuration) -> StdDuration {
    if succeeded {
        every
    } else {
        every.min(IDLE_SWEEP_ERROR_BACKOFF)
    }
}

impl PgAuthStore {
    /// Revoke all active trusted computers whose last use (or registration time if never used) is
    /// at or before `now - idle_for`, recording an `auth.trusted_computer_revoked` audit entry
    /// (`actor = system`, `reason = idle_expired`, `details.computer_id`) for each revoked row.
    ///
    /// Drains any backlog in batches of 500 rows across separate short transactions
    /// using `FOR UPDATE SKIP LOCKED` so multiple replicas can run safely in parallel without
    /// duplicate audit entries or long locks.
    pub async fn revoke_idle_trusted_computers(
        &self,
        idle_for: Duration,
        now: DateTime<Utc>,
    ) -> AuthResult<u64> {
        let _ = idle_cutoff(idle_for, now)?;
        let batch = u64::from(REVOKE_IDLE_AT_ONCE);
        let mut total = 0u64;
        loop {
            let mut tx = self.db.identity_write().await?;
            let revoked = revoke_idle_trusted_computers(&mut tx, idle_for, now).await;
            let revoked = tx.finish(revoked).await?;
            total = total.saturating_add(revoked);
            if revoked < batch {
                break;
            }
        }
        Ok(total)
    }

    /// Revoke idle trusted computers now and once every `every`. Several copies may run this at
    /// once (`FOR UPDATE SKIP LOCKED`). On error, logs a warning and retries after at most 60
    /// seconds instead of waiting the full sweep interval.
    pub(crate) async fn revoke_idle_trusted_computers_periodically(
        &self,
        idle_for: Duration,
        clock: Option<Arc<dyn Clock>>,
        every: StdDuration,
    ) {
        loop {
            let now = clock.as_ref().map_or_else(Utc::now, |clock| clock.now());
            let delay = match self.revoke_idle_trusted_computers(idle_for, now).await {
                Ok(_) => idle_sweep_sleep_after(true, every),
                Err(_) => {
                    tracing::warn!(
                        name: "trusted_computer_idle_sweep_failed",
                        target: "oxi_auth.lifecycle",
                        error_category = "database",
                        "failed to revoke idle trusted computers; retrying shortly"
                    );
                    idle_sweep_sleep_after(false, every)
                }
            };
            tokio::time::sleep(delay).await;
        }
    }
}

impl TrustedPlaceStore for PgAuthStore {
    async fn list_active_networks(&self, tenant_id: Uuid) -> AuthResult<Vec<TrustedNetworkRecord>> {
        let mut tx = self.db.identity_read().await?;
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, cidr, label, created_at, created_by, revoked_at
            FROM trusted_network
            WHERE tenant_id = $1 AND revoked_at IS NULL
            ORDER BY created_at, id
            "#,
        )
        .bind(tenant_id)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.into_iter().map(decode_network).collect()
    }

    async fn add_network(
        &self,
        tenant_id: Uuid,
        network: Network,
        label: String,
        actor: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> AuthResult<TrustedNetworkRecord> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let record = add_network(&mut tx, network, label, actor, now).await;
        tx.finish(record).await
    }

    async fn revoke_network(
        &self,
        tenant_id: Uuid,
        network_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let revoked = revoke_network(&mut tx, network_id, now).await;
        tx.finish(revoked).await
    }

    async fn list_active_computers(
        &self,
        tenant_id: Uuid,
    ) -> AuthResult<Vec<TrustedComputerRecord>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let computers = list_active_computers(&mut tx).await?;
        tx.commit().await?;
        Ok(computers)
    }

    async fn register_computer(
        &self,
        tenant_id: Uuid,
        label: String,
        token_hash: String,
        actor: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> AuthResult<TrustedComputerRecord> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let record = register_computer(&mut tx, label, token_hash, actor, now).await;
        tx.finish(record).await
    }

    async fn revoke_computer(
        &self,
        tenant_id: Uuid,
        computer_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let revoked = revoke_computer(&mut tx, computer_id, now).await;
        tx.finish(revoked).await
    }

    async fn is_trusted_computer(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut tx = self.db.identity_write().await?;
        let matched = touch_trusted_computer(&mut tx, tenant_id, token_hash, now).await;
        tx.finish(matched).await
    }

    async fn find_trusted_computer_id(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
    ) -> AuthResult<Option<Uuid>> {
        let mut tx = self.db.identity_read().await?;
        let id: Option<Uuid> = sqlx::query_scalar(
            r#"
            SELECT id
            FROM trusted_computer
            WHERE tenant_id = $1 AND token_hash = $2 AND revoked_at IS NULL
            "#,
        )
        .bind(tenant_id)
        .bind(token_hash)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(id)
    }

    async fn set_member_only_from_trusted(
        &self,
        tenant_id: Uuid,
        person_id: Uuid,
        only_from_trusted: bool,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = set_member_only_from_trusted(&mut tx, person_id, only_from_trusted, now).await;
        tx.finish(result).await
    }
}

/// Add a trusted network inside the organization of `tx`.
pub async fn add_network(
    tx: &mut AuthTx<'_, Tenant>,
    network: Network,
    label: String,
    actor: Option<Uuid>,
    now: DateTime<Utc>,
) -> AuthResult<TrustedNetworkRecord> {
    let tenant_id = tx.tenant_id();
    let id = Uuid::now_v7();
    let cidr = network.to_string();
    sqlx::query(
        r#"
        INSERT INTO trusted_network (id, tenant_id, cidr, label, created_at, created_by)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(id)
    .bind(tenant_id)
    .bind(&cidr)
    .bind(&label)
    .bind(now)
    .bind(actor)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(TrustedNetworkRecord {
        id,
        tenant_id,
        network,
        label,
        created_at: now,
        created_by: actor,
        revoked_at: None,
    })
}

/// Revoke an active trusted network inside the organization of `tx`.
pub async fn revoke_network(
    tx: &mut AuthTx<'_, Tenant>,
    network_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<bool> {
    let tenant_id = tx.tenant_id();
    let done = sqlx::query(
        r#"
        UPDATE trusted_network
        SET revoked_at = $3
        WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL
        "#,
    )
    .bind(tenant_id)
    .bind(network_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(done.rows_affected() == 1)
}

/// List active trusted computers of the organization of `tx`.
pub async fn list_active_computers(
    tx: &mut AuthTx<'_, Tenant>,
) -> AuthResult<Vec<TrustedComputerRecord>> {
    let tenant_id = tx.tenant_id();
    let rows = sqlx::query(
        r#"
        SELECT id, tenant_id, label, created_at, created_by, last_used_at, revoked_at
        FROM trusted_computer
        WHERE tenant_id = $1 AND revoked_at IS NULL
        ORDER BY created_at, id
        "#,
    )
    .bind(tenant_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    rows.into_iter().map(decode_computer).collect()
}

/// Register a revocable trusted computer inside the organization of `tx`.
pub async fn register_computer(
    tx: &mut AuthTx<'_, Tenant>,
    label: String,
    token_hash: String,
    actor: Option<Uuid>,
    now: DateTime<Utc>,
) -> AuthResult<TrustedComputerRecord> {
    let tenant_id = tx.tenant_id();
    let id = Uuid::now_v7();
    sqlx::query(
        r#"
        INSERT INTO trusted_computer (id, tenant_id, label, token_hash, created_at, created_by)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(id)
    .bind(tenant_id)
    .bind(&label)
    .bind(&token_hash)
    .bind(now)
    .bind(actor)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(TrustedComputerRecord {
        id,
        tenant_id,
        label,
        created_at: now,
        created_by: actor,
        last_used_at: None,
        revoked_at: None,
    })
}

/// Revoke an active trusted computer inside the organization of `tx`.
pub async fn revoke_computer(
    tx: &mut AuthTx<'_, Tenant>,
    computer_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<bool> {
    let tenant_id = tx.tenant_id();
    let done = sqlx::query(
        r#"
        UPDATE trusted_computer
        SET revoked_at = $3
        WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL
        "#,
    )
    .bind(tenant_id)
    .bind(computer_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(done.rows_affected() == 1)
}

/// Set `only_from_trusted` for an active/suspended member inside the organization of `tx`.
pub async fn set_member_only_from_trusted(
    tx: &mut AuthTx<'_, Tenant>,
    person_id: Uuid,
    only_from_trusted: bool,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    let done = sqlx::query(
        r#"
        UPDATE membership
        SET only_from_trusted = $3, updated_at = $4
        WHERE tenant_id = $1 AND person_id = $2 AND status <> 'ended'
        "#,
    )
    .bind(tenant_id)
    .bind(person_id)
    .bind(only_from_trusted)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if done.rows_affected() == 0 {
        return Err(AuthError::NotFound("membership not found".to_owned()));
    }
    Ok(())
}

/// Revoke up to one batch of active trusted computers whose last use (or creation time if never
/// used) is at or before `now - idle_for`, writing an `auth.trusted_computer_revoked` audit entry
/// (`actor = system`, `reason = idle_expired`, `details.computer_id`) in the same transaction.
pub async fn revoke_idle_trusted_computers(
    tx: &mut AuthTx<'_, Identity>,
    idle_for: Duration,
    now: DateTime<Utc>,
) -> AuthResult<u64> {
    let cutoff = idle_cutoff(idle_for, now)?;
    let rows = sqlx::query(
        r#"
        WITH due AS (
            SELECT tenant_id, id
            FROM trusted_computer
            WHERE revoked_at IS NULL
              AND COALESCE(last_used_at, created_at) <= $1
            ORDER BY COALESCE(last_used_at, created_at), tenant_id, id
            LIMIT $2
            FOR UPDATE SKIP LOCKED
        )
        UPDATE trusted_computer tc
        SET revoked_at = $3
        FROM due
        WHERE tc.tenant_id = due.tenant_id
          AND tc.id = due.id
          AND tc.revoked_at IS NULL
          AND COALESCE(tc.last_used_at, tc.created_at) <= $1
        RETURNING tc.tenant_id, tc.id
        "#,
    )
    .bind(cutoff)
    .bind(i64::from(REVOKE_IDLE_AT_ONCE))
    .bind(now)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;

    let reason = AuditCode::try_from("idle_expired").unwrap_or_else(|_| AuditCode::unreadable());
    let computer_key =
        AuditCode::try_from("computer_id").unwrap_or_else(|_| AuditCode::unreadable());
    for row in &rows {
        let tenant_id: Uuid = row.try_get("tenant_id").map_err(map_pg_err)?;
        let computer_id: Uuid = row.try_get("id").map_err(map_pg_err)?;
        let base = AuditEntry::new(
            tenant_id,
            AuthAuditAction::TrustedComputerRevoked.into(),
            AuditResult::Done,
            AuditActor::System,
            now,
        )
        .because(reason.clone());
        let entry = base
            .clone()
            .with_detail(computer_key.clone(), Detail::Id(computer_id))
            .unwrap_or(base);
        record_audit_entry(tx, &entry).await?;
    }

    Ok(u64::try_from(rows.len()).unwrap_or(u64::MAX))
}

fn idle_cutoff(idle_for: Duration, now: DateTime<Utc>) -> AuthResult<DateTime<Utc>> {
    let max = Duration::days(i64::from(MAX_TRUSTED_COMPUTER_IDLE_DAYS));
    if idle_for <= Duration::zero() || idle_for > max {
        return Err(AuthError::InvalidConfig(format!(
            "trusted computer idle_for must be > 0 and at most {MAX_TRUSTED_COMPUTER_IDLE_DAYS} days"
        )));
    }
    now.checked_sub_signed(idle_for).ok_or_else(|| {
        AuthError::InvalidConfig("trusted computer idle cutoff overflows timestamp".to_owned())
    })
}

/// Active trusted networks of an organization, read inside an existing identity transaction
/// (for session refresh).
pub(super) async fn active_networks_of(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
) -> AuthResult<Vec<Network>> {
    let cidrs: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT cidr
        FROM trusted_network
        WHERE tenant_id = $1 AND revoked_at IS NULL
        "#,
    )
    .bind(tenant_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    cidrs
        .into_iter()
        .map(|cidr| {
            cidr.parse::<Network>()
                .map_err(|e| AuthError::Serialization(format!("stored trusted network: {e}")))
        })
        .collect()
}

/// Check whether `token_hash` belongs to an active trusted computer of `tenant_id` and record
/// `last_used_at`.
pub(super) async fn touch_trusted_computer(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    token_hash: &str,
    now: DateTime<Utc>,
) -> AuthResult<bool> {
    let updated = sqlx::query(
        r#"
        UPDATE trusted_computer
        SET last_used_at = $3
        WHERE tenant_id = $1 AND token_hash = $2 AND revoked_at IS NULL
        "#,
    )
    .bind(tenant_id)
    .bind(token_hash)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(updated.rows_affected() == 1)
}

fn decode_network(row: PgRow) -> AuthResult<TrustedNetworkRecord> {
    let cidr: String = row.try_get("cidr").map_err(map_pg_err)?;
    let network = cidr
        .parse::<Network>()
        .map_err(|e| AuthError::Serialization(format!("stored trusted network: {e}")))?;
    Ok(TrustedNetworkRecord {
        id: row.try_get("id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        network,
        label: row.try_get("label").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        created_by: row.try_get("created_by").map_err(map_pg_err)?,
        revoked_at: row.try_get("revoked_at").map_err(map_pg_err)?,
    })
}

fn decode_computer(row: PgRow) -> AuthResult<TrustedComputerRecord> {
    Ok(TrustedComputerRecord {
        id: row.try_get("id").map_err(map_pg_err)?,
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        label: row.try_get("label").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        created_by: row.try_get("created_by").map_err(map_pg_err)?,
        last_used_at: row.try_get("last_used_at").map_err(map_pg_err)?,
        revoked_at: row.try_get("revoked_at").map_err(map_pg_err)?,
    })
}
