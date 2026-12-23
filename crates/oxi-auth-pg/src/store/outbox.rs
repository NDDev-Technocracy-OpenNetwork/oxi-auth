//! Events that wait to be told to the project (`OutboxStore`). Rooms write them in the transaction
//! of the change.

use chrono::{DateTime, Utc};
use oxi_auth_core::AuthResult;
use oxi_auth_core::ports::{Backlog, OutboxStore, OutgoingEvent};
use sqlx::Row;
use uuid::Uuid;

use super::PgAuthStore;
use crate::db::map_pg_err;

/// Maximum events returned by one [`OutboxStore::waiting_events`] call.
const MAX_WAITING_EVENTS: u16 = 1_000;

impl OutboxStore for PgAuthStore {
    async fn waiting_events(&self, limit: u16) -> AuthResult<Vec<OutgoingEvent>> {
        let mut tx = self.db.identity_read().await?;
        // By what is not delivered and never by the last position: a transaction that took an
        // earlier position may be the later one to commit.
        let rows = sqlx::query(
            r#"
            SELECT id, tenant_id, event, body, at FROM event_outbox
            WHERE delivered_at IS NULL ORDER BY position LIMIT $1
            "#,
        )
        .bind(i64::from(limit.clamp(1, MAX_WAITING_EVENTS)))
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.iter()
            .map(|row| {
                Ok(OutgoingEvent {
                    id: row.try_get("id").map_err(map_pg_err)?,
                    tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
                    event: row.try_get("event").map_err(map_pg_err)?,
                    body: row.try_get("body").map_err(map_pg_err)?,
                    at: row.try_get("at").map_err(map_pg_err)?,
                })
            })
            .collect()
    }

    async fn backlog(&self) -> AuthResult<Backlog> {
        let mut tx = self.db.identity_read().await?;
        let (waiting, oldest): (i64, Option<DateTime<Utc>>) =
            sqlx::query_as("SELECT count(*), min(at) FROM event_outbox WHERE delivered_at IS NULL")
                .fetch_one(tx.conn())
                .await
                .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(Backlog {
            waiting: waiting.unsigned_abs(),
            oldest,
        })
    }

    async fn events_delivered(&self, ids: Vec<Uuid>, now: DateTime<Utc>) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        sqlx::query(
            "UPDATE event_outbox SET delivered_at = $2 WHERE id = ANY ($1) AND delivered_at IS NULL",
        )
        .bind(ids)
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await
    }

    async fn forget_events(&self, delivered_before: DateTime<Utc>) -> AuthResult<u64> {
        let mut tx = self.db.identity_write().await?;
        let forgotten = sqlx::query("DELETE FROM event_outbox WHERE delivered_at < $1")
            .bind(delivered_before)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(forgotten.rows_affected())
    }
}

impl PgAuthStore {
    /// Become the one copy that delivers events, or stay it. `false` when another copy is.
    pub(crate) async fn hold_courier(&self, copy: Uuid, seconds: f64) -> AuthResult<bool> {
        let mut tx = self.db.identity_write().await?;
        let held = sqlx::query(
            r#"
            INSERT INTO event_courier (holder, held_until)
            VALUES ($1, clock_timestamp() + make_interval(secs => $2))
            ON CONFLICT (only_row) DO UPDATE
            SET holder = EXCLUDED.holder, held_until = EXCLUDED.held_until
            WHERE event_courier.holder = EXCLUDED.holder
               OR event_courier.held_until < clock_timestamp()
            "#,
        )
        .bind(copy)
        .bind(seconds)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(held.rows_affected() == 1)
    }

    /// Let another copy start at once.
    pub(crate) async fn leave_courier(&self, copy: Uuid) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        sqlx::query("DELETE FROM event_courier WHERE holder = $1")
            .bind(copy)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await
    }
}
