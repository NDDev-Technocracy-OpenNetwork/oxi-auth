//! PINs that unlock a screen (`ScreenPinStore`).

use chrono::{DateTime, Utc};
use oxi_auth_core::ports::ScreenPinStore;
use oxi_auth_core::screen_pin::StoredPin;
use oxi_auth_core::{AuthResult, SecretString};
use sqlx::Row;
use uuid::Uuid;

use super::{PgAuthStore, counter, hold_person};
use crate::db::map_pg_err;

impl ScreenPinStore for PgAuthStore {
    async fn find_pin(&self, person_id: Uuid) -> AuthResult<Option<StoredPin>> {
        let mut tx = self.db.identity_read().await?;
        let row = sqlx::query(
            r#"
            SELECT s.hash, s.version
            FROM screen_pin s
            JOIN person p ON p.id = s.person_id
            WHERE s.person_id = $1 AND s.hash IS NOT NULL AND p.status = 'active'
            "#,
        )
        .bind(person_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        row.map(|row| {
            let hash: String = row.try_get("hash").map_err(map_pg_err)?;
            Ok(StoredPin {
                hash: SecretString::new(hash),
                version: counter(&row, "version")?,
            })
        })
        .transpose()
    }

    async fn set_pin(&self, person_id: Uuid, hash: &str, now: DateTime<Utc>) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = async {
            hold_person(&mut tx, person_id).await?;
            sqlx::query(
                r#"
                INSERT INTO screen_pin (person_id, hash, changed_at) VALUES ($1, $2, $3)
                ON CONFLICT (person_id) DO UPDATE
                SET hash = EXCLUDED.hash, changed_at = EXCLUDED.changed_at,
                    version = screen_pin.version + 1
                "#,
            )
            .bind(person_id)
            .bind(hash)
            .bind(now)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)
        }
        .await;
        tx.finish(result.map(|_| ())).await
    }

    async fn remove_pin(&self, person_id: Uuid, now: DateTime<Utc>) -> AuthResult<bool> {
        let mut tx = self.db.identity_write().await?;
        let result = async {
            hold_person(&mut tx, person_id).await?;
            let removed = sqlx::query(
                r#"
                UPDATE screen_pin SET hash = NULL, changed_at = $2, version = version + 1
                WHERE person_id = $1 AND hash IS NOT NULL
                "#,
            )
            .bind(person_id)
            .bind(now)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
            if removed.rows_affected() == 1 {
                // Screens that were already locked must sign in again even if a new PIN is set.
                sqlx::query(
                    r#"
                    UPDATE session SET revoked_at = $2, revoke_reason = 'screen_pin_removed'
                    WHERE person_id = $1 AND revoked_at IS NULL AND locked_at IS NOT NULL
                    "#,
                )
                .bind(person_id)
                .bind(now)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
                Ok(true)
            } else {
                Ok(false)
            }
        }
        .await;
        tx.finish(result).await
    }
}
