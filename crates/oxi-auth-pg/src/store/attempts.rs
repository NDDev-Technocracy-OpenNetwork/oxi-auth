//! Counts of attempts (`AttemptStore`).
//!
//! Every call is a transaction of its own on a connection of its own. Inside a transaction of the
//! project a rollback would give the attempts back, and the limit would not hold.

use oxi_auth_core::AuthResult;
use oxi_auth_core::ports::AttemptStore;
use oxi_auth_core::rate_limit::{CountKey, Limit, Taken};
use oxi_auth_core::secret::domain_hash_hex;
use sqlx::Row;

use super::PgAuthStore;
use crate::db::map_pg_err;

/// Every write removes up to this many counts that have ended. One write adds at most one, so the
/// table does not grow without a separate cleaner. Rows another transaction holds are skipped.
/// The time to compare with is `statement_timestamp`: PostgreSQL cannot look for the volatile
/// `clock_timestamp` in an index and would read every count each time.
const CLEANED_PER_WRITE: i64 = 2;

/// After a crash the last moments of a short window may be lost, and nothing else waits for the
/// disk. A lasting count is written like any other data, the way `AuthDb` has set it up.
pub(crate) const TAKE: &str = r#"
    WITH commit_mode AS MATERIALIZED (
        SELECT CASE WHEN $4 THEN NULL
                    ELSE pg_catalog.set_config('synchronous_commit', 'off', true) END
    ), cleaned AS (
        DELETE FROM attempt_counts WHERE name = ANY (ARRAY(
            SELECT old.name FROM attempt_counts old
            WHERE old.ends_at <= pg_catalog.statement_timestamp() AND old.name <> $1
            ORDER BY old.ends_at LIMIT $5 FOR UPDATE SKIP LOCKED
        ))
    )
    INSERT INTO attempt_counts AS counted (name, used, ends_at)
    SELECT $1, 1, COALESCE(
        pg_catalog.clock_timestamp() + $2::bigint * interval '1 second', 'infinity')
    FROM commit_mode
    ON CONFLICT (name) DO UPDATE SET
        used = CASE WHEN counted.ends_at <= pg_catalog.clock_timestamp()
                    THEN 1 ELSE counted.used + 1 END,
        ends_at = CASE WHEN counted.ends_at <= pg_catalog.clock_timestamp()
                       THEN EXCLUDED.ends_at ELSE counted.ends_at END
    WHERE counted.used < $3 OR counted.ends_at <= pg_catalog.clock_timestamp()
    RETURNING used
"#;

impl AttemptStore for PgAuthStore {
    async fn take(&self, key: CountKey<'_>, limit: Limit) -> AuthResult<Taken> {
        let mut tx = self.db.side_identity_write().await?;
        let taken = sqlx::query_scalar::<_, i64>(TAKE)
            .bind(name_hash(key))
            .bind(limit.window_secs.map(seconds))
            .bind(i64::from(limit.max))
            .bind(key.lasting)
            .bind(CLEANED_PER_WRITE)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        match taken {
            Some(used) => Ok(Taken::Allowed {
                used: u32::try_from(used).unwrap_or(u32::MAX),
            }),
            None => self.peek(key, limit).await.map(|answer| match answer {
                // The window has ended between the two statements.
                Taken::Allowed { .. } => Taken::Refused {
                    retry_after_secs: Some(1),
                },
                refused @ Taken::Refused { .. } => refused,
            }),
        }
    }

    async fn peek(&self, key: CountKey<'_>, limit: Limit) -> AuthResult<Taken> {
        let mut tx = self.db.side_identity_read().await?;
        let row = sqlx::query(
            r#"
            SELECT used, CASE WHEN ends_at = 'infinity' THEN NULL ELSE pg_catalog.ceil(
                EXTRACT(EPOCH FROM ends_at - pg_catalog.clock_timestamp()))::bigint END AS left_secs
            FROM attempt_counts
            WHERE name = $1 AND ends_at > pg_catalog.clock_timestamp()
            "#,
        )
        .bind(name_hash(key))
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        let Some(row) = row else {
            return Ok(Taken::Allowed { used: 0 });
        };
        let used: i64 = row.try_get("used").map_err(map_pg_err)?;
        if used < i64::from(limit.max) {
            return Ok(Taken::Allowed {
                used: u32::try_from(used).unwrap_or(0),
            });
        }
        let left: Option<i64> = row.try_get("left_secs").map_err(map_pg_err)?;
        Ok(Taken::Refused {
            retry_after_secs: left.map(|secs| u64::try_from(secs).unwrap_or(1).max(1)),
        })
    }

    async fn give_back(&self, key: CountKey<'_>) -> AuthResult<()> {
        let mut tx = self.db.side_identity_write().await?;
        sqlx::query(
            r#"
            UPDATE attempt_counts SET used = used - 1
            WHERE name = $1 AND used > 0 AND ends_at > pg_catalog.clock_timestamp()
            "#,
        )
        .bind(name_hash(key))
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await
    }

    async fn clear(&self, key: CountKey<'_>) -> AuthResult<()> {
        let mut tx = self.db.side_identity_write().await?;
        sqlx::query("DELETE FROM attempt_counts WHERE name = $1")
            .bind(name_hash(key))
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await
    }
}

/// Names contain ids of people. A hash of an erased id leads nowhere.
fn name_hash(key: CountKey<'_>) -> String {
    domain_hash_hex("oxi-auth.attempt-count.v1", key.name.as_bytes())
}

/// A window longer than a century is as good as none, and PostgreSQL cannot add more to a date.
fn seconds(window: u64) -> i64 {
    const CENTURY: i64 = 100 * 365 * 86_400;
    i64::try_from(window).unwrap_or(CENTURY).min(CENTURY)
}
