//! Signing key metadata (`KeyMetadataStore`).

use chrono::{DateTime, Utc};
use oxi_auth_core::keys::{KeyDomain, KeyState};
use oxi_auth_core::ports::{KeyMetadataStore, KeyPromotion, KeyRevocation, SigningKeyMetadata};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;

use super::PgAuthStore;
use crate::db::map_pg_err;

impl KeyMetadataStore for PgAuthStore {
    async fn upsert_key_metadata(&self, meta: SigningKeyMetadata) -> AuthResult<()> {
        let gen_i64 = i64::try_from(meta.set_generation)
            .map_err(|_| AuthError::InvalidConfig("set_generation overflow".to_owned()))?;
        let (state, promoted_at) = match meta.state {
            KeyState::Active => (KeyState::Staged, None),
            other => (other, meta.promoted_at),
        };
        let mut tx = self.db.identity_write().await?;
        let res = sqlx::query(
            r#"
            INSERT INTO signing_keys AS known (
                kid, domain, public_x_b64, state, set_generation,
                created_at, promoted_at, retired_at, revoked_at
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (kid) DO UPDATE SET
                state = CASE WHEN EXCLUDED.state = 'revoked'
                             THEN 'revoked' ELSE known.state END,
                set_generation = GREATEST(known.set_generation, EXCLUDED.set_generation),
                revoked_at = CASE WHEN EXCLUDED.state = 'revoked'
                                  THEN COALESCE(known.revoked_at, EXCLUDED.revoked_at)
                                  ELSE known.revoked_at END
            WHERE known.public_x_b64 = EXCLUDED.public_x_b64
              AND known.domain = EXCLUDED.domain
            "#,
        )
        .bind(&meta.kid)
        .bind(meta.domain.as_str())
        .bind(&meta.public_x_b64)
        .bind(state.as_str())
        .bind(gen_i64)
        .bind(meta.created_at)
        .bind(promoted_at)
        .bind(meta.retired_at)
        .bind(meta.revoked_at)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        if res.rows_affected() == 0 {
            return Err(AuthError::KeyRotationMismatch(format!(
                "kid '{}' already names another key; access tokens and ID tokens need keys with \
                 different kids",
                meta.kid
            )));
        }
        tx.commit().await?;
        Ok(())
    }

    async fn list_key_metadata(&self, domain: KeyDomain) -> AuthResult<Vec<SigningKeyMetadata>> {
        let mut tx = self.db.identity_read().await?;
        let rows = sqlx::query(
            r#"
            SELECT kid, domain, public_x_b64, state, set_generation,
                   created_at, promoted_at, retired_at, revoked_at
            FROM signing_keys
            WHERE domain = $1
            ORDER BY set_generation ASC, created_at ASC
            "#,
        )
        .bind(domain.as_str())
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let gen_i64: i64 = row.try_get("set_generation").map_err(map_pg_err)?;
            let set_generation = u64::try_from(gen_i64)
                .map_err(|_| AuthError::Serialization("negative set_generation".to_owned()))?;
            out.push(SigningKeyMetadata {
                kid: row.try_get("kid").map_err(map_pg_err)?,
                domain,
                public_x_b64: row.try_get("public_x_b64").map_err(map_pg_err)?,
                state: decode_state(&row, "state")?,
                set_generation,
                created_at: row.try_get("created_at").map_err(map_pg_err)?,
                promoted_at: row.try_get("promoted_at").map_err(map_pg_err)?,
                retired_at: row.try_get("retired_at").map_err(map_pg_err)?,
                revoked_at: row.try_get("revoked_at").map_err(map_pg_err)?,
            });
        }
        Ok(out)
    }

    async fn promote_key(
        &self,
        domain: KeyDomain,
        kid: &str,
        published_before: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> AuthResult<KeyPromotion> {
        let mut tx = self.db.identity_write().await?;
        // Row locks would miss a key another copy has just inserted, so promotions of one domain
        // run one after another.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(format!(
                "oxi-auth.signing-keys.{}.{}",
                self.db.schema().as_str(),
                domain.as_str()
            ))
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        let row = sqlx::query(
            r#"
            SELECT state,
                   created_at <= $3 OR NOT EXISTS (
                       SELECT 1 FROM signing_keys
                       WHERE domain = $1 AND state = 'active'
                   ) AS may_start
            FROM signing_keys
            WHERE domain = $1 AND kid = $2
            FOR UPDATE
            "#,
        )
        .bind(domain.as_str())
        .bind(kid)
        .bind(published_before)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?
        .ok_or_else(|| AuthError::NotFound(format!("signing key '{kid}'")))?;

        match decode_state(&row, "state")? {
            KeyState::Active => return Ok(KeyPromotion::Active),
            KeyState::Staged => {}
            ended @ (KeyState::Retired | KeyState::Revoked) => {
                return Err(AuthError::KeyRotationMismatch(format!(
                    "signing key '{kid}' is {} and cannot become active",
                    ended.as_str()
                )));
            }
        }
        if !row.try_get::<bool, _>("may_start").map_err(map_pg_err)? {
            return Ok(KeyPromotion::TooEarly);
        }
        sqlx::query(
            r#"
            UPDATE signing_keys SET state = 'retired', retired_at = $2
            WHERE domain = $1 AND state = 'active'
            "#,
        )
        .bind(domain.as_str())
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        sqlx::query("UPDATE signing_keys SET state = 'active', promoted_at = $2 WHERE kid = $1")
            .bind(kid)
            .bind(now)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(KeyPromotion::Active)
    }

    async fn revoke_key(
        &self,
        kid: &str,
        force: bool,
        now: DateTime<Utc>,
    ) -> AuthResult<KeyRevocation> {
        let mut tx = self.db.identity_write().await?;
        let revoked = sqlx::query(
            r#"
            UPDATE signing_keys AS key
            SET state = 'revoked', revoked_at = COALESCE(key.revoked_at, $3)
            WHERE key.kid = $1
              AND ($2 OR key.state <> 'active' OR EXISTS (
                  SELECT 1 FROM signing_keys AS next
                  WHERE next.domain = key.domain AND next.state = 'staged'
              ))
            RETURNING new.domain, old.state AS previous_state, new.revoked_at
            "#,
        )
        .bind(kid)
        .bind(force)
        .bind(now)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        let Some(row) = revoked else {
            let known = sqlx::query("SELECT 1 FROM signing_keys WHERE kid = $1")
                .bind(kid)
                .fetch_optional(tx.conn())
                .await
                .map_err(map_pg_err)?;
            return Err(if known.is_some() {
                AuthError::Conflict(format!(
                    "signing key '{kid}' is active and no published key can replace it: \
                     nobody could sign in until a new key arrives"
                ))
            } else {
                AuthError::NotFound(format!("signing key '{kid}'"))
            });
        };
        let revocation = KeyRevocation {
            kid: kid.to_owned(),
            domain: decode_domain(&row)?,
            previous_state: decode_state(&row, "previous_state")?,
            revoked_at: row.try_get("revoked_at").map_err(map_pg_err)?,
        };
        tx.commit().await?;
        Ok(revocation)
    }
}

fn decode_state(row: &PgRow, column: &str) -> AuthResult<KeyState> {
    let raw: String = row.try_get(column).map_err(map_pg_err)?;
    [
        KeyState::Staged,
        KeyState::Active,
        KeyState::Retired,
        KeyState::Revoked,
    ]
    .into_iter()
    .find(|state| state.as_str() == raw)
    .ok_or_else(|| AuthError::Serialization(format!("unknown signing_keys state '{raw}'")))
}

fn decode_domain(row: &PgRow) -> AuthResult<KeyDomain> {
    let raw: String = row.try_get("domain").map_err(map_pg_err)?;
    [KeyDomain::AccessJwt, KeyDomain::IdJwt]
        .into_iter()
        .find(|domain| domain.as_str() == raw)
        .ok_or_else(|| AuthError::Serialization(format!("unknown signing_keys domain '{raw}'")))
}
