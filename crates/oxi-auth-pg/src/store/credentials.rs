//! Password hashes and linked external identities (`CredentialStore`).

use chrono::{DateTime, Utc};
use oxi_auth_core::contact::Contact;
use oxi_auth_core::external::{
    ExternalAccount, ExternalSignIn, ExternalVisit, LinkedExternalAccount, PersonHere,
};
use oxi_auth_core::letters::{Occasion, SecurityEvent};
use oxi_auth_core::people::{PasswordSubject, StoredPassword};
use oxi_auth_core::ports::CredentialStore;
use oxi_auth_core::recovery::{EntranceSnapshot, RemovalOutcome, RemovalProof};
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use sqlx::Row;
use uuid::Uuid;

use super::external::{
    cancel_external_unlink, cancel_external_unlink_by_id, link_external, list_external,
    list_external_identities, sign_in_externally, unlink_external, unlink_external_by_id,
};
use super::letters::Warning;
use super::memberships::{decode_member, select_member};
use super::{PgAuthStore, counter, sign_out_everywhere};
use crate::db::{AuthTx, Identity, map_pg_err};

impl CredentialStore for PgAuthStore {
    async fn find_for_password(
        &self,
        tenant_id: Uuid,
        contact: &Contact,
    ) -> AuthResult<Option<PasswordSubject>> {
        let mut tx = self.db.identity_read().await?;
        let row = sqlx::query(select_member!(
            ", w.hash, w.version AS password_version, w.must_change,
             CASE WHEN c.use = 'awaits_proof' THEN c.id END AS awaiting_contact_id
             FROM contact c
             JOIN person p ON p.id = c.person_id
             JOIN membership m ON m.person_id = p.id AND m.tenant_id = $1
             LEFT JOIN password_credential w ON w.person_id = p.id
             WHERE c.kind = $2 AND c.value_key = $3
               AND (
                   (c.verified_at IS NOT NULL AND c.use = 'sign_in')
                   OR (
                       c.verified_at IS NULL
                       AND c.use = 'awaits_proof'
                       AND NOT EXISTS (
                           SELECT FROM contact proved
                           WHERE proved.kind = $2 AND proved.value_key = $3
                             AND proved.verified_at IS NOT NULL
                       )
                   )
               )
             ORDER BY c.verified_at NULLS LAST
             LIMIT 1"
        ))
        .bind(tenant_id)
        .bind(contact.kind().as_str())
        .bind(contact.key())
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        let Some(row) = row else { return Ok(None) };
        let hash: Option<String> = row.try_get("hash").map_err(map_pg_err)?;
        let password = match hash {
            Some(hash) => Some(StoredPassword {
                hash: SecretString::new(hash),
                version: counter(&row, "password_version")?,
                must_change: row.try_get("must_change").map_err(map_pg_err)?,
            }),
            None => None,
        };
        Ok(Some(PasswordSubject {
            member: decode_member(&row)?,
            password,
            awaiting_contact: row.try_get("awaiting_contact_id").map_err(map_pg_err)?,
        }))
    }

    async fn password_of(&self, person_id: Uuid) -> AuthResult<Option<StoredPassword>> {
        let mut tx = self.db.identity_read().await?;
        let row = sqlx::query(
            "SELECT hash, version, must_change FROM password_credential WHERE person_id = $1",
        )
        .bind(person_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        row.map(|row| {
            let hash: String = row.try_get("hash").map_err(map_pg_err)?;
            Ok(StoredPassword {
                hash: SecretString::new(hash),
                version: counter(&row, "version")?,
                must_change: row.try_get("must_change").map_err(map_pg_err)?,
            })
        })
        .transpose()
    }

    async fn set_password(
        &self,
        person_id: Uuid,
        hash: SecretString,
        must_change: bool,
        occasion: &Occasion,
    ) -> AuthResult<u64> {
        let mut tx = self.db.identity_write().await?;
        let result = set_password(&mut tx, person_id, &hash, must_change, occasion).await;
        tx.finish(result).await
    }

    async fn upgrade_password_hash(
        &self,
        person_id: Uuid,
        version: u64,
        hash: SecretString,
    ) -> AuthResult<()> {
        let version = i64::try_from(version)
            .map_err(|_| AuthError::Serialization("password version overflow".to_owned()))?;
        let mut tx = self.db.identity_write().await?;
        sqlx::query(
            "UPDATE password_credential SET hash = $3 WHERE person_id = $1 AND version = $2",
        )
        .bind(person_id)
        .bind(version)
        .bind(hash.expose_secret())
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await
    }

    async fn sign_in_externally(
        &self,
        visit: &ExternalVisit,
        now: DateTime<Utc>,
    ) -> AuthResult<ExternalSignIn> {
        let mut tx = self.db.identity_write().await?;
        let result = sign_in_externally(&mut tx, visit, now).await;
        tx.finish(result).await
    }

    async fn link_external(
        &self,
        who: PersonHere,
        account: &ExternalAccount,
        occasion: &Occasion,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = link_external(&mut tx, who, account, occasion).await;
        tx.finish(result).await
    }

    async fn list_external(&self, person_id: Uuid) -> AuthResult<Vec<LinkedExternalAccount>> {
        let mut tx = self.db.identity_read().await?;
        let accounts = list_external(&mut tx, person_id).await;
        tx.finish(accounts).await
    }

    async fn unlink_external(
        &self,
        who: PersonHere,
        issuer: &str,
        subject: &str,
        proof: RemovalProof,
        occasion: &Occasion,
    ) -> AuthResult<RemovalOutcome> {
        let mut tx = self.db.identity_write().await?;
        let result = unlink_external(&mut tx, who, issuer, subject, proof, occasion).await;
        tx.finish(result).await
    }

    async fn cancel_external_unlink(
        &self,
        who: PersonHere,
        issuer: &str,
        subject: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = cancel_external_unlink(&mut tx, who, issuer, subject, now).await;
        tx.finish(result).await
    }

    async fn unlink_external_by_id(
        &self,
        who: PersonHere,
        account_id: Uuid,
        proof: RemovalProof,
        occasion: &Occasion,
    ) -> AuthResult<RemovalOutcome> {
        let mut tx = self.db.identity_write().await?;
        let result = unlink_external_by_id(&mut tx, who, account_id, proof, occasion).await;
        tx.finish(result).await
    }

    async fn cancel_external_unlink_by_id(
        &self,
        who: PersonHere,
        account_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = cancel_external_unlink_by_id(&mut tx, who, account_id, now).await;
        tx.finish(result).await
    }

    async fn list_external_identities(
        &self,
        person_id: Uuid,
    ) -> AuthResult<Vec<LinkedExternalAccount>> {
        let mut tx = self.db.identity_read().await?;
        let result = list_external_identities(&mut tx, person_id).await?;
        tx.commit().await?;
        Ok(result)
    }
}

/// A new password. It ends every session of the person. Returns the new security epoch.
pub async fn set_password(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    hash: &SecretString,
    must_change: bool,
    occasion: &Occasion,
) -> AuthResult<u64> {
    // It also locks the person and refuses one who was merged or erased.
    let epoch = sign_out_everywhere(tx, person_id, occasion.at).await?;
    sqlx::query(
        r#"
        INSERT INTO password_credential (person_id, hash, must_change, changed_at)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (person_id) DO UPDATE
        SET hash = EXCLUDED.hash, must_change = EXCLUDED.must_change,
            changed_at = EXCLUDED.changed_at, version = password_credential.version + 1
        "#,
    )
    .bind(person_id)
    .bind(hash.expose_secret())
    .bind(must_change)
    .bind(occasion.at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Warning::about(SecurityEvent::PasswordChanged)
        .write(tx, person_id, occasion)
        .await?;
    Ok(epoch)
}

/// Refuse a removal after which the person could not sign in. Call it after the removal, with the
/// row of the person locked before it.
///
/// A password and a passkey are asked for only after a proved address, so without one they open
/// nothing and do not count. Entrances already scheduled to leave do not count as a permanent way
/// in either.
pub(super) async fn keep_a_way_in(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
) -> AuthResult<()> {
    let is_left: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS (
            SELECT FROM external_identity
            WHERE person_id = $1 AND use = 'sign_in' AND leaves_at IS NULL
        ) OR EXISTS (
            SELECT FROM contact
            WHERE person_id = $1 AND verified_at IS NOT NULL
              AND use = 'sign_in' AND leaves_at IS NULL
        )
        "#,
    )
    .bind(person_id)
    .fetch_one(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if is_left {
        Ok(())
    } else {
        Err(AuthError::LastAuthMethodGuard)
    }
}

/// Snapshot of the target entrance, remaining non-leaving sign-in entrances, and active second
/// factors, for [`oxi_auth_core::recovery::decide_removal`]. Call with the person row locked.
pub(super) async fn entrance_snapshot(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    target_added_at: DateTime<Utc>,
    exclude_contact: Option<Uuid>,
    exclude_external: Option<(&str, &str)>,
) -> AuthResult<EntranceSnapshot> {
    let contact_count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*)
        FROM contact
        WHERE person_id = $1 AND verified_at IS NOT NULL
          AND use = 'sign_in' AND leaves_at IS NULL
          AND id IS DISTINCT FROM $2
        "#,
    )
    .bind(person_id)
    .bind(exclude_contact)
    .fetch_one(tx.conn())
    .await
    .map_err(map_pg_err)?;

    let external_count: i64 = match exclude_external {
        Some((issuer, subject)) => sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM external_identity
            WHERE person_id = $1 AND use = 'sign_in' AND leaves_at IS NULL
              AND NOT (issuer = $2 AND subject = $3)
            "#,
        )
        .bind(person_id)
        .bind(issuer)
        .bind(subject)
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)?,
        None => sqlx::query_scalar(
            r#"
            SELECT COUNT(*)
            FROM external_identity
            WHERE person_id = $1 AND use = 'sign_in' AND leaves_at IS NULL
            "#,
        )
        .bind(person_id)
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)?,
    };
    let other_entrances =
        usize::try_from(contact_count.saturating_add(external_count)).unwrap_or(0);

    let totp_activated_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT activated_at FROM totp_active WHERE person_id = $1")
            .bind(person_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;

    let passkey_created_at: Vec<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT created_at FROM passkey WHERE person_id = $1 AND revoked_at IS NULL",
    )
    .bind(person_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;

    Ok(EntranceSnapshot {
        target_added_at,
        other_entrances,
        totp_activated_at,
        passkey_created_at,
    })
}
