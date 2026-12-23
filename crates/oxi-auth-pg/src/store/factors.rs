//! TOTP credentials, recovery codes, and passkeys (`FactorStore`).
//!
//! They belong to a person and work at every organization, so only the identity mode reaches them.
//! Whoever adds one holds the person first: nobody gives a factor to a record that was merged or
//! erased meanwhile.

use std::ops::ControlFlow;

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{ActionCode, AuditActor, AuditEntry, AuditResult, AuthAuditAction};
use oxi_auth_core::external::PersonHere;
use oxi_auth_core::factors::{
    MAX_PASSKEYS_PER_PERSON, PasskeyRecord, validate_passkey_counter_update,
};
use oxi_auth_core::letters::{Occasion, SecurityEvent};
use oxi_auth_core::ports::{
    FactorStore, SealedSecretCounts, SealedSecretKind, SealedSecretSample, UpdatePasskeyAuthSpec,
    format_unreadable_sealing_keys, verify_sealed_totp_samples,
};
use oxi_auth_core::secret::{
    SEALED_ENVELOPE_VERSION, SealedEnvelope, SealingKeyRing, ct_eq_str,
    format_missing_sealing_keys, validate_deployment_realm,
};
use oxi_auth_core::sign_in::Ways;
use oxi_auth_core::totp::{ActiveTotpCredential, PendingTotpEnrollment, TotpAlgorithm, TotpSecret};
use oxi_auth_core::{AuthError, AuthResult};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::audit::record_audit_entry;
use super::letters::Warning;
use super::one_time::cancel_for_person;
use super::{PgAuthStore, counter, hold_person};
use crate::db::{AuthTx, Identity, map_pg_err};

/// Default rows rewrapped per database transaction in [`PgAuthStore::rewrap_totp_secrets`].
pub const DEFAULT_REWRAP_BATCH_SIZE: usize = 500;

/// Largest allowed batch size for [`PgAuthStore::rewrap_totp_secrets`].
pub const MAX_REWRAP_BATCH_SIZE: usize = 10_000;

/// Outcome of [`PgAuthStore::rewrap_totp_secrets`] or [`PgAuthStore::rewrap_totp_secrets_with`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewrapReport {
    /// Active sealing `key_id` that secrets were rewrapped to.
    pub active_key_id: String,
    /// Rows updated in `totp_active`.
    pub rewrapped_active: u64,
    /// Unexpired rows updated in `totp_pending`.
    pub rewrapped_pending: u64,
    /// Expired rows removed from `totp_pending`.
    pub expired_pending_removed: u64,
    /// Number of committed batches executed.
    pub batches: u64,
    /// `true` when every pass ran to completion without interruption.
    pub completed: bool,
    /// Stored secret counts per sealing `key_id` after this run.
    pub remaining: SealedSecretCounts,
}

/// Asked in every sign-in and before every important action: organization, person.
pub(crate) const WAYS_OF: &str = "
    SELECT EXISTS (SELECT FROM password_credential WHERE person_id = $2) AS password,
           EXISTS (SELECT FROM contact
                   WHERE person_id = $2 AND kind = 'email' AND verified_at IS NOT NULL
                     AND use = 'sign_in') AS email,
           EXISTS (SELECT FROM contact
                   WHERE person_id = $2 AND kind = 'phone' AND verified_at IS NOT NULL
                     AND use = 'sign_in') AS phone,
           EXISTS (SELECT FROM external_identity
                   WHERE person_id = $2 AND use = 'sign_in') AS external,
           EXISTS (SELECT FROM totp_active WHERE person_id = $2) AS totp,
           EXISTS (SELECT FROM passkey WHERE person_id = $2 AND revoked_at IS NULL) AS passkey,
           EXISTS (SELECT FROM screen_pin
                   WHERE person_id = $2 AND hash IS NOT NULL) AS screen_pin,
           m.requires_second_factor AS second_step_required,
           m.only_from_trusted AS only_from_trusted
    FROM membership m
    WHERE m.tenant_id = $1 AND m.person_id = $2";

/// Asked in every sign-in with a second step: person.
pub(crate) const ACTIVE_TOTP: &str = "
    SELECT person_id, credential_version, algorithm, encrypted_seed, recovery_code_hashes,
           last_accepted_step, activated_at
    FROM totp_active
    WHERE person_id = $1";

/// Asked in every sign-in with a passkey: person.
pub(crate) const PASSKEYS_OF: &str = "
    SELECT id, person_id, rp_id, credential_id, credential, sign_count, backup_eligible,
           backup_state, label, created_at, last_used_at, revoked_at
    FROM passkey
    WHERE person_id = $1 AND revoked_at IS NULL
    ORDER BY created_at";

impl FactorStore for PgAuthStore {
    async fn ways_of(&self, tenant_id: Uuid, person_id: Uuid) -> AuthResult<Option<Ways>> {
        let mut tx = self.db.identity_read().await?;
        let row = sqlx::query(WAYS_OF)
            .bind(tenant_id)
            .bind(person_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        row.map(|row| {
            let is = |column: &str| row.try_get(column).map_err(map_pg_err);
            Ok(Ways {
                password: is("password")?,
                email: is("email")?,
                phone: is("phone")?,
                external: is("external")?,
                totp: is("totp")?,
                passkey: is("passkey")?,
                screen_pin: is("screen_pin")?,
                second_step_required: is("second_step_required")?,
                only_from_trusted: is("only_from_trusted")?,
            })
        })
        .transpose()
    }

    async fn stage_pending_totp(&self, pending: PendingTotpEnrollment) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = stage_pending_totp(&mut tx, &pending).await;
        tx.finish(result).await
    }

    async fn get_pending_totp(
        &self,
        person_id: Uuid,
        enrollment_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<PendingTotpEnrollment>> {
        let mut tx = self.db.identity_read().await?;
        let row = sqlx::query(
            r#"
            SELECT enrollment_id, person_id, next_credential_version, algorithm, encrypted_seed,
                   recovery_code_hashes, created_at, expires_at
            FROM totp_pending
            WHERE person_id = $1 AND enrollment_id = $2 AND expires_at > $3
            "#,
        )
        .bind(person_id)
        .bind(enrollment_id)
        .bind(now)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        row.map(decode_pending_totp_row).transpose()
    }

    async fn confirm_pending_totp(
        &self,
        person_id: Uuid,
        enrollment_id: Uuid,
        initial_accepted_step: u64,
        occasion: &Occasion,
    ) -> AuthResult<ActiveTotpCredential> {
        let mut tx = self.db.identity_write().await?;
        let result = confirm_pending_totp(
            &mut tx,
            person_id,
            enrollment_id,
            initial_accepted_step,
            occasion,
        )
        .await;
        tx.finish(result).await
    }

    async fn get_active_totp(&self, person_id: Uuid) -> AuthResult<Option<ActiveTotpCredential>> {
        let mut tx = self.db.identity_read().await?;
        let row = sqlx::query(ACTIVE_TOTP)
            .bind(person_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        row.map(decode_active_totp_row).transpose()
    }

    // Not a function on a transaction, as is the next one: a project that rolls back would make a
    // used code work again.
    async fn record_totp_step_durable(
        &self,
        person_id: Uuid,
        credential_version: u64,
        step: u64,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = sqlx::query(
            r#"
            UPDATE totp_active
            SET last_accepted_step = $3
            WHERE person_id = $1 AND credential_version = $2
              AND (last_accepted_step IS NULL OR last_accepted_step < $3)
            "#,
        )
        .bind(person_id)
        .bind(whole(credential_version)?)
        .bind(whole(step)?)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        if result.rows_affected() == 0 {
            return Err(AuthError::TotpReplayDetected);
        }
        tx.commit().await
    }

    async fn burn_recovery_code(&self, person_id: Uuid, burned_hash: &str) -> AuthResult<usize> {
        let mut tx = self.db.identity_write().await?;
        let raw_json: serde_json::Value = sqlx::query_scalar(
            "SELECT recovery_code_hashes FROM totp_active WHERE person_id = $1 FOR UPDATE",
        )
        .bind(person_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?
        .ok_or(AuthError::InvalidRecoveryCode)?;

        let mut hashes: Vec<String> = serde_json::from_value(raw_json)
            .map_err(|e| AuthError::Serialization(e.to_string()))?;
        let before = hashes.len();
        hashes.retain(|hash| !ct_eq_str(hash, burned_hash));
        if hashes.len() == before {
            return Err(AuthError::InvalidRecoveryCode);
        }

        sqlx::query("UPDATE totp_active SET recovery_code_hashes = $2 WHERE person_id = $1")
            .bind(person_id)
            .bind(json(&hashes)?)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(hashes.len())
    }

    async fn list_passkeys(&self, person_id: Uuid) -> AuthResult<Vec<PasskeyRecord>> {
        let mut tx = self.db.identity_read().await?;
        let rows = sqlx::query(PASSKEYS_OF)
            .bind(person_id)
            .fetch_all(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.into_iter().map(decode_passkey_row).collect()
    }

    async fn add_passkey(&self, record: PasskeyRecord, occasion: &Occasion) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = add_passkey(&mut tx, &record, occasion).await;
        tx.finish(result).await
    }

    async fn update_passkey_after_auth(
        &self,
        spec: UpdatePasskeyAuthSpec,
    ) -> AuthResult<PasskeyRecord> {
        let mut tx = self.db.identity_write().await?;
        let result = update_passkey_after_auth(&mut tx, &spec).await;
        tx.finish(result).await
    }

    async fn sealed_secret_counts(&self, now: DateTime<Utc>) -> AuthResult<SealedSecretCounts> {
        let mut tx = self.db.identity_read().await?;
        let rows = sqlx::query(
            r#"
            SELECT 'active' AS kind,
                   COALESCE(encrypted_seed->>'key_id', '') AS key_id,
                   COUNT(*)::bigint AS count
            FROM totp_active
            GROUP BY 1, 2
            UNION ALL
            SELECT CASE WHEN expires_at > $1 THEN 'pending' ELSE 'expired_pending' END AS kind,
                   COALESCE(encrypted_seed->>'key_id', '') AS key_id,
                   COUNT(*)::bigint AS count
            FROM totp_pending
            GROUP BY 1, 2
            "#,
        )
        .bind(now)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;

        let mut counts = SealedSecretCounts::default();
        for row in rows {
            let kind: String = row.try_get("kind").map_err(map_pg_err)?;
            let key_id: String = row.try_get("key_id").map_err(map_pg_err)?;
            let raw_count: i64 = row.try_get("count").map_err(map_pg_err)?;
            let count = u64::try_from(raw_count)
                .map_err(|_| AuthError::Serialization("negative secret count".to_owned()))?;
            if count == 0 {
                continue;
            }
            match kind.as_str() {
                "active" => {
                    counts.active.insert(key_id, count);
                }
                "pending" => {
                    counts.pending.insert(key_id, count);
                }
                "expired_pending" => {
                    counts.expired_pending.insert(key_id, count);
                }
                other => {
                    return Err(AuthError::Serialization(format!(
                        "unexpected secret count kind '{other}'"
                    )));
                }
            }
        }
        Ok(counts)
    }

    async fn sealed_secret_samples(
        &self,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<SealedSecretSample>> {
        let mut tx = self.db.identity_read().await?;
        let rows = sqlx::query(
            r#"
            (
                SELECT DISTINCT ON (
                           COALESCE(encrypted_seed->>'key_id', ''),
                           COALESCE(encrypted_seed->>'version', '')
                       )
                       'active' AS kind,
                       person_id,
                       credential_version,
                       encrypted_seed
                FROM totp_active
                ORDER BY
                    COALESCE(encrypted_seed->>'key_id', ''),
                    COALESCE(encrypted_seed->>'version', ''),
                    person_id
            )
            UNION ALL
            (
                SELECT DISTINCT ON (
                           CASE WHEN expires_at > $1 THEN 'pending' ELSE 'expired_pending' END,
                           COALESCE(encrypted_seed->>'key_id', ''),
                           COALESCE(encrypted_seed->>'version', '')
                       )
                       CASE WHEN expires_at > $1 THEN 'pending' ELSE 'expired_pending' END AS kind,
                       person_id,
                       next_credential_version AS credential_version,
                       encrypted_seed
                FROM totp_pending
                ORDER BY
                    CASE WHEN expires_at > $1 THEN 'pending' ELSE 'expired_pending' END,
                    COALESCE(encrypted_seed->>'key_id', ''),
                    COALESCE(encrypted_seed->>'version', ''),
                    person_id
            )
            "#,
        )
        .bind(now)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;

        let mut samples = Vec::with_capacity(rows.len());
        for row in rows {
            let kind_str: String = row.try_get("kind").map_err(map_pg_err)?;
            let kind = match kind_str.as_str() {
                "active" => SealedSecretKind::Active,
                "pending" => SealedSecretKind::Pending,
                "expired_pending" => SealedSecretKind::ExpiredPending,
                other => {
                    return Err(AuthError::Serialization(format!(
                        "unexpected secret sample kind '{other}'"
                    )));
                }
            };
            let person_id: Uuid = row.try_get("person_id").map_err(map_pg_err)?;
            let credential_version = counter(&row, "credential_version")?;
            let seed_val: serde_json::Value = row.try_get("encrypted_seed").map_err(map_pg_err)?;
            let encrypted_seed: SealedEnvelope = serde_json::from_value(seed_val)
                .map_err(|e| AuthError::Serialization(e.to_string()))?;
            samples.push(SealedSecretSample {
                kind,
                person_id,
                credential_version,
                encrypted_seed,
            });
        }
        Ok(samples)
    }

    async fn remove_totp(&self, who: PersonHere, occasion: &Occasion) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = remove_totp(&mut tx, who, occasion).await;
        tx.finish(result).await
    }

    async fn remove_passkey(
        &self,
        who: PersonHere,
        passkey_id: Uuid,
        occasion: &Occasion,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = remove_passkey(&mut tx, who, passkey_id, occasion).await;
        tx.finish(result).await
    }
}

impl PgAuthStore {
    /// Re-encrypt stored TOTP secrets (`totp_pending` and `totp_active`) under `ring`'s active
    /// sealing key in bounded transactions, removing expired `totp_pending` rows first.
    ///
    /// Safe to run while server copies verify TOTP codes using both the active and overlap keys,
    /// safe to interrupt at any time, and idempotent when repeated. Refuses up front if any stored
    /// secret is sealed with a key missing from `ring`, naming the key and remaining count.
    pub async fn rewrap_totp_secrets(
        &self,
        ring: &SealingKeyRing,
        deployment_realm: &str,
        batch_size: usize,
        now: DateTime<Utc>,
    ) -> AuthResult<RewrapReport> {
        self.rewrap_totp_secrets_with(ring, deployment_realm, batch_size, now, |_| {
            ControlFlow::Continue(())
        })
        .await
    }

    /// Same as [`Self::rewrap_totp_secrets`], calling `on_batch` after every committed batch.
    /// Returning [`ControlFlow::Break`] stops cleanly between batches with `completed: false` and
    /// populates [`RewrapReport::remaining`] from the database.
    pub async fn rewrap_totp_secrets_with<F>(
        &self,
        ring: &SealingKeyRing,
        deployment_realm: &str,
        batch_size: usize,
        now: DateTime<Utc>,
        mut on_batch: F,
    ) -> AuthResult<RewrapReport>
    where
        F: FnMut(&RewrapReport) -> ControlFlow<()>,
    {
        let deployment_realm = validate_deployment_realm(deployment_realm)?;
        if !(1..=MAX_REWRAP_BATCH_SIZE).contains(&batch_size) {
            return Err(AuthError::InvalidConfig(format!(
                "batch_size must be in 1..={MAX_REWRAP_BATCH_SIZE}"
            )));
        }
        let batch_limit = i64::try_from(batch_size)
            .map_err(|_| AuthError::InvalidConfig("batch_size overflow".to_owned()))?;

        let before = self.sealed_secret_counts(now).await?;
        let missing_live = ring.missing_keys(&before.live_by_key());
        if !missing_live.is_empty() {
            let missing_all = ring.missing_keys(&before.by_key());
            return Err(AuthError::SealingError(format_missing_sealing_keys(
                &missing_all,
            )));
        }
        // Verify key bytes on real stored rows before touching the database (skip expired pending
        // rows whose key is already absent, because Pass 1 deletes them without decryption).
        let samples = self.sealed_secret_samples(now).await?;
        let testable: Vec<SealedSecretSample> = samples
            .into_iter()
            .filter(|sample| {
                sample.kind != SealedSecretKind::ExpiredPending
                    || ring.knows(&sample.encrypted_seed.key_id)
            })
            .collect();
        let unreadable = verify_sealed_totp_samples(ring, deployment_realm, &testable, now);
        if !unreadable.is_empty() {
            return Err(AuthError::SealingError(format_unreadable_sealing_keys(
                &unreadable,
            )));
        }

        let active_key_id = ring.active_key_id().to_owned();
        let current_version = SEALED_ENVELOPE_VERSION.to_string();
        let mut report = RewrapReport {
            active_key_id: active_key_id.clone(),
            rewrapped_active: 0,
            rewrapped_pending: 0,
            expired_pending_removed: 0,
            batches: 0,
            completed: true,
            remaining: SealedSecretCounts::default(),
        };

        // Pass 1: drop expired `totp_pending` rows so abandoned enrollments never retain old keys.
        loop {
            let mut tx = self.db.identity_write().await?;
            let removed = sqlx::query(
                r#"
                DELETE FROM totp_pending
                WHERE person_id IN (
                    SELECT person_id
                    FROM totp_pending
                    WHERE expires_at <= $1
                    ORDER BY person_id
                    LIMIT $2
                    FOR UPDATE
                )
                "#,
            )
            .bind(now)
            .bind(batch_limit)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?
            .rows_affected();
            tx.commit().await?;
            if removed == 0 {
                break;
            }
            report.expired_pending_removed += removed;
            report.batches += 1;
            if on_batch(&report).is_break() {
                report.completed = false;
                break;
            }
            if removed < batch_size as u64 {
                break;
            }
        }

        // Pass 2: rewrap live `totp_pending` rows before `totp_active` so a concurrent confirmation
        // cannot copy an old-key envelope back into `totp_active` after Pass 3 passed that person.
        if report.completed {
            let mut after: Option<Uuid> = None;
            loop {
                let mut tx = self.db.identity_read().await?;
                let rows = sqlx::query(
                    r#"
                    SELECT person_id, enrollment_id, next_credential_version, encrypted_seed
                    FROM totp_pending
                    WHERE ($1::uuid IS NULL OR person_id > $1)
                      AND expires_at > $2
                      AND (
                          COALESCE(encrypted_seed->>'key_id', '') <> $3
                          OR COALESCE(encrypted_seed->>'version', '') <> $4
                      )
                    ORDER BY person_id
                    LIMIT $5
                    "#,
                )
                .bind(after)
                .bind(now)
                .bind(&active_key_id)
                .bind(&current_version)
                .bind(batch_limit)
                .fetch_all(tx.conn())
                .await
                .map_err(map_pg_err)?;
                tx.commit().await?;
                if rows.is_empty() {
                    break;
                }

                let fetched = rows.len();
                let mut person_ids = Vec::with_capacity(fetched);
                let mut enrollment_ids = Vec::with_capacity(fetched);
                let mut versions = Vec::with_capacity(fetched);
                let mut old_key_ids = Vec::with_capacity(fetched);
                let mut new_seeds = Vec::with_capacity(fetched);

                for row in rows {
                    let person_id: Uuid = row.try_get("person_id").map_err(map_pg_err)?;
                    let enrollment_id: Uuid = row.try_get("enrollment_id").map_err(map_pg_err)?;
                    let next_ver = counter(&row, "next_credential_version")?;
                    let seed_val: serde_json::Value =
                        row.try_get("encrypted_seed").map_err(map_pg_err)?;
                    let envelope: SealedEnvelope = serde_json::from_value(seed_val)
                        .map_err(|e| AuthError::Serialization(e.to_string()))?;
                    let rewrapped = TotpSecret::rewrap_at_rest(
                        ring,
                        &envelope,
                        deployment_realm,
                        person_id,
                        next_ver,
                        now,
                    )?;
                    after = Some(person_id);
                    person_ids.push(person_id);
                    enrollment_ids.push(enrollment_id);
                    versions.push(whole(next_ver)?);
                    old_key_ids.push(envelope.key_id);
                    new_seeds.push(json(&rewrapped)?);
                }

                let mut tx = self.db.identity_write().await?;
                // Acquire row locks strictly in ascending `person_id` order.
                sqlx::query(
                    r#"
                    SELECT person_id
                    FROM totp_pending
                    WHERE person_id = ANY($1)
                    ORDER BY person_id
                    FOR UPDATE
                    "#,
                )
                .bind(&person_ids)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;

                let updated = sqlx::query(
                    r#"
                    UPDATE totp_pending AS t
                    SET encrypted_seed = v.new_seed
                    FROM unnest($1::uuid[], $2::uuid[], $3::bigint[], $4::text[], $5::jsonb[])
                         AS v (person_id, enrollment_id, next_credential_version, old_key_id, new_seed)
                    WHERE t.person_id = v.person_id
                      AND t.enrollment_id = v.enrollment_id
                      AND t.next_credential_version = v.next_credential_version
                      AND COALESCE(t.encrypted_seed->>'key_id', '') = v.old_key_id
                    "#,
                )
                .bind(&person_ids)
                .bind(&enrollment_ids)
                .bind(&versions)
                .bind(&old_key_ids)
                .bind(&new_seeds)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?
                .rows_affected();
                tx.commit().await?;

                report.rewrapped_pending += updated;
                report.batches += 1;
                if on_batch(&report).is_break() {
                    report.completed = false;
                    break;
                }
                if fetched < batch_size {
                    break;
                }
            }
        }

        // Pass 3: rewrap `totp_active` rows without touching `last_accepted_step` or
        // `recovery_code_hashes`, and never overwriting a concurrently confirmed newer version.
        if report.completed {
            let mut after: Option<Uuid> = None;
            loop {
                let mut tx = self.db.identity_read().await?;
                let rows = sqlx::query(
                    r#"
                    SELECT person_id, credential_version, encrypted_seed
                    FROM totp_active
                    WHERE ($1::uuid IS NULL OR person_id > $1)
                      AND (
                          COALESCE(encrypted_seed->>'key_id', '') <> $2
                          OR COALESCE(encrypted_seed->>'version', '') <> $3
                      )
                    ORDER BY person_id
                    LIMIT $4
                    "#,
                )
                .bind(after)
                .bind(&active_key_id)
                .bind(&current_version)
                .bind(batch_limit)
                .fetch_all(tx.conn())
                .await
                .map_err(map_pg_err)?;
                tx.commit().await?;
                if rows.is_empty() {
                    break;
                }

                let fetched = rows.len();
                let mut person_ids = Vec::with_capacity(fetched);
                let mut versions = Vec::with_capacity(fetched);
                let mut old_key_ids = Vec::with_capacity(fetched);
                let mut new_seeds = Vec::with_capacity(fetched);

                for row in rows {
                    let person_id: Uuid = row.try_get("person_id").map_err(map_pg_err)?;
                    let version = counter(&row, "credential_version")?;
                    let seed_val: serde_json::Value =
                        row.try_get("encrypted_seed").map_err(map_pg_err)?;
                    let envelope: SealedEnvelope = serde_json::from_value(seed_val)
                        .map_err(|e| AuthError::Serialization(e.to_string()))?;
                    let rewrapped = TotpSecret::rewrap_at_rest(
                        ring,
                        &envelope,
                        deployment_realm,
                        person_id,
                        version,
                        now,
                    )?;
                    after = Some(person_id);
                    person_ids.push(person_id);
                    versions.push(whole(version)?);
                    old_key_ids.push(envelope.key_id);
                    new_seeds.push(json(&rewrapped)?);
                }

                let mut tx = self.db.identity_write().await?;
                // Acquire row locks strictly in ascending `person_id` order.
                sqlx::query(
                    r#"
                    SELECT person_id
                    FROM totp_active
                    WHERE person_id = ANY($1)
                    ORDER BY person_id
                    FOR UPDATE
                    "#,
                )
                .bind(&person_ids)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;

                let updated = sqlx::query(
                    r#"
                    UPDATE totp_active AS t
                    SET encrypted_seed = v.new_seed
                    FROM unnest($1::uuid[], $2::bigint[], $3::text[], $4::jsonb[])
                         AS v (person_id, credential_version, old_key_id, new_seed)
                    WHERE t.person_id = v.person_id
                      AND t.credential_version = v.credential_version
                      AND COALESCE(t.encrypted_seed->>'key_id', '') = v.old_key_id
                    "#,
                )
                .bind(&person_ids)
                .bind(&versions)
                .bind(&old_key_ids)
                .bind(&new_seeds)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?
                .rows_affected();
                tx.commit().await?;

                report.rewrapped_active += updated;
                report.batches += 1;
                if on_batch(&report).is_break() {
                    report.completed = false;
                    break;
                }
                if fetched < batch_size {
                    break;
                }
            }
        }

        report.remaining = self.sealed_secret_counts(now).await?;
        Ok(report)
    }
}

/// Start an enrollment or a replacement. The active factor stays as it is until the new one is
/// confirmed; an enrollment started before is dropped.
pub async fn stage_pending_totp(
    tx: &mut AuthTx<'_, Identity>,
    pending: &PendingTotpEnrollment,
) -> AuthResult<()> {
    hold_person(tx, pending.person_id).await?;
    sqlx::query(
        r#"
        INSERT INTO totp_pending (person_id, enrollment_id, next_credential_version, algorithm,
                                  encrypted_seed, recovery_code_hashes, created_at, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (person_id) DO UPDATE
        SET enrollment_id = EXCLUDED.enrollment_id,
            next_credential_version = EXCLUDED.next_credential_version,
            algorithm = EXCLUDED.algorithm, encrypted_seed = EXCLUDED.encrypted_seed,
            recovery_code_hashes = EXCLUDED.recovery_code_hashes,
            created_at = EXCLUDED.created_at, expires_at = EXCLUDED.expires_at
        "#,
    )
    .bind(pending.person_id)
    .bind(pending.enrollment_id)
    .bind(whole(pending.next_credential_version)?)
    .bind(pending.algorithm.as_uri_param())
    .bind(json(&pending.encrypted_seed)?)
    .bind(json(&pending.recovery_code_hashes)?)
    .bind(pending.created_at)
    .bind(pending.expires_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

/// Turn the started enrollment into the active factor. Of several requests at once one succeeds.
pub async fn confirm_pending_totp(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    enrollment_id: Uuid,
    initial_accepted_step: u64,
    occasion: &Occasion,
) -> AuthResult<ActiveTotpCredential> {
    hold_person(tx, person_id).await?;
    let pending = sqlx::query(
        r#"
        DELETE FROM totp_pending
        WHERE person_id = $1 AND enrollment_id = $2 AND expires_at > $3
        RETURNING enrollment_id, person_id, next_credential_version, algorithm, encrypted_seed,
                  recovery_code_hashes, created_at, expires_at
        "#,
    )
    .bind(person_id)
    .bind(enrollment_id)
    .bind(occasion.at)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?
    .ok_or(AuthError::PendingFactorExpired)?;
    let pending = decode_pending_totp_row(pending)?;

    let swapped = sqlx::query(
        r#"
        INSERT INTO totp_active (person_id, credential_version, algorithm, encrypted_seed,
                                 recovery_code_hashes, last_accepted_step, activated_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (person_id) DO UPDATE
        SET credential_version = EXCLUDED.credential_version, algorithm = EXCLUDED.algorithm,
            encrypted_seed = EXCLUDED.encrypted_seed,
            recovery_code_hashes = EXCLUDED.recovery_code_hashes,
            last_accepted_step = EXCLUDED.last_accepted_step,
            activated_at = EXCLUDED.activated_at
        WHERE totp_active.credential_version < EXCLUDED.credential_version
        "#,
    )
    .bind(person_id)
    .bind(whole(pending.next_credential_version)?)
    .bind(pending.algorithm.as_uri_param())
    .bind(json(&pending.encrypted_seed)?)
    .bind(json(&pending.recovery_code_hashes)?)
    .bind(whole(initial_accepted_step)?)
    .bind(occasion.at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if swapped.rows_affected() == 0 {
        return Err(AuthError::Conflict(
            "concurrent TOTP confirmation superseded by equal or newer credential version"
                .to_owned(),
        ));
    }

    Warning::about(SecurityEvent::SecondFactorAdded)
        .detail("totp".to_owned())
        .write(tx, person_id, occasion)
        .await?;
    Ok(ActiveTotpCredential {
        person_id,
        credential_version: pending.next_credential_version,
        algorithm: pending.algorithm,
        encrypted_seed: pending.encrypted_seed,
        recovery_code_hashes: pending.recovery_code_hashes,
        last_accepted_step: Some(initial_accepted_step),
        activated_at: occasion.at,
    })
}

/// One key belongs to one person of the whole installation.
///
/// Locks the person row with `FOR NO KEY UPDATE` (following lock order in docs/architecture.md) so concurrent
/// `add_passkey` calls for the same person serialize and cannot bypass `MAX_PASSKEYS_PER_PERSON`.
pub async fn add_passkey(
    tx: &mut AuthTx<'_, Identity>,
    record: &PasskeyRecord,
    occasion: &Occasion,
) -> AuthResult<()> {
    let locked = sqlx::query(
        "SELECT 1 FROM person WHERE id = $1 AND status IN ('active', 'blocked') FOR NO KEY UPDATE",
    )
    .bind(record.person_id)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if locked.rows_affected() == 0 {
        return Err(AuthError::NotFound("person not found".to_owned()));
    }
    let active_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM passkey WHERE person_id = $1 AND revoked_at IS NULL",
    )
    .bind(record.person_id)
    .fetch_one(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if usize::try_from(active_count).unwrap_or(usize::MAX) >= MAX_PASSKEYS_PER_PERSON {
        return Err(AuthError::Conflict(format!(
            "maximum of {MAX_PASSKEYS_PER_PERSON} active passkeys per person reached"
        )));
    }
    sqlx::query(
        r#"
        INSERT INTO passkey (id, person_id, rp_id, credential_id, credential, sign_count,
                             backup_eligible, backup_state, label, created_at, last_used_at,
                             revoked_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        "#,
    )
    .bind(record.id)
    .bind(record.person_id)
    .bind(&record.rp_id)
    .bind(&record.credential_id)
    .bind(&record.credential_json)
    .bind(i64::from(record.sign_count))
    .bind(record.backup_eligible)
    .bind(record.backup_state)
    .bind(&record.label)
    .bind(record.created_at)
    .bind(record.last_used_at)
    .bind(record.revoked_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Warning::about(SecurityEvent::SecondFactorAdded)
        .detail("passkey".to_owned())
        .write(tx, record.person_id, occasion)
        .await
}

/// Write down what the key said in a sign-in. Refused when the key was taken away or used
/// elsewhere since the sign-in has read it.
pub async fn update_passkey_after_auth(
    tx: &mut AuthTx<'_, Identity>,
    spec: &UpdatePasskeyAuthSpec,
) -> AuthResult<PasskeyRecord> {
    let stored = sqlx::query(
        r#"
        SELECT id, person_id, rp_id, credential_id, credential, sign_count, backup_eligible,
               backup_state, label, created_at, last_used_at, revoked_at
        FROM passkey
        WHERE rp_id = $1 AND credential_id = $2 AND person_id = $3 AND revoked_at IS NULL
        FOR UPDATE
        "#,
    )
    .bind(&spec.rp_id)
    .bind(&spec.credential_id)
    .bind(spec.person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| {
        AuthError::PasskeyError("matching active passkey credential not found".to_owned())
    })?;
    let stored = decode_passkey_row(stored)?;
    if stored.sign_count != spec.expected_prev_sign_count {
        return Err(AuthError::PasskeyError(
            "concurrent passkey counter mismatch".to_owned(),
        ));
    }
    validate_passkey_counter_update(&stored, spec.new_sign_count, spec.new_backup_state)?;

    sqlx::query(
        r#"
        UPDATE passkey
        SET sign_count = $2, backup_state = $3, credential = $4, last_used_at = $5
        WHERE id = $1
        "#,
    )
    .bind(stored.id)
    .bind(i64::from(spec.new_sign_count))
    .bind(spec.new_backup_state)
    .bind(&spec.updated_credential_json)
    .bind(spec.now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(PasskeyRecord {
        sign_count: spec.new_sign_count,
        backup_state: spec.new_backup_state,
        credential_json: spec.updated_credential_json.clone(),
        last_used_at: Some(spec.now),
        ..stored
    })
}

/// Remove the active TOTP credential and any staged replacement of a person, recording
/// [`AuthAuditAction::TotpRemoved`] across all active memberships in the same transaction.
pub async fn remove_totp(
    tx: &mut AuthTx<'_, Identity>,
    who: PersonHere,
    occasion: &Occasion,
) -> AuthResult<()> {
    let person_id = who.person_id;
    lock_person(tx, person_id).await?;
    let deleted = sqlx::query("DELETE FROM totp_active WHERE person_id = $1")
        .bind(person_id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    if deleted.rows_affected() == 0 {
        return Err(AuthError::NotFound("totp credential not found".to_owned()));
    }
    sqlx::query("DELETE FROM totp_pending WHERE person_id = $1")
        .bind(person_id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    cancel_for_person(tx, person_id).await?;
    record_factor_removed_audit(tx, who, AuthAuditAction::TotpRemoved, occasion.at).await?;
    Warning::about(SecurityEvent::SecondFactorRemoved)
        .detail("totp".to_owned())
        .write(tx, person_id, occasion)
        .await
}

/// Revoke one active passkey of a person, recording [`AuthAuditAction::PasskeyRemoved`] across all
/// active memberships in the same transaction. Rows are kept with `revoked_at` set (`Rights::Edit`).
pub async fn remove_passkey(
    tx: &mut AuthTx<'_, Identity>,
    who: PersonHere,
    passkey_id: Uuid,
    occasion: &Occasion,
) -> AuthResult<()> {
    let person_id = who.person_id;
    lock_person(tx, person_id).await?;
    let revoked = sqlx::query(
        "UPDATE passkey SET revoked_at = $3
         WHERE person_id = $1 AND id = $2 AND revoked_at IS NULL",
    )
    .bind(person_id)
    .bind(passkey_id)
    .bind(occasion.at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if revoked.rows_affected() == 0 {
        return Err(AuthError::NotFound("passkey not found".to_owned()));
    }
    cancel_for_person(tx, person_id).await?;
    record_factor_removed_audit(tx, who, AuthAuditAction::PasskeyRemoved, occasion.at).await?;
    Warning::about(SecurityEvent::SecondFactorRemoved)
        .detail("passkey".to_owned())
        .write(tx, person_id, occasion)
        .await
}

/// Record a person-global factor removal in the audit log of every non-ended membership of the
/// person inside the removal transaction. Only the caller's own organization receives their
/// `session_id` so cross-tenant session identifiers never leak.
async fn record_factor_removed_audit(
    tx: &mut AuthTx<'_, Identity>,
    who: PersonHere,
    action: AuthAuditAction,
    at: DateTime<Utc>,
) -> AuthResult<()> {
    let tenants: Vec<Uuid> = sqlx::query_scalar(
        "SELECT tenant_id FROM membership
         WHERE person_id = $1 AND status <> 'ended'
         ORDER BY tenant_id",
    )
    .bind(who.person_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for tenant_id in tenants {
        let session = (tenant_id == who.tenant_id)
            .then_some(who.session)
            .flatten();
        let entry = AuditEntry::new(
            tenant_id,
            ActionCode::from(action),
            AuditResult::Done,
            AuditActor::Person {
                person: who.person_id,
            },
            at,
        )
        .in_session(session);
        record_audit_entry(tx, &entry).await?;
    }
    Ok(())
}

/// Serialize factor removals with enrollments, merges, and erasure on the person row.
async fn lock_person(tx: &mut AuthTx<'_, Identity>, person_id: Uuid) -> AuthResult<()> {
    let locked = sqlx::query(
        "SELECT 1 FROM person WHERE id = $1 AND status IN ('active', 'blocked') FOR NO KEY UPDATE",
    )
    .bind(person_id)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if locked.rows_affected() == 0 {
        return Err(AuthError::NotFound("person not found".to_owned()));
    }
    Ok(())
}

fn whole(value: u64) -> AuthResult<i64> {
    i64::try_from(value)
        .map_err(|_| AuthError::InvalidTotpConfig("version or step overflow".to_owned()))
}

fn json(value: &impl Serialize) -> AuthResult<serde_json::Value> {
    serde_json::to_value(value).map_err(|e| AuthError::Serialization(e.to_string()))
}

fn parse_totp_algo(raw: &str) -> AuthResult<TotpAlgorithm> {
    match raw {
        "SHA1" => Ok(TotpAlgorithm::Sha1),
        "SHA256" => Ok(TotpAlgorithm::Sha256),
        _ => Err(AuthError::Serialization(format!(
            "unknown TOTP algorithm '{raw}'"
        ))),
    }
}

fn decode_pending_totp_row(row: PgRow) -> AuthResult<PendingTotpEnrollment> {
    let algo_raw: String = row.try_get("algorithm").map_err(map_pg_err)?;
    let seed_val: serde_json::Value = row.try_get("encrypted_seed").map_err(map_pg_err)?;
    let rec_val: serde_json::Value = row.try_get("recovery_code_hashes").map_err(map_pg_err)?;

    Ok(PendingTotpEnrollment {
        enrollment_id: row.try_get("enrollment_id").map_err(map_pg_err)?,
        person_id: row.try_get("person_id").map_err(map_pg_err)?,
        next_credential_version: counter(&row, "next_credential_version")?,
        algorithm: parse_totp_algo(&algo_raw)?,
        encrypted_seed: serde_json::from_value::<SealedEnvelope>(seed_val)
            .map_err(|e| AuthError::Serialization(e.to_string()))?,
        recovery_code_hashes: serde_json::from_value(rec_val)
            .map_err(|e| AuthError::Serialization(e.to_string()))?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
    })
}

fn decode_active_totp_row(row: PgRow) -> AuthResult<ActiveTotpCredential> {
    let algo_raw: String = row.try_get("algorithm").map_err(map_pg_err)?;
    let seed_val: serde_json::Value = row.try_get("encrypted_seed").map_err(map_pg_err)?;
    let rec_val: serde_json::Value = row.try_get("recovery_code_hashes").map_err(map_pg_err)?;
    let step_opt: Option<i64> = row.try_get("last_accepted_step").map_err(map_pg_err)?;
    let last_accepted_step = step_opt
        .map(|s| {
            u64::try_from(s).map_err(|_| AuthError::Serialization("negative totp step".to_owned()))
        })
        .transpose()?;

    Ok(ActiveTotpCredential {
        person_id: row.try_get("person_id").map_err(map_pg_err)?,
        credential_version: counter(&row, "credential_version")?,
        algorithm: parse_totp_algo(&algo_raw)?,
        encrypted_seed: serde_json::from_value::<SealedEnvelope>(seed_val)
            .map_err(|e| AuthError::Serialization(e.to_string()))?,
        recovery_code_hashes: serde_json::from_value(rec_val)
            .map_err(|e| AuthError::Serialization(e.to_string()))?,
        last_accepted_step,
        activated_at: row.try_get("activated_at").map_err(map_pg_err)?,
    })
}

fn decode_passkey_row(row: PgRow) -> AuthResult<PasskeyRecord> {
    let sc_i64: i64 = row.try_get("sign_count").map_err(map_pg_err)?;
    Ok(PasskeyRecord {
        id: row.try_get("id").map_err(map_pg_err)?,
        person_id: row.try_get("person_id").map_err(map_pg_err)?,
        rp_id: row.try_get("rp_id").map_err(map_pg_err)?,
        credential_id: row.try_get("credential_id").map_err(map_pg_err)?,
        credential_json: row.try_get("credential").map_err(map_pg_err)?,
        sign_count: u32::try_from(sc_i64)
            .map_err(|_| AuthError::Serialization("invalid sign_count".to_owned()))?,
        backup_eligible: row.try_get("backup_eligible").map_err(map_pg_err)?,
        backup_state: row.try_get("backup_state").map_err(map_pg_err)?,
        label: row.try_get("label").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        last_used_at: row.try_get("last_used_at").map_err(map_pg_err)?,
        revoked_at: row.try_get("revoked_at").map_err(map_pg_err)?,
    })
}
