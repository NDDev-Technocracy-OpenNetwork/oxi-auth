//! Module-owned erasure steps and coverage proof over every `.personal()` table in [`crate::TABLES`].

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use oxi_auth_core::code::Code;
use oxi_auth_core::contact::Email;
use oxi_auth_core::delegation::Cause;
use oxi_auth_core::erasure::{
    DynErasureStep, ErasureStep, FINAL_MODULE_STEP, StepAnswer, StepFailure, StepOrder, StepOwner,
    TableTreatment, Treatment, check_coverage,
};
use oxi_auth_core::invitation::{CounterDraft, RegistrationDraft};
use oxi_auth_core::one_time::OneTimeRecord;
use oxi_auth_core::{AuthError, AuthResult, Clock, SystemClock};
use uuid::Uuid;

use super::rows::{change_rights_for_people, lock_people_sorted, stored};
use crate::db::{AuthDb, map_pg_err};
use crate::schema::TABLES;
use crate::store::consents::unlink_consents;
use crate::store::delegations::end_work;

/// Name of the module step that deletes ways to sign in, second factors, sessions, one-time state,
/// and clears emails on open invitations matching the person's contacts.
pub const STEP_CREDENTIALS: &str = "auth_credentials";
/// Name of the module step that unlinks `consent_dossier` while preserving anonymized `consent_entry`.
pub const STEP_CONSENTS: &str = "auth_consents";
/// Name of the module step that ends memberships, revokes roles, clears `personal_permission.reason`,
/// ends active agent delegations, and scrubs `person` personal columns while keeping random UUIDs.
pub const STEP_PROFILE: &str = FINAL_MODULE_STEP;

/// All tables in [`TABLES`] marked `.personal()`.
#[must_use]
pub fn personal_tables() -> Vec<&'static str> {
    TABLES
        .iter()
        .filter(|table| table.personal)
        .map(|table| table.name)
        .collect()
}

/// Explicit treatment of every `.personal()` table by the module's erasure steps.
///
/// Adding a new `.personal()` table without adding its treatment here causes
/// [`verify_erasure_coverage`] to fail at startup and in tests.
pub fn module_table_treatments() -> AuthResult<Vec<TableTreatment>> {
    let credentials = step_code(STEP_CREDENTIALS)?;
    let consents = step_code(STEP_CONSENTS)?;
    let profile = step_code(STEP_PROFILE)?;
    let treat = |table: &'static str, step: &Code, treatment: Treatment| TableTreatment {
        table,
        step: step.clone(),
        treatment,
    };
    Ok(vec![
        // Step: auth_credentials
        treat(
            "invitation",
            &credentials,
            Treatment::ClearColumns(vec!["email", "locale"]),
        ),
        treat("one_time_values", &credentials, Treatment::DeleteRows),
        treat("security_letter", &credentials, Treatment::DeleteRows),
        treat("one_time_codes", &credentials, Treatment::DeleteRows),
        treat("exchanged_session", &credentials, Treatment::DeleteRows),
        treat("session", &credentials, Treatment::DeleteRows),
        treat("screen_pin", &credentials, Treatment::DeleteRows),
        treat("totp_pending", &credentials, Treatment::DeleteRows),
        treat("totp_active", &credentials, Treatment::DeleteRows),
        treat("passkey", &credentials, Treatment::DeleteRows),
        treat("password_credential", &credentials, Treatment::DeleteRows),
        treat("external_identity", &credentials, Treatment::DeleteRows),
        treat("contact", &credentials, Treatment::DeleteRows),
        // Step: auth_consents
        treat("consent_dossier", &consents, Treatment::DeleteRows),
        // Step: auth_profile
        treat(
            "person",
            &profile,
            Treatment::ClearColumns(vec![
                "display_name",
                "name_confirmed_at",
                "locale",
                "first_signed_in_at",
                "merged_into",
            ]),
        ),
        treat(
            "membership",
            &profile,
            Treatment::ClearColumns(vec!["recovery_pending_since"]),
        ),
        treat("role_assignment", &profile, Treatment::KeepNumber),
        treat(
            "personal_permission",
            &profile,
            Treatment::ClearColumns(vec!["reason"]),
        ),
        // `person_merge` stores only random UUIDs, states, and timestamps (never PII); keeping the
        // ledger rows intact preserves merge ordering and avoids breaking live merges or replay.
        treat("person_merge", &profile, Treatment::KeepNumber),
        treat("delegation_subject", &profile, Treatment::KeepNumber),
        treat("delegation", &profile, Treatment::KeepNumber),
        treat("delegation_end", &profile, Treatment::KeepNumber),
        treat("subject_receipt", &profile, Treatment::KeepNumber),
        treat("audit_log", &profile, Treatment::KeepNumber),
        treat("event_outbox", &profile, Treatment::KeepNumber),
        treat("access_key", &profile, Treatment::KeepNumber),
        treat("access_key_end", &profile, Treatment::KeepNumber),
        treat("erasure_request", &profile, Treatment::KeepNumber),
        treat("erasure_hold", &profile, Treatment::DeleteRows),
        treat("erasure_book", &profile, Treatment::KeepNumber),
        treat("erasure_step_run", &profile, Treatment::KeepNumber),
        treat("erasure_person", &profile, Treatment::KeepNumber),
        treat("imported_person", &profile, Treatment::DeleteRows),
    ])
}

/// Prove with [`check_coverage`] that every `.personal()` table in [`TABLES`] is covered by a real
/// module erasure step, and that no table is forgotten or treated twice.
pub fn verify_erasure_coverage() -> AuthResult<()> {
    let personal = personal_tables();
    let treatments = module_table_treatments()?;
    let gaps = check_coverage(&personal, &treatments);
    if !gaps.is_empty() {
        return Err(AuthError::InvalidConfig(format!(
            "erasure step coverage gaps: {gaps:?}"
        )));
    }
    let known: BTreeSet<&str> = [STEP_CREDENTIALS, STEP_CONSENTS, STEP_PROFILE].into();
    for treatment in &treatments {
        if !known.contains(treatment.step.as_str()) {
            return Err(AuthError::InvalidConfig(format!(
                "table '{}' references unknown module erasure step '{}'",
                treatment.table, treatment.step
            )));
        }
    }
    Ok(())
}

/// Construct all module-owned [`ErasureStep`]s backed by `db` using [`SystemClock`].
///
/// Verifies full coverage over [`TABLES`] before returning.
pub fn module_erasure_steps(db: AuthDb) -> AuthResult<Vec<Arc<DynErasureStep<'static>>>> {
    module_erasure_steps_with_clock(db, Arc::new(SystemClock))
}

/// Construct all module-owned [`ErasureStep`]s backed by `db` with an explicit [`Clock`].
pub fn module_erasure_steps_with_clock(
    db: AuthDb,
    clock: Arc<dyn Clock>,
) -> AuthResult<Vec<Arc<DynErasureStep<'static>>>> {
    verify_erasure_coverage()?;
    let steps: Vec<Arc<DynErasureStep<'static>>> = vec![
        Arc::from(DynErasureStep::new_box(CredentialsStep {
            name: step_code(STEP_CREDENTIALS)?,
            db: db.clone(),
            clock: Arc::clone(&clock),
        })),
        Arc::from(DynErasureStep::new_box(ConsentsStep {
            name: step_code(STEP_CONSENTS)?,
            db: db.clone(),
        })),
        Arc::from(DynErasureStep::new_box(ProfileStep {
            name: step_code(STEP_PROFILE)?,
            db,
            clock,
        })),
    ];
    Ok(steps)
}

fn step_code(name: &'static str) -> AuthResult<Code> {
    Code::new(name).map_err(|err| {
        AuthError::InvalidConfig(format!("invalid erasure step code '{name}': {err}"))
    })
}

fn map_step_err(err: AuthError) -> StepFailure {
    match err {
        AuthError::Busy => StepFailure::busy(),
        _ => StepFailure::store_unavailable(),
    }
}

struct CredentialsStep {
    name: Code,
    db: AuthDb,
    clock: Arc<dyn Clock>,
}

impl ErasureStep for CredentialsStep {
    fn name(&self) -> Code {
        self.name.clone()
    }

    fn owner(&self) -> StepOwner {
        StepOwner::Module
    }

    async fn erase(&self, order: &StepOrder) -> Result<StepAnswer, StepFailure> {
        erase_credentials(&self.db, order.people(), stored(self.clock.now()))
            .await
            .map_err(map_step_err)?;
        Ok(StepAnswer::Done)
    }
}

struct ConsentsStep {
    name: Code,
    db: AuthDb,
}

impl ErasureStep for ConsentsStep {
    fn name(&self) -> Code {
        self.name.clone()
    }

    fn owner(&self) -> StepOwner {
        StepOwner::Module
    }

    async fn erase(&self, order: &StepOrder) -> Result<StepAnswer, StepFailure> {
        erase_consents(&self.db, order.people())
            .await
            .map_err(map_step_err)?;
        Ok(StepAnswer::Done)
    }
}

struct ProfileStep {
    name: Code,
    db: AuthDb,
    clock: Arc<dyn Clock>,
}

impl ErasureStep for ProfileStep {
    fn name(&self) -> Code {
        self.name.clone()
    }

    fn owner(&self) -> StepOwner {
        StepOwner::Module
    }

    async fn erase(&self, order: &StepOrder) -> Result<StepAnswer, StepFailure> {
        erase_profile(&self.db, order.people(), stored(self.clock.now()))
            .await
            .map_err(map_step_err)?;
        Ok(StepAnswer::Done)
    }
}

async fn erase_credentials(db: &AuthDb, people: &[Uuid], now: DateTime<Utc>) -> AuthResult<()> {
    let mut tx = db.identity_write().await?;
    let result = async {
        // Strict lock order (`docs/architecture.md`): 1. organizations -> 2. people.
        let _orgs = change_rights_for_people(&mut tx, people).await?;
        lock_people_sorted(&mut tx, people).await?;

        // Clear any open invitations addressed to a VERIFIED email owned by these people before
        // deleting their contact rows, and remove their unfinished `RegistrationDraft` rows in the
        // same transaction. Requiring `verified_at IS NOT NULL` prevents a malicious user from
        // registering someone else's unverified email and erasing their own account to wipe open
        // invitations or onboarding drafts in another organization.
        let mut draft_invitations: Vec<Uuid> = sqlx::query_scalar(
            r#"
            UPDATE invitation
            SET email = NULL, locale = NULL, revoked_at = COALESCE(revoked_at, $2)
            WHERE email IS NOT NULL
              AND accepted_at IS NULL
              AND lower(btrim(email)) = ANY (ARRAY(
                  SELECT value_key FROM contact
                  WHERE person_id = ANY ($1) AND kind = 'email' AND verified_at IS NOT NULL
                  UNION
                  SELECT lower(btrim(entered)) FROM contact
                  WHERE person_id = ANY ($1) AND kind = 'email' AND verified_at IS NOT NULL
              ))
            RETURNING id
            "#,
        )
        .bind(people)
        .bind(now)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;

        let accepted_invitations: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM invitation WHERE accepted_by = ANY ($1)")
                .bind(people)
                .fetch_all(tx.conn())
                .await
                .map_err(map_pg_err)?;
        draft_invitations.extend(accepted_invitations);
        draft_invitations.sort_unstable();
        draft_invitations.dedup();
        if !draft_invitations.is_empty() {
            let draft_hashes: Vec<String> = draft_invitations
                .into_iter()
                .map(RegistrationDraft::id_hash)
                .collect();
            sqlx::query("DELETE FROM one_time_values WHERE kind = $1 AND id_hash = ANY ($2)")
                .bind(RegistrationDraft::KIND)
                .bind(draft_hashes)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
        }

        // Purge roleless `CounterDraft` onboarding rows only for VERIFIED emails owned by these
        // people (matching both stored forms and canonicalized `Email::key()`).
        let raw_verified_emails: Vec<(String, String)> = sqlx::query_as(
            "SELECT lower(btrim(value_key)), lower(btrim(entered)) \
             FROM contact \
             WHERE person_id = ANY ($1) AND kind = 'email' AND verified_at IS NOT NULL",
        )
        .bind(people)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        let verified_canonical: BTreeSet<String> = raw_verified_emails
            .iter()
            .map(|(key, _)| key.clone())
            .filter(|key| !key.is_empty())
            .collect();
        let mut verified_email_values: Vec<String> = raw_verified_emails
            .into_iter()
            .flat_map(|(key, entered)| [key, entered])
            .filter(|value| !value.is_empty())
            .collect();
        verified_email_values.sort();
        verified_email_values.dedup();
        if !verified_email_values.is_empty() {
            sqlx::query(
                r#"
                DELETE FROM one_time_values
                WHERE kind = $1
                  AND person_id IS NULL
                  AND lower(btrim(COALESCE(payload ->> 'email', ''))) = ANY ($2)
                "#,
            )
            .bind(CounterDraft::KIND)
            .bind(&verified_email_values)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;

            let needs_idn_check = verified_email_values
                .iter()
                .any(|value| value.contains("xn--") || !value.is_ascii());
            if needs_idn_check && !verified_canonical.is_empty() {
                let remaining_counters: Vec<(String, Option<String>)> = sqlx::query_as(
                    r#"
                    SELECT id_hash, payload ->> 'email'
                    FROM one_time_values
                    WHERE kind = $1 AND person_id IS NULL
                    "#,
                )
                .bind(CounterDraft::KIND)
                .fetch_all(tx.conn())
                .await
                .map_err(map_pg_err)?;
                let matched_idn: Vec<String> = remaining_counters
                    .into_iter()
                    .filter_map(|(id_hash, raw)| {
                        raw.and_then(|email| Email::parse(&email).ok())
                            .filter(|parsed| verified_canonical.contains(parsed.key()))
                            .map(|_| id_hash)
                    })
                    .collect();
                if !matched_idn.is_empty() {
                    sqlx::query(
                        "DELETE FROM one_time_values WHERE kind = $1 AND id_hash = ANY ($2)",
                    )
                    .bind(CounterDraft::KIND)
                    .bind(matched_idn)
                    .execute(tx.conn())
                    .await
                    .map_err(map_pg_err)?;
                }
            }
        }

        // Before deleting `contact`, purge any `person_id IS NULL` ephemeral one-time rows
        // (AddressValidation codes, AddressProof values, OAuth login state) whose JSON claim or
        // payload still references any address (`value_key` or `entered`) of these people.
        // `counter_draft` is excluded here so unverified contacts cannot wipe another person's
        // counter onboarding draft; verified emails were already purged above.
        let raw_contacts: Vec<(String, String)> = sqlx::query_as(
            "SELECT lower(btrim(value_key)), lower(btrim(entered)) \
             FROM contact WHERE person_id = ANY ($1)",
        )
        .bind(people)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        let mut contact_keys: Vec<String> = raw_contacts
            .into_iter()
            .flat_map(|(key, entered)| [key, entered])
            .filter(|value| !value.is_empty())
            .collect();
        contact_keys.sort();
        contact_keys.dedup();
        if !contact_keys.is_empty() {
            sqlx::query(
                r#"
                DELETE FROM one_time_codes
                WHERE person_id IS NULL
                  AND claim IS NOT NULL
                  AND (
                      lower(btrim(COALESCE(claim #>> '{address,key}', ''))) = ANY ($1)
                      OR lower(btrim(COALESCE(claim #>> '{address,entered}', ''))) = ANY ($1)
                      OR lower(btrim(COALESCE(claim #>> '{replacement,address,key}', ''))) = ANY ($1)
                      OR lower(btrim(COALESCE(claim #>> '{replacement,address,entered}', ''))) = ANY ($1)
                      OR EXISTS (
                          SELECT 1
                          FROM jsonb_path_query(claim, '$.** ? (@.type() == "string")') AS leaf
                          WHERE lower(btrim(leaf #>> '{}')) = ANY ($1)
                      )
                  )
                "#,
            )
            .bind(&contact_keys)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;

            sqlx::query(
                r#"
                DELETE FROM one_time_values
                WHERE person_id IS NULL
                  AND kind NOT IN ($2, $3)
                  AND (
                      lower(btrim(COALESCE(payload #>> '{address,key}', ''))) = ANY ($1)
                      OR lower(btrim(COALESCE(payload #>> '{address,entered}', ''))) = ANY ($1)
                      OR EXISTS (
                          SELECT 1
                          FROM jsonb_path_query(payload, '$.** ? (@.type() == "string")') AS leaf
                          WHERE lower(btrim(leaf #>> '{}')) = ANY ($1)
                      )
                  )
                "#,
            )
            .bind(&contact_keys)
            .bind(CounterDraft::KIND)
            .bind(RegistrationDraft::KIND)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        }

        for sql in [
            "DELETE FROM one_time_values WHERE person_id = ANY ($1)",
            "DELETE FROM security_letter WHERE person_id = ANY ($1)",
            "DELETE FROM one_time_codes WHERE person_id = ANY ($1)",
            "DELETE FROM exchanged_session WHERE person_id = ANY ($1)",
            "DELETE FROM session WHERE person_id = ANY ($1)",
            "DELETE FROM screen_pin WHERE person_id = ANY ($1)",
            "DELETE FROM totp_pending WHERE person_id = ANY ($1)",
            "DELETE FROM totp_active WHERE person_id = ANY ($1)",
            "DELETE FROM passkey WHERE person_id = ANY ($1)",
            "DELETE FROM password_credential WHERE person_id = ANY ($1)",
            "DELETE FROM external_identity WHERE person_id = ANY ($1)",
            "DELETE FROM contact WHERE person_id = ANY ($1)",
        ] {
            sqlx::query(sql)
                .bind(people)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
        }
        Ok(())
    }
    .await;
    tx.finish(result).await
}

async fn erase_consents(db: &AuthDb, people: &[Uuid]) -> AuthResult<()> {
    let mut tx = db.identity_write().await?;
    let result = async {
        // Strict lock order (`docs/architecture.md`): 1. organizations -> 2. people.
        let _orgs = change_rights_for_people(&mut tx, people).await?;
        lock_people_sorted(&mut tx, people).await?;
        unlink_consents(&mut tx, people).await?;
        Ok(())
    }
    .await;
    tx.finish(result).await
}

async fn erase_profile(db: &AuthDb, people: &[Uuid], now: DateTime<Utc>) -> AuthResult<()> {
    let mut tx = db.identity_write().await?;
    let result = async {
        // Strict lock order: 1. organizations -> 2. people -> 3. memberships -> 5. sessions ->
        // 6. delegation subjects.
        let orgs = change_rights_for_people(&mut tx, people).await?;
        lock_people_sorted(&mut tx, people).await?;

        sqlx::query(
            r#"
            UPDATE person
            SET status = 'erased',
                status_changed_at = CASE WHEN status = 'erased' THEN status_changed_at ELSE $2 END,
                display_name = NULL,
                name_confirmed_at = NULL,
                locale = NULL,
                first_signed_in_at = NULL,
                merged_into = NULL,
                security_epoch = security_epoch + 1,
                updated_at = $2
            WHERE id = ANY ($1)
            "#,
        )
        .bind(people)
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;

        let memberships: Vec<(Uuid, Uuid)> = sqlx::query_as(
            r#"
            UPDATE membership
            SET status = 'ended',
                status_changed_at = CASE WHEN status = 'ended' THEN status_changed_at ELSE $2 END,
                ended_at = COALESCE(ended_at, $2),
                recovery_pending_since = NULL,
                version = version + 1,
                session_epoch = session_epoch + 1,
                updated_at = $2
            WHERE person_id = ANY ($1)
            RETURNING tenant_id, id
            "#,
        )
        .bind(people)
        .bind(now)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;

        for (tenant_id, membership_id) in memberships {
            sqlx::query(
                r#"
                UPDATE role_assignment
                SET revoked_at = $3
                WHERE tenant_id = $1 AND membership_id = $2 AND revoked_at IS NULL
                "#,
            )
            .bind(tenant_id)
            .bind(membership_id)
            .bind(now)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;

            sqlx::query(
                r#"
                UPDATE personal_permission
                SET revoked_at = COALESCE(revoked_at, $3), reason = NULL
                WHERE tenant_id = $1 AND membership_id = $2
                  AND (revoked_at IS NULL OR reason IS NOT NULL)
                "#,
            )
            .bind(tenant_id)
            .bind(membership_id)
            .bind(now)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        }

        // Sweep any sessions, letters, one-time records, or import records BEFORE `end_work`
        // (step 5 before step 6 in the lock order) after `person.status = 'erased'` is committed
        // under the person lock.
        for sql in [
            "DELETE FROM one_time_values WHERE person_id = ANY ($1)",
            "DELETE FROM security_letter WHERE person_id = ANY ($1)",
            "DELETE FROM one_time_codes WHERE person_id = ANY ($1)",
            "DELETE FROM screen_pin WHERE person_id = ANY ($1)",
            "DELETE FROM exchanged_session WHERE person_id = ANY ($1)",
            "DELETE FROM session WHERE person_id = ANY ($1)",
            "DELETE FROM imported_person WHERE person_id = ANY ($1)",
        ] {
            sqlx::query(sql)
                .bind(people)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
        }

        if !orgs.is_empty() {
            for &person in people {
                end_work(&mut tx, &orgs, Cause::PersonBlocked { person }).await?;
            }
        }

        let erasure_ids: Vec<Uuid> = sqlx::query_scalar(
            r#"
            SELECT id FROM erasure_request
            WHERE person_id = ANY ($1) AND stage <> 'waiting'
            "#,
        )
        .bind(people)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        for erasure_id in erasure_ids {
            sqlx::query("DELETE FROM erasure_hold WHERE erasure_id = $1")
                .bind(erasure_id)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
        }

        Ok(())
    }
    .await;
    tx.finish(result).await
}
