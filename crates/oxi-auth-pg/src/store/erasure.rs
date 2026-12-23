//! Step-by-step personal data erasure, step execution, and post-restore replay (`ErasureStore`).
//!
//! All erasure tables are closed to the tenant role (`Rights::None`) and operated strictly in the
//! identity mode. Every state transition obeys the lock order in `docs/architecture.md` and persists
//! `Stage::Sending` before `Eraser::send` and `StepState::Running` before `Eraser::run`.

mod recovery;
mod rows;
mod steps;
mod worker;

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::code::Code;
use oxi_auth_core::erasure::{
    Acknowledged, Ask, By, Closing, Effect, Eraser, Erasure, ErasureJournal, Hold, ImportedWaiting,
    JournalLine, KnownStep, Reach, SealWith, SendError, Stage, StepAnswer, StepBook, StepFailure,
    StepOrder,
};
use oxi_auth_core::ports::{
    ErasureAsk, ErasureReadinessState, ErasureSnapshot, ErasureStore, ImportWaitingErasure,
    MAX_WAITING_IMPORT_BATCH,
};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use uuid::Uuid;

pub use recovery::{
    MergeLedgerHook, NoMerges, ReplayMergeHook, apply_journal_page_for_recovery, begin_recovery,
    check_journal_for_readiness, clear_recovery_stop, close_all_access_for_recovery,
    finish_recovery, read_readiness_state, replace_signing_keys_for_recovery,
    reset_stopped_recovery, restart_waiting_for_recovery, run_recovery,
};
pub use steps::{
    STEP_CONSENTS, STEP_CREDENTIALS, STEP_PROFILE, module_erasure_steps,
    module_erasure_steps_with_clock, module_table_treatments, personal_tables,
    verify_erasure_coverage,
};
pub use worker::{ErasureTickReport, ErasureWorkerConfig, process_erasure_tick};

use rows::{
    SELECT_REQUEST, apply_effects, change_rights_for_people, check_caller_authority,
    decode_erasure, last_owner_organizations, load_erasure, load_holds, load_known_steps,
    load_step_book, lock_people_sorted, lock_person_status, owner_str, parse_owner, save_erasure,
    save_step_book_and_tombstones, save_step_row, stored,
};

use super::PgAuthStore;
use super::people::change_rights_everywhere;
use crate::db::{AuthTx, Identity, map_pg_err};

impl ErasureStore for PgAuthStore {
    async fn register_steps(&self, steps: Vec<KnownStep>, now: DateTime<Utc>) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = register_erasure_steps(&mut tx, &steps, now).await;
        tx.finish(result).await
    }

    async fn retire_step(&self, step: Code, now: DateTime<Utc>) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = retire_erasure_step(&mut tx, &step, now).await;
        tx.finish(result).await
    }

    async fn known_steps(&self) -> AuthResult<Vec<KnownStep>> {
        let mut tx = self.db.identity_read().await?;
        let result = load_known_steps(&mut tx).await;
        tx.finish(result).await
    }

    async fn request_erasure(&self, ask: ErasureAsk, now: DateTime<Utc>) -> AuthResult<Erasure> {
        let mut tx = self.db.identity_write().await?;
        let result = request_erasure(&mut tx, ask, now).await;
        tx.finish(result).await
    }

    async fn import_waiting_erasures(
        &self,
        items: Vec<ImportWaitingErasure>,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<Erasure>> {
        let mut tx = self.db.identity_write().await?;
        let result = import_waiting_erasures(&mut tx, &items, now).await;
        tx.finish(result).await
    }

    async fn find_erasure(&self, erasure_id: Uuid) -> AuthResult<Option<ErasureSnapshot>> {
        let mut tx = self.db.identity_read().await?;
        let result = find_erasure(&mut tx, erasure_id).await;
        tx.finish(result).await
    }

    async fn find_open_erasure_of(&self, person_id: Uuid) -> AuthResult<Option<ErasureSnapshot>> {
        let mut tx = self.db.identity_read().await?;
        let result = find_open_erasure_of(&mut tx, person_id).await;
        tx.finish(result).await
    }

    async fn give_back(&self, erasure_id: Uuid, now: DateTime<Utc>) -> AuthResult<Erasure> {
        let mut tx = self.db.identity_write().await?;
        let result = give_back_erasure(&mut tx, erasure_id, now).await;
        tx.finish(result).await
    }

    async fn erase_now(&self, erasure_id: Uuid, by: By, now: DateTime<Utc>) -> AuthResult<Erasure> {
        let mut tx = self.db.identity_write().await?;
        let result = erase_now(&mut tx, erasure_id, by, now).await;
        tx.finish(result).await
    }

    async fn place_hold(
        &self,
        erasure_id: Uuid,
        hold: Hold,
        by: By,
        now: DateTime<Utc>,
    ) -> AuthResult<Erasure> {
        let mut tx = self.db.identity_write().await?;
        let result = place_erasure_hold(&mut tx, erasure_id, hold, by, now).await;
        tx.finish(result).await
    }

    async fn lift_hold(
        &self,
        erasure_id: Uuid,
        hold_id: Uuid,
        by: By,
        now: DateTime<Utc>,
    ) -> AuthResult<Erasure> {
        let mut tx = self.db.identity_write().await?;
        let result = lift_erasure_hold(&mut tx, erasure_id, hold_id, by, now).await;
        tx.finish(result).await
    }

    async fn confirm_holds(
        &self,
        erasure_id: Uuid,
        recovery_id: Uuid,
        by: By,
    ) -> AuthResult<Erasure> {
        let mut tx = self.db.identity_write().await?;
        let result = confirm_erasure_holds(&mut tx, erasure_id, recovery_id, by).await;
        tx.finish(result).await
    }

    async fn bring_forward(
        &self,
        erasure_id: Uuid,
        date: DateTime<Utc>,
        by: By,
        now: DateTime<Utc>,
    ) -> AuthResult<Erasure> {
        let mut tx = self.db.identity_write().await?;
        let result = bring_erasure_forward(&mut tx, erasure_id, date, by, now).await;
        tx.finish(result).await
    }

    async fn seal_erasure(
        &self,
        erasure_id: Uuid,
        with: SealWith,
        now: DateTime<Utc>,
    ) -> AuthResult<JournalLine> {
        let mut tx = self.db.identity_write().await?;
        let result = seal_erasure(&mut tx, erasure_id, with, now).await;
        tx.finish(result).await
    }

    async fn acknowledge_erasure(
        &self,
        erasure_id: Uuid,
        line: Acknowledged,
        now: DateTime<Utc>,
    ) -> AuthResult<StepBook> {
        let mut tx = self.db.identity_write().await?;
        let result = acknowledge_erasure(&mut tx, erasure_id, line, now).await;
        tx.finish(result).await
    }

    async fn claim_ready_step(
        &self,
        erasure_id: Uuid,
        mine: Vec<Code>,
        lease: Duration,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<StepOrder>> {
        let mut tx = self.db.identity_write().await?;
        let result = claim_ready_step(&mut tx, erasure_id, &mine, lease, now).await;
        tx.finish(result).await
    }

    async fn record_step(
        &self,
        erasure_id: Uuid,
        order: StepOrder,
        answer: Result<StepAnswer, StepFailure>,
        now: DateTime<Utc>,
    ) -> AuthResult<ErasureSnapshot> {
        let mut tx = self.db.identity_write().await?;
        let result = record_step_answer(&mut tx, erasure_id, &order, answer, now).await;
        tx.finish(result).await
    }

    async fn list_active_erasures(&self) -> AuthResult<Vec<Erasure>> {
        let mut tx = self.db.identity_read().await?;
        let result = list_active_erasures(&mut tx).await;
        tx.finish(result).await
    }

    async fn is_erased_person(&self, person_id: Uuid) -> AuthResult<bool> {
        let mut tx = self.db.identity_read().await?;
        let erased: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM erasure_person WHERE person_id = $1)")
                .bind(person_id)
                .fetch_one(tx.conn())
                .await
                .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(erased)
    }

    async fn readiness_state(&self) -> AuthResult<ErasureReadinessState> {
        let mut tx = self.db.identity_read().await?;
        let result = read_readiness_state(&mut tx).await;
        tx.finish(result).await
    }

    async fn unknown_journal_lines(&self, lines: Vec<(Uuid, String)>) -> AuthResult<Vec<Uuid>> {
        if lines.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<Uuid> = lines.iter().map(|(id, _)| *id).collect();
        let mut tx = self.db.identity_read().await?;
        let rows = sqlx::query(
            r#"
            SELECT id, stage, journal_line, receipt_digest
            FROM erasure_request
            WHERE id = ANY ($1)
            "#,
        )
        .bind(&ids)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;

        let mut known: BTreeMap<Uuid, (String, Option<String>, Option<String>)> = BTreeMap::new();
        for row in rows {
            let id: Uuid = row.try_get("id").map_err(map_pg_err)?;
            let stage: String = row.try_get("stage").map_err(map_pg_err)?;
            let journal_line: Option<String> = row.try_get("journal_line").map_err(map_pg_err)?;
            let receipt_digest: Option<String> =
                row.try_get("receipt_digest").map_err(map_pg_err)?;
            known.insert(id, (stage, journal_line, receipt_digest));
        }

        let mut missing = Vec::new();
        for (id, expected_digest) in lines {
            let matches = match known.get(&id) {
                Some((stage, Some(line_json), receipt_digest))
                    if matches!(stage.as_str(), "sending" | "erasing" | "erased" | "covered") =>
                {
                    let line_matches = JournalLine::from_json(line_json)
                        .ok()
                        .and_then(|line| line.digest().ok())
                        .is_some_and(|digest| digest.as_str() == expected_digest);
                    if matches!(stage.as_str(), "sending" | "covered") {
                        line_matches
                    } else {
                        line_matches && receipt_digest.as_deref() == Some(expected_digest.as_str())
                    }
                }
                _ => false,
            };
            if !matches {
                missing.push(id);
            }
        }
        Ok(missing)
    }

    async fn begin_recovery(
        &self,
        recovery_id: Uuid,
        copy_made_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> AuthResult<oxi_auth_core::erasure::Recovery> {
        let mut tx = self.db.identity_write().await?;
        let result = begin_recovery(&mut tx, recovery_id, copy_made_at, now).await;
        tx.finish(result).await
    }

    async fn close_all_access_for_recovery(
        &self,
        recovery_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<oxi_auth_core::erasure::Recovery> {
        let mut tx = self.db.identity_write().await?;
        let result = close_all_access_for_recovery(&mut tx, recovery_id, now).await;
        tx.finish(result).await
    }

    async fn replace_signing_keys_for_recovery(
        &self,
        recovery_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<oxi_auth_core::erasure::Recovery> {
        let mut tx = self.db.identity_write().await?;
        let result = replace_signing_keys_for_recovery(&mut tx, recovery_id, now).await;
        tx.finish(result).await
    }

    async fn restart_waiting_for_recovery(
        &self,
        recovery_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<oxi_auth_core::erasure::Recovery> {
        let mut tx = self.db.identity_write().await?;
        let result = restart_waiting_for_recovery(&mut tx, recovery_id, now).await;
        tx.finish(result).await
    }

    async fn finish_recovery(
        &self,
        recovery_id: Uuid,
        new_base_mark: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut tx = self.db.identity_write().await?;
        let result = finish_recovery(&mut tx, recovery_id, new_base_mark, now).await;
        tx.finish(result).await
    }
}

/// Register the steps of this version before serving.
///
/// Idempotent across simultaneous replica startups (`ON CONFLICT DO NOTHING` in sorted name
/// order); refuses to change the owner of an already-registered step, and never un-retires a
/// retired step.
pub async fn register_erasure_steps(
    tx: &mut AuthTx<'_, Identity>,
    steps: &[KnownStep],
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let now = stored(now);
    let mut ordered: Vec<&KnownStep> = steps.iter().collect();
    ordered.sort_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
    for step in ordered {
        sqlx::query(
            r#"
            INSERT INTO erasure_step (name, owner, retired, registered_at, retired_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (name) DO NOTHING
            "#,
        )
        .bind(step.name.as_str())
        .bind(owner_str(step.owner))
        .bind(step.retired)
        .bind(now)
        .bind(step.retired.then_some(now))
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;

        let owner_raw: String =
            sqlx::query_scalar("SELECT owner FROM erasure_step WHERE name = $1")
                .bind(step.name.as_str())
                .fetch_one(tx.conn())
                .await
                .map_err(map_pg_err)?;
        if parse_owner(&owner_raw)? != step.owner {
            return Err(AuthError::Conflict(format!(
                "erasure step '{}' already registered with another owner",
                step.name
            )));
        }
    }
    Ok(())
}

/// Permanently retire a step.
pub async fn retire_erasure_step(
    tx: &mut AuthTx<'_, Identity>,
    step: &Code,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let updated = sqlx::query(
        r#"
        UPDATE erasure_step
        SET retired = TRUE, retired_at = COALESCE(retired_at, $2)
        WHERE name = $1
        "#,
    )
    .bind(step.as_str())
    .bind(stored(now))
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if updated.rows_affected() == 0 {
        return Err(AuthError::NotFound("erasure step not found".to_owned()));
    }
    Ok(())
}

/// Open a waiting erasure request inside an `Identity` transaction.
///
/// Follows the lock order (organizations -> person `FOR NO KEY UPDATE`), checks caller authority
/// and `is_last_permanent_owner`, marks `person.status = 'leaving'`, bumps `security_epoch`,
/// revokes open sessions and one-time state, ends active agent delegations via `end_work`, and
/// writes `ErasureEvent::Requested` to `event_outbox`.
pub async fn request_erasure(
    tx: &mut AuthTx<'_, Identity>,
    ask: ErasureAsk,
    now: DateTime<Utc>,
) -> AuthResult<Erasure> {
    let now = stored(now);
    let organizations = change_rights_everywhere(tx, ask.person).await?;
    let status = lock_person_status(tx, ask.person).await?;
    check_caller_authority(tx, ask.person, ask.by, now).await?;
    let last_owner_of = if ask.by == By::Operator {
        Vec::new()
    } else {
        last_owner_organizations(tx, ask.person, &organizations, now).await?
    };
    let domain_ask = Ask {
        id: ask.id,
        person: ask.person,
        status,
        by: ask.by,
        grace: ask.grace,
        due_by: ask.due_by.map(stored),
        last_owner_of,
    };
    let (erasure, effects) = Erasure::request(domain_ask, now)?;
    save_erasure(tx, &erasure).await?;
    apply_effects(tx, &organizations, &effects, now, now).await?;
    Ok(erasure)
}

/// Batch-import up to [`MAX_WAITING_IMPORT_BATCH`] (500) historical waiting requests with explicit
/// `asked_at` and `until` (as `Operator`).
///
/// Designed for migrating leaving records from older systems inside the same
/// `Identity` transaction that creates and locks the people.
pub async fn import_waiting_erasures(
    tx: &mut AuthTx<'_, Identity>,
    items: &[ImportWaitingErasure],
    now: DateTime<Utc>,
) -> AuthResult<Vec<Erasure>> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    if items.len() > MAX_WAITING_IMPORT_BATCH {
        return Err(AuthError::InvalidConfig(format!(
            "waiting erasure import batch accepts at most {MAX_WAITING_IMPORT_BATCH} requests"
        )));
    }
    let now = stored(now);
    let mut seen_ids = BTreeSet::new();
    let mut seen_people = BTreeSet::new();
    for item in items {
        if !seen_ids.insert(item.id) || !seen_people.insert(item.person) {
            return Err(AuthError::Conflict(
                "duplicate erasure or person in waiting import batch".to_owned(),
            ));
        }
    }
    let person_ids: Vec<Uuid> = seen_people.into_iter().collect();
    // Lock order: 1. organizations -> 2. people (sorted by id).
    let organizations = change_rights_for_people(tx, &person_ids).await?;
    let statuses = lock_people_sorted(tx, &person_ids).await?;
    if statuses.len() != person_ids.len() {
        return Err(AuthError::NotFound("person not found".to_owned()));
    }

    let mut erasures = Vec::with_capacity(items.len());
    for item in items {
        let status = *statuses
            .get(&item.person)
            .ok_or_else(|| AuthError::NotFound("person not found".to_owned()))?;
        let asked_at = stored(item.asked_at);
        let (erasure, effects) = Erasure::import_waiting(ImportedWaiting {
            id: item.id,
            person: item.person,
            status,
            asked_at,
            until: stored(item.until),
            due_by: item.due_by.map(stored),
        })?;
        // The batch writer implements exactly these two effects. Never silently drop a new one.
        if effects
            != [
                Effect::MarkLeaving(item.person),
                Effect::CloseAccess {
                    person: item.person,
                    reach: Reach::Everywhere,
                },
            ]
        {
            return Err(AuthError::Serialization(
                "unexpected waiting import effects".to_owned(),
            ));
        }
        erasures.push(erasure);
    }
    rows::save_waiting_import(tx, &erasures, &organizations, now).await?;
    Ok(erasures)
}

/// Apply [`Closing::SignIn`] or [`Closing::Membership`] using the same lock order and effects.
pub async fn apply_closing(
    tx: &mut AuthTx<'_, Identity>,
    closing: Closing,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let now = stored(now);
    let (person, orgs) = match closing {
        Closing::SignIn { person } => (person, change_rights_everywhere(tx, person).await?),
        Closing::Membership {
            person,
            organization,
        } => {
            tx.change_rights_of(&BTreeSet::from([organization])).await?;
            (person, vec![organization])
        }
    };
    lock_person_status(tx, person).await?;
    let effects = closing.effects();
    apply_effects(tx, &orgs, &effects, now, now).await
}

pub async fn find_erasure(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
) -> AuthResult<Option<ErasureSnapshot>> {
    let Some(erasure) = load_erasure(tx, erasure_id, false).await? else {
        return Ok(None);
    };
    let book = load_step_book(tx, erasure_id, false).await?;
    let known_steps = load_known_steps(tx).await?;
    Ok(Some(ErasureSnapshot {
        erasure,
        book,
        known_steps,
    }))
}

pub async fn find_open_erasure_of(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
) -> AuthResult<Option<ErasureSnapshot>> {
    let id: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM erasure_request WHERE person_id = $1 AND stage IN ('waiting', 'sending')",
    )
    .bind(person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    match id {
        Some(id) => find_erasure(tx, id).await,
        None => Ok(None),
    }
}

/// Bring a leaving person back before [`seal_erasure`] has committed.
pub async fn give_back_erasure(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Erasure> {
    let now = stored(now);
    let person_id = request_person(tx, erasure_id).await?;
    let organizations = change_rights_everywhere(tx, person_id).await?;
    let _ = lock_people_sorted(tx, &[person_id]).await?;
    let mut erasure = load_erasure(tx, erasure_id, true)
        .await?
        .ok_or_else(missing_erasure)?;
    let effects = erasure.give_back(now)?;
    save_erasure(tx, &erasure).await?;
    apply_effects(tx, &organizations, &effects, now, now).await?;
    Ok(erasure)
}

/// Drop the remaining wait period; holds still apply.
pub async fn erase_now(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    by: By,
    now: DateTime<Utc>,
) -> AuthResult<Erasure> {
    let now = stored(now);
    let person_id = request_person(tx, erasure_id).await?;
    let _ = lock_people_sorted(tx, &[person_id]).await?;
    let mut erasure = load_erasure(tx, erasure_id, true)
        .await?
        .ok_or_else(missing_erasure)?;
    erasure.erase_now(by, now)?;
    save_erasure(tx, &erasure).await?;
    Ok(erasure)
}

pub async fn place_erasure_hold(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    mut hold: Hold,
    by: By,
    now: DateTime<Utc>,
) -> AuthResult<Erasure> {
    let now = stored(now);
    hold.review_at = stored(hold.review_at);
    hold.placed_at = stored(hold.placed_at);
    let person_id = request_person(tx, erasure_id).await?;
    if matches!(by, By::Administrator(_)) {
        let _ = change_rights_everywhere(tx, person_id).await?;
    }
    let _ = lock_people_sorted(tx, &[person_id]).await?;
    check_caller_authority(tx, person_id, by, now).await?;
    let mut erasure = load_erasure(tx, erasure_id, true)
        .await?
        .ok_or_else(missing_erasure)?;
    erasure.place_hold(hold, by)?;
    save_erasure(tx, &erasure).await?;
    Ok(erasure)
}

pub async fn lift_erasure_hold(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    hold_id: Uuid,
    by: By,
    now: DateTime<Utc>,
) -> AuthResult<Erasure> {
    let now = stored(now);
    let person_id = request_person(tx, erasure_id).await?;
    if matches!(by, By::Administrator(_)) {
        let _ = change_rights_everywhere(tx, person_id).await?;
    }
    let _ = lock_people_sorted(tx, &[person_id]).await?;
    check_caller_authority(tx, person_id, by, now).await?;
    let mut erasure = load_erasure(tx, erasure_id, true)
        .await?
        .ok_or_else(missing_erasure)?;
    erasure.lift_hold(hold_id, by)?;
    save_erasure(tx, &erasure).await?;
    Ok(erasure)
}

pub async fn confirm_erasure_holds(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    recovery_id: Uuid,
    by: By,
) -> AuthResult<Erasure> {
    let person_id = request_person(tx, erasure_id).await?;
    let _ = lock_people_sorted(tx, &[person_id]).await?;
    let mut erasure = load_erasure(tx, erasure_id, true)
        .await?
        .ok_or_else(missing_erasure)?;
    erasure.confirm_holds(recovery_id, by)?;
    save_erasure(tx, &erasure).await?;
    Ok(erasure)
}

pub async fn bring_erasure_forward(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    date: DateTime<Utc>,
    by: By,
    now: DateTime<Utc>,
) -> AuthResult<Erasure> {
    let person_id = request_person(tx, erasure_id).await?;
    let _ = lock_people_sorted(tx, &[person_id]).await?;
    let mut erasure = load_erasure(tx, erasure_id, true)
        .await?
        .ok_or_else(missing_erasure)?;
    erasure.bring_forward(stored(date), by, stored(now))?;
    save_erasure(tx, &erasure).await?;
    Ok(erasure)
}

/// Find the root record and all records joined into it through `person.merged_into`.
pub async fn joined_people(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
) -> AuthResult<(Uuid, Vec<Uuid>)> {
    let mut kept = person_id;
    let mut visited = BTreeSet::from([kept]);
    loop {
        let parent: Option<Option<Uuid>> =
            sqlx::query_scalar("SELECT merged_into FROM person WHERE id = $1")
                .bind(kept)
                .fetch_optional(tx.conn())
                .await
                .map_err(map_pg_err)?;
        match parent {
            None => return Err(AuthError::NotFound("person not found".to_owned())),
            Some(Some(next)) if visited.insert(next) => kept = next,
            Some(_) => break,
        }
    }
    let joined: Vec<Uuid> = sqlx::query_scalar(
        r#"
        WITH RECURSIVE tree AS (
            SELECT id FROM person WHERE id = $1
            UNION
            SELECT p.id FROM person p JOIN tree t ON p.merged_into = t.id
        )
        SELECT id FROM tree WHERE id <> $1 ORDER BY id
        "#,
    )
    .bind(kept)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok((kept, joined))
}

/// Point of no return: lock the person and joined records, verify merges, decide
/// with [`Erasure::seal`], and persist `Stage::Sending(line)` BEFORE calling `Eraser::send`.
pub async fn seal_erasure(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    with: SealWith,
    now: DateTime<Utc>,
) -> AuthResult<JournalLine> {
    let now = stored(now);
    let person_id = request_person(tx, erasure_id).await?;
    let (live_kept_pre, live_joined_pre) = joined_people(tx, person_id).await?;

    let mut to_lock = vec![person_id, with.kept, live_kept_pre];
    to_lock.extend_from_slice(&with.joined);
    to_lock.extend_from_slice(&live_joined_pre);
    let _ = lock_people_sorted(tx, &to_lock).await?;

    // Re-read the merge chain under the person locks. Both `kept` and the exact set of `joined`
    // records must match so a person who was merged in or separated concurrently is never missed
    // or irreversibly erased by mistake.
    let (live_kept, live_joined) = joined_people(tx, person_id).await?;
    if live_kept != with.kept {
        return Err(AuthError::Busy);
    }
    let live_set: BTreeSet<Uuid> = live_joined.into_iter().collect();
    let asked_set: BTreeSet<Uuid> = with.joined.iter().copied().collect();
    if live_set != asked_set || asked_set.len() != with.joined.len() {
        return Err(AuthError::Busy);
    }

    let mut erasure = load_erasure(tx, erasure_id, true)
        .await?
        .ok_or_else(missing_erasure)?;
    let line = erasure.seal(with, now)?.clone();
    save_erasure(tx, &erasure).await?;
    Ok(line)
}

/// Transition `Stage::Sending` -> `Stage::Erasing` after the external journal returns a valid
/// receipt, create the first-round [`StepBook`], and permanently record all `StepBook::people`
/// in `erasure_person`.
pub async fn acknowledge_erasure(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    line: Acknowledged,
    now: DateTime<Utc>,
) -> AuthResult<StepBook> {
    let now = stored(now);
    let mut erasure = load_erasure(tx, erasure_id, true)
        .await?
        .ok_or_else(missing_erasure)?;
    erasure.acknowledge(line.clone())?;
    let book = StepBook::new(&line);
    save_erasure(tx, &erasure).await?;
    save_step_book_and_tombstones(tx, &book, false, now).await?;
    load_step_book(tx, erasure_id, false)
        .await?
        .ok_or_else(|| AuthError::Serialization("erasure book missing after save".to_owned()))
}

/// Claim the next ready step this server has code for and persist `StepState::Running` BEFORE
/// calling `Eraser::run`.
pub async fn claim_ready_step(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    mine: &[Code],
    lease: Duration,
    now: DateTime<Utc>,
) -> AuthResult<Option<StepOrder>> {
    let now = stored(now);
    let Some(erasure) = load_erasure(tx, erasure_id, true).await? else {
        return Err(missing_erasure());
    };
    let Stage::Erasing(acknowledged) = erasure.stage else {
        return Ok(None);
    };
    let Some(mut book) = load_step_book(tx, erasure_id, true).await? else {
        return Ok(None);
    };
    let known = load_known_steps(tx).await?;
    let ready = book.ready_to_start(&known, mine, now);
    let Some(step) = ready.first() else {
        return Ok(None);
    };
    let order = book.start(step, &acknowledged, &known, lease, now)?;
    if let Some(row) = book.rows().get(step) {
        save_step_row(tx, erasure_id, book.round_id(), step, row).await?;
    }
    Ok(Some(order))
}

/// Record the outcome of `Eraser::run`, emit `StepKeepsFailing` after 3 consecutive failures, and
/// transition the erasure to `Stage::Erased` once all non-retired steps are `Done`.
pub async fn record_step_answer(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    order: &StepOrder,
    answer: Result<StepAnswer, StepFailure>,
    now: DateTime<Utc>,
) -> AuthResult<ErasureSnapshot> {
    let now = stored(now);
    let mut erasure = load_erasure(tx, erasure_id, true)
        .await?
        .ok_or_else(missing_erasure)?;
    let known = load_known_steps(tx).await?;
    let Some(mut book) = load_step_book(tx, erasure_id, true).await? else {
        return Ok(ErasureSnapshot {
            erasure,
            book: None,
            known_steps: known,
        });
    };
    let before = book.rows().get(order.step()).cloned();
    let step_effects = book.record(order, answer, now);
    if let Some(after) = book.rows().get(order.step())
        && before.as_ref() != Some(after)
    {
        save_step_row(tx, erasure_id, book.round_id(), order.step(), after).await?;
    }
    if !step_effects.is_empty() {
        apply_effects(tx, &[], &step_effects, now, now).await?;
    }
    if let Ok(finish_effects) = erasure.finish(&book, &known, now)
        && !finish_effects.is_empty()
    {
        save_erasure(tx, &erasure).await?;
        apply_effects(tx, &[], &finish_effects, now, now).await?;
    }
    Ok(ErasureSnapshot {
        erasure,
        book: Some(book),
        known_steps: known,
    })
}

pub async fn list_active_erasures(tx: &mut AuthTx<'_, Identity>) -> AuthResult<Vec<Erasure>> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{SELECT_REQUEST} WHERE stage IN ('waiting', 'sending', 'erasing') ORDER BY asked_at, id"
    )))
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let mut erasures = Vec::with_capacity(rows.len());
    for row in &rows {
        let id: Uuid = row.try_get("id").map_err(map_pg_err)?;
        let holds = load_holds(tx, id).await?;
        erasures.push(decode_erasure(row, holds)?);
    }
    Ok(erasures)
}

/// Send the persisted `Stage::Sending` line to the external journal and acknowledge it on receipt.
///
/// If the journal is silent or returns a mismatched receipt, nothing is modified in PostgreSQL and
/// no step can start.
pub async fn send_and_acknowledge<J: ErasureJournal>(
    store: &PgAuthStore,
    eraser: &Eraser<J>,
    erasure_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Option<StepBook>> {
    let Some(snapshot) = store.find_erasure(erasure_id).await? else {
        return Err(missing_erasure());
    };
    let Stage::Sending(line) = snapshot.erasure.stage else {
        return Ok(snapshot.book);
    };
    let acknowledged = match eraser.send(&line).await {
        Ok(acknowledged) => acknowledged,
        Err(SendError::Journal(err)) => {
            tracing::warn!(
                name: "erasure_journal_unreachable",
                target: "oxi_auth.erasure",
                error_category = "upstream",
                "erasure journal did not answer; line stays in sending"
            );
            return Err(AuthError::StoreUnavailable(err.to_string()));
        }
        Err(SendError::Receipt(err)) => {
            tracing::error!(
                name: "erasure_sending_stalled",
                target: "oxi_auth.erasure",
                error_category = "upstream",
                "erasure journal returned a receipt for another line; nothing erased"
            );
            return Err(AuthError::StoreUnavailable(err.to_string()));
        }
    };
    store
        .acknowledge_erasure(erasure_id, acknowledged, now)
        .await
        .map(Some)
}

/// Run all ready steps this `eraser` has code for until none are ready right now.
///
/// Strictly persists `StepState::Running` in Transaction 1 before calling `eraser.run(&order)` and
/// records the outcome in Transaction 2.
pub async fn drive_erasure_steps<J: ErasureJournal>(
    store: &PgAuthStore,
    eraser: &Eraser<J>,
    erasure_id: Uuid,
    lease: Duration,
    now: DateTime<Utc>,
) -> AuthResult<ErasureSnapshot> {
    let mine: Vec<Code> = eraser.steps().into_iter().map(|step| step.name).collect();
    loop {
        let Some(order) = store
            .claim_ready_step(erasure_id, mine.clone(), lease, now)
            .await?
        else {
            break;
        };
        let answer = eraser.run(&order).await;
        store.record_step(erasure_id, order, answer, now).await?;
    }
    store
        .find_erasure(erasure_id)
        .await?
        .ok_or_else(missing_erasure)
}

/// Emit `erasure_sending_stalled` when any request has stayed in `Stage::Sending`
/// longer than `older_than`. Returns the count of stalled requests.
pub async fn report_stalled_sending(
    store: &PgAuthStore,
    older_than: Duration,
    now: DateTime<Utc>,
) -> AuthResult<usize> {
    let active = store.list_active_erasures().await?;
    let stalled = active
        .iter()
        .filter(|erasure| match &erasure.stage {
            Stage::Sending(line) => line.sealed_at() + older_than <= now,
            _ => false,
        })
        .count();
    if stalled > 0 {
        tracing::warn!(
            name: "erasure_sending_stalled",
            target: "oxi_auth.erasure",
            error_category = "upstream",
            "sealed erasure requests are waiting for journal confirmation"
        );
    }
    Ok(stalled)
}

async fn request_person(tx: &mut AuthTx<'_, Identity>, erasure_id: Uuid) -> AuthResult<Uuid> {
    sqlx::query_scalar("SELECT person_id FROM erasure_request WHERE id = $1")
        .bind(erasure_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?
        .ok_or_else(missing_erasure)
}

fn missing_erasure() -> AuthError {
    AuthError::NotFound("erasure request not found".to_owned())
}
