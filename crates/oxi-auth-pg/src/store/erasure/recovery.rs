//! Post-restore recovery, journal replay with merge-undo hook, and readiness checking.

use std::future::Future;

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::erasure::{
    Eraser, ErasureJournal, JournalCheck, JournalEntry, JournalPage, Recovery, RecoveryTask,
    ReplayStop, replay,
};
use oxi_auth_core::merge::MergeLink;
use oxi_auth_core::ports::{ErasureReadinessState, ErasureStore};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use uuid::Uuid;

use super::drive_erasure_steps;
use super::rows::{
    SELECT_REQUEST, apply_effects, decode_erasure, decode_recovery, encode_stop, load_erasure,
    load_holds, load_known_steps, load_step_book, save_erasure, save_step_book_and_tombstones,
    stored,
};
use crate::db::{AuthDb, AuthTx, Identity, map_pg_err};
use crate::store::PgAuthStore;
use crate::store::merges::{all_merge_links, separate_for_replay};

/// Hook for reading merge links and undoing crossing merges during journal replay.
///
/// Every merge id in [`oxi_auth_core::erasure::Replay::undo_first`] is passed to
/// [`Self::undo_merge`] in exact order before running the steps of that line and before applying
/// the next line, regardless of the merge's ordinary undo term.
pub trait ReplayMergeHook: Send + Sync {
    fn load_merges(
        &self,
        tx: &mut AuthTx<'_, Identity>,
    ) -> impl Future<Output = AuthResult<Vec<MergeLink>>> + Send;

    fn undo_merge(
        &self,
        tx: &mut AuthTx<'_, Identity>,
        merge_id: Uuid,
        now: DateTime<Utc>,
    ) -> impl Future<Output = AuthResult<()>> + Send;
}

/// Hook for installations without merges.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoMerges;

impl ReplayMergeHook for NoMerges {
    async fn load_merges(&self, _tx: &mut AuthTx<'_, Identity>) -> AuthResult<Vec<MergeLink>> {
        Ok(Vec::new())
    }

    async fn undo_merge(
        &self,
        _tx: &mut AuthTx<'_, Identity>,
        _merge_id: Uuid,
        _now: DateTime<Utc>,
    ) -> AuthResult<()> {
        Ok(())
    }
}

/// Production [`ReplayMergeHook`] backed by the merge ledger (`person_merge`) and the full
/// separation logic of [`crate::store::separate`].
///
/// Reads real merge records from `person_merge` and separates every crossing merge returned in
/// [`oxi_auth_core::erasure::Replay::undo_first`] (restoring contacts, external accounts,
/// memberships, roles, personal permissions, limits, and active status so passwords, passkeys,
/// TOTP, and consents remain intact on the separated record) before any erasure step runs,
/// regardless of `undo_until`.
#[derive(Debug, Clone, Copy, Default)]
pub struct MergeLedgerHook;

impl ReplayMergeHook for MergeLedgerHook {
    async fn load_merges(&self, tx: &mut AuthTx<'_, Identity>) -> AuthResult<Vec<MergeLink>> {
        all_merge_links(tx).await
    }

    async fn undo_merge(
        &self,
        tx: &mut AuthTx<'_, Identity>,
        merge_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        separate_for_replay(tx, merge_id, now).await?;
        Ok(())
    }
}

/// Read the database mark and the latest recovery row (if any) for [`oxi_auth_core::erasure::readiness`].
pub async fn read_readiness_state(
    tx: &mut AuthTx<'_, Identity>,
) -> AuthResult<ErasureReadinessState> {
    let base_mark: Uuid = sqlx::query_scalar("SELECT mark FROM erasure_base WHERE only_row")
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)?;
    let row = sqlx::query(
        r#"
        SELECT id, copy_made_at, started_at, access_closed, signing_keys_replaced,
               waiting_restarted, cursor, journal_read, stop, finished_at
        FROM erasure_recovery
        ORDER BY (finished_at IS NULL) DESC, started_at DESC, id DESC
        LIMIT 1
        "#,
    )
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let (recovery, stop) = match row {
        Some(row) => {
            let (recovery, stop) = decode_recovery(&row)?;
            (Some(recovery), stop)
        }
        None => (None, None),
    };
    Ok(ErasureReadinessState {
        base_mark,
        recovery,
        stop,
    })
}

/// Start a post-restore recovery. Readiness remains closed until [`finish_recovery`] returns `true`.
pub async fn begin_recovery(
    tx: &mut AuthTx<'_, Identity>,
    recovery_id: Uuid,
    copy_made_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> AuthResult<Recovery> {
    let recovery = Recovery::begin(recovery_id, stored(copy_made_at), stored(now));
    sqlx::query(
        r#"
        INSERT INTO erasure_recovery (
            id, copy_made_at, started_at, access_closed, signing_keys_replaced,
            waiting_restarted, cursor, journal_read, stop, finished_at
        )
        VALUES ($1, $2, $3, FALSE, FALSE, FALSE, NULL, FALSE, NULL, NULL)
        "#,
    )
    .bind(recovery.id)
    .bind(recovery.copy_made_at)
    .bind(recovery.started_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(recovery)
}

async fn load_recovery_for_update(
    tx: &mut AuthTx<'_, Identity>,
    recovery_id: Uuid,
) -> AuthResult<(Recovery, Option<ReplayStop>)> {
    let row = sqlx::query(
        r#"
        SELECT id, copy_made_at, started_at, access_closed, signing_keys_replaced,
               waiting_restarted, cursor, journal_read, stop, finished_at
        FROM erasure_recovery
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(recovery_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| AuthError::NotFound("erasure recovery not found".to_owned()))?;
    decode_recovery(&row)
}

/// [`RecoveryTask::CloseAllAccess`]: close all sessions, one-time tokens/codes, and service
/// credentials from the restored copy so revocations made after the backup cannot come back.
pub async fn close_all_access_for_recovery(
    tx: &mut AuthTx<'_, Identity>,
    recovery_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Recovery> {
    // Recovery revokes Operator keys too. Enter their queue before locking any rows.
    tx.change_operator_keys().await?;
    let (mut recovery, stop) = load_recovery_for_update(tx, recovery_id).await?;
    if let Some(stop) = stop {
        return Err(AuthError::ErasureStopped(stop));
    }
    if recovery.access_closed {
        return Ok(recovery);
    }
    let now = stored(now);
    sqlx::query("UPDATE person SET security_epoch = security_epoch + 1, updated_at = $1")
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    sqlx::query(
        r#"
        UPDATE session
        SET revoked_at = $1, revoke_reason = 'database_restored'
        WHERE revoked_at IS NULL
        "#,
    )
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    sqlx::query("DELETE FROM one_time_values")
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    sqlx::query("DELETE FROM one_time_codes")
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    sqlx::query(
        r#"
        UPDATE service_client
        SET status = 'disabled', updated_at = $1
        WHERE status <> 'disabled'
        "#,
    )
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    sqlx::query(
        r#"
        INSERT INTO access_key_end (key_id, tenant_id, works_until, reason)
        SELECT k.id, k.tenant_id, $1, 'revoked'
        FROM access_key k
        WHERE NOT EXISTS (
            SELECT 1 FROM access_key_end e
            WHERE e.key_id = k.id AND e.reason = 'revoked' AND e.works_until <= $1
        )
        ON CONFLICT (key_id, reason, works_until) DO NOTHING
        "#,
    )
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    sqlx::query(
        r#"
        INSERT INTO operator_key_end (key_id, works_until, reason)
        SELECT k.id, $1, 'revoked'
        FROM operator_key k
        WHERE NOT EXISTS (
            SELECT 1 FROM operator_key_end e
            WHERE e.key_id = k.id AND e.reason = 'revoked' AND e.works_until <= $1
        )
        ON CONFLICT (key_id, reason, works_until) DO NOTHING
        "#,
    )
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;

    recovery.access_closed = true;
    sqlx::query("UPDATE erasure_recovery SET access_closed = TRUE WHERE id = $1")
        .bind(recovery_id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(recovery)
}

/// [`RecoveryTask::ReplaceSigningKeys`]: revoke every non-revoked signing key from the restored
/// copy so keys revoked after the backup can never sign or verify again.
pub async fn replace_signing_keys_for_recovery(
    tx: &mut AuthTx<'_, Identity>,
    recovery_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Recovery> {
    let (mut recovery, stop) = load_recovery_for_update(tx, recovery_id).await?;
    if let Some(stop) = stop {
        return Err(AuthError::ErasureStopped(stop));
    }
    if recovery.signing_keys_replaced {
        return Ok(recovery);
    }
    let now = stored(now);
    sqlx::query(
        r#"
        UPDATE signing_keys
        SET state = 'revoked', revoked_at = COALESCE(revoked_at, $1)
        WHERE state <> 'revoked'
        "#,
    )
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;

    recovery.signing_keys_replaced = true;
    sqlx::query("UPDATE erasure_recovery SET signing_keys_replaced = TRUE WHERE id = $1")
        .bind(recovery_id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(recovery)
}

/// Apply one [`JournalPage`] atomically during [`RecoveryTask::ReadJournal`].
///
/// Undoes every merge named by [`oxi_auth_core::erasure::Replay::undo_first`] via `hook` before
/// advancing to the next line. If the page triggers a [`ReplayStop`], the page transaction is rolled
/// back and the stop is persisted on `erasure_recovery` so `/readyz` stays 503.
pub async fn apply_journal_page_for_recovery<H: ReplayMergeHook>(
    db: &AuthDb,
    recovery_id: Uuid,
    page: &JournalPage,
    hook: &H,
    now: DateTime<Utc>,
) -> AuthResult<Recovery> {
    let now = stored(now);
    let mut tx = db.identity_write().await?;
    let outcome: Result<Recovery, PageOutcome> = async {
        let (mut recovery, stop) = load_recovery_for_update(&mut tx, recovery_id)
            .await
            .map_err(PageOutcome::Err)?;
        if let Some(stop) = stop {
            return Err(PageOutcome::AlreadyStopped(stop));
        }
        let lines = recovery.lines(page).map_err(PageOutcome::Stop)?;
        for line in lines {
            let known = load_erasure(&mut tx, line.erasure(), true)
                .await
                .map_err(PageOutcome::Err)?;
            let applied = load_step_book(&mut tx, line.erasure(), true)
                .await
                .map_err(PageOutcome::Err)?;
            let merges = hook.load_merges(&mut tx).await.map_err(PageOutcome::Err)?;
            let Some(replayed) = replay(
                line,
                known.as_ref(),
                applied.as_ref(),
                &merges,
                &recovery,
                now,
            )
            .map_err(PageOutcome::Stop)?
            else {
                continue;
            };
            // Undo crossing merges in exact order before steps and before the next line.
            for merge_id in replayed.undo_first {
                hook.undo_merge(&mut tx, merge_id, now)
                    .await
                    .map_err(PageOutcome::Err)?;
            }
            save_erasure(&mut tx, &replayed.erasure)
                .await
                .map_err(PageOutcome::Err)?;
            save_step_book_and_tombstones(&mut tx, &replayed.book, true, now)
                .await
                .map_err(PageOutcome::Err)?;
        }
        recovery.page_applied(page);
        sqlx::query("UPDATE erasure_recovery SET cursor = $2, journal_read = $3 WHERE id = $1")
            .bind(recovery_id)
            .bind(&recovery.cursor)
            .bind(recovery.journal_read)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)
            .map_err(PageOutcome::Err)?;
        Ok(recovery)
    }
    .await;

    match outcome {
        Ok(recovery) => {
            tx.commit().await?;
            Ok(recovery)
        }
        Err(PageOutcome::AlreadyStopped(stop)) => {
            let _ = tx.rollback().await;
            Err(AuthError::ErasureStopped(stop))
        }
        Err(PageOutcome::Err(err)) => {
            let _ = tx.rollback().await;
            Err(err)
        }
        Err(PageOutcome::Stop(stop)) => {
            let _ = tx.rollback().await;
            persist_replay_stop(db, recovery_id, &stop).await?;
            tracing::error!(
                name: "erasure_replay_stopped",
                target: "oxi_auth.erasure",
                error_category = "internal",
                "replaying the erasure journal stopped; service stays not ready"
            );
            Err(AuthError::ErasureStopped(stop))
        }
    }
}

enum PageOutcome {
    Stop(ReplayStop),
    AlreadyStopped(ReplayStop),
    Err(AuthError),
}

async fn persist_replay_stop(db: &AuthDb, recovery_id: Uuid, stop: &ReplayStop) -> AuthResult<()> {
    let encoded = encode_stop(stop)?;
    let mut tx = db.identity_write().await?;
    sqlx::query("UPDATE erasure_recovery SET stop = $2 WHERE id = $1")
        .bind(recovery_id)
        .bind(encoded)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    tx.commit().await
}

/// [`RecoveryTask::RestartWaiting`]: give every waiting or unsent request its full grace period
/// again and emit [`oxi_auth_core::erasure::ErasureEvent::Restarted`].
pub async fn restart_waiting_for_recovery(
    tx: &mut AuthTx<'_, Identity>,
    recovery_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Recovery> {
    let (mut recovery, stop) = load_recovery_for_update(tx, recovery_id).await?;
    if let Some(stop) = stop {
        return Err(AuthError::ErasureStopped(stop));
    }
    if recovery.waiting_restarted {
        return Ok(recovery);
    }
    let now = stored(now);
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{SELECT_REQUEST} WHERE stage IN ('waiting', 'sending') ORDER BY id FOR UPDATE"
    )))
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;

    for row in &rows {
        let id: Uuid = row.try_get("id").map_err(map_pg_err)?;
        let holds = load_holds(tx, id).await?;
        let mut erasure = decode_erasure(row, holds)?;
        let effects = erasure.restart(recovery_id, now);
        if !effects.is_empty() {
            save_erasure(tx, &erasure).await?;
            apply_effects(tx, &[], &effects, now, now).await?;
        }
    }

    recovery.waiting_restarted = true;
    sqlx::query("UPDATE erasure_recovery SET waiting_restarted = TRUE WHERE id = $1")
        .bind(recovery_id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(recovery)
}

/// Attempt [`Recovery::finish`] once all replayed erasures are clean inside.
///
/// Updates `erasure_base.mark` to `new_base_mark` when provided and recovery succeeds.
pub async fn finish_recovery(
    tx: &mut AuthTx<'_, Identity>,
    recovery_id: Uuid,
    new_base_mark: Option<Uuid>,
    now: DateTime<Utc>,
) -> AuthResult<bool> {
    let (mut recovery, stop) = load_recovery_for_update(tx, recovery_id).await?;
    if let Some(stop) = stop {
        return Err(AuthError::ErasureStopped(stop));
    }
    if recovery.finished_at.is_some() {
        return Ok(true);
    }
    let now = stored(now);
    let known = load_known_steps(tx).await?;
    let erasure_ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT erasure_id FROM erasure_book WHERE round_id = $1 ORDER BY erasure_id",
    )
    .bind(recovery_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let mut books = Vec::with_capacity(erasure_ids.len());
    for erasure_id in erasure_ids {
        if let Some(book) = load_step_book(tx, erasure_id, false).await? {
            books.push(book);
        }
    }
    if !recovery.finish(&books, &known, now) {
        return Ok(false);
    }
    sqlx::query("UPDATE erasure_recovery SET finished_at = $2 WHERE id = $1")
        .bind(recovery_id)
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    if let Some(mark) = new_base_mark {
        sqlx::query("UPDATE erasure_base SET mark = $1, updated_at = $2 WHERE only_row")
            .bind(mark)
            .bind(now)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
    }
    tracing::info!(
        name: "erasure_recovery_finished",
        target: "oxi_auth.erasure",
        "post-restore erasure recovery finished; service may open"
    );
    Ok(true)
}

/// Clear a persisted [`ReplayStop::Unreadable`] on an open recovery ONLY AFTER re-reading the
/// live external `journal` and verifying that `expected_place` is no longer reported as
/// [`JournalEntry::Unreadable`] (for example after an explicit signed `acknowledge-journal-damage`
/// record has been written to S3).
///
/// Resets the journal cursor so the next [`run_recovery`] re-reads and verifies the entire journal
/// from the beginning. Never clears `TooShort`, `TwoLines`, a mismatched place, or a place that
/// the journal still reports as unreadable.
pub async fn clear_recovery_stop<J: ErasureJournal + ?Sized>(
    store: &PgAuthStore,
    journal: &J,
    recovery_id: Uuid,
    expected_place: &str,
) -> AuthResult<Recovery> {
    let expected_place = super::rows::sanitize_place(expected_place);
    if expected_place == "unrecognized_place" {
        return Err(AuthError::InvalidConfig(
            "invalid journal place; expected chain/<20 digits>, lines/<uuid>, anchor/<20 digits>, \
             or acknowledged/<digest>/v<n>-<state>"
                .to_owned(),
        ));
    }

    let mut cursor: Option<String> = None;
    loop {
        let page = journal.read(cursor.as_deref()).await.map_err(|_| {
            AuthError::StoreUnavailable(
                "erasure journal unreachable while verifying acknowledged damage".to_owned(),
            )
        })?;
        for entry in page.entries {
            if let JournalEntry::Unreadable { place, .. } = entry
                && super::rows::sanitize_place(&place) == expected_place
            {
                return Err(AuthError::Conflict(
                    "journal still reports unreadable damage at this place; record a signed \
                     acknowledgement before clearing the recovery stop"
                        .to_owned(),
                ));
            }
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    let mut tx = store.db().identity_write().await?;
    let cleared = clear_recovery_stop_row(&mut tx, recovery_id, &expected_place).await;
    tx.finish(cleared).await
}

async fn clear_recovery_stop_row(
    tx: &mut AuthTx<'_, Identity>,
    recovery_id: Uuid,
    expected_place: &str,
) -> AuthResult<Recovery> {
    let (mut recovery, stop) = load_recovery_for_update(tx, recovery_id).await?;
    if recovery.finished_at.is_some() {
        return Err(AuthError::Conflict(
            "erasure recovery is already finished".to_owned(),
        ));
    }
    match stop {
        Some(ReplayStop::Unreadable { place, .. }) if place == expected_place => {}
        Some(ReplayStop::Unreadable { .. }) => {
            return Err(AuthError::Conflict(
                "recovery is stopped at a different journal place".to_owned(),
            ));
        }
        Some(ReplayStop::TooShort { .. }) => {
            return Err(AuthError::Conflict(
                "cannot clear too_short stop with unreadable-damage flow".to_owned(),
            ));
        }
        Some(ReplayStop::TwoLines { .. }) => {
            return Err(AuthError::Conflict(
                "cannot clear two_lines stop with unreadable-damage flow".to_owned(),
            ));
        }
        None => {
            return Err(AuthError::Conflict(
                "erasure recovery is not stopped".to_owned(),
            ));
        }
    }
    recovery.cursor = None;
    recovery.journal_read = false;
    sqlx::query(
        "UPDATE erasure_recovery SET cursor = NULL, journal_read = FALSE, stop = NULL WHERE id = $1",
    )
    .bind(recovery_id)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(recovery)
}

/// Reset a stopped open recovery (for `TooShort` or `TwoLines` after fixing journal keys or
/// restoring a newer copy), clearing `stop`, rewinding the journal cursor, and durably recording
/// the operator's incident note in `event_outbox` inside the same transaction.
///
/// Strictly refuses `ReplayStop::Unreadable`: unreadable/damaged journal objects MUST be accepted
/// via a signed S3 `acknowledge-journal-damage` record so damage is never silently cleared.
/// Readiness stays closed (`503`) until [`run_recovery`] completes cleanly.
pub async fn reset_stopped_recovery(
    tx: &mut AuthTx<'_, Identity>,
    recovery_id: Uuid,
    note: &str,
    now: DateTime<Utc>,
) -> AuthResult<Recovery> {
    let note = note.trim();
    if note.is_empty() || note.len() > 256 || note.chars().any(char::is_control) {
        return Err(AuthError::InvalidConfig(
            "operator note must be non-empty, at most 256 bytes, and contain no control characters"
                .to_owned(),
        ));
    }
    let (mut recovery, stop) = load_recovery_for_update(tx, recovery_id).await?;
    if recovery.finished_at.is_some() {
        return Err(AuthError::Conflict(
            "erasure recovery is already finished".to_owned(),
        ));
    }
    let stop_kind = match stop {
        None => {
            return Err(AuthError::Conflict(
                "erasure recovery is not stopped".to_owned(),
            ));
        }
        Some(ReplayStop::Unreadable { place, .. }) => {
            let safe_place = super::rows::sanitize_place(&place);
            return Err(AuthError::Conflict(format!(
                "cannot clear unreadable journal stop at `{safe_place}` with clear-recovery-stop; \
                 inspect the bucket and run `oxi-auth-server acknowledge-journal-damage \
                 --place {safe_place} --note <incident>`"
            )));
        }
        Some(ReplayStop::TooShort { .. }) => "too_short",
        Some(ReplayStop::TwoLines { .. }) => "two_lines",
    };
    let now = stored(now);
    recovery.cursor = None;
    recovery.journal_read = false;
    sqlx::query(
        "UPDATE erasure_recovery SET cursor = NULL, journal_read = FALSE, stop = NULL WHERE id = $1",
    )
    .bind(recovery_id)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let body = serde_json::json!({
        "recovery_id": recovery_id,
        "previous_stop": stop_kind,
        "note": note,
        "cleared_at": now,
    });
    sqlx::query(
        r#"
        INSERT INTO event_outbox (id, tenant_id, event, body, at)
        VALUES ($1, NULL, 'erasure.recovery_stop_cleared', $2, $3)
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(body)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(recovery)
}

/// Drive a started [`Recovery`] through all tasks (`CloseAllAccess`, `ReplaceSigningKeys`,
/// `ReadJournal`, `RestartWaiting`, `RunSteps`, and `finish_recovery`).
///
/// Safe to interrupt and re-run at any point; stops immediately if the journal is unreachable or
/// reports a [`ReplayStop`].
pub async fn run_recovery<J: ErasureJournal, H: ReplayMergeHook>(
    store: &PgAuthStore,
    eraser: &Eraser<J>,
    hook: &H,
    recovery_id: Uuid,
    new_base_mark: Option<Uuid>,
    lease: Duration,
    now: DateTime<Utc>,
) -> AuthResult<Recovery> {
    loop {
        let state = store.readiness_state().await?;
        let Some(recovery) = state.recovery.filter(|r| r.id == recovery_id) else {
            return Err(AuthError::NotFound("erasure recovery not found".to_owned()));
        };
        if let Some(stop) = state.stop {
            return Err(AuthError::ErasureStopped(stop));
        }
        match recovery.next() {
            RecoveryTask::CloseAllAccess => {
                store
                    .close_all_access_for_recovery(recovery_id, now)
                    .await?;
            }
            RecoveryTask::ReplaceSigningKeys => {
                store
                    .replace_signing_keys_for_recovery(recovery_id, now)
                    .await?;
            }
            RecoveryTask::ReadJournal { after } => {
                let page = eraser.read(after.as_deref()).await.map_err(|err| {
                    tracing::warn!(
                        name: "erasure_journal_unreachable",
                        target: "oxi_auth.erasure",
                        error_category = "upstream",
                        "erasure journal unreachable during recovery"
                    );
                    AuthError::StoreUnavailable(err.to_string())
                })?;
                apply_journal_page_for_recovery(store.db(), recovery_id, &page, hook, now).await?;
            }
            RecoveryTask::RestartWaiting => {
                store.restart_waiting_for_recovery(recovery_id, now).await?;
            }
            RecoveryTask::RunSteps => {
                let replayed = erasures_of_round(store.db(), recovery_id).await?;
                for erasure_id in replayed {
                    drive_erasure_steps(store, eraser, erasure_id, lease, now).await?;
                }
                let _finished = store
                    .finish_recovery(recovery_id, new_base_mark, now)
                    .await?;
                let latest = store.readiness_state().await?;
                let updated = latest
                    .recovery
                    .filter(|r| r.id == recovery_id)
                    .ok_or_else(|| AuthError::NotFound("erasure recovery not found".to_owned()))?;
                return Ok(updated);
            }
            RecoveryTask::Nothing => return Ok(recovery),
        }
    }
}

async fn erasures_of_round(db: &AuthDb, recovery_id: Uuid) -> AuthResult<Vec<Uuid>> {
    let mut tx = db.identity_read().await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT erasure_id FROM erasure_book WHERE round_id = $1 ORDER BY erasure_id",
    )
    .bind(recovery_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    tx.commit().await?;
    Ok(ids)
}

/// Compare the external erasure journal against the local database to produce [`JournalCheck`].
pub async fn check_journal_for_readiness<J, S>(journal: &J, store: &S) -> AuthResult<JournalCheck>
where
    J: ErasureJournal + ?Sized,
    S: ErasureStore + ?Sized,
{
    let mut cursor: Option<String> = None;
    let mut unknown_count = 0usize;
    loop {
        let page = match journal.read(cursor.as_deref()).await {
            Ok(page) => page,
            Err(_) => {
                return Ok(if unknown_count > 0 {
                    JournalCheck::UnknownLines(unknown_count)
                } else {
                    JournalCheck::Unreachable
                });
            }
        };
        let mut lines = Vec::with_capacity(page.entries.len());
        for entry in page.entries {
            match entry {
                JournalEntry::Line(line) => match line.digest() {
                    Ok(digest) => lines.push((line.erasure(), digest.as_str().to_owned())),
                    Err(_) => unknown_count = unknown_count.saturating_add(1),
                },
                JournalEntry::Unreadable { .. } => unknown_count = unknown_count.saturating_add(1),
            }
        }
        if !lines.is_empty() {
            let missing = store.unknown_journal_lines(lines).await?;
            unknown_count = unknown_count.saturating_add(missing.len());
        }
        match page.next {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    if unknown_count == 0 {
        Ok(JournalCheck::Known)
    } else {
        Ok(JournalCheck::UnknownLines(unknown_count))
    }
}
