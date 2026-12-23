//! SQL encoding, decoding, and effect persistence for step-by-step erasure.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, SubsecRound, Utc};
use oxi_auth_core::code::Code;
use oxi_auth_core::delegation::Cause;
use oxi_auth_core::erasure::{
    Acknowledged, By, Effect, Erasure, ErasureEvent, Grace, Hold, JournalLine, KnownStep,
    LEAVING_STATUS, LineDigest, LineError, Reach, Receipt, Recovery, ReplayStop, Restart, Stage,
    StepBook, StepOwner, StepRow, StepState,
};
use oxi_auth_core::rights::{
    Access, Confirmation, PersonStatus, Question, auth, is_last_permanent_owner,
};
use oxi_auth_core::{AuthError, AuthResult};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::db::{AuthTx, Identity, map_pg_err};
use crate::store::delegations::{all_written, end_work, end_work_for_people};
use crate::store::roles::{owners_of, rights_of};

/// PostgreSQL stores microseconds; truncate before domain decisions so stored and returned values
/// match verbatim.
pub(super) fn stored(time: DateTime<Utc>) -> DateTime<Utc> {
    time.trunc_subsecs(6)
}

pub(super) fn parse_code(raw: &str, what: &str) -> AuthResult<Code> {
    Code::new(raw)
        .map_err(|err| AuthError::Serialization(format!("invalid {what} code '{raw}': {err}")))
}

pub(super) fn owner_str(owner: StepOwner) -> &'static str {
    match owner {
        StepOwner::Project => "project",
        StepOwner::Module => "module",
    }
}

pub(super) fn parse_owner(raw: &str) -> AuthResult<StepOwner> {
    match raw {
        "project" => Ok(StepOwner::Project),
        "module" => Ok(StepOwner::Module),
        other => Err(AuthError::Serialization(format!(
            "unknown erasure step owner '{other}'"
        ))),
    }
}

pub(super) async fn load_known_steps(tx: &mut AuthTx<'_, Identity>) -> AuthResult<Vec<KnownStep>> {
    let rows = sqlx::query("SELECT name, owner, retired FROM erasure_step ORDER BY name")
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
    rows.iter()
        .map(|row| {
            let name: String = row.try_get("name").map_err(map_pg_err)?;
            let owner: String = row.try_get("owner").map_err(map_pg_err)?;
            Ok(KnownStep {
                name: parse_code(&name, "erasure_step.name")?,
                owner: parse_owner(&owner)?,
                retired: row.try_get("retired").map_err(map_pg_err)?,
            })
        })
        .collect()
}

pub(super) async fn load_holds(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
) -> AuthResult<Vec<Hold>> {
    let rows = sqlx::query(
        r#"
        SELECT id, reason, review_at, placed_at
        FROM erasure_hold
        WHERE erasure_id = $1
        ORDER BY placed_at, id
        "#,
    )
    .bind(erasure_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    rows.iter()
        .map(|row| {
            let reason: String = row.try_get("reason").map_err(map_pg_err)?;
            Ok(Hold {
                id: row.try_get("id").map_err(map_pg_err)?,
                reason: parse_code(&reason, "erasure_hold.reason")?,
                review_at: row.try_get("review_at").map_err(map_pg_err)?,
                placed_at: row.try_get("placed_at").map_err(map_pg_err)?,
            })
        })
        .collect()
}

pub(super) const SELECT_REQUEST: &str = r#"
    SELECT id, person_id, asked_at, grace_micros, due_by, was_blocked, stage, until,
           restart_recovery_id, restart_holds_confirmed, journal_line, receipt_digest,
           receipt_stored_at, finished_at, covered_by
    FROM erasure_request
"#;

pub(super) async fn load_erasure(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    for_update: bool,
) -> AuthResult<Option<Erasure>> {
    let sql = if for_update {
        format!("{SELECT_REQUEST} WHERE id = $1 FOR UPDATE")
    } else {
        format!("{SELECT_REQUEST} WHERE id = $1")
    };
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(erasure_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let holds = load_holds(tx, erasure_id).await?;
    decode_erasure(&row, holds).map(Some)
}

pub(super) fn decode_erasure(row: &PgRow, holds: Vec<Hold>) -> AuthResult<Erasure> {
    let id: Uuid = row.try_get("id").map_err(map_pg_err)?;
    let person: Uuid = row.try_get("person_id").map_err(map_pg_err)?;
    let asked_at: DateTime<Utc> = row.try_get("asked_at").map_err(map_pg_err)?;
    let grace_micros: Option<i64> = row.try_get("grace_micros").map_err(map_pg_err)?;
    let grace = match grace_micros {
        None => Grace::None,
        Some(micros) => Grace::Lasts(Duration::microseconds(micros)),
    };
    let due_by: Option<DateTime<Utc>> = row.try_get("due_by").map_err(map_pg_err)?;
    let blocked: bool = row.try_get("was_blocked").map_err(map_pg_err)?;
    let stage_name: String = row.try_get("stage").map_err(map_pg_err)?;
    let stage = match stage_name.as_str() {
        "waiting" => {
            let until: DateTime<Utc> = row
                .try_get::<Option<DateTime<Utc>>, _>("until")
                .map_err(map_pg_err)?
                .ok_or_else(|| {
                    AuthError::Serialization("waiting erasure lacks until".to_owned())
                })?;
            let recovery: Option<Uuid> = row.try_get("restart_recovery_id").map_err(map_pg_err)?;
            let confirmed: Option<bool> =
                row.try_get("restart_holds_confirmed").map_err(map_pg_err)?;
            let restart = recovery.map(|recovery| Restart {
                recovery,
                holds_confirmed: confirmed.unwrap_or(false),
            });
            Stage::Waiting { until, restart }
        }
        "sending" => {
            let text: String = row
                .try_get::<Option<String>, _>("journal_line")
                .map_err(map_pg_err)?
                .ok_or_else(|| {
                    AuthError::Serialization("sending erasure lacks journal_line".to_owned())
                })?;
            let line = JournalLine::from_json(&text)
                .map_err(|err| AuthError::Serialization(format!("stored journal_line: {err}")))?;
            Stage::Sending(line)
        }
        "erasing" => Stage::Erasing(decode_acknowledged(row, id)?),
        "erased" => {
            let line = decode_acknowledged(row, id)?;
            let at: DateTime<Utc> = row
                .try_get::<Option<DateTime<Utc>>, _>("finished_at")
                .map_err(map_pg_err)?
                .ok_or_else(|| {
                    AuthError::Serialization("erased request lacks finished_at".to_owned())
                })?;
            Stage::Erased { line, at }
        }
        "given_back" => {
            let at: DateTime<Utc> = row
                .try_get::<Option<DateTime<Utc>>, _>("finished_at")
                .map_err(map_pg_err)?
                .ok_or_else(|| {
                    AuthError::Serialization("given_back request lacks finished_at".to_owned())
                })?;
            Stage::GivenBack { at }
        }
        "covered" => {
            let by: Uuid = row
                .try_get::<Option<Uuid>, _>("covered_by")
                .map_err(map_pg_err)?
                .ok_or_else(|| {
                    AuthError::Serialization("covered request lacks covered_by".to_owned())
                })?;
            Stage::Covered { by }
        }
        other => {
            return Err(AuthError::Serialization(format!(
                "unknown erasure stage '{other}'"
            )));
        }
    };
    Ok(Erasure {
        id,
        person,
        asked_at,
        grace,
        due_by,
        blocked,
        holds,
        stage,
    })
}

fn decode_acknowledged(row: &PgRow, erasure_id: Uuid) -> AuthResult<Acknowledged> {
    let text: String = row
        .try_get::<Option<String>, _>("journal_line")
        .map_err(map_pg_err)?
        .ok_or_else(|| AuthError::Serialization("erasure lacks journal_line".to_owned()))?;
    let line = JournalLine::from_json(&text)
        .map_err(|err| AuthError::Serialization(format!("stored journal_line: {err}")))?;
    let digest: String = row
        .try_get::<Option<String>, _>("receipt_digest")
        .map_err(map_pg_err)?
        .ok_or_else(|| AuthError::Serialization("erasure lacks receipt_digest".to_owned()))?;
    let stored_at: DateTime<Utc> = row
        .try_get::<Option<DateTime<Utc>>, _>("receipt_stored_at")
        .map_err(map_pg_err)?
        .ok_or_else(|| AuthError::Serialization("erasure lacks receipt_stored_at".to_owned()))?;
    let receipt = Receipt {
        erasure: erasure_id,
        line: LineDigest::from_stored(digest),
        stored_at,
    };
    Acknowledged::new(line, receipt)
        .map_err(|err| AuthError::Serialization(format!("stored erasure receipt: {err}")))
}

struct EncodedStage {
    stage: &'static str,
    until: Option<DateTime<Utc>>,
    restart_recovery_id: Option<Uuid>,
    restart_holds_confirmed: Option<bool>,
    journal_line: Option<String>,
    receipt_digest: Option<String>,
    receipt_stored_at: Option<DateTime<Utc>>,
    finished_at: Option<DateTime<Utc>>,
    covered_by: Option<Uuid>,
}

fn encode_stage(stage: &Stage) -> AuthResult<EncodedStage> {
    let encode_line = |line: &JournalLine| {
        line.to_json()
            .map_err(|err| AuthError::Serialization(format!("journal line serialization: {err}")))
    };
    let mut encoded = EncodedStage {
        stage: "waiting",
        until: None,
        restart_recovery_id: None,
        restart_holds_confirmed: None,
        journal_line: None,
        receipt_digest: None,
        receipt_stored_at: None,
        finished_at: None,
        covered_by: None,
    };
    match stage {
        Stage::Waiting { until, restart } => {
            encoded.stage = "waiting";
            encoded.until = Some(stored(*until));
            if let Some(restart) = restart {
                encoded.restart_recovery_id = Some(restart.recovery);
                encoded.restart_holds_confirmed = Some(restart.holds_confirmed);
            }
        }
        Stage::Sending(line) => {
            encoded.stage = "sending";
            encoded.journal_line = Some(encode_line(line)?);
        }
        Stage::Erasing(acknowledged) => {
            encoded.stage = "erasing";
            encoded.journal_line = Some(encode_line(acknowledged.line())?);
            encoded.receipt_digest = Some(acknowledged.receipt().line.as_str().to_owned());
            encoded.receipt_stored_at = Some(stored(acknowledged.receipt().stored_at));
        }
        Stage::Erased { line, at } => {
            encoded.stage = "erased";
            encoded.journal_line = Some(encode_line(line.line())?);
            encoded.receipt_digest = Some(line.receipt().line.as_str().to_owned());
            encoded.receipt_stored_at = Some(stored(line.receipt().stored_at));
            encoded.finished_at = Some(stored(*at));
        }
        Stage::GivenBack { at } => {
            encoded.stage = "given_back";
            encoded.finished_at = Some(stored(*at));
        }
        Stage::Covered { by } => {
            encoded.stage = "covered";
            encoded.covered_by = Some(*by);
        }
    }
    Ok(encoded)
}

fn grace_micros(grace: Grace) -> AuthResult<Option<i64>> {
    match grace {
        Grace::None => Ok(None),
        Grace::Lasts(length) => {
            let micros = length
                .num_microseconds()
                .ok_or_else(|| AuthError::InvalidConfig("grace period overflow".to_owned()))?;
            if micros < 0 {
                return Err(AuthError::InvalidConfig(
                    "grace period must not be negative".to_owned(),
                ));
            }
            Ok(Some(micros))
        }
    }
}

/// Both writers preserve the original request and only update its stage.
macro_rules! upsert_erasure {
    ($insert:literal) => {
        concat!(
            $insert,
            r#"
        ON CONFLICT (id) DO UPDATE SET
            stage = EXCLUDED.stage,
            until = EXCLUDED.until,
            restart_recovery_id = EXCLUDED.restart_recovery_id,
            restart_holds_confirmed = EXCLUDED.restart_holds_confirmed,
            journal_line = CASE
                WHEN EXCLUDED.stage = 'covered'
                THEN COALESCE(EXCLUDED.journal_line, erasure_request.journal_line)
                ELSE EXCLUDED.journal_line
            END,
            receipt_digest = EXCLUDED.receipt_digest,
            receipt_stored_at = EXCLUDED.receipt_stored_at,
            finished_at = EXCLUDED.finished_at,
            covered_by = EXCLUDED.covered_by
        "#
        )
    };
}

/// Insert or update an [`Erasure`] row and synchronize its `erasure_hold` rows.
pub(super) async fn save_erasure(
    tx: &mut AuthTx<'_, Identity>,
    erasure: &Erasure,
) -> AuthResult<()> {
    let encoded = encode_stage(&erasure.stage)?;
    let grace = grace_micros(erasure.grace)?;
    sqlx::query(upsert_erasure!(
        r#"
        INSERT INTO erasure_request (
            id, person_id, asked_at, grace_micros, due_by, was_blocked, stage, until,
            restart_recovery_id, restart_holds_confirmed, journal_line, receipt_digest,
            receipt_stored_at, finished_at, covered_by
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
        "#
    ))
    .bind(erasure.id)
    .bind(erasure.person)
    .bind(stored(erasure.asked_at))
    .bind(grace)
    .bind(erasure.due_by.map(stored))
    .bind(erasure.blocked)
    .bind(encoded.stage)
    .bind(encoded.until)
    .bind(encoded.restart_recovery_id)
    .bind(encoded.restart_holds_confirmed)
    .bind(encoded.journal_line)
    .bind(encoded.receipt_digest)
    .bind(encoded.receipt_stored_at)
    .bind(encoded.finished_at)
    .bind(encoded.covered_by)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;

    let keep_ids: Vec<Uuid> = erasure.holds.iter().map(|hold| hold.id).collect();
    sqlx::query("DELETE FROM erasure_hold WHERE erasure_id = $1 AND NOT (id = ANY ($2))")
        .bind(erasure.id)
        .bind(&keep_ids)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    for hold in &erasure.holds {
        sqlx::query(
            r#"
            INSERT INTO erasure_hold (id, erasure_id, reason, review_at, placed_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (id) DO UPDATE SET
                reason = EXCLUDED.reason,
                review_at = EXCLUDED.review_at,
                placed_at = EXCLUDED.placed_at
            "#,
        )
        .bind(hold.id)
        .bind(erasure.id)
        .bind(hold.reason.as_str())
        .bind(stored(hold.review_at))
        .bind(stored(hold.placed_at))
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    }
    Ok(())
}

/// Store one locked batch and apply MarkLeaving and CloseAccess together.
pub(super) async fn save_waiting_import(
    tx: &mut AuthTx<'_, Identity>,
    erasures: &[Erasure],
    organizations: &[Uuid],
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let (mut ids, mut people, mut asked, mut until) = (vec![], vec![], vec![], vec![]);
    let (mut grace, mut due, mut blocked) = (vec![], vec![], vec![]);
    for request in erasures {
        let Stage::Waiting {
            until: deadline,
            restart: None,
        } = &request.stage
        else {
            return Err(AuthError::Serialization(
                "unexpected waiting import stage".to_owned(),
            ));
        };
        if !request.holds.is_empty() {
            return Err(AuthError::Serialization(
                "unexpected waiting import holds".to_owned(),
            ));
        }
        ids.push(request.id);
        people.push(request.person);
        asked.push(request.asked_at);
        until.push(*deadline);
        grace.push(grace_micros(request.grace)?);
        due.push(request.due_by);
        blocked.push(request.blocked);
    }
    sqlx::query(upsert_erasure!(
        r#"
        INSERT INTO erasure_request
            (id, person_id, asked_at, grace_micros, due_by, was_blocked, stage, until)
        SELECT id, person_id, asked_at, grace_micros, due_by, was_blocked, 'waiting', until
        FROM unnest($1::uuid[], $2::uuid[], $3::timestamptz[], $4::bigint[],
                    $5::timestamptz[], $6::boolean[], $7::timestamptz[])
             AS r(id, person_id, asked_at, grace_micros, due_by, was_blocked, until)
        "#
    ))
    .bind(&ids)
    .bind(&people)
    .bind(&asked)
    .bind(grace)
    .bind(due)
    .bind(blocked)
    .bind(until)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    sqlx::query("DELETE FROM erasure_hold WHERE erasure_id = ANY ($1)")
        .bind(ids)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    let changed = sqlx::query(
        r#"
        UPDATE person p
        SET status = $3, status_changed_at = r.asked_at, updated_at = $4,
            security_epoch = p.security_epoch + 1
        FROM unnest($1::uuid[], $2::timestamptz[]) AS r(person_id, asked_at)
        WHERE p.id = r.person_id
        "#,
    )
    .bind(&people)
    .bind(asked)
    .bind(LEAVING_STATUS)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    all_written(changed.rows_affected(), people.len())?;
    revoke_access(tx, &people, organizations, now).await
}

pub(super) async fn load_step_book(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    for_update: bool,
) -> AuthResult<Option<StepBook>> {
    let sql = if for_update {
        "SELECT erasure_id, round_id, people FROM erasure_book WHERE erasure_id = $1 FOR UPDATE"
    } else {
        "SELECT erasure_id, round_id, people FROM erasure_book WHERE erasure_id = $1"
    };
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(erasure_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let round_id: Uuid = row.try_get("round_id").map_err(map_pg_err)?;
    let people: Vec<Uuid> = row.try_get("people").map_err(map_pg_err)?;
    let run_rows = sqlx::query(
        r#"
        SELECT step_name, state, at, reason, attempt, failures, answered
        FROM erasure_step_run
        WHERE erasure_id = $1 AND round_id = $2
        ORDER BY step_name
        "#,
    )
    .bind(erasure_id)
    .bind(round_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let mut rows = BTreeMap::new();
    for run in &run_rows {
        let name: String = run.try_get("step_name").map_err(map_pg_err)?;
        let code = parse_code(&name, "erasure_step_run.step_name")?;
        rows.insert(code, decode_step_row(run)?);
    }
    Ok(Some(StepBook::from_rows(
        erasure_id, round_id, people, rows,
    )))
}

fn decode_step_row(row: &PgRow) -> AuthResult<StepRow> {
    let state_name: String = row.try_get("state").map_err(map_pg_err)?;
    let at: DateTime<Utc> = row.try_get("at").map_err(map_pg_err)?;
    let reason: Option<String> = row.try_get("reason").map_err(map_pg_err)?;
    let state = match state_name.as_str() {
        "running" => StepState::Running { until: at },
        "done" => StepState::Done { at },
        "waiting" => StepState::Waiting { ask_at: at },
        "held" => {
            let code = reason
                .as_deref()
                .ok_or_else(|| AuthError::Serialization("held step lacks reason".to_owned()))?;
            StepState::Held {
                reason: parse_code(code, "erasure_step_run.reason")?,
                review_at: at,
            }
        }
        "failed" => {
            let code = reason
                .as_deref()
                .ok_or_else(|| AuthError::Serialization("failed step lacks reason".to_owned()))?;
            StepState::Failed {
                retry_at: at,
                reason: parse_code(code, "erasure_step_run.reason")?,
            }
        }
        other => {
            return Err(AuthError::Serialization(format!(
                "unknown erasure step state '{other}'"
            )));
        }
    };
    let attempt: i64 = row.try_get("attempt").map_err(map_pg_err)?;
    let failures: i64 = row.try_get("failures").map_err(map_pg_err)?;
    Ok(StepRow {
        state,
        attempt: u32::try_from(attempt)
            .map_err(|_| AuthError::Serialization("step attempt overflow".to_owned()))?,
        failures: u32::try_from(failures)
            .map_err(|_| AuthError::Serialization("step failures overflow".to_owned()))?,
        answered: row.try_get("answered").map_err(map_pg_err)?,
    })
}

/// Upsert the book's current round and record all `StepBook::people` as permanent tombstones.
pub(super) async fn save_step_book_and_tombstones(
    tx: &mut AuthTx<'_, Identity>,
    book: &StepBook,
    overwrite_round: bool,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let sql = if overwrite_round {
        r#"
        INSERT INTO erasure_book (erasure_id, round_id, people, updated_at)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (erasure_id) DO UPDATE SET
            round_id = EXCLUDED.round_id,
            people = EXCLUDED.people,
            updated_at = EXCLUDED.updated_at
        "#
    } else {
        r#"
        INSERT INTO erasure_book (erasure_id, round_id, people, updated_at)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (erasure_id) DO NOTHING
        "#
    };
    sqlx::query(sql)
        .bind(book.erasure())
        .bind(book.round_id())
        .bind(book.people())
        .bind(stored(now))
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;

    sqlx::query(
        r#"
        INSERT INTO erasure_person (person_id, erasure_id, recorded_at)
        SELECT p, $1, $3 FROM unnest($2::uuid[]) AS p
        ON CONFLICT (person_id) DO NOTHING
        "#,
    )
    .bind(book.erasure())
    .bind(book.people())
    .bind(stored(now))
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;

    // Lock and cover any other open requests targeting any person in `book.people()` in sorted id
    // order so concurrent acknowledgements never invert locks.
    let to_cover: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT id
        FROM erasure_request
        WHERE id <> $1 AND person_id = ANY ($2) AND stage IN ('waiting', 'sending')
        ORDER BY id
        FOR UPDATE
        "#,
    )
    .bind(book.erasure())
    .bind(book.people())
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if !to_cover.is_empty() {
        sqlx::query(
            r#"
            UPDATE erasure_request
            SET stage = 'covered',
                covered_by = $1,
                until = NULL,
                restart_recovery_id = NULL,
                restart_holds_confirmed = NULL
            WHERE id = ANY ($2)
            "#,
        )
        .bind(book.erasure())
        .bind(&to_cover)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        sqlx::query("DELETE FROM erasure_hold WHERE erasure_id = ANY ($1)")
            .bind(&to_cover)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
    }
    Ok(())
}

pub(super) async fn save_step_row(
    tx: &mut AuthTx<'_, Identity>,
    erasure_id: Uuid,
    round_id: Uuid,
    step: &Code,
    row: &StepRow,
) -> AuthResult<()> {
    let (state, at, reason) = match &row.state {
        StepState::Running { until } => ("running", *until, None),
        StepState::Done { at } => ("done", *at, None),
        StepState::Waiting { ask_at } => ("waiting", *ask_at, None),
        StepState::Held { reason, review_at } => ("held", *review_at, Some(reason.as_str())),
        StepState::Failed { retry_at, reason } => ("failed", *retry_at, Some(reason.as_str())),
    };
    sqlx::query(
        r#"
        INSERT INTO erasure_step_run (
            erasure_id, round_id, step_name, state, at, reason, attempt, failures, answered
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        ON CONFLICT (erasure_id, round_id, step_name) DO UPDATE SET
            state = EXCLUDED.state,
            at = EXCLUDED.at,
            reason = EXCLUDED.reason,
            attempt = EXCLUDED.attempt,
            failures = EXCLUDED.failures,
            answered = EXCLUDED.answered
        "#,
    )
    .bind(erasure_id)
    .bind(round_id)
    .bind(step.as_str())
    .bind(state)
    .bind(stored(at))
    .bind(reason)
    .bind(i64::from(row.attempt))
    .bind(i64::from(row.failures))
    .bind(row.answered)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

/// Apply all domain [`Effect`]s inside the transaction of the decision.
///
/// The caller MUST already hold the queues of `organizations` (in sorted order) and lock the
/// affected `person` row (`FOR NO KEY UPDATE`).
pub(super) async fn apply_effects(
    tx: &mut AuthTx<'_, Identity>,
    organizations: &[Uuid],
    effects: &[Effect],
    status_changed_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let now = stored(now);
    let status_changed_at = stored(status_changed_at);
    for effect in effects {
        match effect {
            Effect::BlockPerson(person) => {
                sqlx::query(
                    r#"
                    UPDATE person
                    SET status = 'blocked', status_changed_at = $2, updated_at = $3
                    WHERE id = $1
                    "#,
                )
                .bind(person)
                .bind(status_changed_at)
                .bind(now)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
            }
            Effect::MarkLeaving(person) => {
                sqlx::query(
                    r#"
                    UPDATE person
                    SET status = $2, status_changed_at = $3, updated_at = $4
                    WHERE id = $1
                    "#,
                )
                .bind(person)
                .bind(LEAVING_STATUS)
                .bind(status_changed_at)
                .bind(now)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
            }
            Effect::TakeBack { person, blocked } => {
                let target = if *blocked { "blocked" } else { "active" };
                sqlx::query(
                    r#"
                    UPDATE person
                    SET status = $2, status_changed_at = $3, updated_at = $3
                    WHERE id = $1
                    "#,
                )
                .bind(person)
                .bind(target)
                .bind(now)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
            }
            Effect::EndMembership {
                person,
                organization,
            } => {
                sqlx::query(
                    r#"
                    UPDATE membership
                    SET status = 'ended', status_changed_at = $3,
                        ended_at = COALESCE(ended_at, $3),
                        version = version + 1, session_epoch = session_epoch + 1,
                        updated_at = $3
                    WHERE tenant_id = $1 AND person_id = $2
                    "#,
                )
                .bind(organization)
                .bind(person)
                .bind(now)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
            }
            Effect::CloseAccess { person, reach } => match reach {
                Reach::Everywhere => {
                    close_access_everywhere(tx, *person, organizations, now).await?;
                }
                Reach::Organization(organization) => {
                    close_access_in_org(tx, *person, *organization, now).await?;
                }
            },
            Effect::Tell(event) => {
                write_erasure_event(tx, event, now).await?;
            }
        }
    }
    Ok(())
}

async fn close_access_everywhere(
    tx: &mut AuthTx<'_, Identity>,
    person: Uuid,
    organizations: &[Uuid],
    now: DateTime<Utc>,
) -> AuthResult<()> {
    sqlx::query(
        "UPDATE person SET security_epoch = security_epoch + 1, updated_at = $2 WHERE id = $1",
    )
    .bind(person)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    revoke_access(tx, &[person], organizations, now).await
}

async fn revoke_access(
    tx: &mut AuthTx<'_, Identity>,
    people: &[Uuid],
    organizations: &[Uuid],
    now: DateTime<Utc>,
) -> AuthResult<()> {
    sqlx::query(
        r#"
        UPDATE session
        SET revoked_at = $2, revoke_reason = 'erasure_requested'
        WHERE person_id = ANY ($1) AND revoked_at IS NULL AND idle_expires_at > $2 AND expires_at > $2
        "#,
    )
    .bind(people)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    sqlx::query("DELETE FROM one_time_values WHERE person_id = ANY ($1)")
        .bind(people)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    sqlx::query("DELETE FROM one_time_codes WHERE person_id = ANY ($1)")
        .bind(people)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    if !organizations.is_empty() {
        end_work_for_people(tx, organizations, people).await?;
    }
    Ok(())
}

async fn close_access_in_org(
    tx: &mut AuthTx<'_, Identity>,
    person: Uuid,
    organization: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    sqlx::query(
        r#"
        UPDATE membership SET session_epoch = session_epoch + 1, updated_at = $3
        WHERE tenant_id = $1 AND person_id = $2
        "#,
    )
    .bind(organization)
    .bind(person)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    sqlx::query(
        r#"
        UPDATE session
        SET revoked_at = $3, revoke_reason = 'membership_ended'
        WHERE tenant_id = $1 AND person_id = $2
          AND revoked_at IS NULL AND idle_expires_at > $3 AND expires_at > $3
        "#,
    )
    .bind(organization)
    .bind(person)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    sqlx::query("DELETE FROM one_time_values WHERE tenant_id = $1 AND person_id = $2")
        .bind(organization)
        .bind(person)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    sqlx::query("DELETE FROM one_time_codes WHERE tenant_id = $1 AND person_id = $2")
        .bind(organization)
        .bind(person)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    end_work(
        tx,
        &[organization],
        Cause::MembershipEnded {
            person,
            organization,
        },
    )
    .await
}

pub(super) async fn write_erasure_event(
    tx: &mut AuthTx<'_, Identity>,
    event: &ErasureEvent,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let code = match event {
        ErasureEvent::Requested { .. } => "erasure.requested",
        ErasureEvent::Restarted { .. } => "erasure.restarted",
        ErasureEvent::GivenBack { .. } => "erasure.given_back",
        ErasureEvent::Erased { .. } => "erasure.erased",
        ErasureEvent::StepKeepsFailing { .. } => {
            tracing::error!(
                name: "erasure_step_keeps_failing",
                target: "oxi_auth.erasure",
                error_category = "internal",
                "an erasure step failed three times in a row and holds the erasure"
            );
            "erasure.step_keeps_failing"
        }
    };
    let body =
        serde_json::to_value(event).map_err(|err| AuthError::Serialization(err.to_string()))?;
    sqlx::query(
        r#"
        INSERT INTO event_outbox (id, tenant_id, event, body, at)
        VALUES ($1, NULL, $2, $3, $4)
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(code)
    .bind(body)
    .bind(stored(now))
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

/// Caller obligation: verify that whoever asks is allowed to manage `person_id`.
///
/// An administrator must hold `auth.members.manage` (with fresh confirmation) in EVERY
/// organization where `person_id` has a non-ended membership. Refuses without naming any
/// organization.
pub(super) async fn check_caller_authority(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    by: By,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let By::Administrator(admin_id) = by else {
        return Ok(());
    };
    let active_orgs: Vec<Uuid> = sqlx::query_scalar(
        "SELECT tenant_id FROM membership WHERE person_id = $1 AND status <> 'ended' ORDER BY tenant_id",
    )
    .bind(person_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if active_orgs.is_empty() {
        return Err(AuthError::AccessDenied(
            "administrator does not manage this person".to_owned(),
        ));
    }
    let catalog = tx.catalog();
    for org in active_orgs {
        let held = rights_of(tx, org, admin_id, &[org], now).await?;
        let question = Question {
            permission: auth::MEMBERS_MANAGE,
            place: org,
            confirmation: Confirmation::Fresh,
        };
        if !matches!(held.check(&catalog, question), Access::Allowed(_)) {
            return Err(AuthError::AccessDenied(
                "administrator must manage the person in every organization".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Organizations for which [`is_last_permanent_owner`] returns `true` for `person_id`.
pub(super) async fn last_owner_organizations(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    organizations: &[Uuid],
    now: DateTime<Utc>,
) -> AuthResult<Vec<Uuid>> {
    let mut last_of = Vec::new();
    for &org in organizations {
        let person_rows = rights_of(tx, org, person_id, &[], now).await?.rows;
        let owners = owners_of(tx, org, now).await?;
        if is_last_permanent_owner(&person_rows, &owners, now) {
            last_of.push(org);
        }
    }
    Ok(last_of)
}

/// Lock the person row (`FOR NO KEY UPDATE`) and read its status.
pub(super) async fn lock_person_status(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
) -> AuthResult<PersonStatus> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM person WHERE id = $1 FOR NO KEY UPDATE")
            .bind(person_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
    let status = status.ok_or_else(|| AuthError::NotFound("person not found".to_owned()))?;
    Ok(status.as_str().into())
}

/// Lock all existing person rows in `people` in ascending id order (`FOR NO KEY UPDATE`).
pub(super) async fn lock_people_sorted(
    tx: &mut AuthTx<'_, Identity>,
    people: &[Uuid],
) -> AuthResult<BTreeMap<Uuid, PersonStatus>> {
    let mut ids: Vec<Uuid> = people.to_vec();
    ids.sort_unstable();
    ids.dedup();
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let rows = sqlx::query(
        "SELECT id, status FROM person WHERE id = ANY ($1) ORDER BY id FOR NO KEY UPDATE",
    )
    .bind(&ids)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let mut statuses = BTreeMap::new();
    for row in rows {
        let id: Uuid = row.try_get("id").map_err(map_pg_err)?;
        let status: String = row.try_get("status").map_err(map_pg_err)?;
        statuses.insert(id, status.as_str().into());
    }
    Ok(statuses)
}

/// Enter the queues of all organizations of any person in `people`, in ascending order.
pub(super) async fn change_rights_for_people(
    tx: &mut AuthTx<'_, Identity>,
    people: &[Uuid],
) -> AuthResult<Vec<Uuid>> {
    let orgs = organizations_of_people(tx, people).await?;
    tx.change_rights_of(&orgs).await?;
    if organizations_of_people(tx, people).await? != orgs {
        return Err(AuthError::Busy);
    }
    Ok(orgs.into_iter().collect())
}

async fn organizations_of_people(
    tx: &mut AuthTx<'_, Identity>,
    people: &[Uuid],
) -> AuthResult<BTreeSet<Uuid>> {
    if people.is_empty() {
        return Ok(BTreeSet::new());
    }
    let orgs: Vec<Uuid> =
        sqlx::query_scalar("SELECT DISTINCT tenant_id FROM membership WHERE person_id = ANY ($1)")
            .bind(people)
            .fetch_all(tx.conn())
            .await
            .map_err(map_pg_err)?;
    Ok(orgs.into_iter().collect())
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum StoredStop {
    UnreadableUnknownFormat {
        place: String,
        found: String,
    },
    UnreadableDamaged {
        place: String,
        message: String,
    },
    TooShort {
        complete_since: DateTime<Utc>,
        copy_made_at: DateTime<Utc>,
    },
    TwoLines {
        erasure: Uuid,
    },
}

pub(super) fn encode_stop(stop: &ReplayStop) -> AuthResult<serde_json::Value> {
    let stored = match stop {
        ReplayStop::Unreadable {
            place,
            why: LineError::UnknownFormat { found },
        } => StoredStop::UnreadableUnknownFormat {
            place: sanitize_place(place),
            found: sanitize_format_token(found),
        },
        ReplayStop::Unreadable {
            place,
            why: LineError::Damaged(_),
        } => StoredStop::UnreadableDamaged {
            place: sanitize_place(place),
            message: "damaged_journal_line".to_owned(),
        },
        ReplayStop::TooShort {
            complete_since,
            copy_made_at,
        } => StoredStop::TooShort {
            complete_since: *complete_since,
            copy_made_at: *copy_made_at,
        },
        ReplayStop::TwoLines { erasure } => StoredStop::TwoLines { erasure: *erasure },
    };
    serde_json::to_value(stored).map_err(|err| AuthError::Serialization(err.to_string()))
}

/// Validate that a journal place strictly matches one of the module's canonical object key
/// patterns so untrusted text or PII can never enter non-personal `erasure_recovery.stop` or
/// operator diagnostics.
pub(crate) fn sanitize_place(place: &str) -> String {
    if is_valid_journal_place(place) {
        place.to_owned()
    } else {
        "unrecognized_place".to_owned()
    }
}

fn is_valid_journal_place(place: &str) -> bool {
    if let Some(digits) = place
        .strip_prefix("chain/")
        .or_else(|| place.strip_prefix("anchor/"))
    {
        return digits.len() == 20
            && digits.bytes().all(|b| b.is_ascii_digit())
            && digits.parse::<u64>().is_ok_and(|seq| seq > 0);
    }
    if let Some(raw_id) = place.strip_prefix("lines/") {
        return raw_id
            .parse::<Uuid>()
            .is_ok_and(|id| format!("lines/{id}") == place);
    }
    if let Some(rest) = place.strip_prefix("acknowledged/")
        && let Some((hash, tail)) = rest.split_once('/')
    {
        let valid_hash = hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let valid_tail = tail.strip_prefix('v').is_some_and(|after_v| {
            after_v
                .strip_suffix("-visible")
                .or_else(|| after_v.strip_suffix("-hidden"))
                .is_some_and(|n| {
                    !n.is_empty() && n.len() <= 10 && n.bytes().all(|b| b.is_ascii_digit())
                })
        });
        return valid_hash && valid_tail;
    }
    false
}

/// Defense-in-depth before storing in non-personal `erasure_recovery.stop`: permit only integer
/// format numbers or known static JSON type labels, never untrusted raw strings.
fn sanitize_format_token(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.parse::<i64>().is_ok()
        || matches!(
            trimmed,
            "float" | "string" | "bool" | "null" | "array" | "object"
        )
    {
        trimmed.to_owned()
    } else {
        "non_integer".to_owned()
    }
}

pub(super) fn decode_stop(value: serde_json::Value) -> AuthResult<ReplayStop> {
    let stored: StoredStop =
        serde_json::from_value(value).map_err(|err| AuthError::Serialization(err.to_string()))?;
    Ok(match stored {
        StoredStop::UnreadableUnknownFormat { place, found } => ReplayStop::Unreadable {
            place,
            why: LineError::UnknownFormat { found },
        },
        StoredStop::UnreadableDamaged { place, message } => ReplayStop::Unreadable {
            place,
            why: LineError::Damaged(message),
        },
        StoredStop::TooShort {
            complete_since,
            copy_made_at,
        } => ReplayStop::TooShort {
            complete_since,
            copy_made_at,
        },
        StoredStop::TwoLines { erasure } => ReplayStop::TwoLines { erasure },
    })
}

pub(super) fn decode_recovery(row: &PgRow) -> AuthResult<(Recovery, Option<ReplayStop>)> {
    let stop_raw: Option<serde_json::Value> = row.try_get("stop").map_err(map_pg_err)?;
    let stop = stop_raw.map(decode_stop).transpose()?;
    let recovery = Recovery {
        id: row.try_get("id").map_err(map_pg_err)?,
        copy_made_at: row.try_get("copy_made_at").map_err(map_pg_err)?,
        started_at: row.try_get("started_at").map_err(map_pg_err)?,
        access_closed: row.try_get("access_closed").map_err(map_pg_err)?,
        signing_keys_replaced: row.try_get("signing_keys_replaced").map_err(map_pg_err)?,
        waiting_restarted: row.try_get("waiting_restarted").map_err(map_pg_err)?,
        cursor: row.try_get("cursor").map_err(map_pg_err)?,
        journal_read: row.try_get("journal_read").map_err(map_pg_err)?,
        finished_at: row.try_get("finished_at").map_err(map_pg_err)?,
    };
    Ok((recovery, stop))
}
