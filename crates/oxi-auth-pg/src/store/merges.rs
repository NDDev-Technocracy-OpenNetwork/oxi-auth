//! Joining two records of one person and undoing it (`MergeStore`).
//!
//! What goes over and what comes back is decided in [`oxi_auth_core::merge`]. Here it is read and
//! written, always the same way: the queues of all organizations of both records, both people,
//! and only then the clock and the rows. Everything is written in one transaction, together with
//! the event for the project and the entries in the journals of the organizations.

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::AuthAuditAction;
use oxi_auth_core::merge::{
    Draft, DynMergePolicy, Judged, MERGE_RECORD_FORMAT, Merge, MergeError, MergeLink, MergeRecord,
    MergeRequest, MergeTicket, Refusal, RefusalCause, ReplayUndoRequest, Separation, Undo,
    UndoRequest,
};
use oxi_auth_core::ports::{MergeAgreement, MergeAsker, MergeOrder, MergeStore, StoredMerge};
use oxi_auth_core::{AuthError, AuthResult};
use serde::Serialize;
use sqlx::Row;
use sqlx::types::Json;
use uuid::Uuid;

use super::{PgAuthStore, counter};
use crate::db::{AuthTx, Identity, map_pg_err};

#[cfg(test)]
pub(crate) use hold::ORGANIZATIONS_OF;
#[cfg(test)]
pub(crate) use read::{HISTORY, MEMBERSHIPS_WITH_RIGHTS};
#[cfg(test)]
pub(crate) use sign_in::{WAYS_IN, ways_in};

pub(crate) const NEXT_NUMBER: &str =
    "SELECT COALESCE(max(number), 0) + 1 AS number FROM person_merge";

mod asker;
mod hold;
mod journal;
mod read;
mod sign_in;
mod write;

use asker::Desk;
use hold::hold_records;
use journal::{journal, journal_system};
pub(crate) use read::link;
use read::{history_of, read_records};
use write::{
    Written, close_after, close_before, copy_denies, revoke_rows, rights_changed, write_changes,
};

impl MergeStore for PgAuthStore {
    async fn plan_merge(
        &self,
        order: MergeOrder,
        policy: &DynMergePolicy<'_>,
    ) -> AuthResult<Judged> {
        let mut tx = self.db.identity_read().await?;
        let plan = plan_merge(&mut tx, &order, None).await;
        let plan = tx.finish(plan).await?;
        Ok(plan.judge(policy).await)
    }

    async fn merge(
        &self,
        order: MergeOrder,
        agreement: MergeAgreement,
        policy: &DynMergePolicy<'_>,
    ) -> AuthResult<Merge> {
        let mut tx = self.db.identity_write().await?;
        let merged = merge(&mut tx, &order, &agreement, policy).await;
        tx.finish(merged).await
    }

    async fn plan_separation(&self, merge_id: Uuid, by: MergeAsker) -> AuthResult<Undo> {
        let mut tx = self.db.identity_read().await?;
        let record = find_merge(&mut tx, merge_id).await;
        let plan = match record {
            Ok(record) => plan_separation(&mut tx, &record, &by, None).await,
            Err(err) => Err(err),
        };
        tx.finish(plan).await
    }

    async fn separate(
        &self,
        merge_id: Uuid,
        by: MergeAsker,
        shown: oxi_auth_core::merge::Fingerprint,
    ) -> AuthResult<Separation> {
        let mut tx = self.db.identity_write().await?;
        let separated = separate(&mut tx, merge_id, &by, &shown).await;
        tx.finish(separated).await
    }

    async fn merges_of(&self, person_id: Uuid) -> AuthResult<Vec<StoredMerge>> {
        let mut tx = self.db.identity_read().await?;
        let mut merges = history_of(&mut tx, &[person_id]).await?;
        tx.commit().await?;
        merges.sort_unstable_by_key(|merge| std::cmp::Reverse((merge.number, merge.id)));
        Ok(merges)
    }
}

/// Join the records, if the plan is still the one that was shown.
///
/// It enters the queues of the organizations itself, so nothing that locks a person, a membership,
/// or a session may come before it in the transaction. The rule of the project is asked once more
/// while everything is locked: it has to answer quickly and must not write.
///
/// ```no_run
/// # use oxi_auth_core::AuthResult;
/// # use oxi_auth_core::merge::DynMergePolicy;
/// # use oxi_auth_core::ports::{MergeAgreement, MergeOrder};
/// # use oxi_auth_pg::{AuthDb, store::merge};
/// # async fn join(auth: &AuthDb, tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
/// #     order: MergeOrder, agreement: MergeAgreement, rule: &DynMergePolicy<'_>)
/// #     -> AuthResult<()> {
/// let merged = auth
///     .in_identity(tx, async |module| merge(module, &order, &agreement, rule).await)
///     .await?;
/// // The project moves its own rows from `merged.event.gone` to `merged.event.kept`.
/// # drop(merged);
/// # Ok(())
/// # }
/// ```
pub async fn merge(
    tx: &mut AuthTx<'_, Identity>,
    order: &MergeOrder,
    agreement: &MergeAgreement,
    policy: &DynMergePolicy<'_>,
) -> AuthResult<Merge> {
    merge_at(tx, order, agreement, policy, None).await
}

/// Undo a merge, if the plan is still the one that was shown. Everything said about [`merge`]
/// holds here as well.
pub async fn separate(
    tx: &mut AuthTx<'_, Identity>,
    merge_id: Uuid,
    by: &MergeAsker,
    shown: &oxi_auth_core::merge::Fingerprint,
) -> AuthResult<Separation> {
    separate_at(tx, merge_id, by, shown, None).await
}

/// `at` is the clock of a test. The server asks the clock of the database, the only one that all
/// its copies share, and asks it after the locks.
pub(crate) async fn merge_at(
    tx: &mut AuthTx<'_, Identity>,
    order: &MergeOrder,
    agreement: &MergeAgreement,
    policy: &DynMergePolicy<'_>,
    at: Option<DateTime<Utc>>,
) -> AuthResult<Merge> {
    two_records(order)?;
    hold_records(tx, [order.kept, order.gone]).await?;
    let judged = plan_merge(tx, order, at).await?.judge(policy).await;
    let ticket = MergeTicket {
        id: Uuid::now_v7(),
        number: next_number(tx).await?,
        undo_for: agreement.undo_for,
    };
    let merge = judged
        .settle(&agreement.shown, &agreement.consents, ticket)
        .map_err(MergeError::from)?;
    let now = merge.record.merged_at;
    // Work is found by the person behind its membership, so it is closed before anything moves.
    close_before(tx, &merge.closes, Written::Merge).await?;
    let touched = write_changes(tx, &merge.record.changes, now).await?;
    rights_changed(tx, touched, now).await?;
    close_after(tx, &merge.closes, now).await?;
    insert_merge(tx, &merge.record).await?;
    tell(tx, "persons_merged", now, &merge.event).await?;
    let action = AuthAuditAction::MemberRecordsJoined;
    journal(tx, action, &order.by, &merge.record, now).await?;
    Ok(merge)
}

pub(crate) async fn separate_at(
    tx: &mut AuthTx<'_, Identity>,
    merge_id: Uuid,
    by: &MergeAsker,
    shown: &oxi_auth_core::merge::Fingerprint,
    at: Option<DateTime<Utc>>,
) -> AuthResult<Separation> {
    // The two people of a merge never change, whether it is undone is read after the lock.
    let record = find_merge(tx, merge_id).await?;
    hold_records(tx, [record.kept, record.gone]).await?;
    let separation = plan_separation(tx, &record, by, at)
        .await?
        .settle(shown)
        .map_err(|_| MergeError::Outdated)?;
    apply_separation(tx, merge_id, &record, &separation, Some(by)).await?;
    Ok(separation)
}

/// Read the complete merge ledger for post-restore erasure replay.
pub(crate) async fn all_merge_links(tx: &mut AuthTx<'_, Identity>) -> AuthResult<Vec<MergeLink>> {
    let rows = sqlx::query(
        r#"
        SELECT id, number, kept_id, gone_id, undone_at
        FROM person_merge
        ORDER BY number, id
        "#,
    )
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    rows.iter()
        .map(|row| {
            let undone_at: Option<DateTime<Utc>> = row.try_get("undone_at").map_err(map_pg_err)?;
            Ok(MergeLink {
                merge: row.try_get("id").map_err(map_pg_err)?,
                number: counter(row, "number")?,
                kept: row.try_get("kept_id").map_err(map_pg_err)?,
                gone: row.try_get("gone_id").map_err(map_pg_err)?,
                undone: undone_at.is_some(),
            })
        })
        .collect()
}

/// Undo a crossing merge during post-restore erasure replay.
///
/// Runs the full separation pipeline inside the caller's `Identity` transaction regardless
/// of `record.undo_until`, returning contacts, external accounts, memberships, roles, personal
/// permissions, limits, and active status before any erasure step runs.
pub(crate) async fn separate_for_replay(
    tx: &mut AuthTx<'_, Identity>,
    merge_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Separation> {
    let record = find_merge(tx, merge_id).await?;
    hold_records(tx, [record.kept, record.gone]).await?;
    let people = [record.kept, record.gone];
    let known: Vec<Uuid> = record
        .shared
        .iter()
        .flat_map(|shared| shared.rows.iter().map(|row| row.id))
        .collect();
    let [kept, gone] = read_records(tx, people, &known, now).await?;
    let links: Vec<_> = history_of(tx, &people).await?.iter().map(link).collect();
    let separation = Undo::for_replay(&ReplayUndoRequest {
        record: &record,
        kept: &kept,
        gone: &gone,
        links: &links,
        now,
    })?;
    apply_separation(tx, merge_id, &record, &separation, None).await?;
    Ok(separation)
}

async fn apply_separation(
    tx: &mut AuthTx<'_, Identity>,
    merge_id: Uuid,
    record: &MergeRecord,
    separation: &Separation,
    by: Option<&MergeAsker>,
) -> AuthResult<()> {
    let now = separation.event.separated_at;
    close_before(tx, &separation.closes, Written::Separation).await?;
    let mut touched = write_changes(tx, &separation.changes, now).await?;
    touched.extend(copy_denies(tx, &separation.copies, now).await?);
    touched.extend(revoke_rows(tx, &separation.revokes, now).await?);
    rights_changed(tx, touched, now).await?;
    close_after(tx, &separation.closes, now).await?;
    sqlx::query("UPDATE person_merge SET undone_at = $2 WHERE id = $1")
        .bind(merge_id)
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    tell(tx, "persons_separated", now, &separation.event).await?;
    let action = AuthAuditAction::MemberRecordsSeparated;
    match by {
        Some(asker) => journal(tx, action, asker, record, now).await?,
        None => journal_system(tx, action, record, now).await?,
    }
    Ok(())
}

/// Read both records and calculate. Under the lock for a merge, without it for the screen.
pub(crate) async fn plan_merge(
    tx: &mut AuthTx<'_, Identity>,
    order: &MergeOrder,
    at: Option<DateTime<Utc>>,
) -> AuthResult<Draft> {
    two_records(order)?;
    let now = moment(tx, at).await?;
    let people = [order.kept, order.gone];
    let [kept, gone] = read_records(tx, people, &[], now).await?;
    let links: Vec<_> = history_of(tx, &people).await?.iter().map(link).collect();
    let desk = Desk::open(tx, &order.by, [&kept, &gone], now).await?;
    let catalog = tx.catalog();
    let (organizations, owners) = (desk.organizations(&catalog), desk.owners());
    let draft = Draft::new(&MergeRequest {
        catalog: &catalog,
        kept: &kept,
        gone: &gone,
        links: &links,
        authority: desk.authority(&organizations, &owners),
        now,
    })?;
    Ok(draft)
}

pub(crate) async fn plan_separation(
    tx: &mut AuthTx<'_, Identity>,
    record: &MergeRecord,
    by: &MergeAsker,
    at: Option<DateTime<Utc>>,
) -> AuthResult<Undo> {
    let now = moment(tx, at).await?;
    let people = [record.kept, record.gone];
    // Closed rows matter only if the merge knew them: it says whether somebody closed them since.
    let known: Vec<Uuid> = record
        .shared
        .iter()
        .flat_map(|shared| shared.rows.iter().map(|row| row.id))
        .collect();
    let [kept, gone] = read_records(tx, people, &known, now).await?;
    let links: Vec<_> = history_of(tx, &people).await?.iter().map(link).collect();
    let desk = Desk::open(tx, by, [&kept, &gone], now).await?;
    let catalog = tx.catalog();
    let (organizations, owners) = (desk.organizations(&catalog), desk.owners());
    let undo = Undo::new(&UndoRequest {
        record,
        kept: &kept,
        gone: &gone,
        links: &links,
        authority: desk.authority(&organizations, &owners),
        now,
    })?;
    Ok(undo)
}

/// A record is not joined into itself. Said before anything is read: one person is not two rows.
fn two_records(order: &MergeOrder) -> AuthResult<()> {
    if order.kept == order.gone {
        return Err(oxi_auth_core::merge::Refusal::from(RefusalCause::SameRecord).into());
    }
    Ok(())
}

async fn moment<M>(tx: &mut AuthTx<'_, M>, at: Option<DateTime<Utc>>) -> AuthResult<DateTime<Utc>> {
    if let Some(at) = at {
        return Ok(at);
    }
    sqlx::query_scalar("SELECT pg_catalog.clock_timestamp()")
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)
}

/// Greater than the number of every merge these two people know. A merge of others that runs at the
/// same moment may take the same number, and nobody compares the two.
async fn next_number(tx: &mut AuthTx<'_, Identity>) -> AuthResult<u64> {
    let row = sqlx::query(NEXT_NUMBER)
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)?;
    counter(&row, "number")
}

async fn insert_merge(tx: &mut AuthTx<'_, Identity>, record: &MergeRecord) -> AuthResult<()> {
    let number = i64::try_from(record.number)
        .map_err(|_| AuthError::Serialization("too many merges".to_owned()))?;
    sqlx::query(
        r#"
        INSERT INTO person_merge (id, number, kept_id, gone_id, merged_at, undo_until, record)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
    )
    .bind(record.id)
    .bind(number)
    .bind(record.kept)
    .bind(record.gone)
    .bind(record.merged_at)
    .bind(record.undo_until)
    .bind(Json(record))
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

/// A merge nobody knows is refused like one that is not possible.
pub(crate) async fn find_merge(
    tx: &mut AuthTx<'_, Identity>,
    merge_id: Uuid,
) -> AuthResult<MergeRecord> {
    let row = sqlx::query("SELECT record FROM person_merge WHERE id = $1")
        .bind(merge_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?
        .ok_or_else(|| AuthError::NotFound("merge not found".to_owned()))?;
    let Json(value): Json<serde_json::Value> = row.try_get("record").map_err(map_pg_err)?;
    let format = value.get("format").and_then(serde_json::Value::as_u64);
    if format != Some(u64::from(MERGE_RECORD_FORMAT)) {
        let format = format
            .and_then(|number| u32::try_from(number).ok())
            .unwrap_or(u32::MAX);
        return Err(Refusal::from(RefusalCause::UnknownFormat { format }).into());
    }
    serde_json::from_value(value)
        .map_err(|err| AuthError::Serialization(format!("merge record is unreadable: {err}")))
}

/// An event of the module as the project reads it: what happened, when, and the numbers.
#[derive(Serialize)]
struct Told<'e, E> {
    id: Uuid,
    at: DateTime<Utc>,
    event: &'static str,
    #[serde(flatten)]
    what: &'e E,
}

/// About a person and not about an organization, so it names none.
async fn tell<E: Serialize>(
    tx: &mut AuthTx<'_, Identity>,
    event: &'static str,
    at: DateTime<Utc>,
    what: &E,
) -> AuthResult<()> {
    let told = Told {
        id: Uuid::now_v7(),
        at,
        event,
        what,
    };
    sqlx::query("INSERT INTO event_outbox (id, event, body, at) VALUES ($1, $2, $3, $4)")
        .bind(told.id)
        .bind(event)
        .bind(Json(&told))
        .bind(at)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(())
}
