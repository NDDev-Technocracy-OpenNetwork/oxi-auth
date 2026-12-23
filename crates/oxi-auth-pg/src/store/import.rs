//! People from an older system (`ImportStore`). What may be changed is decided in
//! `oxi_auth_core::import`.
//!
//! Imports go one after another: two commands at once take turns by portions. The turn comes
//! before the queues of organizations, and the usual order of locks follows. A portion that
//! changes nothing locks nobody, and new people need no queue, so the queue of an organization is
//! held only while people who are here already are changed.

mod read;
mod rollback;
mod write;

use std::collections::{BTreeSet, HashMap};
use std::time::Duration;

use chrono::{DateTime, SubsecRound, Utc};
use oxi_auth_core::import::{
    Decision, ImportAnswer, ImportKey, ImportRefusal, ImportedPerson, ImportedState, Note,
    PersonHere, Rehearsal, RollbackOptions, RollbackReport, decide,
};
use oxi_auth_core::ports::{FinishedImport, ImportStore};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use self::read::read;
pub use self::rollback::rollback_import_batch;
use super::PgAuthStore;
use crate::db::{AuthTx, Identity, map_pg_err};

/// Somebody else holds a person or an organization, or was faster with an address.
const ATTEMPTS: u32 = 5;
const PAUSE: Duration = Duration::from_millis(200);

impl ImportStore for PgAuthStore {
    async fn import_people(
        &self,
        key: &ImportKey,
        records: &[ImportedPerson],
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<ImportAnswer>> {
        self.import_people_batch(Uuid::now_v7(), key, records, now)
            .await
    }

    async fn import_people_batch(
        &self,
        batch_id: Uuid,
        key: &ImportKey,
        records: &[ImportedPerson],
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<ImportAnswer>> {
        if let Ok(answers) = self.import_portion(batch_id, key, records, now).await {
            return Ok(answers);
        }
        // One of them does not fit into the database, or somebody holds it for long. The others are
        // written on their own.
        let mut answers = Vec::with_capacity(records.len());
        for record in records {
            let answer = self
                .import_portion(batch_id, key, std::slice::from_ref(record), now)
                .await;
            match answer {
                Ok(answer) => answers.extend(answer),
                Err(AuthError::Busy) => {
                    answers.push(ImportAnswer::Refused(ImportRefusal::Busy));
                }
                Err(_) => {
                    // Not the record but the database: then this fails as well.
                    self.db.identity_read().await?.commit().await?;
                    answers.push(ImportAnswer::Refused(ImportRefusal::NotStored));
                }
            }
        }
        Ok(answers)
    }

    async fn rehearse_import(
        &self,
        key: &ImportKey,
        records: &[ImportedPerson],
        rehearsal: &mut Rehearsal,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<ImportAnswer>> {
        // The database itself refuses to write in this transaction.
        let mut tx = self.db.identity_read().await?;
        let all: Vec<&ImportedPerson> = records.iter().collect();
        let mut known = read(&mut tx, &all, now).await?;
        known.around.after(rehearsal, &all);
        let mut roster = write::OwnerRoster::default();
        let decisions = Planning {
            key,
            known: &mut known,
            roster: &mut roster,
            rehearsal: Some(rehearsal),
        }
        .run(&mut tx, &all)
        .await?;
        tx.commit().await?;
        Ok(decisions
            .iter()
            .map(|decision| match decision {
                Ok(decision) => decision.answer(),
                Err(refusal) => ImportAnswer::Refused(*refusal),
            })
            .collect())
    }

    async fn rollback_import_batch(
        &self,
        batch_id: Uuid,
        key: &ImportKey,
        options: RollbackOptions,
        now: DateTime<Utc>,
    ) -> AuthResult<RollbackReport> {
        if options.dry_run {
            let mut tx = self.db.identity_read().await?;
            let report = rollback::dry_run_rollback(&mut tx, batch_id, key, options, now).await?;
            tx.commit().await?;
            return Ok(report);
        }
        let mut attempt = 1;
        loop {
            let mut tx = self.db.identity_write().await?;
            let result = rollback_import_batch(&mut tx, batch_id, key, options, now).await;
            match tx.finish(result).await {
                Err(AuthError::Busy) if attempt < ATTEMPTS => {
                    tokio::time::sleep(PAUSE).await;
                    attempt += 1;
                }
                outcome => return outcome,
            }
        }
    }

    async fn finish_import(&self) -> AuthResult<FinishedImport> {
        let mut tx = self.db.identity_write().await?;
        take_turn(&mut tx).await?;
        let forgotten = sqlx::query("DELETE FROM imported_person")
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?
            .rows_affected();
        // Close any active older-session exchange records together with the end of the move.
        sqlx::query("DELETE FROM exchanged_session")
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        let left: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM password_credential WHERE starts_with(hash, 'imported:')",
        )
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(FinishedImport {
            forgotten,
            imported_passwords: u64::try_from(left).unwrap_or(0),
        })
    }
}

impl PgAuthStore {
    async fn import_portion(
        &self,
        batch_id: Uuid,
        key: &ImportKey,
        records: &[ImportedPerson],
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<ImportAnswer>> {
        let mut attempt = 1;
        loop {
            let mut tx = self.db.identity_write().await?;
            let answers = import_people_batch(&mut tx, batch_id, key, records, now).await;
            match tx.finish(answers).await {
                Err(AuthError::Busy) if attempt < ATTEMPTS => {
                    tokio::time::sleep(PAUSE).await;
                    attempt += 1;
                }
                answers => return answers,
            }
        }
    }
}

/// Import people in the caller's transaction, so that a project writes its own rows about them
/// together with ours. The same record again changes nothing.
///
/// The answers stand in the order of the records. A refused person is not written, the others are.
/// [`AuthError::Busy`] means that somebody else was faster: undo the transaction and repeat it.
///
/// ```no_run
/// # use oxi_auth_core::import::{ImportAnswer, ImportKey, ImportedPerson};
/// # use oxi_auth_pg::{AuthDb, store::import_people};
/// # async fn bring(auth: &AuthDb, pool: sqlx::PgPool, key: &ImportKey, rider: ImportedPerson)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// let now = chrono::Utc::now();
/// let mut tx = pool.begin().await?;
/// let records = [rider];
/// let answers = auth
///     .in_identity(&mut tx, async |module| import_people(module, key, &records, now).await)
///     .await?;
/// for (rider, answer) in records.iter().zip(answers) {
///     if matches!(answer, ImportAnswer::Done { .. }) {
///         sqlx::query("INSERT INTO rider_profile (person_id) VALUES ($1) ON CONFLICT DO NOTHING")
///             .bind(rider.id)
///             .execute(&mut *tx)
///             .await?;
///     }
/// }
/// tx.commit().await?;
/// # Ok(())
/// # }
/// ```
pub async fn import_people(
    tx: &mut AuthTx<'_, Identity>,
    key: &ImportKey,
    records: &[ImportedPerson],
    now: DateTime<Utc>,
) -> AuthResult<Vec<ImportAnswer>> {
    import_people_batch(tx, Uuid::now_v7(), key, records, now).await
}

/// Like [`import_people`], assigning every newly created person in this transaction to `batch_id`
/// so the batch can be audited or rolled back through [`rollback_import_batch`].
pub async fn import_people_batch(
    tx: &mut AuthTx<'_, Identity>,
    batch_id: Uuid,
    key: &ImportKey,
    records: &[ImportedPerson],
    now: DateTime<Utc>,
) -> AuthResult<Vec<ImportAnswer>> {
    let now = now.trunc_subsecs(6);
    take_turn(tx).await?;
    let all: Vec<&ImportedPerson> = records.iter().collect();
    let mut plan = Plan::make(tx, key, &all, now).await?;
    if !plan.changed.is_empty() || !plan.queues.is_empty() {
        // What was read before the locks may be outdated. Lock order (`docs/architecture.md`):
        // 1. organization queues (sorted) -> 2. existing people (sorted).
        let (queues, locked) = (plan.queues.clone(), plan.changed.clone());
        tx.change_rights_of(&queues).await?;
        if !locked.is_empty() {
            lock_people(tx, &locked).await?;
        }
        plan = Plan::make(tx, key, &all, now).await?;
        if !plan.queues.is_subset(&queues) || !plan.changed.is_subset(&locked) {
            return Err(AuthError::Busy);
        }
    }
    plan.write(tx, batch_id, &all, now).await
}

/// Decisions about one portion.
struct Plan {
    decisions: Vec<Result<Decision, ImportRefusal>>,
    people: HashMap<Uuid, PersonHere>,
    /// People who are here already and get something new.
    changed: BTreeSet<Uuid>,
    /// Their organizations, when their rights change.
    queues: BTreeSet<Uuid>,
}

impl Plan {
    async fn make(
        tx: &mut AuthTx<'_, Identity>,
        key: &ImportKey,
        records: &[&ImportedPerson],
        now: DateTime<Utc>,
    ) -> AuthResult<Self> {
        let mut known = read(tx, records, now).await?;
        let mut roster = write::OwnerRoster::default();
        let decisions = Planning {
            key,
            known: &mut known,
            roster: &mut roster,
            rehearsal: None,
        }
        .run(tx, records)
        .await?;
        let mut changed = BTreeSet::new();
        let mut queues = BTreeSet::new();
        for (record, decision) in records.iter().zip(&decisions) {
            if let Ok(decision) = decision
                && !decision.is_idle()
            {
                if let Some(here) = known.people.get(&record.id) {
                    changed.insert(record.id);
                    if decision.changes.touches_rights() {
                        queues.extend(here.memberships.keys());
                        let membership_changes = decision.changes.memberships.iter();
                        queues.extend(membership_changes.map(|change| change.tenant_id));
                    }
                } else if matches!(decision.changes.state, Some(ImportedState::Leaving { .. })) {
                    // `import_waiting_erasures` locks organization queues before people; lock
                    // organizations of brand-new leaving people up front so lock order never
                    // inverts across person inserts or 500-item erasure batches.
                    queues.extend(
                        decision
                            .changes
                            .memberships
                            .iter()
                            .map(|change| change.tenant_id),
                    );
                }
            }
        }
        Ok(Self {
            decisions,
            people: known.people,
            changed,
            queues,
        })
    }

    async fn write(
        self,
        tx: &mut AuthTx<'_, Identity>,
        batch_id: Uuid,
        records: &[&ImportedPerson],
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<ImportAnswer>> {
        let done: Vec<(&ImportedPerson, &Decision)> = records
            .iter()
            .zip(&self.decisions)
            .filter_map(|(record, decision)| Some((*record, decision.as_ref().ok()?)))
            .filter(|(_, decision)| !decision.is_idle())
            .collect();
        let (known, new): (Vec<_>, Vec<_>) = done
            .iter()
            .copied()
            .partition(|(record, _)| self.people.contains_key(&record.id));
        // A record may be merged into somebody who comes with the same portion.
        write::new_people(tx, &new, now).await?;
        // Remove dropped contacts of all known people first so an address moving from A to B in
        // either order inside the portion never collides on contact_verified or contact_awaited.
        write::remove_contacts(tx, &known).await?;
        // An address may move from somebody who is here to somebody new.
        for (record, decision) in &known {
            if let Some(here) = self.people.get(&record.id) {
                write::changes(tx, record.id, here, &decision.changes, now).await?;
            }
        }
        write::everything_of_new_people(tx, &new, now).await?;
        write::waiting_erasures(tx, &done, now).await?;
        write::consents(tx, &done, now).await?;
        write::written(tx, batch_id, &done, now).await?;
        write::audit(tx, &done, &self.people, now).await?;
        Ok(self
            .decisions
            .iter()
            .map(|decision| match decision {
                Ok(decision) => decision.answer(),
                Err(refusal) => ImportAnswer::Refused(*refusal),
            })
            .collect())
    }
}

/// Shared planning loop for both real imports and rehearsals: resolves intra-portion address
/// moves (`AddressTaken` / `Note::AddressOfAnother`) and merges (`UnknownPerson`) regardless of
/// record order, and checks permanent owners against the live roster of the portion.
struct Planning<'a> {
    key: &'a ImportKey,
    known: &'a mut read::Known,
    roster: &'a mut write::OwnerRoster,
    rehearsal: Option<&'a mut Rehearsal>,
}

impl Planning<'_> {
    async fn evaluate(
        &mut self,
        tx: &mut AuthTx<'_, Identity>,
        record: &ImportedPerson,
    ) -> AuthResult<Result<Decision, ImportRefusal>> {
        let here = self.known.people.get(&record.id);
        let mut decision = decide(self.key, record, here, &self.known.around);
        if let Ok(made) = &decision
            && let Some(organization) = self
                .roster
                .check(
                    tx,
                    record.id,
                    here,
                    &made.changes,
                    self.rehearsal.as_deref(),
                )
                .await?
        {
            decision = Err(ImportRefusal::LastOwner { organization });
        }
        Ok(decision)
    }

    async fn accept(
        &mut self,
        tx: &mut AuthTx<'_, Identity>,
        person_id: Uuid,
        decision: &Result<Decision, ImportRefusal>,
    ) -> AuthResult<()> {
        if let Ok(made) = decision {
            let here = self.known.people.get(&person_id);
            self.known.around.follow(person_id, here, &made.changes);
            self.roster
                .follow(
                    tx,
                    person_id,
                    here,
                    &made.changes,
                    self.rehearsal.as_deref_mut(),
                )
                .await?;
            if let Some(rehearsal) = self.rehearsal.as_deref_mut() {
                rehearsal.follow(person_id, here, &made.changes);
            }
        }
        Ok(())
    }

    async fn run(
        mut self,
        tx: &mut AuthTx<'_, Identity>,
        records: &[&ImportedPerson],
    ) -> AuthResult<Vec<Result<Decision, ImportRefusal>>> {
        let mut settled: Vec<Option<Result<Decision, ImportRefusal>>> = vec![None; records.len()];
        let mut pending: Vec<usize> = (0..records.len()).collect();
        while !pending.is_empty() {
            let mut next_pending = Vec::new();
            let mut resolved = 0usize;
            for idx in pending {
                let record = records[idx];
                let decision = self.evaluate(tx, record).await?;
                if may_resolve_later(&decision) {
                    next_pending.push(idx);
                    continue;
                }
                self.accept(tx, record.id, &decision).await?;
                settled[idx] = Some(decision);
                resolved += 1;
            }
            pending = next_pending;
            if pending.is_empty() {
                break;
            }
            if resolved == 0 {
                // No pending record resolved cleanly. Commit the first `Ok` record (carrying a
                // persistent `Note::AddressOfAnother`) so any contact it drops becomes free for
                // the rest; once only persistent refusals remain, commit them all and stop.
                let mut progressed = false;
                let mut remaining = Vec::new();
                for idx in pending {
                    if progressed {
                        remaining.push(idx);
                        continue;
                    }
                    let record = records[idx];
                    let decision = self.evaluate(tx, record).await?;
                    if decision.is_ok() {
                        self.accept(tx, record.id, &decision).await?;
                        settled[idx] = Some(decision);
                        progressed = true;
                    } else {
                        remaining.push(idx);
                    }
                }
                if progressed {
                    pending = remaining;
                    continue;
                }
                for idx in remaining {
                    let record = records[idx];
                    let decision = self.evaluate(tx, record).await?;
                    self.accept(tx, record.id, &decision).await?;
                    settled[idx] = Some(decision);
                }
                break;
            }
        }
        settled
            .into_iter()
            .map(|entry| {
                entry.ok_or_else(|| AuthError::Serialization("missing decision".to_owned()))
            })
            .collect()
    }
}

fn may_resolve_later(decision: &Result<Decision, ImportRefusal>) -> bool {
    match decision {
        Err(ImportRefusal::AddressTaken { .. } | ImportRefusal::UnknownPerson { .. }) => true,
        Ok(made) => made
            .left_out
            .iter()
            .any(|note| matches!(note, Note::AddressOfAnother { .. })),
        Err(_) => false,
    }
}

/// Wait for the other imports of this schema.
async fn take_turn(tx: &mut AuthTx<'_, Identity>) -> AuthResult<()> {
    let name = tx.queue.of_imports();
    sqlx::query("SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended($1, 0))")
        .bind(name)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(())
}

#[cfg(test)]
pub(crate) use self::write::give_roles as give_roles_for_test;

pub(crate) const LOCK_PEOPLE_SQL: &str = "\
SELECT p.id \
FROM unnest($1::uuid[]) AS wanted (id) \
JOIN person p ON p.id = wanted.id \
ORDER BY p.id \
FOR NO KEY UPDATE OF p";

async fn lock_people(tx: &mut AuthTx<'_, Identity>, people: &BTreeSet<Uuid>) -> AuthResult<()> {
    sqlx::query(LOCK_PEOPLE_SQL)
        .bind(people.iter().copied().collect::<Vec<_>>())
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(())
}
