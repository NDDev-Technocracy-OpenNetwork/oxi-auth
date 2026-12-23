//! Refusals on their way to the audit log.
//!
//! A refusal undoes the call that led to it, and its entry would go along. So it is written by
//! somebody else: one writer with a connection of its own. The one who was refused hands the entry
//! over and never waits. They may hold the last connection of the pool, and if everybody waited for
//! a second one, nobody would get it.
//!
//! One caller gets twenty entries a minute, and then one that counts the rest, see [`brake`].
//!
//! The line is bounded. What does not fit in is counted and told to the technical journal. Entries
//! of the last moments before a crash are lost.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use oxi_auth_core::audit::AuditEntry;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant, MissedTickBehavior};
use uuid::Uuid;

use self::brake::Brake;
use crate::db::AuthDb;
use crate::store::record_audit_entry;

mod brake;

/// How many refusals may wait.
const LINE: usize = 1_000;
/// How many are written in one transaction.
const TOGETHER: usize = 100;
/// How often a write is tried while the log is locked, two seconds each time.
const TRIES: usize = 3;
/// How long the end of a server waits for the line.
const LAST_WAIT: Duration = Duration::from_secs(5);
/// How often minutes that are over are looked for.
const SWEEP_EVERY: Duration = Duration::from_secs(5);
/// Skipped refusals are told at most this often.
const TELL_EVERY: Duration = Duration::from_secs(10);

#[derive(Debug)]
enum Message {
    Write(Box<AuditEntry>),
    /// Answered when everything before it is written.
    Reached(oneshot::Sender<()>),
}

/// The line. Copies share it; the writer ends when the last one is gone.
#[derive(Debug, Clone)]
pub(crate) struct Refusals {
    line: mpsc::Sender<Message>,
    counts: Arc<Counts>,
    brake: Arc<Mutex<Brake>>,
}

/// Counting goes on after a panic elsewhere: a wrong number is better than no log.
fn locked(brake: &Mutex<Brake>) -> MutexGuard<'_, Brake> {
    brake.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Default)]
struct Counts {
    /// Handed over and neither written nor lost yet, the ones being written included.
    waiting: AtomicU64,
    skipped: AtomicU64,
    /// How many of the skipped the technical journal knows about.
    told: AtomicU64,
}

impl Counts {
    fn tell_new(&self) {
        let skipped = self.skipped.load(Ordering::Relaxed);
        let told = self.told.swap(skipped, Ordering::Relaxed);
        if skipped > told {
            tell(skipped - told);
        }
    }
}

impl Refusals {
    /// `db` must have a pool of its own, see [`own_pool`].
    pub(crate) fn start(db: AuthDb) -> Self {
        let (line, messages) = mpsc::channel(LINE);
        let counts = Arc::new(Counts::default());
        let brake = Arc::new(Mutex::new(Brake::default()));
        tokio::spawn(write(db, messages, Arc::clone(&counts), Arc::clone(&brake)));
        Self {
            line,
            counts,
            brake,
        }
    }

    /// Never waits.
    pub(crate) fn put(&self, entry: AuditEntry) {
        let (admitted, before) = locked(&self.brake).admit(&entry, Instant::now());
        for one in before.into_iter().chain(admitted.then_some(entry)) {
            self.hand_over(one);
        }
    }

    fn hand_over(&self, entry: AuditEntry) {
        // Counted first: the writer may be done with it before this thread goes on.
        self.counts.waiting.fetch_add(1, Ordering::Relaxed);
        let message = Message::Write(Box::new(entry));
        if self.line.try_send(message).is_err() {
            self.counts.waiting.fetch_sub(1, Ordering::Relaxed);
            self.counts.skipped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Refusals that were not written since the start.
    pub(crate) fn skipped(&self) -> u64 {
        self.counts.skipped.load(Ordering::Relaxed)
    }

    /// Wait until everything handed over so far is written, but not forever. Returns how many are
    /// left.
    pub(crate) async fn settle(&self) -> u64 {
        let (reached, end) = oneshot::channel();
        let all = async {
            if self.line.send(Message::Reached(reached)).await.is_ok() {
                // An error means that the writer is gone, and then there is nothing to wait for.
                let _ = end.await;
            }
        };
        match tokio::time::timeout(LAST_WAIT, all).await {
            Ok(()) => 0,
            Err(_) => self.counts.waiting.load(Ordering::Relaxed),
        }
    }

    /// The server ends: write what is waiting, and tell about what did not make it.
    pub(crate) async fn finish(&self) {
        let counted = locked(&self.brake).all();
        for entry in counted {
            self.hand_over(entry);
        }
        let left = self.settle().await;
        if left > 0 {
            self.counts.skipped.fetch_add(left, Ordering::Relaxed);
        }
        self.counts.tell_new();
    }
}

fn tell(skipped: u64) {
    tracing::error!(
        name: "audit_refusals_dropped",
        target: "oxi_auth.audit",
        error_category = "database",
        skipped,
        "refusals are missing in the audit log"
    );
}

/// One connection to the same database, opened when the first refusal comes.
pub(crate) fn own_pool(pool: &PgPool) -> PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(LAST_WAIT)
        .connect_lazy_with(pool.connect_options().as_ref().clone())
}

async fn write(
    db: AuthDb,
    mut messages: mpsc::Receiver<Message>,
    counts: Arc<Counts>,
    brake: Arc<Mutex<Brake>>,
) {
    let mut sweep = tokio::time::interval(SWEEP_EVERY);
    sweep.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut may_tell_at = Instant::now();
    let mut batch = Vec::with_capacity(TOGETHER);
    loop {
        // What is not told yet is told in time even when no refusal follows.
        let untold = counts.skipped.load(Ordering::Relaxed) > counts.told.load(Ordering::Relaxed);
        let received = tokio::select! {
            biased;
            () = tokio::time::sleep_until(may_tell_at), if untold => {
                counts.tell_new();
                may_tell_at = Instant::now() + TELL_EVERY;
                continue;
            }
            _ = sweep.tick() => {
                let counted = locked(&brake).over(Instant::now());
                if counted.is_empty() {
                    continue;
                }
                counts.waiting.fetch_add(counted.len() as u64, Ordering::Relaxed);
                let mut by_tenant: BTreeMap<Uuid, Vec<AuditEntry>> = BTreeMap::new();
                for entry in counted {
                    by_tenant.entry(entry.tenant_id).or_default().push(entry);
                }
                write_grouped(&db, &counts, by_tenant).await;
                continue;
            }
            received = messages.recv_many(&mut batch, TOGETHER) => received,
        };
        if received == 0 {
            break;
        }
        let mut by_tenant: BTreeMap<Uuid, Vec<AuditEntry>> = BTreeMap::new();
        let mut waiting = Vec::new();
        for message in batch.drain(..) {
            match message {
                Message::Write(entry) => {
                    by_tenant.entry(entry.tenant_id).or_default().push(*entry);
                }
                Message::Reached(one) => waiting.push(one),
            }
        }
        write_grouped(&db, &counts, by_tenant).await;
        for one in waiting {
            // Whoever waited may have given up.
            let _ = one.send(());
        }
    }
    counts.tell_new();
    db.close_pools().await;
}

async fn write_grouped(db: &AuthDb, counts: &Counts, by_tenant: BTreeMap<Uuid, Vec<AuditEntry>>) {
    for (tenant, entries) in by_tenant {
        for chunk in entries.chunks(TOGETHER) {
            let lost = write_all(db, tenant, chunk).await;
            counts.skipped.fetch_add(lost, Ordering::Relaxed);
            let done = chunk.len() as u64;
            counts.waiting.fetch_sub(done, Ordering::Relaxed);
        }
    }
}

/// Returns how many were not written.
async fn write_all(db: &AuthDb, tenant: Uuid, entries: &[AuditEntry]) -> u64 {
    for _ in 0..TRIES {
        match write_together(db, tenant, entries).await {
            Ok(()) => return 0,
            Err(Trouble::Locked) => {}
            Err(Trouble::Database) => return entries.len() as u64,
            Err(Trouble::Entry) => {
                // One of them cannot be written. The others must not go with it.
                let mut lost = 0;
                for entry in entries {
                    let one = std::slice::from_ref(entry);
                    lost += u64::from(write_together(db, tenant, one).await.is_err());
                }
                return lost;
            }
        }
    }
    entries.len() as u64
}

enum Trouble {
    /// Somebody holds the log for now.
    Locked,
    /// There is no connection. Trying each entry would take the same wait again.
    Database,
    Entry,
}

async fn write_together(db: &AuthDb, tenant: Uuid, entries: &[AuditEntry]) -> Result<(), Trouble> {
    let locked_or = |other| {
        move |err: AuthError| match err {
            AuthError::Busy => Trouble::Locked,
            _ => other,
        }
    };
    let mut tx = db
        .tenant_write(tenant)
        .await
        .map_err(locked_or(Trouble::Database))?;
    let written: AuthResult<()> = async {
        for entry in entries {
            record_audit_entry(&mut tx, entry).await?;
        }
        Ok(())
    }
    .await;
    written.map_err(locked_or(Trouble::Entry))?;
    tx.commit().await.map_err(locked_or(Trouble::Database))
}

/// Refusals of one transaction. They are handed over when it ends, however it ends.
#[derive(Debug, Default)]
pub(crate) struct Noted {
    pub(crate) line: Option<Refusals>,
    pub(crate) entries: Vec<AuditEntry>,
}

impl Drop for Noted {
    fn drop(&mut self) {
        if let Some(line) = &self.line {
            for entry in self.entries.drain(..) {
                line.put(entry);
            }
        }
    }
}
