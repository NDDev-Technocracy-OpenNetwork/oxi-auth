//! Background erasure driver: seals due waiting requests, sends sealed lines to the external
//! journal, executes ready steps, and reports stalled sends.

use std::collections::BTreeMap;
use std::pin::pin;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::code::Code;
use oxi_auth_core::erasure::{
    BaseMark, Eraser, ErasureJournal, Readiness, SealWith, Stage, readiness,
};
use oxi_auth_core::ports::{ErasureStore, EventSink};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use super::recovery::check_journal_for_readiness;
use super::{drive_erasure_steps, joined_people, report_stalled_sending, send_and_acknowledge};
use crate::store::PgAuthStore;

/// Cadence and parameters for [`PgAuthStore::run_erasure_in_background`].
#[derive(Debug, Clone)]
pub struct ErasureWorkerConfig {
    /// Schema/kind of people written into [`SealWith::people`].
    pub people: Code,
    /// Expected `erasure_base.mark` of this database instance; when set and different from the
    /// database row, all erasure progression pauses until post-restore recovery finishes.
    pub expected_base_mark: Option<Uuid>,
    /// Pause between background sweeps.
    pub poll: StdDuration,
    /// Lease duration claimed before calling `Eraser::run`.
    pub step_lease: Duration,
    /// How long a request may stay in `Stage::Sending` before emitting `erasure_sending_stalled`.
    pub stalled_after: Duration,
    /// Whether this worker seals due `Stage::Waiting` requests with empty project numbers.
    /// Set to `false` in an embedded project that seals requests with its own external store IDs.
    pub seal_due_waiting: bool,
}

impl ErasureWorkerConfig {
    #[must_use]
    pub fn new(people: Code) -> Self {
        Self {
            people,
            expected_base_mark: None,
            poll: StdDuration::from_secs(5),
            step_lease: Duration::minutes(10),
            stalled_after: Duration::minutes(10),
            seal_due_waiting: true,
        }
    }

    /// Pin the expected `erasure_base.mark` so a database restored from an older copy cannot seal
    /// due waiting requests before post-restore `recover` runs.
    #[must_use]
    pub const fn with_expected_base_mark(mut self, mark: Uuid) -> Self {
        self.expected_base_mark = Some(mark);
        self
    }
}

/// Summary of one background erasure sweep ([`process_erasure_tick`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ErasureTickReport {
    pub sealed: usize,
    pub acknowledged: usize,
    pub stepped: usize,
    pub stalled: usize,
    pub errors: usize,
    pub paused_for_recovery: bool,
    pub journal_unreachable: bool,
}

/// Run one non-blocking sweep of active erasures.
///
/// Pauses completely whenever post-restore recovery is needed, open, or stopped (including when
/// `erasure_base.mark` differs from `cfg.expected_base_mark` or the journal contains lines unknown
/// to this database). When the external journal is temporarily unreachable on the same database,
/// refuses to seal new `Stage::Waiting` requests while continuing to report stalled `Sending`
/// requests and drive already-acknowledged `Stage::Erasing` steps.
pub async fn process_erasure_tick<J: ErasureJournal>(
    store: &PgAuthStore,
    eraser: &Eraser<J>,
    cfg: &ErasureWorkerConfig,
    now: DateTime<Utc>,
) -> AuthResult<ErasureTickReport> {
    let mut report = ErasureTickReport::default();
    let state = store.readiness_state().await?;
    let base_mark = match cfg.expected_base_mark {
        Some(expected) if expected == state.base_mark => BaseMark::Same,
        _ => BaseMark::Changed,
    };
    let journal_check = check_journal_for_readiness(eraser.journal(), store).await?;
    match readiness(
        base_mark,
        state.recovery.as_ref(),
        state.stop.as_ref(),
        journal_check,
    ) {
        Readiness::NotReady(_) => {
            report.paused_for_recovery = true;
            return Ok(report);
        }
        Readiness::ReadyWithoutJournal => {
            report.journal_unreachable = true;
        }
        Readiness::Ready => {}
    }

    let active = store.list_active_erasures().await?;
    for erasure in active {
        match &erasure.stage {
            Stage::Waiting { until, restart } => {
                if report.journal_unreachable
                    || !cfg.seal_due_waiting
                    || *until > now
                    || !erasure.holds.is_empty()
                    || restart.as_ref().is_some_and(|r| !r.holds_confirmed)
                {
                    continue;
                }
                let joined_res = async {
                    let mut tx = store.db().identity_read().await?;
                    let found = joined_people(&mut tx, erasure.person).await;
                    tx.finish(found).await
                }
                .await;
                let (kept, joined) = match joined_res {
                    Ok(pair) => pair,
                    Err(_) => {
                        report.errors += 1;
                        continue;
                    }
                };
                let mut project = BTreeMap::new();
                project.insert(kept, BTreeMap::new());
                for &id in &joined {
                    project.insert(id, BTreeMap::new());
                }
                let with = SealWith {
                    kept,
                    joined,
                    people: cfg.people.clone(),
                    project,
                };
                match store.seal_erasure(erasure.id, with, now).await {
                    Ok(_) => {
                        report.sealed += 1;
                        if send_and_acknowledge(store, eraser, erasure.id, now)
                            .await
                            .ok()
                            .flatten()
                            .is_some()
                        {
                            report.acknowledged += 1;
                            if drive_erasure_steps(store, eraser, erasure.id, cfg.step_lease, now)
                                .await
                                .is_ok()
                            {
                                report.stepped += 1;
                            }
                        }
                    }
                    Err(AuthError::ErasureNotYet(_) | AuthError::Busy) => {}
                    Err(_) => {
                        // Never let a single failing request starve all remaining active erasures.
                        report.errors += 1;
                    }
                }
            }
            Stage::Sending(_) => {
                if report.journal_unreachable {
                    continue;
                }
                if send_and_acknowledge(store, eraser, erasure.id, now)
                    .await
                    .ok()
                    .flatten()
                    .is_some()
                {
                    report.acknowledged += 1;
                    if drive_erasure_steps(store, eraser, erasure.id, cfg.step_lease, now)
                        .await
                        .is_ok()
                    {
                        report.stepped += 1;
                    }
                }
            }
            Stage::Erasing(_) => {
                if drive_erasure_steps(store, eraser, erasure.id, cfg.step_lease, now)
                    .await
                    .is_ok()
                {
                    report.stepped += 1;
                }
            }
            Stage::Erased { .. } | Stage::GivenBack { .. } | Stage::Covered { .. } => {}
        }
    }

    report.stalled = report_stalled_sending(store, cfg.stalled_after, now).await?;
    Ok(report)
}

impl PgAuthStore {
    /// Run background erasure sweeps until `stop` resolves.
    ///
    /// Call [`ErasureStore::register_steps`] before serving so every step of this version is
    /// known to the database.
    pub async fn run_erasure_in_background<J: ErasureJournal>(
        &self,
        eraser: &Eraser<J>,
        cfg: ErasureWorkerConfig,
        stop: impl Future<Output = ()>,
    ) {
        let mut stop = pin!(stop);
        loop {
            let tick = process_erasure_tick(self, eraser, &cfg, Utc::now());
            tokio::select! {
                biased;
                () = &mut stop => break,
                _ = tick => {}
            }
            tokio::select! {
                biased;
                () = &mut stop => break,
                () = tokio::time::sleep(cfg.poll) => {}
            }
        }
    }

    /// Run all module background work together until `stop` resolves: outbox delivery, daily audit
    /// rotation, and step-by-step erasure sweeps.
    pub async fn run_in_background_with_erasure<S: EventSink, J: ErasureJournal>(
        &self,
        events: &S,
        eraser: &Eraser<J>,
        cfg: ErasureWorkerConfig,
        stop: impl Future<Output = ()>,
    ) {
        let (tx, mut rx_courier) = tokio::sync::watch::channel(false);
        let mut rx_erasure = rx_courier.clone();
        let signal = async {
            stop.await;
            let _ = tx.send(true);
        };
        let courier = self.run_in_background(events, async {
            let _ = rx_courier.wait_for(|stopped| *stopped).await;
        });
        let erasure = self.run_erasure_in_background(eraser, cfg, async {
            let _ = rx_erasure.wait_for(|stopped| *stopped).await;
        });
        tokio::join!(signal, courier, erasure);
    }
}
