//! Steps of one erasure: who may start, what an answer means, and when all is done.

use std::collections::BTreeMap;
use std::future::Future;

use chrono::{DateTime, Duration, Utc};
use thiserror::Error;
use uuid::Uuid;

use super::event::{Effect, ErasureEvent};
use super::journal::{Acknowledged, JournalLine};
use crate::code::Code;

/// After this many failures in a row [`ErasureEvent::StepKeepsFailing`] is told.
pub const ALARM_AFTER_FAILURES: u32 = 3;
/// Module step that marks `person.status = 'erased'` and scrubs profile fields; runs only after
/// every other active module step (such as `auth_credentials` and `auth_consents`) is `Done`.
pub const FINAL_MODULE_STEP: &str = "auth_profile";
const FIRST_RETRY_SECS: i64 = 60;
const LONGEST_RETRY_SECS: i64 = 6 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepOwner {
    Project,
    Module,
}

/// One part of the erasure: a table, a file storage, a search index, an external system.
///
/// A step may be repeated at any moment: the server can stop between the work and its record, and
/// a restored database starts every step again. It works from the numbers in the order alone,
/// because the person may already be gone from the database.
#[dynosaur::dynosaur(pub DynErasureStep = dyn(box) ErasureStep)]
pub trait ErasureStep: Send + Sync {
    /// Never changes: it is stored with every erasure.
    fn name(&self) -> Code;

    fn owner(&self) -> StepOwner;

    fn erase(
        &self,
        order: &StepOrder,
    ) -> impl Future<Output = Result<StepAnswer, StepFailure>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepAnswer {
    /// Nothing of the person is left here, or there never was anything.
    Done,
    /// Nothing is left in the stores of the project, an external system has not confirmed yet.
    Waiting { ask_again_at: DateTime<Utc> },
    /// This part is kept by the law. Everything the step may erase is erased.
    Held {
        reason: Code,
        review_at: DateTime<Utc>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("the step failed: {reason}")]
pub struct StepFailure {
    pub reason: Code,
}

impl StepFailure {
    /// Failure because the backing store did not answer.
    pub const fn store_unavailable() -> Self {
        Self {
            reason: Code::fixed("store_unavailable"),
        }
    }

    /// Failure because another transaction held a lock on the same rows.
    pub const fn busy() -> Self {
        Self {
            reason: Code::fixed("busy"),
        }
    }
}

/// Whom to erase. Only a [`StepBook`] gives it, and only for a line the journal has.
///
/// ```compile_fail,E0451
/// use oxi_auth_core::erasure::{Code, JournalLine, StepOrder};
/// use uuid::Uuid;
/// fn hurry(step: Code, line: JournalLine) -> StepOrder {
///     let (round, attempt, people) = (Uuid::nil(), 1, vec![line.person()]);
///     StepOrder { step, round, attempt, people, line }
/// }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct StepOrder {
    step: Code,
    round: Uuid,
    attempt: u32,
    people: Vec<Uuid>,
    line: JournalLine,
}

impl StepOrder {
    pub fn step(&self) -> &Code {
        &self.step
    }

    /// The person and everybody joined into them.
    pub fn people(&self) -> &[Uuid] {
        &self.people
    }

    /// Numbers of the project and fields of foreign lines are here.
    pub fn line(&self) -> &JournalLine {
        &self.line
    }

    pub fn attempt(&self) -> u32 {
        self.attempt
    }
}

/// A step as the database knows it. A new version writes its steps down before it serves, so an
/// older one running next to it sees that it does not know them all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownStep {
    pub name: Code,
    pub owner: StepOwner,
    /// Removed for good. Nobody waits for it any more.
    pub retired: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepState {
    /// Taken by a server until this moment. Later another one may take it.
    Running {
        until: DateTime<Utc>,
    },
    Done {
        at: DateTime<Utc>,
    },
    Waiting {
        ask_at: DateTime<Utc>,
    },
    Held {
        reason: Code,
        review_at: DateTime<Utc>,
    },
    Failed {
        retry_at: DateTime<Utc>,
        reason: Code,
    },
}

/// One step of one erasure, a row of the storage. No row means that it has not started.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepRow {
    pub state: StepState,
    /// The last attempt that was started.
    pub attempt: u32,
    /// Failures in a row.
    pub failures: u32,
    /// The step has answered at least once that nothing is left in its own stores.
    pub answered: bool,
}

/// Why a step is not finished, for the operator and for the status of the erasure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingStep {
    pub name: Code,
    /// `None`: not started. It may wait for the steps of the project or for a newer version.
    pub state: Option<StepState>,
    pub failures: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OrderError {
    #[error("the line belongs to another erasure")]
    AnotherErasure,
    #[error("the step may not start now")]
    NotNow,
}

/// All steps of one erasure in one round. A restored database begins a new round: marks of the
/// copy say nothing about stores that were not restored with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepBook {
    erasure: Uuid,
    round: Uuid,
    people: Vec<Uuid>,
    rows: BTreeMap<Code, StepRow>,
}

impl StepBook {
    /// The first round, right after the journal has answered.
    pub fn new(line: &Acknowledged) -> Self {
        let line = line.line();
        let joined = line.joined().unwrap_or_default();
        let people = std::iter::once(line.person()).chain(joined.iter().copied());
        Self::round(line.erasure(), line.erasure(), people.collect())
    }

    pub(super) fn round(erasure: Uuid, round: Uuid, people: Vec<Uuid>) -> Self {
        Self {
            erasure,
            round,
            people,
            rows: BTreeMap::new(),
        }
    }

    /// Put together from the storage.
    pub fn from_rows(
        erasure: Uuid,
        round: Uuid,
        people: Vec<Uuid>,
        rows: BTreeMap<Code, StepRow>,
    ) -> Self {
        Self {
            rows,
            ..Self::round(erasure, round, people)
        }
    }

    pub fn erasure(&self) -> Uuid {
        self.erasure
    }

    /// The erasure itself or the recovery that began this round.
    pub fn round_id(&self) -> Uuid {
        self.round
    }

    pub fn people(&self) -> &[Uuid] {
        &self.people
    }

    pub fn rows(&self) -> &BTreeMap<Code, StepRow> {
        &self.rows
    }

    /// Steps of this server that may start now. `mine` are the names it has code for.
    ///
    /// Steps of the module wait until every step of the project has answered. A step that fails
    /// may still need the data of the module to find its own, and later is better than not all.
    /// A step that waits or is held keeps nobody. [`FINAL_MODULE_STEP`] (`auth_profile`) waits
    /// until every other active module step is `Done`.
    pub fn ready_to_start(
        &self,
        known: &[KnownStep],
        mine: &[Code],
        now: DateTime<Utc>,
    ) -> Vec<Code> {
        let project_answered = self.project_answered(known);
        let earlier_module_done = known
            .iter()
            .filter(|step| {
                !step.retired
                    && step.owner == StepOwner::Module
                    && step.name.as_str() != FINAL_MODULE_STEP
            })
            .all(|step| {
                self.rows
                    .get(&step.name)
                    .is_some_and(|row| matches!(row.state, StepState::Done { .. }))
            });
        known
            .iter()
            .filter(|step| !step.retired && mine.contains(&step.name))
            .filter(|step| step.owner == StepOwner::Project || project_answered)
            .filter(|step| {
                !(step.owner == StepOwner::Module
                    && step.name.as_str() == FINAL_MODULE_STEP
                    && !earlier_module_done)
            })
            .filter(|step| match self.rows.get(&step.name) {
                None => true,
                Some(row) => match &row.state {
                    StepState::Done { .. } => false,
                    StepState::Running { until: at }
                    | StepState::Waiting { ask_at: at }
                    | StepState::Held { review_at: at, .. }
                    | StepState::Failed { retry_at: at, .. } => *at <= now,
                },
            })
            .map(|step| step.name.clone())
            .collect()
    }

    /// Take a step for this server. The storage saves the row before the step runs.
    pub fn start(
        &mut self,
        step: &Code,
        line: &Acknowledged,
        known: &[KnownStep],
        lease: Duration,
        now: DateTime<Utc>,
    ) -> Result<StepOrder, OrderError> {
        if line.line().erasure() != self.erasure {
            return Err(OrderError::AnotherErasure);
        }
        if self
            .ready_to_start(known, std::slice::from_ref(step), now)
            .is_empty()
        {
            return Err(OrderError::NotNow);
        }
        let old = self.rows.get(step);
        let until = now
            .checked_add_signed(lease.max(Duration::zero()))
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        let row = StepRow {
            state: StepState::Running { until },
            attempt: old.map_or(1, |row| row.attempt.saturating_add(1)),
            failures: old.map_or(0, |row| row.failures),
            answered: old.is_some_and(|row| row.answered),
        };
        let attempt = row.attempt;
        self.rows.insert(step.clone(), row);
        Ok(StepOrder {
            step: step.clone(),
            round: self.round,
            attempt,
            people: self.people.clone(),
            line: line.line().clone(),
        })
    }

    /// Write the answer down.
    ///
    /// A late `Done` of an earlier attempt counts: what is erased stays erased. Any other late
    /// answer is dropped, and so is everything from an earlier round.
    pub fn record(
        &mut self,
        order: &StepOrder,
        answer: Result<StepAnswer, StepFailure>,
        now: DateTime<Utc>,
    ) -> Vec<Effect> {
        if order.line.erasure() != self.erasure || order.round != self.round {
            return Vec::new();
        }
        let Some(row) = self.rows.get_mut(&order.step) else {
            return Vec::new();
        };
        let done = answer == Ok(StepAnswer::Done);
        let current =
            matches!(row.state, StepState::Running { .. }) && row.attempt == order.attempt;
        if !(done || current) {
            return Vec::new();
        }
        row.answered |= answer.is_ok();
        row.failures = if answer.is_ok() {
            0
        } else {
            row.failures.saturating_add(1)
        };
        row.state = match answer {
            Ok(StepAnswer::Done) => StepState::Done { at: now },
            Ok(StepAnswer::Waiting { ask_again_at }) => StepState::Waiting {
                ask_at: ask_again_at,
            },
            Ok(StepAnswer::Held { reason, review_at }) => StepState::Held { reason, review_at },
            Err(StepFailure { reason }) => StepState::Failed {
                retry_at: now
                    .checked_add_signed(retry_pause(row.failures))
                    .unwrap_or(DateTime::<Utc>::MAX_UTC),
                reason,
            },
        };
        match &row.state {
            StepState::Failed { reason, .. } if row.failures == ALARM_AFTER_FAILURES => {
                vec![Effect::Tell(ErasureEvent::StepKeepsFailing {
                    erasure: self.erasure,
                    step: order.step.clone(),
                    failures: row.failures,
                    reason: reason.clone(),
                })]
            }
            _ => Vec::new(),
        }
    }

    /// Steps that are not finished, those of a newer version included. Empty means all is erased.
    pub fn pending(&self, known: &[KnownStep]) -> Vec<PendingStep> {
        known
            .iter()
            .filter(|step| !step.retired)
            .filter_map(|step| {
                let row = self.rows.get(&step.name);
                let done = row.is_some_and(|row| matches!(row.state, StepState::Done { .. }));
                (!done).then(|| PendingStep {
                    name: step.name.clone(),
                    state: row.map(|row| row.state.clone()),
                    failures: row.map_or(0, |row| row.failures),
                })
            })
            .collect()
    }

    /// Nothing of the person is left in the stores of the module and of the project. Only an
    /// external system or the law may still keep something.
    ///
    /// Returns `false` when no active steps are registered so an uninitialized database can never
    /// count as cleanly erased.
    pub fn is_clean_inside(&self, known: &[KnownStep]) -> bool {
        known.iter().any(|step| !step.retired)
            && self.project_answered(known)
            && known
                .iter()
                .filter(|step| !step.retired && step.owner == StepOwner::Module)
                .all(|step| {
                    self.rows
                        .get(&step.name)
                        .is_some_and(|row| matches!(row.state, StepState::Done { .. }))
                })
    }

    fn project_answered(&self, known: &[KnownStep]) -> bool {
        known
            .iter()
            .filter(|step| !step.retired && step.owner == StepOwner::Project)
            .all(|step| self.rows.get(&step.name).is_some_and(|row| row.answered))
    }
}

/// One minute, then twice as long after every failure, six hours at most.
fn retry_pause(failures: u32) -> Duration {
    let doubled = 2_i64.saturating_pow(failures.saturating_sub(1));
    Duration::seconds(
        FIRST_RETRY_SECS
            .saturating_mul(doubled)
            .min(LONGEST_RETRY_SECS),
    )
}
