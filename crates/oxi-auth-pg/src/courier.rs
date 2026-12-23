//! Takes events from the outbox to the project, one after another.
//!
//! Of all copies of the server one delivers at a time: it holds a term in `event_courier` and
//! renews it. No transaction and no connection is held while the project works. When the copy
//! dies, another one starts after the term, and the event in between may come twice.
//!
//! An event the project does not take is offered again after a growing pause and holds back those
//! behind it, because their order matters. Each time the technical journal says so, with the
//! number of events that wait.

use std::fmt;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::time::Duration;

use oxi_auth_core::AuthResult;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::ports::{EventSink, NotTaken, OlderSessionStore, OutboxStore, OutgoingEvent};
use oxi_auth_core::sign_in::trusted_computer_idle_duration;
use tokio::time::Instant;
use uuid::Uuid;

use crate::PgAuthStore;

/// Pauses and terms. Only tests use others.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pace {
    /// How often an empty outbox is looked at, and how often another copy tries to take over.
    pub poll: Duration,
    /// How long a copy delivers without renewing its term.
    pub term: Duration,
    /// Longest answer of the project. An answer begun just before a renewal ends within the term.
    pub patience: Duration,
    pub first_pause: Duration,
    pub longest_pause: Duration,
}

impl Pace {
    const USUAL: Self = Self {
        poll: Duration::from_secs(1),
        term: Duration::from_secs(60),
        patience: Duration::from_secs(30),
        first_pause: Duration::from_secs(1),
        longest_pause: Duration::from_secs(300),
    };

    fn renewal(&self) -> Duration {
        self.term / 4
    }

    fn pause(&self, failures: u32) -> Duration {
        let doublings = failures.saturating_sub(1).min(20);
        self.first_pause
            .saturating_mul(1 << doublings)
            .min(self.longest_pause)
    }
}

/// How many events are read at once.
const TOGETHER: u16 = 100;
/// How long delivered events are kept, for whoever looks for a lost one.
const KEEP_DELIVERED: chrono::Duration = chrono::Duration::days(7);
const TIDY_EVERY: Duration = Duration::from_secs(3_600);

/// Settings for background maintenance run by [`PgAuthStore::run_in_background`] and
/// [`PgAuthStore::run_in_background_with`].
///
/// Every optional maintenance policy defaults to `None`, so nothing changes unless the project
/// configures it explicitly.
#[derive(Clone)]
pub struct BackgroundConfig {
    trusted_computer_idle_days: Option<u32>,
    clock: Option<Arc<dyn Clock>>,
    sweep_interval: Duration,
}

impl fmt::Debug for BackgroundConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackgroundConfig")
            .field(
                "trusted_computer_idle_days",
                &self.trusted_computer_idle_days,
            )
            .field("has_custom_clock", &self.clock.is_some())
            .field("sweep_interval", &self.sweep_interval)
            .finish()
    }
}

impl Default for BackgroundConfig {
    fn default() -> Self {
        Self::const_default()
    }
}

impl BackgroundConfig {
    /// Default background configuration with all optional expiration policies turned off.
    #[must_use]
    pub const fn new() -> Self {
        Self::const_default()
    }

    pub(crate) const fn const_default() -> Self {
        Self {
            trusted_computer_idle_days: None,
            clock: None,
            sweep_interval: TIDY_EVERY,
        }
    }

    /// Automatically revoke active trusted computers that have not been used (or were never used
    /// since registration) for `days` days (`1..=3650`).
    pub fn with_trusted_computer_idle_days(mut self, days: u32) -> AuthResult<Self> {
        let _ = trusted_computer_idle_duration(days)?;
        self.trusted_computer_idle_days = Some(days);
        Ok(self)
    }

    /// Override the clock used by background expiration sweeps (useful for tests on shifted time).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Configured inactivity limit in days for trusted computers, if enabled.
    #[must_use]
    pub const fn trusted_computer_idle_days(&self) -> Option<u32> {
        self.trusted_computer_idle_days
    }

    /// Configured inactivity duration for trusted computers, if enabled.
    #[must_use]
    pub fn trusted_computer_idle_for(&self) -> Option<chrono::Duration> {
        self.trusted_computer_idle_days
            .map(|days| chrono::Duration::days(i64::from(days)))
    }

    #[cfg(test)]
    pub(crate) const fn with_sweep_interval(mut self, interval: Duration) -> Self {
        self.sweep_interval = interval;
        self
    }
}

impl PgAuthStore {
    /// Everything the module does by itself, until `stop`: events go to the project, the coming
    /// months of the audit log are prepared, addresses are cleared from expired invitations, and
    /// any optional maintenance configured in [`PgAuthStore::with_background_config`] (such as
    /// revoking idle trusted computers) runs on schedule. Every copy of the server runs it.
    ///
    /// ```no_run
    /// # use oxi_auth_core::ports::EventsNotNeeded;
    /// # async fn start(store: oxi_auth_pg::PgAuthStore, stop: tokio::sync::oneshot::Receiver<()>) {
    /// tokio::spawn(async move {
    ///     let stop = async { drop(stop.await) };
    ///     store.run_in_background(&EventsNotNeeded, stop).await;
    /// });
    /// # }
    /// ```
    ///
    /// While nobody runs this the table of events only grows, so a project without use for them
    /// says so with [`EventsNotNeeded`](oxi_auth_core::ports::EventsNotNeeded).
    pub async fn run_in_background<S: EventSink>(
        &self,
        events: &S,
        stop: impl Future<Output = ()>,
    ) {
        self.run_in_background_with(events, self.background_config().clone(), stop)
            .await;
    }

    /// Like [`Self::run_in_background`], overriding the store's [`BackgroundConfig`] for this run.
    pub async fn run_in_background_with<S: EventSink>(
        &self,
        events: &S,
        config: BackgroundConfig,
        stop: impl Future<Output = ()>,
    ) {
        let idle_computers = async {
            match config.trusted_computer_idle_for() {
                Some(idle_for) => {
                    self.revoke_idle_trusted_computers_periodically(
                        idle_for,
                        config.clock,
                        config.sweep_interval,
                    )
                    .await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            () = self.deliver_at(Pace::USUAL, events, stop) => {}
            () = self.rotate_audit_daily() => {}
            () = self.forget_expired_invitations_periodically(TIDY_EVERY) => {}
            () = idle_computers => {}
        }
    }

    pub(crate) async fn deliver_at<S: EventSink>(
        &self,
        pace: Pace,
        sink: &S,
        stop: impl Future<Output = ()>,
    ) {
        let mut courier = Courier {
            store: self,
            sink,
            pace,
            copy: Uuid::now_v7(),
            renewed: None,
            failures: 0,
            again_at: None,
            tidied: None,
        };
        let mut stop = pin!(stop);
        while let Some(wait) = courier.step(stop.as_mut()).await {
            tokio::select! {
                biased;
                () = &mut stop => break,
                () = tokio::time::sleep(wait) => {}
            }
        }
        // Without this the next copy just waits until the term is over.
        let _ = self.leave_courier(courier.copy).await;
    }
}

struct Courier<'a, S> {
    store: &'a PgAuthStore,
    sink: &'a S,
    pace: Pace,
    copy: Uuid,
    renewed: Option<Instant>,
    /// How many times in a row the project has not taken the event at the head.
    failures: u32,
    again_at: Option<Instant>,
    tidied: Option<Instant>,
}

impl<S: EventSink> Courier<'_, S> {
    /// Do what can be done now. Returns how long to wait before the next step, or `None` after
    /// `stop`. It interrupts only the project: what the project has taken is still written down,
    /// otherwise every deployment would repeat an event.
    async fn step(&mut self, mut stop: Pin<&mut impl Future<Output = ()>>) -> Option<Duration> {
        if !self.is_ours().await {
            return Some(self.pace.poll);
        }
        if let Some(left) = self
            .again_at
            .map(|at| at.saturating_duration_since(Instant::now()))
            && !left.is_zero()
        {
            // The term is renewed during a long pause too.
            return Some(left.min(self.pace.renewal()));
        }
        // An unreachable database is told about by `/readyz`.
        let Ok(events) = self.store.waiting_events(TOGETHER).await else {
            return Some(self.pace.poll);
        };
        for event in &events {
            if !self.is_ours().await {
                return Some(self.pace.poll);
            }
            let answer = tokio::select! {
                biased;
                () = &mut stop => return None,
                answer = tokio::time::timeout(self.pace.patience, self.sink.take(event)) => answer,
            };
            match answer.unwrap_or(Err(NotTaken("no_answer_in_time"))) {
                Ok(()) => {
                    self.failures = 0;
                    self.again_at = None;
                    let taken = vec![event.id];
                    if self
                        .store
                        .events_delivered(taken, chrono::Utc::now())
                        .await
                        .is_err()
                    {
                        // It comes once more, and the project knows it by its id.
                        return Some(self.pace.poll);
                    }
                }
                Err(refusal) => return Some(self.wait_after(event, refusal).await),
            }
        }
        if events.len() == usize::from(TOGETHER) {
            return Some(Duration::ZERO);
        }
        self.tidy().await;
        Some(self.pace.poll)
    }

    async fn is_ours(&mut self) -> bool {
        if self
            .renewed
            .is_some_and(|at| at.elapsed() < self.pace.renewal())
        {
            return true;
        }
        let asked = Instant::now();
        let term = self.pace.term.as_secs_f64();
        let ours = self.store.hold_courier(self.copy, term).await;
        let ours = ours.unwrap_or(false);
        self.renewed = ours.then_some(asked);
        ours
    }

    async fn wait_after(&mut self, event: &OutgoingEvent, refusal: NotTaken) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let pause = self.pace.pause(self.failures);
        self.again_at = Some(Instant::now() + pause);
        let waiting = self.store.backlog().await.map_or(0, |all| all.waiting);
        tracing::error!(
            name: "event_not_taken",
            target: "oxi_auth.lifecycle",
            error_category = "upstream",
            "the project has not taken an event '{}' {} times in a row ({}); {waiting} events wait, \
             the next try is in {} s",
            event.event,
            self.failures,
            refusal.0,
            pause.as_secs(),
        );
        pause.min(self.pace.renewal())
    }

    async fn tidy(&mut self) {
        if self.tidied.is_some_and(|at| at.elapsed() < TIDY_EVERY) {
            return;
        }
        self.tidied = Some(Instant::now());
        // A failure is repeated in an hour. Delivered events and expired older-token fingerprints
        // only take up space.
        let now = chrono::Utc::now();
        let _ = self.store.forget_events(now - KEEP_DELIVERED).await;
        let _ = self.store.clean_exchanged_sessions(now).await;
    }
}
