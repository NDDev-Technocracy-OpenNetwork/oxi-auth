//! Work that goes on after the answer has been given.
//!
//! The answer must not tell how long the work takes: a known name costs a letter, an unknown one
//! does not. So nobody waits for it, and nobody feels when there is too much of it. That is why it
//! is bounded: only a few jobs run at once, a limited number waits, each has a time limit, and what
//! does not fit in is dropped, counted, and told to the technical journal.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout};

#[derive(Debug, Clone, Copy)]
struct Limits {
    at_once: usize,
    /// Running and waiting together.
    in_all: u32,
    one_job: Duration,
    /// How long the end of a server waits.
    last_wait: Duration,
    /// Dropped jobs are told at most this often.
    tell_every: Duration,
}

const LIMITS: Limits = Limits {
    at_once: 8,
    in_all: 256,
    one_job: Duration::from_secs(30),
    last_wait: Duration::from_secs(10),
    tell_every: Duration::from_secs(10),
};

/// Copies share the same places.
#[derive(Debug, Clone)]
pub struct Background(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    limits: Limits,
    places: Arc<Semaphore>,
    turns: Semaphore,
    dropped: AtomicU64,
    /// How many of the dropped the journal knows about, and when it was told, in milliseconds since
    /// `started`. Zero: never.
    told: AtomicU64,
    told_at: AtomicU64,
    started: Instant,
}

impl Default for Background {
    fn default() -> Self {
        Self::with(LIMITS)
    }
}

impl Background {
    fn with(limits: Limits) -> Self {
        Self(Arc::new(Inner {
            limits,
            places: Arc::new(Semaphore::new(limits.in_all as usize)),
            turns: Semaphore::new(limits.at_once),
            dropped: AtomicU64::new(0),
            told: AtomicU64::new(0),
            told_at: AtomicU64::new(0),
            started: Instant::now(),
        }))
    }

    /// Never waits. A job that does not fit in is dropped.
    pub(crate) fn start(&self, job: impl Future<Output = ()> + Send + 'static) {
        let Ok(place) = Arc::clone(&self.0.places).try_acquire_owned() else {
            self.drop_jobs(1);
            return;
        };
        let inner = Arc::clone(&self.0);
        tokio::spawn(async move {
            // The time of waiting for a turn counts: an old code is of no use to anybody.
            let all = async {
                let Ok(_turn) = inner.turns.acquire().await else {
                    return;
                };
                job.await;
            };
            if timeout(inner.limits.one_job, all).await.is_err() {
                Self(Arc::clone(&inner)).drop_jobs(1);
            }
            drop(place);
        });
    }

    /// Jobs that were not done since the start.
    pub fn dropped(&self) -> u64 {
        self.0.dropped.load(Ordering::Relaxed)
    }

    /// The server ends: take no more jobs and finish those already taken, but not forever.
    pub async fn finish(&self) {
        let all = self.0.places.acquire_many(self.0.limits.in_all);
        if timeout(self.0.limits.last_wait, all).await.is_err() {
            let done = self.0.places.available_permits();
            let left = (self.0.limits.in_all as usize).saturating_sub(done);
            self.drop_jobs(u64::try_from(left).unwrap_or(u64::MAX));
        }
        self.0.places.close();
        self.tell();
    }

    fn drop_jobs(&self, count: u64) {
        let before = self.0.dropped.fetch_add(count, Ordering::Relaxed);
        let now = u64::try_from(self.0.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let every = u64::try_from(self.0.limits.tell_every.as_millis()).unwrap_or(u64::MAX);
        let last = self.0.told_at.load(Ordering::Relaxed);
        let is_time = before == 0 || now.saturating_sub(last) >= every;
        // Of several threads at once only one tells.
        if is_time
            && (self.0.told_at)
                .compare_exchange(last, now.max(1), Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            self.tell();
        }
    }

    fn tell(&self) {
        let dropped = self.dropped();
        let told = self.0.told.swap(dropped, Ordering::Relaxed);
        if dropped > told {
            tracing::error!(
                name: "background_jobs_dropped",
                target: "oxi_auth.request",
                error_category = "timeout",
                dropped = dropped - told,
                "searches for people and letters after the answer were given up"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use tokio::time::sleep;

    use super::*;

    const SMALL: Limits = Limits {
        at_once: 2,
        in_all: 4,
        one_job: Duration::from_secs(5),
        last_wait: Duration::from_secs(5),
        tell_every: Duration::from_secs(10),
    };

    #[tokio::test]
    async fn a_flood_neither_piles_up_nor_runs_all_at_once() {
        let background = Background::with(SMALL);
        let (running, most, done) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicUsize::new(0)),
        );
        for _ in 0..100 {
            let (running, most, done) = (running.clone(), most.clone(), done.clone());
            background.start(async move {
                most.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                sleep(Duration::from_millis(20)).await;
                running.fetch_sub(1, Ordering::SeqCst);
                done.fetch_add(1, Ordering::SeqCst);
            });
        }
        assert_eq!(background.dropped(), 96);
        background.finish().await;
        assert_eq!(done.load(Ordering::SeqCst), 4);
        assert_eq!(most.load(Ordering::SeqCst), 2);
        assert_eq!(background.dropped(), 96);
    }

    #[tokio::test]
    async fn a_job_that_hangs_gives_its_place_back() {
        let background = Background::with(Limits {
            one_job: Duration::from_millis(30),
            ..SMALL
        });
        for _ in 0..4 {
            background.start(std::future::pending());
        }
        background.finish().await;
        assert_eq!(background.dropped(), 4);
    }

    #[tokio::test]
    async fn the_end_of_a_server_does_not_wait_forever_and_takes_nothing_new() {
        let background = Background::with(Limits {
            last_wait: Duration::from_millis(30),
            ..SMALL
        });
        background.start(std::future::pending());
        background.finish().await;
        assert_eq!(background.dropped(), 1);
        background.start(async {});
        assert_eq!(background.dropped(), 2);
    }

    /// A job that panics must not take a place along.
    #[tokio::test]
    async fn a_job_that_dies_gives_its_place_back() {
        let background = Background::with(SMALL);
        for _ in 0..4 {
            background.start(async { panic!("the search of the project has died") });
        }
        // Fails after five seconds if a place was lost.
        background.finish().await;
        assert_eq!(background.dropped(), 0);
    }
}
