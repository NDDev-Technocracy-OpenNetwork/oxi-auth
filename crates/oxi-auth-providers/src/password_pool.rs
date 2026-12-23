//! Argon2id on a bounded number of threads, with a queue that is limited by time.
//!
//! In the morning three hundred people sign in within one second. They wait their turn in the order
//! they came. Only somebody who could not be served within [`DEFAULT_MAX_WAIT`] is asked to come
//! back later, and learns it at once.

mod answer_time;
mod capacity;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use oxi_auth_core::imported_password::{
    COSTLIEST_IMPORTED, IMPORTED_PREFIX, MAX_IMPORTED_MEMORY_KIB,
};
use oxi_auth_core::password::{
    AdmittedPassword, Argon2Policy, PasswordCheck, PasswordHasher, normalize_password_nfc,
    unicode_forms,
};
use oxi_auth_core::ports::AsyncPasswordHasher;
use oxi_auth_core::screen_pin::AdmittedPin;
use oxi_auth_core::secret::random_bytes;
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use answer_time::AnswerTime;
pub use capacity::parallel_on_this_machine;

/// How long a person waits for a free thread before the answer is "come back later". Three hundred
/// people at once took 8 seconds on four cores of a busy laptop.
pub const DEFAULT_MAX_WAIT: Duration = Duration::from_secs(10);

/// Argon2id executor implementing [`AsyncPasswordHasher`].
///
/// The turn of a job moves into the closure of `spawn_blocking`, so a client that hangs up never
/// frees a thread that is still computing.
#[derive(Debug, Clone)]
pub struct TokioPasswordHasher {
    inner: PasswordHasher,
    queue: Arc<Queue>,
    /// `None`: imported passwords are off.
    answer_time: Option<Arc<AnswerTime>>,
}

impl TokioPasswordHasher {
    /// Computes `parallel` hashes at once. See [`parallel_on_this_machine`] and
    /// [`DEFAULT_MAX_WAIT`].
    pub fn new(policy: Argon2Policy, parallel: usize, max_wait: Duration) -> AuthResult<Self> {
        if !(1..=Semaphore::MAX_PERMITS).contains(&parallel) {
            return Err(AuthError::InvalidConfig(
                "at least one password must be hashed at a time".to_owned(),
            ));
        }
        Ok(Self {
            inner: PasswordHasher::new(policy),
            queue: Arc::new(Queue::new(parallel, max_wait)),
            answer_time: None,
        })
    }

    pub fn default_owasp() -> Self {
        let policy = Argon2Policy::owasp_default();
        Self {
            inner: PasswordHasher::new(policy),
            queue: Arc::new(Queue::new(
                parallel_on_this_machine(policy),
                DEFAULT_MAX_WAIT,
            )),
            answer_time: None,
        }
    }

    /// Let people sign in with hashes that `imported_password::mark_imported_hash` accepted.
    ///
    /// These hashes cost different time, and the time of an answer would tell who came from the
    /// older project and who does not exist at all. So every sign-in answers after the same time.
    /// It is measured here with the most expensive accepted hash, on this computer and with as
    /// many checks at once as will be allowed. That may be fewer than before, because every check
    /// may take 64 MiB. Turn it off when no imported hashes are left: sign-in gets fast again.
    pub async fn with_imported_passwords(mut self) -> AuthResult<Self> {
        let own = self.inner.policy();
        let costliest = Argon2Policy {
            memory_kib: own.memory_kib.max(MAX_IMPORTED_MEMORY_KIB),
            ..own
        };
        let at_once = self.queue.parallel.min(parallel_on_this_machine(costliest));
        self.queue = Arc::new(Queue::new(at_once, self.queue.max_wait));
        let slowest = self.time_of(at_once, Some(COSTLIEST_IMPORTED)).await?;
        // A correct password is hashed again before the answer.
        let whole = slowest + self.time_of(at_once, None).await?;
        self.answer_time = Some(Arc::new(AnswerTime::new(whole)));
        Ok(self)
    }

    /// The best of three measurements: other work on this computer at the start must not slow
    /// down every later sign-in.
    async fn time_of(&self, at_once: usize, hash: Option<&'static str>) -> AuthResult<Duration> {
        let mut best = self.slowest_of(at_once, hash).await?;
        for _ in 0..2 {
            best = best.min(self.slowest_of(at_once, hash).await?);
        }
        Ok(best)
    }

    /// The slowest of several checks that run at the same time.
    async fn slowest_of(&self, at_once: usize, hash: Option<&'static str>) -> AuthResult<Duration> {
        let hasher = self.inner;
        let runs: Vec<_> = (0..at_once)
            .map(|_| {
                tokio::task::spawn_blocking(move || {
                    let started = Instant::now();
                    hasher.check_sign_in(&SecretString::new("nobody has this password"), hash)?;
                    Ok::<_, AuthError>(started.elapsed())
                })
            })
            .collect();
        let mut slowest = Duration::ZERO;
        for run in runs {
            let took = run.await.map_err(|e| {
                AuthError::PasswordHashFailed(format!("password timing task failed: {e}"))
            })??;
            slowest = slowest.max(took);
        }
        Ok(slowest)
    }

    async fn run<T: Send + 'static>(
        &self,
        job: impl FnOnce(PasswordHasher) -> AuthResult<T> + Send + 'static,
    ) -> AuthResult<T> {
        let turn = self.queue.turn().await?;
        let hasher = self.inner;
        tokio::task::spawn_blocking(move || {
            let _turn = turn;
            job(hasher)
        })
        .await
        .map_err(|e| AuthError::PasswordHashFailed(format!("argon2id blocking task failed: {e}")))?
    }
}

impl AsyncPasswordHasher for TokioPasswordHasher {
    async fn hash_new_password(&self, password: AdmittedPassword) -> AuthResult<String> {
        self.run(move |hasher| hasher.hash_new_password(&password))
            .await
    }

    async fn hash_screen_pin(&self, pin: AdmittedPin) -> AuthResult<String> {
        self.run(move |hasher| hasher.hash_screen_pin(&pin)).await
    }

    async fn verify_password(&self, password: SecretString, phc_hash: String) -> AuthResult<()> {
        normalize_password_nfc(&password)?;
        self.run(move |hasher| hasher.verify_password(&password, &phc_hash))
            .await
    }

    async fn check_sign_in(
        &self,
        password: SecretString,
        stored_hash: Option<String>,
    ) -> AuthResult<PasswordCheck> {
        // Depends only on the typed password (never on the account), so failing fast before the
        // Argon2id queue or timing pad leaks no account existence and blocks password-length DoS.
        if normalize_password_nfc(&password).is_err() {
            return Ok(PasswordCheck::Refused);
        }
        let Some(answer_time) = &self.answer_time else {
            let stored_hash = stored_hash.filter(|hash| {
                let imported = hash.starts_with(IMPORTED_PREFIX);
                if imported {
                    tracing::error!(
                        name: "imported_passwords_off",
                        target: "oxi_auth.passwords",
                        error_category = "config",
                        "a person with an imported password cannot sign in: imported passwords are off"
                    );
                }
                !imported
            });
            return self
                .run(move |hasher| hasher.check_sign_in(&password, stored_hash.as_deref()))
                .await;
        };
        let forms = unicode_forms(&password);
        let (answer, started, ended) = self
            .run(move |hasher| {
                let started = Instant::now();
                let answer = hasher.check_sign_in(&password, stored_hash.as_deref());
                Ok((answer, started, Instant::now()))
            })
            .await?;
        // The turn is over: waiting takes neither memory nor a place in the queue.
        let answer_at = answer_time.answer_at(started, ended, forms);
        tokio::time::sleep_until(answer_at).await;
        answer
    }
}

#[derive(Debug)]
struct Queue {
    /// Hands out places in the order they were asked for.
    slots: Arc<Semaphore>,
    parallel: usize,
    waiting: AtomicUsize,
    /// How long a job takes lately, in nanoseconds. Zero until the first one has finished.
    job_nanos: AtomicU64,
    max_wait: Duration,
}

impl Queue {
    fn new(parallel: usize, max_wait: Duration) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(parallel)),
            parallel,
            waiting: AtomicUsize::new(0),
            job_nanos: AtomicU64::new(0),
            max_wait,
        }
    }

    async fn turn(self: &Arc<Self>) -> AuthResult<Turn> {
        // Succeeds only when nobody waits: a freed slot goes straight to the next in the queue.
        if let Ok(slot) = Arc::clone(&self.slots).try_acquire_owned() {
            return Ok(self.start(slot));
        }
        let place = Place::take(self);
        let expected = self.expected_wait(place.ahead);
        // The first in the queue always waits. Otherwise one slow job could close it for everybody.
        if place.ahead > 0 && expected > self.max_wait {
            return Err(come_back_after(expected));
        }
        let slot = tokio::time::timeout(self.max_wait, Arc::clone(&self.slots).acquire_owned())
            .await
            .map_err(|_| come_back_after(expected.max(self.max_wait)))?
            .map_err(|_| {
                AuthError::PasswordHashFailed("the password queue is closed".to_owned())
            })?;
        Ok(self.start(slot))
    }

    fn start(self: &Arc<Self>, slot: OwnedSemaphorePermit) -> Turn {
        Turn {
            queue: Arc::clone(self),
            started: Instant::now(),
            _slot: slot,
        }
    }

    /// Until `ahead` others and one running job have finished.
    fn expected_wait(&self, ahead: usize) -> Duration {
        let jobs = u64::try_from(ahead).unwrap_or(u64::MAX).saturating_add(1);
        let parallel = u64::try_from(self.parallel).unwrap_or(u64::MAX).max(1);
        let job = self.job_nanos.load(Ordering::Relaxed);
        Duration::from_nanos(job.saturating_mul(jobs) / parallel)
    }

    /// A moving average over the last eight jobs or so.
    fn finished(&self, took: Duration) {
        let took = u64::try_from(took.as_nanos()).unwrap_or(u64::MAX).max(1);
        self.job_nanos.update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |average| match average {
                0 => took,
                _ => (average - average / 8).saturating_add(took / 8),
            },
        );
    }
}

/// Everybody refused in the same second would come back in the same second, so the times differ:
/// from `wait` to twice as long.
fn come_back_after(wait: Duration) -> AuthError {
    let secs = wait.as_secs().saturating_add(1);
    let random = random_bytes(8)
        .into_iter()
        .fold(0_u64, |number, byte| (number << 8) | u64::from(byte));
    AuthError::PasswordQueueFull {
        retry_after_secs: secs.saturating_add(random % secs.saturating_add(1)),
    }
}

/// A place in the queue. It is given up when the client hangs up, too.
struct Place<'q> {
    queue: &'q Queue,
    ahead: usize,
}

impl<'q> Place<'q> {
    fn take(queue: &'q Queue) -> Self {
        Self {
            queue,
            ahead: queue.waiting.fetch_add(1, Ordering::Relaxed),
        }
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.queue.waiting.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A slot while a job runs.
struct Turn {
    queue: Arc<Queue>,
    started: Instant,
    _slot: OwnedSemaphorePermit,
}

impl Drop for Turn {
    fn drop(&mut self) {
        self.queue.finished(self.started.elapsed());
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    const JOB: Duration = Duration::from_millis(100);

    async fn job(queue: &Arc<Queue>) -> AuthResult<()> {
        let _turn = queue.turn().await?;
        tokio::time::sleep(JOB).await;
        Ok(())
    }

    /// `count` people at the same moment. Returns who was served, in order, and who was not, with
    /// the moment of the answer.
    async fn rush(queue: &Arc<Queue>, count: usize) -> (Vec<usize>, Vec<(Duration, u64)>) {
        let start = Instant::now();
        let served = Arc::new(Mutex::new(Vec::new()));
        let tasks: Vec<_> = (0..count)
            .map(|person| {
                let (queue, served) = (Arc::clone(queue), Arc::clone(&served));
                tokio::spawn(async move {
                    let result = job(&queue).await;
                    if result.is_ok() {
                        served.lock().unwrap().push(person);
                    }
                    (result, start.elapsed())
                })
            })
            .collect();
        let mut refused = Vec::new();
        for task in tasks {
            match task.await.unwrap() {
                (Ok(()), _) => {}
                (Err(AuthError::PasswordQueueFull { retry_after_secs }), when) => {
                    refused.push((when, retry_after_secs));
                }
                (Err(other), _) => panic!("{other}"),
            }
        }
        let served = std::mem::take(&mut *served.lock().unwrap());
        (served, refused)
    }

    #[tokio::test]
    async fn imported_passwords_are_checked_as_many_at_once_as_the_memory_allows() {
        let imported = Argon2Policy {
            memory_kib: MAX_IMPORTED_MEMORY_KIB,
            ..Argon2Policy::owasp_default()
        };
        let room = parallel_on_this_machine(imported);
        for (asked, allowed) in [(1, 1), (10_000, room)] {
            let hasher =
                TokioPasswordHasher::new(Argon2Policy::owasp_default(), asked, DEFAULT_MAX_WAIT)
                    .unwrap()
                    .with_imported_passwords()
                    .await
                    .unwrap();
            assert_eq!(hasher.queue.parallel, allowed);
            assert_eq!(hasher.queue.slots.available_permits(), allowed);
            assert_eq!(hasher.queue.max_wait, DEFAULT_MAX_WAIT);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn everybody_who_can_be_served_in_time_is_served_in_order() {
        let queue = Arc::new(Queue::new(2, Duration::from_secs(5)));
        job(&queue).await.unwrap();
        // Two at once for 100 ms each: the last of a hundred starts after 4.9 seconds.
        let (served, refused) = rush(&queue, 100).await;
        assert_eq!(served, (0..100).collect::<Vec<_>>());
        assert_eq!(refused, []);
        assert_eq!(queue.waiting.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_others_are_refused_at_once() {
        // Two run, and the hundredth in the queue waits 5.0 seconds. The next would wait 5.05.
        let queue = Arc::new(Queue::new(2, Duration::from_millis(5_020)));
        job(&queue).await.unwrap();
        let (served, refused) = rush(&queue, 300).await;
        assert_eq!(served, (0..102).collect::<Vec<_>>());
        assert_eq!(refused.len(), 198);
        for (when, retry_after_secs) in &refused {
            assert_eq!(*when, Duration::ZERO);
            assert!((6..=12).contains(retry_after_secs), "{retry_after_secs}");
        }
        let first = refused[0].1;
        assert!(refused.iter().any(|(_, secs)| *secs != first), "a new rush");
        assert_eq!(rush(&queue, 10).await.1, [], "the queue is open again");
    }

    #[tokio::test(start_paused = true)]
    async fn a_wrong_guess_about_the_time_still_ends_the_wait() {
        // Nothing has been measured yet, so nobody is refused at once.
        let queue = Arc::new(Queue::new(1, Duration::from_millis(250)));
        let (served, refused) = rush(&queue, 5).await;
        assert_eq!(served, [0, 1, 2]);
        for (when, _) in &refused {
            assert_eq!(*when, Duration::from_millis(250));
        }
        assert_eq!(refused.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn one_slow_job_does_not_close_the_queue() {
        let queue = Arc::new(Queue::new(1, Duration::from_millis(150)));
        queue.finished(Duration::from_secs(3_600));
        let (served, _) = rush(&queue, 2).await;
        assert_eq!(served, [0, 1]);
    }

    #[tokio::test(start_paused = true)]
    async fn who_hangs_up_leaves_the_queue_but_not_a_running_job() {
        let queue = Arc::new(Queue::new(1, Duration::from_secs(5)));
        let turn = queue.turn().await.unwrap();
        let waiting = tokio::spawn({
            let queue = Arc::clone(&queue);
            async move { queue.turn().await.map(drop) }
        });
        tokio::task::yield_now().await;
        assert_eq!(queue.waiting.load(Ordering::Relaxed), 1);
        waiting.abort();
        assert!(waiting.await.unwrap_err().is_cancelled());
        assert_eq!(queue.waiting.load(Ordering::Relaxed), 0);
        assert_eq!(queue.slots.available_permits(), 0);
        drop(turn);
        assert_eq!(queue.slots.available_permits(), 1);
    }

    #[tokio::test]
    async fn oversized_passwords_never_acquire_argon2id_queue_slots() {
        let hasher =
            TokioPasswordHasher::new(Argon2Policy::owasp_default(), 1, Duration::from_secs(5))
                .unwrap();
        // Saturate the sole Argon2id slot so any call trying to acquire a permit would block.
        let held = hasher.queue.turn().await.unwrap();
        assert_eq!(hasher.queue.slots.available_permits(), 0);

        let one_mb = SecretString::new("X".repeat(1024 * 1024));
        let dummy_phc = "$argon2id$v=19$m=19456,t=2,p=1$LWfeXXu26gQG/y2ZWsYNeg$+PXkRzltWAcIGoncixdl0zZsKlGQsc0byUh21eggsoY".to_owned();

        let sign_in = tokio::time::timeout(
            Duration::from_millis(200),
            hasher.check_sign_in(one_mb.clone(), Some(dummy_phc.clone())),
        )
        .await
        .expect("check_sign_in must not wait for an Argon2id slot on oversized input")
        .unwrap();
        assert!(matches!(sign_in, PasswordCheck::Refused));

        let verify = tokio::time::timeout(
            Duration::from_millis(200),
            hasher.verify_password(one_mb, dummy_phc),
        )
        .await
        .expect("verify_password must not wait for an Argon2id slot on oversized input");
        assert!(matches!(verify, Err(AuthError::InvalidPasswordInput(_))));

        drop(held);
    }
}
