//! Sends the security letters that wait in the store.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, FixedOffset, Offset, Utc};
use jiff::Timestamp;
use jiff::tz::TimeZone;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::letters::SecurityLetter;
use oxi_auth_core::mail::{MailDelay, MailError, MailSender};
use oxi_auth_core::ports::{DynLetterStore, DynMailSender, LetterDelivery, LetterStore};
use oxi_auth_core::{AuthError, AuthResult};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout_at};

const BATCH: u16 = 20;
/// A letter that did not go by then is given up for this time. It has to be shorter than
/// [`LETTER_LEASE`](oxi_auth_core::letters::LETTER_LEASE) with room for writing down the result:
/// after the lease another copy of the server sends the same letter.
const BATCH_TIME: Duration = Duration::from_secs(4 * 60);
/// Half of what a mail server takes at once by default: people who wait for a code go on.
const AT_ONCE: usize = 2;
const PAUSE: Duration = Duration::from_secs(5);
/// While the store does not answer.
const LONG_PAUSE: Duration = Duration::from_secs(30);

/// Sends security letters and repeats the ones that failed. Every copy of the server runs one.
///
/// A copy that dies between sending a letter and forgetting it leads to the same letter twice. Both
/// have the same `Message-ID`.
#[derive(Clone)]
pub struct LetterCourier {
    store: Arc<DynLetterStore<'static>>,
    sender: Option<Arc<DynMailSender<'static>>>,
    clock: Arc<dyn Clock>,
    batch_time: Duration,
    time_zone: TimeZone,
}

impl LetterCourier {
    /// Without a `sender` the letters only grow old.
    pub fn new(
        store: Arc<DynLetterStore<'static>>,
        sender: Option<Arc<DynMailSender<'static>>>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            sender,
            clock,
            batch_time: BATCH_TIME,
            time_zone: TimeZone::UTC,
        }
    }

    /// Build from a [`LetterDelivery`] bundle, such as `AuthRouterState::letter_delivery()`.
    #[must_use]
    pub fn from_delivery(delivery: LetterDelivery) -> Self {
        Self::new(delivery.store, delivery.sender, delivery.clock)
    }

    /// Tell the time of an event as the clock of the people shows it, for example `UTC`.
    /// Without it letters say UTC.
    pub fn in_time_zone(mut self, name: &str) -> AuthResult<Self> {
        self.time_zone = TimeZone::get(name)
            .map_err(|err| AuthError::InvalidConfig(format!("time zone '{name}': {err}")))?;
        Ok(self)
    }

    /// The offset of a moment, because it changes with the season and with the law.
    fn offset_at(&self, at: DateTime<Utc>) -> FixedOffset {
        Timestamp::from_second(at.timestamp())
            .ok()
            .and_then(|at| FixedOffset::east_opt(self.time_zone.to_offset(at).seconds()))
            .unwrap_or_else(|| Utc.fix())
    }

    /// Give up on a slow mail server sooner. More than four minutes is not possible.
    #[must_use]
    pub fn with_batch_time(mut self, batch_time: Duration) -> Self {
        self.batch_time = batch_time.min(BATCH_TIME);
        self
    }

    /// Work until `stop` turns true or its sender goes away. Letters already on their way are
    /// finished, new ones are not started.
    pub async fn run(self, mut stop: watch::Receiver<bool>) {
        while !is_stopped(&stop) {
            let pause = match self.deliver_due(&stop).await {
                Ok(taken) if taken == usize::from(BATCH) => continue,
                Ok(_) => PAUSE,
                Err(_) => {
                    tracing::error!(
                        name: "security_letters_stuck",
                        target: "oxi_auth.mail",
                        error_category = "database",
                        "the store did not give out the security letters"
                    );
                    LONG_PAUSE
                }
            };
            tokio::select! {
                () = sleep(pause) => {}
                _ = stop.changed() => {}
            }
        }
    }

    /// Work until `stop` resolves, matching the shutdown contract of
    /// `PgAuthStore::run_in_background`. Letters already on their way are finished before
    /// returning; new ones are not started.
    pub async fn run_until(self, stop: impl Future<Output = ()>) {
        let (signal, rx) = watch::channel(false);
        let trigger = async move {
            stop.await;
            let _ = signal.send(true);
        };
        let ((), ()) = tokio::join!(self.run(rx), trigger);
    }

    /// One batch. Returns how many letters were taken.
    pub async fn deliver_due(&self, stop: &watch::Receiver<bool>) -> AuthResult<usize> {
        let deadline = Instant::now() + self.batch_time;
        let now = self.clock.now();
        let _finished = self.store.finish_leaving_entrances(now).await?;
        let dropped = self.store.drop_old_letters(now).await?;
        if dropped > 0 {
            tracing::warn!(
                name: "security_letter_expired",
                target: "oxi_auth.mail",
                error_category = "timeout",
                count = dropped,
                "security letters could not be sent for a day and were dropped"
            );
        }
        let Some(sender) = &self.sender else {
            return Ok(0);
        };
        let letters = self.store.take_letters(self.clock.now(), BATCH).await?;
        let taken = letters.len();
        let mut waiting = letters.into_iter();
        let mut on_their_way = JoinSet::new();
        let mut result = Ok(());
        loop {
            while on_their_way.len() < AT_ONCE && Instant::now() < deadline && !is_stopped(stop) {
                let Some(letter) = waiting.next() else { break };
                let (courier, sender) = (self.clone(), Arc::clone(sender));
                on_their_way
                    .spawn(async move { courier.deliver(&sender, &letter, deadline).await });
            }
            match on_their_way.join_next().await {
                // One unwritten result must not cut off the letters still on their way.
                Some(Ok(written)) => result = result.and(written),
                // The task has died, and the letter is due again after the lease.
                Some(Err(_)) => {}
                None => return result.map(|()| taken),
            }
        }
    }

    async fn deliver(
        &self,
        sender: &DynMailSender<'static>,
        letter: &SecurityLetter,
        deadline: Instant,
    ) -> AuthResult<()> {
        let mail = letter.mail(self.offset_at(letter.at));
        let sent = timeout_at(deadline, sender.send(&mail))
            .await
            .unwrap_or(Err(MailError::later(MailDelay::Timeout)));
        match sent {
            // The sender has told why a letter will never arrive.
            Ok(()) | Err(MailError::Never { .. }) => self.store.finish_letter(letter.id).await,
            Err(MailError::Later { .. }) => {
                let next = letter.next_try(self.clock.now());
                self.store.put_off_letter(letter.id, next).await
            }
        }
    }
}

/// Also when nobody is left who could say so.
fn is_stopped(stop: &watch::Receiver<bool>) -> bool {
    *stop.borrow() || stop.has_changed().is_err()
}

#[cfg(test)]
mod tests {
    use jiff::Timestamp;
    use jiff::tz::TimeZoneDatabase;
    use oxi_auth_core::letters::LETTER_LEASE;

    use super::BATCH_TIME;

    /// Kazakhstan gave up its second zone on 1 March 2024. Old zone data would be an hour off.
    /// The copy inside the program is for a container without zones of its own.
    #[test]
    fn the_zones_are_recent_and_always_there() {
        for zones in [jiff::tz::db(), &TimeZoneDatabase::bundled()] {
            // IANA tzdb 2024a moved Asia/Qostanay from UTC+6 to UTC+5 on March 1.
            let local = zones.get("Asia/Qostanay").unwrap();
            let utc = zones.get("UTC").unwrap();
            for (second, hours) in [(1_700_000_000, 6), (1_797_961_500, 5)] {
                let at = Timestamp::from_second(second).unwrap();
                assert_eq!(local.to_offset(at).seconds(), hours * 3600);
                assert_eq!(utc.to_offset(at).seconds(), 0);
            }
        }
    }

    #[test]
    fn a_batch_ends_before_its_lease() {
        let lease = LETTER_LEASE.to_std().unwrap();
        assert!(lease.checked_sub(BATCH_TIME).unwrap().as_secs() >= 60);
    }
}
