//! One time of an answer for all accounts, whatever their hashes cost.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// The time may grow up to this many times. A check that is later still was stopped together with
/// the whole computer, which says nothing about one person, and nobody else has to wait that long.
const MOST_RAISED: u32 = 4;
/// How long a longer time stays after the computer was too slow once.
const KEEP_RAISED: Duration = Duration::from_secs(600);

/// Decides when a sign-in is answered.
///
/// The time is measured at the start with the most expensive hash. Later the computer may get
/// busier, and then the expensive checks alone would be late. So the first late check raises the
/// time for everybody, but not above a limit, and ten minutes after the last late one it falls back.
#[derive(Debug)]
pub(crate) struct AnswerTime {
    measured: Duration,
    raised: Mutex<Option<(Duration, Instant)>>,
}

impl AnswerTime {
    /// `slowest` is the time of the most expensive check. A quarter is added for small delays.
    pub(crate) fn new(slowest: Duration) -> Self {
        Self {
            measured: with_reserve(slowest),
            raised: Mutex::new(None),
        }
    }

    /// When to answer a check that started at `started` and ended at `ended`. `forms` is the number
    /// of Unicode forms of the typed password, and an expensive check takes that many times longer.
    pub(crate) fn answer_at(&self, started: Instant, ended: Instant, forms: u32) -> Instant {
        let forms = forms.max(1);
        let took = ended.duration_since(started);
        let mut raised = self.raised.lock().unwrap_or_else(PoisonError::into_inner);
        let mut one_form = match *raised {
            Some((longer, since)) if ended.duration_since(since) < KEEP_RAISED => longer,
            _ => self.measured,
        };
        if took > one_form.saturating_mul(forms) {
            one_form = with_reserve(took / forms).min(self.measured.saturating_mul(MOST_RAISED));
            *raised = Some((one_form, ended));
        }
        started
            .checked_add(one_form.saturating_mul(forms))
            .unwrap_or(ended)
    }
}

fn with_reserve(time: Duration) -> Duration {
    time.saturating_add(time / 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn ms(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[test]
    fn every_check_is_answered_after_the_same_time() {
        let times = AnswerTime::new(ms(400));
        let start = Instant::now();
        for took in [0, 1, 40, 400, 500] {
            assert_eq!(times.answer_at(start, start + ms(took), 1), start + ms(500));
        }
        for took in [0, 80, 1000] {
            assert_eq!(
                times.answer_at(start, start + ms(took), 2),
                start + ms(1000)
            );
        }
    }

    #[test]
    fn a_late_check_makes_everybody_wait_longer_for_ten_minutes() {
        let times = AnswerTime::new(ms(400));
        let start = Instant::now();
        // Two forms took 1200 ms, so one takes 600, and a quarter is added.
        assert_eq!(
            times.answer_at(start, start + ms(1200), 2),
            start + ms(1500)
        );
        let quick = |after: Duration| {
            let started = start + after;
            times.answer_at(started, started + ms(1), 1) - started
        };
        assert_eq!(quick(ms(2000)), ms(750));
        assert_eq!(quick(KEEP_RAISED), ms(750));
        assert_eq!(quick(KEEP_RAISED + ms(1200)), ms(500));
        // The time never gets shorter while it is raised.
        let busy = start + KEEP_RAISED * 2;
        assert_eq!(times.answer_at(busy, busy + ms(800), 1), busy + ms(1000));
        assert_eq!(times.answer_at(busy, busy + ms(600), 1), busy + ms(1000));
    }

    #[test]
    fn a_computer_that_stood_still_does_not_hold_up_everybody() {
        let times = AnswerTime::new(ms(400));
        let start = Instant::now();
        // The person who was held up for 30 seconds gets the answer at once.
        let ended = start + ms(30_000);
        assert!(times.answer_at(start, ended, 1) < ended);
        // The others wait four times the measured 500 ms, not 37 seconds, and later pauses in a row
        // do not add to it.
        for minute in 1..=20 {
            let started = start + ms(60_000) * minute;
            assert_eq!(times.answer_at(started, started, 1), started + ms(2000));
            times.answer_at(started, started + ms(30_000), 1);
        }
        let later = start + ms(60_000) * 20 + ms(30_000) + KEEP_RAISED;
        assert_eq!(times.answer_at(later, later, 1), later + ms(500));
    }

    #[test]
    fn extreme_durations_never_panic() {
        assert_eq!(with_reserve(Duration::MAX), Duration::MAX);
        let times = AnswerTime::new(Duration::MAX);
        let start = Instant::now();
        let ended = start + ms(1);
        let answer = times.answer_at(start, ended, 2);
        assert!(answer >= start);
    }
}
