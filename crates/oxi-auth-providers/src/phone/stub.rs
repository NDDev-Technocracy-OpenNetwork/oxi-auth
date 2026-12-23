//! Scripted telephony channel adapter for exercising voice-call and fallback SMS flows without
//! binding a paid external provider.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use oxi_auth_core::mail::Language;
use oxi_auth_core::one_time::CodePurpose;
use oxi_auth_core::phone::{PhoneChannel, PhoneError, PhoneMessage};
use oxi_auth_core::ports::PhoneChannelSender;
use tokio::sync::Notify;
use uuid::Uuid;

/// Scripted behavior for one telephony attempt on [`ScriptedPhoneChannel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelOutcome {
    Deliver,
    Fail(PhoneError),
    /// Wait `delay` before producing `then` (useful for timeout fallback tests).
    Delay {
        delay: Duration,
        then: Result<(), PhoneError>,
    },
}

/// One delivery attempt captured by [`ScriptedPhoneChannel`]. `Debug` redacts phone and code.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordedPhoneAttempt {
    pub id: Uuid,
    pub channel: PhoneChannel,
    pub purpose: CodePurpose,
    pub language: Option<Language>,
    pub recipient_e164: String,
    pub code: String,
    pub succeeded: bool,
}

impl fmt::Debug for RecordedPhoneAttempt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordedPhoneAttempt")
            .field("id", &self.id)
            .field("channel", &self.channel)
            .field("purpose", &self.purpose)
            .field("language", &self.language)
            .field("recipient_e164", &"[REDACTED]")
            .field("code", &"[REDACTED]")
            .field("succeeded", &self.succeeded)
            .finish()
    }
}

struct State {
    script: VecDeque<ChannelOutcome>,
    default_outcome: ChannelOutcome,
    attempts: Vec<RecordedPhoneAttempt>,
}

struct Inner {
    state: Mutex<State>,
    changed: Notify,
}

/// Deterministic test/stub implementation of [`PhoneChannelSender`].
///
/// Cloning shares the same script queue and recorded attempt log so callers can inspect deliveries
/// after handing a clone to [`FallbackPhoneSender`](super::FallbackPhoneSender) and the router.
#[derive(Clone)]
pub struct ScriptedPhoneChannel {
    inner: Arc<Inner>,
}

impl fmt::Debug for ScriptedPhoneChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.lock_state().attempts.len();
        f.debug_struct("ScriptedPhoneChannel")
            .field("recorded_attempts", &count)
            .finish_non_exhaustive()
    }
}

impl ScriptedPhoneChannel {
    pub fn always_deliver() -> Self {
        Self::with_script([], ChannelOutcome::Deliver)
    }

    pub fn always_fail(err: PhoneError) -> Self {
        Self::with_script([], ChannelOutcome::Fail(err))
    }

    pub fn always_delay(delay: Duration, then: Result<(), PhoneError>) -> Self {
        Self::with_script([], ChannelOutcome::Delay { delay, then })
    }

    /// Consume outcomes from `script` in FIFO order, then fall back to `default_outcome`.
    pub fn with_script(
        script: impl IntoIterator<Item = ChannelOutcome>,
        default_outcome: ChannelOutcome,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    script: script.into_iter().collect(),
                    default_outcome,
                    attempts: Vec::new(),
                }),
                changed: Notify::new(),
            }),
        }
    }

    pub fn attempts(&self) -> Vec<RecordedPhoneAttempt> {
        self.lock_state().attempts.clone()
    }

    pub fn delivered(&self) -> Vec<RecordedPhoneAttempt> {
        self.lock_state()
            .attempts
            .iter()
            .filter(|attempt| attempt.succeeded)
            .cloned()
            .collect()
    }

    pub fn delivered_to(&self, e164: &str) -> Vec<RecordedPhoneAttempt> {
        self.lock_state()
            .attempts
            .iter()
            .filter(|attempt| attempt.succeeded && attempt.recipient_e164 == e164)
            .cloned()
            .collect()
    }

    pub fn clear(&self) {
        self.lock_state().attempts.clear();
    }

    /// Wait until at least `count` deliveries succeed, or return `None` when `timeout` expires.
    pub async fn wait_for_delivered(
        &self,
        count: usize,
        timeout: Duration,
    ) -> Option<Vec<RecordedPhoneAttempt>> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.inner.changed.notified();
            let delivered = self.delivered();
            if delivered.len() >= count {
                return Some(delivered);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let final_delivered = self.delivered();
                return (final_delivered.len() >= count).then_some(final_delivered);
            }
        }
    }

    /// Wait until at least `count` attempts (succeeded or failed) are recorded.
    pub async fn wait_for_attempts(
        &self,
        count: usize,
        timeout: Duration,
    ) -> Option<Vec<RecordedPhoneAttempt>> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let notified = self.inner.changed.notified();
            let attempts = self.attempts();
            if attempts.len() >= count {
                return Some(attempts);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let final_attempts = self.attempts();
                return (final_attempts.len() >= count).then_some(final_attempts);
            }
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl PhoneChannelSender for ScriptedPhoneChannel {
    async fn deliver(
        &self,
        channel: PhoneChannel,
        message: &PhoneMessage,
    ) -> Result<(), PhoneError> {
        let (outcome, index) = {
            let mut state = self.lock_state();
            let outcome = state.script.pop_front().unwrap_or(state.default_outcome);
            let index = state.attempts.len();
            state.attempts.push(RecordedPhoneAttempt {
                id: message.id,
                channel,
                purpose: message.purpose,
                language: message.language.clone(),
                recipient_e164: message.recipient.expose().to_owned(),
                code: message.code.expose_secret().to_owned(),
                succeeded: false,
            });
            (outcome, index)
        };
        self.inner.changed.notify_waiters();

        let result = match outcome {
            ChannelOutcome::Deliver => Ok(()),
            ChannelOutcome::Fail(err) => Err(err),
            ChannelOutcome::Delay { delay, then } => {
                tokio::time::sleep(delay).await;
                then
            }
        };

        if result.is_ok() {
            let mut state = self.lock_state();
            if let Some(record) = state.attempts.get_mut(index) {
                record.succeeded = true;
            }
            drop(state);
            self.inner.changed.notify_waiters();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use oxi_auth_core::mail::MailPlace;
    use oxi_auth_core::phone::PhoneRecipient;
    use oxi_auth_core::secret::SecretString;

    use super::*;

    #[tokio::test]
    async fn recorded_attempt_debug_hides_phone_and_code() {
        let channel = ScriptedPhoneChannel::always_deliver();
        let message = PhoneMessage {
            id: Uuid::now_v7(),
            place: MailPlace::root(Uuid::now_v7()),
            language: None,
            purpose: CodePurpose::SignIn,
            recipient: PhoneRecipient::from_e164("+12025550101").unwrap(),
            code: SecretString::new("99887766"),
            expires_in_minutes: 10,
        };
        channel.deliver(PhoneChannel::Sms, &message).await.unwrap();
        let attempts = channel.delivered_to("+12025550101");
        assert_eq!(attempts.len(), 1);
        let shown = format!("{:?}", attempts[0]);
        assert!(!shown.contains("12025550101"), "{shown}");
        assert!(!shown.contains("99887766"), "{shown}");
    }
}
