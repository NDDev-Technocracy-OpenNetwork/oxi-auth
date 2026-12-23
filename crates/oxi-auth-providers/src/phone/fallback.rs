//! Voice-call-first phone sender with bounded timeouts, automatic SMS fallback, PII-free
//! structured events, and atomic delivery counters.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use oxi_auth_core::phone::{
    PhoneChannel, PhoneDelay, PhoneDelivery, PhoneError, PhoneMessage, PhoneRefusal,
};
use oxi_auth_core::ports::{PhoneChannelSender, PhoneSender};
use oxi_auth_core::{AuthError, AuthResult};

const DEFAULT_VOICE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_SMS_TIMEOUT: Duration = Duration::from_secs(10);

/// Per-channel timeout configuration for [`FallbackPhoneSender`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FallbackPhoneConfig {
    /// Maximum wait for the primary voice/flash-call attempt before switching to SMS.
    pub voice_timeout: Duration,
    /// Maximum wait for the fallback SMS attempt.
    pub sms_timeout: Duration,
}

impl Default for FallbackPhoneConfig {
    fn default() -> Self {
        Self {
            voice_timeout: DEFAULT_VOICE_TIMEOUT,
            sms_timeout: DEFAULT_SMS_TIMEOUT,
        }
    }
}

impl FallbackPhoneConfig {
    pub fn new(voice_timeout: Duration, sms_timeout: Duration) -> AuthResult<Self> {
        if voice_timeout.is_zero() || sms_timeout.is_zero() {
            return Err(AuthError::InvalidConfig(
                "phone voice_timeout and sms_timeout must be greater than zero".to_owned(),
            ));
        }
        Ok(Self {
            voice_timeout,
            sms_timeout,
        })
    }
}

/// Snapshot of delivery counters recorded by [`FallbackPhoneSender`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PhoneDeliveryStats {
    pub voice_attempts: u64,
    pub voice_succeeded: u64,
    pub voice_failed: u64,
    pub voice_timed_out: u64,
    pub sms_fallbacks: u64,
    pub sms_succeeded: u64,
    pub sms_failed: u64,
    pub sms_timed_out: u64,
}

#[derive(Default)]
struct DeliveryCounters {
    voice_attempts: AtomicU64,
    voice_succeeded: AtomicU64,
    voice_failed: AtomicU64,
    voice_timed_out: AtomicU64,
    sms_fallbacks: AtomicU64,
    sms_succeeded: AtomicU64,
    sms_failed: AtomicU64,
    sms_timed_out: AtomicU64,
}

impl DeliveryCounters {
    fn snapshot(&self) -> PhoneDeliveryStats {
        PhoneDeliveryStats {
            voice_attempts: self.voice_attempts.load(Ordering::Relaxed),
            voice_succeeded: self.voice_succeeded.load(Ordering::Relaxed),
            voice_failed: self.voice_failed.load(Ordering::Relaxed),
            voice_timed_out: self.voice_timed_out.load(Ordering::Relaxed),
            sms_fallbacks: self.sms_fallbacks.load(Ordering::Relaxed),
            sms_succeeded: self.sms_succeeded.load(Ordering::Relaxed),
            sms_failed: self.sms_failed.load(Ordering::Relaxed),
            sms_timed_out: self.sms_timed_out.load(Ordering::Relaxed),
        }
    }
}

/// Vendor-neutral [`PhoneSender`] that tries a voice/flash-call channel first and automatically
/// falls back to an SMS channel on failure or timeout.
#[derive(Clone)]
pub struct FallbackPhoneSender<V, S> {
    voice: V,
    sms: S,
    config: FallbackPhoneConfig,
    counters: Arc<DeliveryCounters>,
}

impl<V, S> fmt::Debug for FallbackPhoneSender<V, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FallbackPhoneSender")
            .field("config", &self.config)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl<V, S> FallbackPhoneSender<V, S> {
    pub fn new(voice: V, sms: S, config: FallbackPhoneConfig) -> AuthResult<Self> {
        let config = FallbackPhoneConfig::new(config.voice_timeout, config.sms_timeout)?;
        Ok(Self {
            voice,
            sms,
            config,
            counters: Arc::new(DeliveryCounters::default()),
        })
    }

    pub fn with_defaults(voice: V, sms: S) -> Self {
        Self {
            voice,
            sms,
            config: FallbackPhoneConfig::default(),
            counters: Arc::new(DeliveryCounters::default()),
        }
    }

    /// Snapshot of cumulative voice and fallback SMS delivery counters.
    pub fn stats(&self) -> PhoneDeliveryStats {
        self.counters.snapshot()
    }
}

impl<V, S> PhoneSender for FallbackPhoneSender<V, S>
where
    V: PhoneChannelSender,
    S: PhoneChannelSender,
{
    async fn send(&self, message: &PhoneMessage) -> Result<PhoneDelivery, PhoneError> {
        self.counters.voice_attempts.fetch_add(1, Ordering::Relaxed);
        let voice_attempt = tokio::time::timeout(
            self.config.voice_timeout,
            self.voice.deliver(PhoneChannel::VoiceCall, message),
        )
        .await;

        let voice_err = match voice_attempt {
            Ok(Ok(())) => {
                self.counters
                    .voice_succeeded
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(PhoneDelivery::voice_call());
            }
            Ok(Err(err)) => {
                self.counters.voice_failed.fetch_add(1, Ordering::Relaxed);
                err
            }
            Err(_) => {
                self.counters.voice_failed.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .voice_timed_out
                    .fetch_add(1, Ordering::Relaxed);
                PhoneError::later(PhoneDelay::Timeout)
            }
        };

        if !voice_err.allows_fallback() {
            return Err(voice_err);
        }

        tracing::warn!(
            name: "phone_call_fallback",
            target: "oxi_auth.phone",
            error_category = error_category(voice_err),
            purpose = message.purpose.as_str(),
            error = %voice_err,
            "voice call did not go through; falling back to sms"
        );

        self.counters.sms_fallbacks.fetch_add(1, Ordering::Relaxed);
        let sms_attempt = tokio::time::timeout(
            self.config.sms_timeout,
            self.sms.deliver(PhoneChannel::Sms, message),
        )
        .await;

        let sms_err = match sms_attempt {
            Ok(Ok(())) => {
                self.counters.sms_succeeded.fetch_add(1, Ordering::Relaxed);
                return Ok(PhoneDelivery::sms_fallback());
            }
            Ok(Err(err)) => {
                self.counters.sms_failed.fetch_add(1, Ordering::Relaxed);
                err
            }
            Err(_) => {
                self.counters.sms_failed.fetch_add(1, Ordering::Relaxed);
                self.counters.sms_timed_out.fetch_add(1, Ordering::Relaxed);
                PhoneError::later(PhoneDelay::Timeout)
            }
        };

        tracing::error!(
            name: "phone_delivery_failed",
            target: "oxi_auth.phone",
            error_category = error_category(sms_err),
            purpose = message.purpose.as_str(),
            voice_error = %voice_err,
            sms_error = %sms_err,
            "phone code could not be delivered by voice call or sms"
        );
        Err(sms_err)
    }
}

const fn error_category(err: PhoneError) -> &'static str {
    match err {
        PhoneError::Later { reason, .. } => match reason {
            PhoneDelay::Timeout => "timeout",
            PhoneDelay::Credentials => "config",
            PhoneDelay::Unreachable
            | PhoneDelay::NoAnswer
            | PhoneDelay::Busy
            | PhoneDelay::Deferred
            | PhoneDelay::QuotaExceeded => "upstream",
        },
        PhoneError::Never { reason, .. } => match reason {
            PhoneRefusal::NoChannel => "config",
            PhoneRefusal::Duplicate => "conflict",
            PhoneRefusal::Recipient | PhoneRefusal::UnsupportedCountry | PhoneRefusal::Rejected => {
                "validation"
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use oxi_auth_core::mail::MailPlace;
    use oxi_auth_core::one_time::CodePurpose;
    use oxi_auth_core::phone::{PhoneMessage, PhoneRecipient};
    use oxi_auth_core::secret::SecretString;
    use uuid::Uuid;

    use super::*;
    use crate::phone::{ChannelOutcome, ScriptedPhoneChannel};

    fn sample_message() -> PhoneMessage {
        PhoneMessage {
            id: Uuid::now_v7(),
            place: MailPlace::root(Uuid::now_v7()),
            language: Some("ru-KZ".parse().unwrap()),
            purpose: CodePurpose::SignIn,
            recipient: PhoneRecipient::from_e164("+12025550100").unwrap(),
            code: SecretString::new("42424242"),
            expires_in_minutes: 10,
        }
    }

    #[tokio::test]
    async fn voice_call_succeeds_without_touching_sms() {
        let voice = ScriptedPhoneChannel::always_deliver();
        let sms = ScriptedPhoneChannel::always_deliver();
        let sender = FallbackPhoneSender::with_defaults(voice.clone(), sms.clone());

        let delivery = sender.send(&sample_message()).await.unwrap();
        assert_eq!(delivery, PhoneDelivery::voice_call());
        assert_eq!(voice.delivered().len(), 1);
        assert_eq!(voice.delivered()[0].channel, PhoneChannel::VoiceCall);
        assert!(sms.attempts().is_empty());

        let stats = sender.stats();
        assert_eq!(stats.voice_attempts, 1);
        assert_eq!(stats.voice_succeeded, 1);
        assert_eq!(stats.voice_failed, 0);
        assert_eq!(stats.sms_fallbacks, 0);
    }

    #[tokio::test]
    async fn voice_error_automatically_falls_back_to_sms() {
        let voice = ScriptedPhoneChannel::always_fail(PhoneError::later(PhoneDelay::NoAnswer));
        let sms = ScriptedPhoneChannel::always_deliver();
        let sender = FallbackPhoneSender::with_defaults(voice.clone(), sms.clone());

        let delivery = sender.send(&sample_message()).await.unwrap();
        assert_eq!(delivery, PhoneDelivery::sms_fallback());
        assert_eq!(voice.attempts().len(), 1);
        assert!(voice.delivered().is_empty());
        assert_eq!(sms.delivered().len(), 1);
        assert_eq!(sms.delivered()[0].channel, PhoneChannel::Sms);
        assert_eq!(sms.delivered()[0].code, "42424242");

        let stats = sender.stats();
        assert_eq!(stats.voice_attempts, 1);
        assert_eq!(stats.voice_failed, 1);
        assert_eq!(stats.voice_timed_out, 0);
        assert_eq!(stats.sms_fallbacks, 1);
        assert_eq!(stats.sms_succeeded, 1);
        assert_eq!(stats.sms_failed, 0);
    }

    #[tokio::test]
    async fn voice_timeout_automatically_falls_back_to_sms() {
        let voice = ScriptedPhoneChannel::always_delay(Duration::from_secs(5), Ok(()));
        let sms = ScriptedPhoneChannel::always_deliver();
        let cfg =
            FallbackPhoneConfig::new(Duration::from_millis(30), Duration::from_secs(1)).unwrap();
        let sender = FallbackPhoneSender::new(voice.clone(), sms.clone(), cfg).unwrap();

        let delivery = sender.send(&sample_message()).await.unwrap();
        assert_eq!(delivery, PhoneDelivery::sms_fallback());
        assert_eq!(voice.attempts().len(), 1);
        assert!(voice.delivered().is_empty());
        assert_eq!(sms.delivered().len(), 1);

        let stats = sender.stats();
        assert_eq!(stats.voice_attempts, 1);
        assert_eq!(stats.voice_failed, 1);
        assert_eq!(stats.voice_timed_out, 1);
        assert_eq!(stats.sms_fallbacks, 1);
        assert_eq!(stats.sms_succeeded, 1);
    }

    #[tokio::test]
    async fn both_voice_and_sms_failure_returns_sms_error() {
        let voice = ScriptedPhoneChannel::always_fail(PhoneError::later(PhoneDelay::Unreachable));
        let sms = ScriptedPhoneChannel::always_fail(PhoneError::later(PhoneDelay::QuotaExceeded));
        let sender = FallbackPhoneSender::with_defaults(voice, sms);

        let err = sender.send(&sample_message()).await.unwrap_err();
        assert_eq!(err, PhoneError::later(PhoneDelay::QuotaExceeded));

        let stats = sender.stats();
        assert_eq!(stats.voice_failed, 1);
        assert_eq!(stats.sms_fallbacks, 1);
        assert_eq!(stats.sms_failed, 1);
    }

    #[tokio::test]
    async fn duplicate_voice_refusal_does_not_double_send_sms() {
        let voice = ScriptedPhoneChannel::with_script(
            [ChannelOutcome::Fail(PhoneError::never(
                PhoneRefusal::Duplicate,
            ))],
            ChannelOutcome::Deliver,
        );
        let sms = ScriptedPhoneChannel::always_deliver();
        let sender = FallbackPhoneSender::with_defaults(voice, sms.clone());

        let err = sender.send(&sample_message()).await.unwrap_err();
        assert_eq!(err, PhoneError::never(PhoneRefusal::Duplicate));
        assert!(sms.attempts().is_empty());
        assert_eq!(sender.stats().sms_fallbacks, 0);
    }

    #[test]
    fn zero_timeout_is_refused() {
        assert!(FallbackPhoneConfig::new(Duration::ZERO, Duration::from_secs(1)).is_err());
        assert!(FallbackPhoneConfig::new(Duration::from_secs(1), Duration::ZERO).is_err());
    }
}
