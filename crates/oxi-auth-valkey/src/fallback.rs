//! Valkey in front of a store that is always there.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use oxi_auth_core::ports::AttemptStore;
use oxi_auth_core::rate_limit::{CountKey, Limit, Taken};
use oxi_auth_core::{AuthError, AuthResult};
use tokio::time::Instant;

use crate::ValkeyAttemptStore;

/// How long PostgreSQL keeps counting after Valkey has failed. As long as the longest window of a
/// guess: a Valkey that comes and goes would otherwise start the counts again and again.
pub const STAY_ON_FALLBACK: Duration = Duration::from_secs(900);

/// Counts in Valkey and, when it fails, in PostgreSQL.
///
/// Valkey only makes counting cheaper. A change from one to the other starts short counts again,
/// which gives a guesser one more window at most every 15 minutes. Lasting counts, such as failures
/// in a row, always live in PostgreSQL, so the change does not touch them.
#[derive(Debug, Clone)]
pub struct AcceleratedAttempts<P> {
    valkey: ValkeyAttemptStore,
    postgres: P,
    /// Set while PostgreSQL counts instead of Valkey.
    postgres_until: Arc<Mutex<Option<Instant>>>,
    stay: Duration,
}

impl<P: AttemptStore> AcceleratedAttempts<P> {
    /// Refuses a Valkey that is too old. One that does not answer yet is no reason not to start.
    pub async fn connect(valkey: ValkeyAttemptStore, postgres: P) -> AuthResult<Self> {
        Self::with_stay(valkey, postgres, STAY_ON_FALLBACK).await
    }

    /// [`Self::connect`] with another time on PostgreSQL after a failure.
    pub async fn with_stay(
        valkey: ValkeyAttemptStore,
        postgres: P,
        stay: Duration,
    ) -> AuthResult<Self> {
        let store = Self {
            valkey,
            postgres,
            postgres_until: Arc::new(Mutex::new(None)),
            stay,
        };
        match store.valkey.check().await {
            Err(AuthError::StoreUnavailable(_)) => store.leave_valkey(),
            checked => checked?,
        }
        Ok(store)
    }

    /// Whether Valkey counts at the moment.
    pub fn is_accelerated(&self) -> bool {
        let mut until = self
            .postgres_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match *until {
            Some(end) if Instant::now() < end => false,
            Some(_) => {
                *until = None;
                true
            }
            None => true,
        }
    }

    fn leave_valkey(&self) {
        let mut until = self
            .postgres_until
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Requests that were waiting together fail together. One line about it is enough.
        if until.is_none() {
            report_valkey_fallback();
        }
        *until = fallback_deadline(Instant::now(), self.stay);
    }

    /// Valkey if it may answer for this count and does.
    ///
    /// Only [`AuthError::StoreUnavailable`] trips the fallback circuit breaker; configuration or
    /// caller validation errors propagate immediately without disabling Valkey acceleration.
    async fn first<T>(
        &self,
        key: CountKey<'_>,
        ask: impl Future<Output = AuthResult<T>> + Send,
    ) -> AuthResult<Option<T>> {
        if key.lasting || !self.is_accelerated() {
            return Ok(None);
        }
        match ask.await {
            Ok(answer) => Ok(Some(answer)),
            Err(AuthError::StoreUnavailable(_)) => {
                self.leave_valkey();
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }
}

impl<P: AttemptStore> AttemptStore for AcceleratedAttempts<P> {
    async fn take(&self, key: CountKey<'_>, limit: Limit) -> AuthResult<Taken> {
        match self.first(key, self.valkey.take(key, limit)).await? {
            Some(taken) => Ok(taken),
            None => self.postgres.take(key, limit).await,
        }
    }

    async fn peek(&self, key: CountKey<'_>, limit: Limit) -> AuthResult<Taken> {
        match self.first(key, self.valkey.peek(key, limit)).await? {
            Some(taken) => Ok(taken),
            None => self.postgres.peek(key, limit).await,
        }
    }

    async fn give_back(&self, key: CountKey<'_>) -> AuthResult<()> {
        match self.first(key, self.valkey.give_back(key)).await? {
            Some(()) => Ok(()),
            None => self.postgres.give_back(key).await,
        }
    }

    async fn clear(&self, key: CountKey<'_>) -> AuthResult<()> {
        match self.first(key, self.valkey.clear(key)).await? {
            Some(()) => Ok(()),
            None => self.postgres.clear(key).await,
        }
    }
}

fn report_valkey_fallback() {
    tracing::error!(
        name: "valkey_counting_failed",
        target: "oxi_auth.request",
        error_category = "database",
        "Valkey does not count attempts, PostgreSQL does"
    );
}

fn fallback_deadline(now: Instant, stay: Duration) -> Option<Instant> {
    now.checked_add(stay)
        .or_else(|| now.checked_add(STAY_ON_FALLBACK))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    use super::*;

    type CapturedEvent = (String, BTreeMap<String, String>);

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<CapturedEvent>>>);

    #[derive(Default)]
    struct Fields(BTreeMap<String, String>);

    impl Visit for Fields {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            let value = format!("{value:?}").trim_matches('"').to_owned();
            self.0.insert(field.name().to_owned(), value);
        }
    }

    impl Subscriber for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut fields = Fields::default();
            event.record(&mut fields);
            self.0
                .lock()
                .unwrap()
                .push((event.metadata().name().to_owned(), fields.0));
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    #[test]
    fn valkey_fallback_event_carries_only_allowlisted_fields() {
        let log = Capture::default();
        let _second = tracing::Dispatch::new(log.clone());
        let _guard = tracing::subscriber::set_default(log.clone());
        report_valkey_fallback();

        let events = log.0.lock().unwrap();
        assert_eq!(events.len(), 1, "{events:?}");
        let (name, fields) = &events[0];
        assert_eq!(name, "valkey_counting_failed");
        assert_eq!(
            fields.get("error_category").map(String::as_str),
            Some("database")
        );
        assert!(!fields.contains_key("error"), "{fields:?}");
    }

    #[test]
    fn max_stay_fallback_deadline_does_not_panic() {
        let now = Instant::now();
        let deadline = fallback_deadline(now, Duration::MAX);
        assert!(deadline.is_some());
        assert_eq!(
            fallback_deadline(now, Duration::from_secs(5)),
            now.checked_add(Duration::from_secs(5))
        );
    }
}
