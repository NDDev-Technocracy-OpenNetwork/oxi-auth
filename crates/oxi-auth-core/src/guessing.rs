//! Who is counted when somebody guesses a password or a second factor.
//!
//! Devices the person has proved at the required level are counted one by one; all other devices
//! share one count. So a stranger who guesses closes only the way for unknown devices, and the
//! owner keeps signing in from their own. See [`crate::device`].
//!
//! | Count | Password | Second factor |
//! |---|---|---|
//! | one known device of the person | 10 in 15 minutes | 5 in 15 minutes |
//! | all unknown devices of the person together | 10 in 15 minutes | 5 in 15 minutes |
//! | failures from one network, unknown devices only | 200 in 15 minutes | 200 in 15 minutes |
//! | failures in a row, for each of the first two | 100 | 100 |
//!
//! An attempt is counted before the secret is compared and given back when it turns out right.
//! Otherwise attempts sent at once would all pass the check before the first one is counted. An
//! attempt whose request was cut off stays counted.
//!
//! A known device that has used up its count is treated as unknown.
//!
//! The network is checked before the attempt and counted after a failure. Requests that run at the
//! same moment may go over it, by at most their own number. In exchange three hundred readers of
//! one library can sign in at once.
//!
//! **Failures in a row.** NIST SP 800-63B-4, 3.2.2 disables an authenticator after 100. Doing that
//! for the whole account would let anybody close any account, so known and unknown devices are
//! counted apart. A guesser gets no more than 100 attempts either way.
//!
//! **Reopening unknown devices.** A code by email opens only [`GuessMethod::Password`]. A locked
//! [`GuessMethod::SecondFactor`] is opened only by passing the second factor on a device known for
//! it, by consuming a 128-bit recovery code (see [`begin_recovery_code`]), or by an employee or
//! command of the server.

use std::fmt;

use uuid::Uuid;

use crate::device::DeviceNumber;
use crate::error::{AuthError, AuthResult};
use crate::ports::AttemptStore;
use crate::rate_limit::{CountKey, Limit, RateLimitPolicy, Taken};

/// The most failures in a row NIST allows.
pub const MAX_FAILURES_IN_A_ROW: u32 = 100;

/// An unknown login has nobody to unlock it, so its count goes away by itself.
const UNKNOWN_LOGIN_SECS: u64 = 30 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuessMethod {
    Password,
    SecondFactor,
}

impl GuessMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::SecondFactor => "second_factor",
        }
    }
}

/// Limits of one method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuessLimits {
    known_device: RateLimitPolicy,
    unknown_devices: RateLimitPolicy,
    network_failures: RateLimitPolicy,
    failures_in_a_row: u32,
}

impl GuessLimits {
    pub fn new(
        known_device: RateLimitPolicy,
        unknown_devices: RateLimitPolicy,
        network_failures: RateLimitPolicy,
        failures_in_a_row: u32,
    ) -> AuthResult<Self> {
        let limits = Self {
            known_device,
            unknown_devices,
            network_failures,
            failures_in_a_row,
        };
        limits.validate()?;
        Ok(limits)
    }

    /// Validate all inner rate-limit windows and the consecutive-failure cap.
    pub fn validate(&self) -> AuthResult<()> {
        self.known_device.validate()?;
        self.unknown_devices.validate()?;
        self.network_failures.validate()?;
        if !(1..=MAX_FAILURES_IN_A_ROW).contains(&self.failures_in_a_row) {
            return Err(AuthError::InvalidConfig(format!(
                "failures in a row must be 1..={MAX_FAILURES_IN_A_ROW}"
            )));
        }
        Ok(())
    }

    pub const fn password() -> Self {
        Self::with_attempts(10)
    }

    pub const fn second_factor() -> Self {
        Self::with_attempts(5)
    }

    /// Override the per-network failure policy while keeping device and lock limits unchanged.
    #[must_use]
    pub const fn with_network_failures(mut self, network_failures: RateLimitPolicy) -> Self {
        self.network_failures = network_failures;
        self
    }

    /// Configured per-network failure policy for unknown devices.
    #[must_use]
    pub const fn network_failures(&self) -> RateLimitPolicy {
        self.network_failures
    }

    const fn with_attempts(max_requests: u32) -> Self {
        let attempts = RateLimitPolicy {
            max_requests,
            window_secs: 900,
        };
        Self {
            known_device: attempts,
            unknown_devices: attempts,
            network_failures: RateLimitPolicy {
                max_requests: 200,
                window_secs: 900,
            },
            failures_in_a_row: MAX_FAILURES_IN_A_ROW,
        }
    }
}

/// Whose secret is being guessed.
///
/// A person has one password and one second factor for all organizations, so the attempts are
/// counted together wherever they are made.
#[derive(Clone, Copy)]
pub enum GuessSubject<'a> {
    Person(Uuid),
    /// Hash of a login nobody has. It is counted all the same, so the answer does not tell.
    UnknownLogin(&'a str),
}

impl fmt::Debug for GuessSubject<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Person(_) => "Person(..)",
            Self::UnknownLogin(_) => "UnknownLogin(..)",
        })
    }
}

/// One attempt before the secret is compared.
#[derive(Clone, Copy)]
pub struct Guess<'a> {
    pub method: GuessMethod,
    pub subject: GuessSubject<'a>,
    /// Number of the device, if this person has proved it at the level `method` requires.
    pub device: Option<DeviceNumber>,
    /// Hash of the network the request came from.
    pub network: &'a str,
}

impl fmt::Debug for Guess<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guess")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// Whether the secret may be compared.
#[derive(Debug)]
#[must_use]
pub enum GuessDecision<'s, S: AttemptStore + ?Sized> {
    Allowed(GuessPermit<'s, S>),
    Wait {
        retry_after_secs: u64,
    },
    /// Too many failures in a row. Waiting does not help.
    Closed,
}

/// A counted attempt. Say how it ended; one that is simply dropped stays counted.
#[must_use]
pub struct GuessPermit<'s, S: AttemptStore + ?Sized> {
    store: &'s S,
    recent: String,
    /// `None` for 128-bit recovery codes, which are rate-limited without a consecutive-failure lock.
    in_a_row: Option<String>,
    /// Set for unknown devices only.
    network: Option<(String, Limit)>,
    /// This is the last attempt in a row that unknown devices have.
    is_last: bool,
}

impl<S: AttemptStore + ?Sized> fmt::Debug for GuessPermit<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuessPermit")
            .field("is_last", &self.is_last)
            .finish_non_exhaustive()
    }
}

/// What a failure has led to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuessFailure {
    /// Unknown devices have just been closed for this person. True once, so warn them now.
    pub closed_unknown_devices: bool,
}

/// The two counts of one group of devices.
#[derive(Debug)]
struct Group {
    recent: String,
    in_a_row: String,
}

enum GroupAnswer {
    Taken { in_a_row: u32 },
    Wait(u64),
    Closed,
}

impl Group {
    fn new(method: GuessMethod, who: &str, device: &str) -> Self {
        Self::labeled(method.as_str(), who, device)
    }

    fn labeled(label: &str, who: &str, device: &str) -> Self {
        let name = format!("guess:{label}:{who}:{device}");
        Self {
            recent: format!("{name}:recent"),
            in_a_row: format!("{name}:row"),
        }
    }

    async fn take<S: AttemptStore + ?Sized>(
        &self,
        store: &S,
        recent: RateLimitPolicy,
        in_a_row: Limit,
    ) -> AuthResult<GroupAnswer> {
        if let Taken::Refused { retry_after_secs } = store
            .take(CountKey::recent(&self.recent), recent.into())
            .await?
        {
            return Ok(GroupAnswer::Wait(
                retry_after_secs.unwrap_or(recent.window_secs),
            ));
        }
        match store
            .take(CountKey::lasting(&self.in_a_row), in_a_row)
            .await?
        {
            Taken::Allowed { used } => Ok(GroupAnswer::Taken { in_a_row: used }),
            Taken::Refused { .. } => {
                store.give_back(CountKey::recent(&self.recent)).await?;
                Ok(GroupAnswer::Closed)
            }
        }
    }

    async fn take_recent_only<S: AttemptStore + ?Sized>(
        &self,
        store: &S,
        recent: RateLimitPolicy,
    ) -> AuthResult<Result<(), u64>> {
        match store
            .take(CountKey::recent(&self.recent), recent.into())
            .await?
        {
            Taken::Allowed { .. } => Ok(Ok(())),
            Taken::Refused { retry_after_secs } => {
                Ok(Err(retry_after_secs.unwrap_or(recent.window_secs)))
            }
        }
    }

    async fn clear<S: AttemptStore + ?Sized>(&self, store: &S) -> AuthResult<()> {
        store.clear(CountKey::recent(&self.recent)).await?;
        store.clear(CountKey::lasting(&self.in_a_row)).await
    }
}

const UNKNOWN_DEVICES: &str = "unknown";

/// Count the attempt and decide whether the secret may be compared.
pub async fn begin<'s, S: AttemptStore + ?Sized>(
    store: &'s S,
    limits: &GuessLimits,
    guess: Guess<'_>,
) -> AuthResult<GuessDecision<'s, S>> {
    let (who, row_window) = match guess.subject {
        GuessSubject::Person(person) => (person.to_string(), None),
        GuessSubject::UnknownLogin(hash) => (hash.to_owned(), Some(UNKNOWN_LOGIN_SECS)),
    };
    let in_a_row = Limit {
        max: limits.failures_in_a_row,
        window_secs: row_window,
    };
    let group = |device: &str| Group::new(guess.method, &who, device);

    let mut own_wait = None;
    if let Some(device) = guess.device {
        let group = group(&device.to_string());
        match group.take(store, limits.known_device, in_a_row).await? {
            GroupAnswer::Taken { .. } => {
                return Ok(GuessDecision::Allowed(GuessPermit {
                    store,
                    recent: group.recent,
                    in_a_row: Some(group.in_a_row),
                    network: None,
                    is_last: false,
                }));
            }
            GroupAnswer::Wait(secs) => own_wait = Some(secs),
            GroupAnswer::Closed => {}
        }
    }
    let wait = |secs: u64| GuessDecision::Wait {
        retry_after_secs: own_wait.map_or(secs, |own| own.min(secs)),
    };

    let network = format!("guess_network:{}:{}", guess.method.as_str(), guess.network);
    let network_limit = Limit::from(limits.network_failures);
    if let Taken::Refused { retry_after_secs } = store
        .peek(CountKey::recent(&network), network_limit)
        .await?
    {
        return Ok(wait(
            retry_after_secs.unwrap_or(limits.network_failures.window_secs),
        ));
    }
    let group = group(UNKNOWN_DEVICES);
    Ok(
        match group.take(store, limits.unknown_devices, in_a_row).await? {
            GroupAnswer::Taken { in_a_row } => GuessDecision::Allowed(GuessPermit {
                store,
                recent: group.recent,
                in_a_row: Some(group.in_a_row),
                network: Some((network, network_limit)),
                is_last: in_a_row == limits.failures_in_a_row,
            }),
            GroupAnswer::Wait(secs) => wait(secs),
            // The known device opens again by itself, so there is something to wait for.
            GroupAnswer::Closed => match own_wait {
                Some(retry_after_secs) => GuessDecision::Wait { retry_after_secs },
                None => GuessDecision::Closed,
            },
        },
    )
}

/// Count an attempt to verify a 128-bit recovery code.
///
/// Uses its own recent-window and network-failure buckets (with the same strict limits as
/// [`GuessMethod::SecondFactor`]) and is never blocked by the 100-failures-in-a-row lock, so
/// TOTP guessing by an attacker never blocks the owner from recovering immediately with a
/// 128-bit recovery code.
pub async fn begin_recovery_code<'s, S: AttemptStore + ?Sized>(
    store: &'s S,
    limits: &GuessLimits,
    person: Uuid,
    device: Option<DeviceNumber>,
    network: &str,
) -> AuthResult<GuessDecision<'s, S>> {
    let who = person.to_string();
    let group = |dev: &str| Group::labeled("recovery_code", &who, dev);

    let mut own_wait = None;
    if let Some(device) = device {
        let group = group(&device.to_string());
        match group.take_recent_only(store, limits.known_device).await? {
            Ok(()) => {
                return Ok(GuessDecision::Allowed(GuessPermit {
                    store,
                    recent: group.recent,
                    in_a_row: None,
                    network: None,
                    is_last: false,
                }));
            }
            Err(secs) => own_wait = Some(secs),
        }
    }
    let wait = |secs: u64| GuessDecision::Wait {
        retry_after_secs: own_wait.map_or(secs, |own| own.min(secs)),
    };

    let network = format!("guess_network:recovery_code:{network}");
    let network_limit = Limit::from(limits.network_failures);
    if let Taken::Refused { retry_after_secs } = store
        .peek(CountKey::recent(&network), network_limit)
        .await?
    {
        return Ok(wait(
            retry_after_secs.unwrap_or(limits.network_failures.window_secs),
        ));
    }
    let group = group(UNKNOWN_DEVICES);
    Ok(
        match group
            .take_recent_only(store, limits.unknown_devices)
            .await?
        {
            Ok(()) => GuessDecision::Allowed(GuessPermit {
                store,
                recent: group.recent,
                in_a_row: None,
                network: Some((network, network_limit)),
                is_last: false,
            }),
            Err(secs) => wait(secs),
        },
    )
}

impl<S: AttemptStore + ?Sized> GuessPermit<'_, S> {
    /// The secret was wrong.
    pub async fn failed(self) -> AuthResult<GuessFailure> {
        if let Some((network, limit)) = &self.network {
            // Refused means the network is over its limit already.
            self.store.take(CountKey::recent(network), *limit).await?;
        }
        Ok(GuessFailure {
            closed_unknown_devices: self.is_last,
        })
    }

    /// The secret was right: failures of these devices are no longer in a row.
    pub async fn succeeded(self) -> AuthResult<()> {
        self.store.give_back(CountKey::recent(&self.recent)).await?;
        if let Some(in_a_row) = &self.in_a_row {
            self.store.clear(CountKey::lasting(in_a_row)).await?;
        }
        Ok(())
    }

    /// The secret was not compared: something else went wrong.
    pub async fn release(self) -> AuthResult<()> {
        self.store.give_back(CountKey::recent(&self.recent)).await?;
        if let Some(in_a_row) = &self.in_a_row {
            self.store.give_back(CountKey::lasting(in_a_row)).await?;
        }
        Ok(())
    }
}

/// Open unknown devices of this person again for one method.
///
/// A code by email or a password reset opens only [`GuessMethod::Password`]. Opening
/// [`GuessMethod::SecondFactor`] requires proving the second factor on a device known for it, a
/// 128-bit recovery code, or help from an employee or command of the server.
pub async fn reopen_unknown_devices<S: AttemptStore + ?Sized>(
    store: &S,
    person: Uuid,
    method: GuessMethod,
) -> AuthResult<()> {
    let who = person.to_string();
    Group::new(method, &who, UNKNOWN_DEVICES)
        .clear(store)
        .await?;
    if method == GuessMethod::SecondFactor {
        store
            .clear(CountKey::recent(
                &Group::labeled("recovery_code", &who, UNKNOWN_DEVICES).recent,
            ))
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_debug(value: &impl fmt::Debug, expected: &str) {
        // Never print the actual output, even on failure.
        assert!(format!("{value:?}") == expected);
        assert!(
            format!("{value:#?}")
                .split_whitespace()
                .eq(expected.split_whitespace())
        );
    }

    #[test]
    fn debug_hides_count_key_names() {
        let name = "email:login@example.invalid";
        check_debug(&CountKey::recent(name), "CountKey { lasting: false, .. }");
        check_debug(&CountKey::lasting(name), "CountKey { lasting: true, .. }");
    }

    #[test]
    fn debug_hides_guess_subjects() {
        check_debug(&GuessSubject::Person(Uuid::nil()), "Person(..)");
        check_debug(
            &GuessSubject::UnknownLogin("login@example.invalid"),
            "UnknownLogin(..)",
        );
    }

    #[test]
    fn debug_hides_guess_identifiers() {
        let guess = Guess {
            method: GuessMethod::Password,
            subject: GuessSubject::Person(Uuid::nil()),
            device: None,
            network: "network-marker",
        };
        check_debug(&guess, "Guess { method: Password, .. }");
    }

    // Formatting a permit must never access the store.
    #[derive(Debug)]
    struct UnusedStore;

    impl AttemptStore for UnusedStore {
        async fn take(&self, _: CountKey<'_>, _: Limit) -> AuthResult<Taken> {
            unreachable!()
        }

        async fn peek(&self, _: CountKey<'_>, _: Limit) -> AuthResult<Taken> {
            unreachable!()
        }

        async fn give_back(&self, _: CountKey<'_>) -> AuthResult<()> {
            unreachable!()
        }

        async fn clear(&self, _: CountKey<'_>) -> AuthResult<()> {
            unreachable!()
        }
    }

    #[test]
    fn debug_hides_guess_permit_keys_and_store() {
        let permit = GuessPermit {
            store: &UnusedStore,
            recent: "recent-marker".into(),
            in_a_row: Some("row-marker".into()),
            network: Some((
                "network-marker".into(),
                RateLimitPolicy::network_failures_default().into(),
            )),
            is_last: false,
        };
        check_debug(&permit, "GuessPermit { is_last: false, .. }");
    }
}
