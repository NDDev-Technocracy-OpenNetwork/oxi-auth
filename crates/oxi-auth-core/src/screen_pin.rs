//! The PIN a person unlocks their own screen with.
//!
//! It is not a way to sign in. It works only together with the refresh token of a session that is
//! still open, so whoever asks here has shown such a token first. Everything else still needs a
//! real confirmation.
//!
//! - One PIN per person, the same at every organization.
//! - Five wrong ones in a row for one session, and the session has to be closed. The count belongs
//!   to the session: a stranger at one computer does not close the others.
//! - An attempt is counted before the PIN is compared. Requests sent at once get five attempts
//!   together and not five each.
//! - There are only a million PINs, so a copy of the database would give them all away. What is
//!   hashed is therefore first keyed with a secret of the server.
//!
//! [`PinProof`] cannot be made anywhere else. Whoever unlocks a session compares all of it under
//! the lock of the session: a PIN that was changed or removed meanwhile opens nothing.

use std::fmt;
use std::sync::Arc;

use aws_lc_rs::hmac;
use chrono::{DateTime, Duration, Utc};
use thiserror::Error;
use uuid::Uuid;

use crate::error::{AuthError, AuthResult};
use crate::ports::{
    AsyncPasswordHasher, AttemptStore, DynAsyncPasswordHasher, DynAttemptStore, DynScreenPinStore,
    ScreenPinStore,
};
use crate::rate_limit::{CountKey, Limit, Taken};
use crate::secret::SecretString;

/// Default wrong PINs in a row one session survives.
pub const MAX_WRONG_PINS: u32 = 5;
/// Maximum configurable wrong PINs in a row before revoking a locked session.
pub const MAX_CONFIGURABLE_WRONG_PINS: u8 = 20;
/// Maximum configurable cooldown pause after repeated wrong PINs (1 hour).
pub const MAX_PIN_PAUSE_SECS: i64 = 3600;
/// The count of a session nobody unlocked goes away by itself after the session has.
const COUNT_SECS: u64 = 90 * 86_400;
const KEY_PURPOSE: &[u8] = b"oxi-auth.screen-pin.v1";
/// Longer text is not a PIN, and nobody has to hash it.
const MAX_TYPED_BYTES: usize = 64;

/// Attempt, warning, and cooldown policy for unlocking a locked screen with a PIN.
///
/// Defaults to the 0.2.0 policy: 5 consecutive wrong PINs revoke the session with no warning
/// threshold and no cooldown pause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenPinPolicy {
    /// Consecutive wrong PINs a locked session survives before being revoked (`1..=20`, default `5`).
    pub max_attempts: u8,
    /// Optional threshold of consecutive wrong PINs starting from which wrong-PIN answers signal a
    /// warning (`1..max_attempts`).
    pub warn_after: Option<u8>,
    /// Optional threshold of consecutive wrong PINs after which further attempts are paused for
    /// [`pause_duration`](Self::pause_duration) (`1..max_attempts`).
    pub pause_after: Option<u8>,
    /// Duration of the cooldown pause triggered once [`pause_after`](Self::pause_after) wrong PINs
    /// are reached (`1s..=3600s` when `pause_after` is `Some`, `0s` when `None`).
    pub pause_duration: Duration,
}

impl Default for ScreenPinPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 5,
            warn_after: None,
            pause_after: None,
            pause_duration: Duration::zero(),
        }
    }
}

impl ScreenPinPolicy {
    /// Validate bounds and consistency of warning, pause, and revocation thresholds.
    pub fn validate(&self) -> AuthResult<()> {
        if !(1..=MAX_CONFIGURABLE_WRONG_PINS).contains(&self.max_attempts) {
            return Err(AuthError::InvalidConfig(format!(
                "screen PIN max_attempts must be 1..={MAX_CONFIGURABLE_WRONG_PINS}"
            )));
        }
        if let Some(warn_after) = self.warn_after
            && (warn_after == 0 || warn_after >= self.max_attempts)
        {
            return Err(AuthError::InvalidConfig(
                "screen PIN warn_after must be between 1 and max_attempts - 1".to_owned(),
            ));
        }
        match self.pause_after {
            Some(pause_after) => {
                if pause_after == 0 || pause_after >= self.max_attempts {
                    return Err(AuthError::InvalidConfig(
                        "screen PIN pause_after must be between 1 and max_attempts - 1".to_owned(),
                    ));
                }
                if self.pause_duration < Duration::seconds(1)
                    || self.pause_duration > Duration::seconds(MAX_PIN_PAUSE_SECS)
                {
                    return Err(AuthError::InvalidConfig(format!(
                        "screen PIN pause_duration must be 1..={MAX_PIN_PAUSE_SECS} seconds when pause_after is set"
                    )));
                }
            }
            None => {
                if self.pause_duration != Duration::zero() {
                    return Err(AuthError::InvalidConfig(
                        "screen PIN pause_duration must be zero when pause_after is not set"
                            .to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn pause_secs(self) -> Option<u64> {
        self.pause_after?;
        u64::try_from(self.pause_duration.num_seconds())
            .ok()
            .filter(|secs| *secs > 0)
    }
}

/// How many digits a new PIN has. A PIN set under another rule goes on working.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinLength(u8);

impl PinLength {
    pub fn new(digits: u8) -> AuthResult<Self> {
        if (4..=8).contains(&digits) {
            Ok(Self(digits))
        } else {
            Err(AuthError::InvalidConfig(
                "a screen PIN has from 4 to 8 digits".to_owned(),
            ))
        }
    }

    pub const fn digits(self) -> u8 {
        self.0
    }
}

impl Default for PinLength {
    fn default() -> Self {
        Self(6)
    }
}

/// Why a new PIN is not accepted. It never repeats the PIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PinRefusal {
    #[error("a PIN has exactly {0} digits")]
    Length(u8),
    #[error("this PIN is among the first ones somebody would try")]
    TooSimple,
}

/// A PIN that passed the rules, keyed and ready to be hashed. Only [`ScreenPins`] makes one.
pub struct AdmittedPin(SecretString);

impl AdmittedPin {
    /// For the hasher: this is not what the person typed.
    pub const fn keyed(&self) -> &SecretString {
        &self.0
    }
}

impl fmt::Debug for AdmittedPin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdmittedPin([REDACTED])")
    }
}

/// A PIN as it is stored.
#[derive(Debug, Clone)]
pub struct StoredPin {
    pub hash: SecretString,
    pub version: u64,
}

/// This person has just typed the right PIN for this session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct PinProof {
    session_id: Uuid,
    person_id: Uuid,
    version: u64,
}

impl PinProof {
    pub const fn session_id(&self) -> Uuid {
        self.session_id
    }

    pub const fn person_id(&self) -> Uuid {
        self.person_id
    }

    /// Of the PIN that was compared.
    pub const fn version(&self) -> u64 {
        self.version
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum PinCheck {
    Right(PinProof),
    /// Wrong PIN before any configured warning threshold.
    Wrong {
        attempts_left: u32,
    },
    /// Wrong PIN at or past `warn_after`; the session stays locked and warns the person.
    Warned {
        attempts_left: u32,
    },
    /// Wrong PIN hit `pause_after`, or a retry arrived while the cooldown pause is still active.
    Paused {
        attempts_left: u32,
        retry_after_secs: u64,
    },
    /// The attempts are used up. Close the session.
    UsedUp,
    /// The person has removed the PIN while this screen was locked. Close the session.
    NotSet,
}

/// Sets and checks PINs.
#[derive(Clone)]
pub struct ScreenPins {
    store: Arc<DynScreenPinStore<'static>>,
    attempts: Arc<DynAttemptStore<'static>>,
    hasher: Arc<DynAsyncPasswordHasher<'static>>,
    server_secret: SecretString,
    length: PinLength,
    policy: ScreenPinPolicy,
}

impl fmt::Debug for ScreenPins {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScreenPins")
            .field("length", &self.length)
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl ScreenPins {
    /// `server_secret` never changes: with another one every PIN is wrong.
    pub const fn new(
        store: Arc<DynScreenPinStore<'static>>,
        attempts: Arc<DynAttemptStore<'static>>,
        hasher: Arc<DynAsyncPasswordHasher<'static>>,
        server_secret: SecretString,
        length: PinLength,
    ) -> Self {
        Self {
            store,
            attempts,
            hasher,
            server_secret,
            length,
            policy: ScreenPinPolicy {
                max_attempts: 5,
                warn_after: None,
                pause_after: None,
                pause_duration: Duration::zero(),
            },
        }
    }

    /// Apply a validated [`ScreenPinPolicy`] controlling warning, pause, and revocation limits.
    pub fn with_policy(mut self, policy: ScreenPinPolicy) -> AuthResult<Self> {
        policy.validate()?;
        self.policy = policy;
        Ok(self)
    }

    pub const fn length(&self) -> PinLength {
        self.length
    }

    pub const fn policy(&self) -> ScreenPinPolicy {
        self.policy
    }

    pub async fn has_pin(&self, person_id: Uuid) -> AuthResult<bool> {
        Ok(self.store.find_pin(person_id).await?.is_some())
    }

    /// Set or replace the PIN of a person who has just confirmed who they are.
    pub async fn set(
        &self,
        person_id: Uuid,
        pin: &SecretString,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let digits = check_rules(pin.expose_secret(), self.length)?;
        let admitted = AdmittedPin(self.keyed(person_id, digits));
        let hash = self.hasher.hash_screen_pin(admitted).await?;
        self.store.set_pin(person_id, &hash, now).await
    }

    /// `false` when there was none.
    pub async fn remove(&self, person_id: Uuid, now: DateTime<Utc>) -> AuthResult<bool> {
        self.store.remove_pin(person_id, now).await
    }

    /// Compare a PIN typed on the locked screen of this session. The caller knows from a valid
    /// refresh token that the session is of this person.
    pub async fn check(
        &self,
        session_id: Uuid,
        person_id: Uuid,
        pin: &SecretString,
    ) -> AuthResult<PinCheck> {
        let Some(stored) = self.store.find_pin(person_id).await? else {
            return Ok(PinCheck::NotSet);
        };
        let max_attempts = u32::from(self.policy.max_attempts);
        let name = format!("screen_pin:{session_id}");
        let count = CountKey::lasting(&name);
        let full_limit = Limit {
            max: max_attempts,
            window_secs: Some(COUNT_SECS),
        };
        let pause_name = format!("screen_pin_pause:{session_id}");
        let pause_key = CountKey::lasting(&pause_name);
        let paused_marker_name = format!("screen_pin_paused:{session_id}");
        let paused_marker = CountKey::lasting(&paused_marker_name);
        let pause_cfg = self.policy.pause_after.zip(self.policy.pause_secs());

        let mut pause_already_served = false;
        if let Some((pause_after, secs)) = pause_cfg {
            let pause_limit = Limit {
                max: 1,
                window_secs: Some(secs),
            };
            let marker_limit = Limit {
                max: 1,
                window_secs: Some(COUNT_SECS),
            };
            // Reader order MUST be `paused_marker` then `pause_key` (reverse of `arm_pause`'s
            // writer order) so observing `paused_marker` guarantees `pause_key` is already visible
            // unless the full cooldown duration has elapsed.
            let marker_set = matches!(
                self.attempts.peek(paused_marker, marker_limit).await?,
                Taken::Refused { .. }
            );
            let active_pause = self.attempts.peek(pause_key, pause_limit).await?;
            match active_pause {
                Taken::Refused { retry_after_secs } => {
                    let used = match self.attempts.peek(count, full_limit).await? {
                        Taken::Allowed { used } => used,
                        Taken::Refused { .. } => {
                            let _ = self.attempts.clear(pause_key).await;
                            let _ = self.attempts.clear(paused_marker).await;
                            return Ok(PinCheck::UsedUp);
                        }
                    };
                    if used < u32::from(pause_after) {
                        // Stale pause left behind by a racing attempt after a right PIN or
                        // overloaded-hasher give_back lowered `count`.
                        self.attempts.clear(pause_key).await?;
                        self.attempts.clear(paused_marker).await?;
                    } else {
                        let attempts_left = max_attempts.saturating_sub(used);
                        if attempts_left == 0 {
                            let _ = self.attempts.clear(pause_key).await;
                            let _ = self.attempts.clear(paused_marker).await;
                            return Ok(PinCheck::UsedUp);
                        }
                        return Ok(PinCheck::Paused {
                            attempts_left,
                            retry_after_secs: retry_after_secs.unwrap_or(secs),
                        });
                    }
                }
                Taken::Allowed { .. } if marker_set => {
                    let used = match self.attempts.peek(count, full_limit).await? {
                        Taken::Allowed { used } => used,
                        Taken::Refused { .. } => {
                            let _ = self.attempts.clear(paused_marker).await;
                            return Ok(PinCheck::UsedUp);
                        }
                    };
                    if used < u32::from(pause_after) {
                        self.attempts.clear(paused_marker).await?;
                    } else {
                        pause_already_served = true;
                    }
                }
                Taken::Allowed { .. } => {}
            }
        }

        // Before the cooldown pause has been served, cap `take(count)` at `pause_after` so even a
        // large burst of concurrent requests cannot advance `count` past `pause_after`, run
        // `verify_password` in bypass of the pause, or revoke the session prematurely.
        let take_limit = match pause_cfg {
            Some((pause_after, _)) if !pause_already_served => Limit {
                max: u32::from(pause_after),
                window_secs: Some(COUNT_SECS),
            },
            _ => full_limit,
        };
        let used = match self.attempts.take(count, take_limit).await? {
            Taken::Allowed { used } => used,
            Taken::Refused { .. } => {
                if let Some((pause_after, secs)) = pause_cfg
                    && !pause_already_served
                {
                    let pause_limit = Limit {
                        max: 1,
                        window_secs: Some(secs),
                    };
                    let marker_limit = Limit {
                        max: 1,
                        window_secs: Some(COUNT_SECS),
                    };
                    let retry_after_secs = self
                        .arm_pause(pause_key, pause_limit, paused_marker, marker_limit, secs)
                        .await?;
                    let current_used = match self.attempts.peek(count, full_limit).await? {
                        Taken::Allowed { used } => used.max(u32::from(pause_after)),
                        Taken::Refused { .. } => {
                            let _ = self.attempts.clear(pause_key).await;
                            let _ = self.attempts.clear(paused_marker).await;
                            return Ok(PinCheck::UsedUp);
                        }
                    };
                    let attempts_left = max_attempts.saturating_sub(current_used);
                    if attempts_left == 0 {
                        let _ = self.attempts.clear(pause_key).await;
                        let _ = self.attempts.clear(paused_marker).await;
                        return Ok(PinCheck::UsedUp);
                    }
                    return Ok(PinCheck::Paused {
                        attempts_left,
                        retry_after_secs,
                    });
                }
                if pause_cfg.is_some() {
                    let _ = self.attempts.clear(pause_key).await;
                    let _ = self.attempts.clear(paused_marker).await;
                }
                return Ok(PinCheck::UsedUp);
            }
        };

        let compared = if pin.len() <= MAX_TYPED_BYTES {
            let keyed = self.keyed(person_id, pin.expose_secret());
            let hash = stored.hash.expose_secret().to_owned();
            self.hasher.verify_password(keyed, hash).await
        } else {
            Err(AuthError::InvalidCredentials)
        };
        match compared {
            Ok(()) => {
                self.attempts.clear(count).await?;
                if pause_cfg.is_some() {
                    self.attempts.clear(pause_key).await?;
                    self.attempts.clear(paused_marker).await?;
                }
                Ok(PinCheck::Right(PinProof {
                    session_id,
                    person_id,
                    version: stored.version,
                }))
            }
            Err(AuthError::InvalidCredentials) => {
                let attempts_left = max_attempts.saturating_sub(used);
                if attempts_left == 0 {
                    if pause_cfg.is_some() {
                        let _ = self.attempts.clear(pause_key).await;
                        let _ = self.attempts.clear(paused_marker).await;
                    }
                    return Ok(PinCheck::UsedUp);
                }
                if let Some((pause_after, secs)) = pause_cfg
                    && used == u32::from(pause_after)
                {
                    let pause_limit = Limit {
                        max: 1,
                        window_secs: Some(secs),
                    };
                    let marker_limit = Limit {
                        max: 1,
                        window_secs: Some(COUNT_SECS),
                    };
                    let retry_after_secs = self
                        .arm_pause(pause_key, pause_limit, paused_marker, marker_limit, secs)
                        .await?;
                    return Ok(PinCheck::Paused {
                        attempts_left,
                        retry_after_secs,
                    });
                }
                if let Some(warn_after) = self.policy.warn_after
                    && used >= u32::from(warn_after)
                {
                    return Ok(PinCheck::Warned { attempts_left });
                }
                Ok(PinCheck::Wrong { attempts_left })
            }
            // The server was too busy to compare: the person has not been wrong.
            Err(err) => {
                self.attempts.give_back(count).await?;
                Err(err)
            }
        }
    }

    /// Arm the cooldown pause key BEFORE recording the durable paused marker so a concurrent
    /// reader that sees `paused_marker` is guaranteed to also see `pause_key` until it expires.
    async fn arm_pause(
        &self,
        pause_key: CountKey<'_>,
        pause_limit: Limit,
        paused_marker: CountKey<'_>,
        marker_limit: Limit,
        secs: u64,
    ) -> AuthResult<u64> {
        let retry_after = match self.attempts.take(pause_key, pause_limit).await? {
            Taken::Allowed { .. } => secs,
            Taken::Refused { retry_after_secs } => retry_after_secs.unwrap_or(secs),
        };
        let _ = self.attempts.take(paused_marker, marker_limit).await?;
        Ok(retry_after)
    }

    /// The same PIN of two people gives two different texts.
    fn keyed(&self, person_id: Uuid, pin: &str) -> SecretString {
        let key = hmac::Key::new(
            hmac::HMAC_SHA256,
            self.server_secret.expose_secret().as_bytes(),
        );
        let mut context = hmac::Context::with_key(&key);
        context.update(KEY_PURPOSE);
        context.update(person_id.as_bytes());
        context.update(pin.as_bytes());
        SecretString::new(hex::encode(context.sign()))
    }
}

fn check_rules(pin: &str, length: PinLength) -> Result<&str, PinRefusal> {
    let bytes = pin.as_bytes();
    if bytes.len() != usize::from(length.0) || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(PinRefusal::Length(length.0));
    }
    if is_simple(bytes) {
        return Err(PinRefusal::TooSimple);
    }
    Ok(pin)
}

/// One digit, a run such as 345678 or 987654, a part that repeats such as 1212 or 123123, or the
/// same digit all but once.
fn is_simple(digits: &[u8]) -> bool {
    let steps = |by: i16| {
        digits
            .windows(2)
            .all(|pair| (i16::from(pair[1]) - i16::from(pair[0])).rem_euclid(10) == by)
    };
    let repeats = (1..=digits.len() / 2)
        .filter(|part| digits.len().is_multiple_of(*part))
        .any(|part| digits.chunks(part).all(|chunk| chunk == &digits[..part]));
    let most = digits
        .iter()
        .map(|digit| digits.iter().filter(|other| *other == digit).count())
        .max();
    steps(1) || steps(9) || repeats || most >= Some(digits.len() - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_pin_has_the_right_length_and_is_not_the_first_one_to_try() {
        let six = PinLength::default();
        for good in ["482915", "100347", "990817", "123987", "112358"] {
            assert_eq!(check_rules(good, six), Ok(good));
        }
        for wrong in [
            "", "48291", "4829155", "48291a", "48 915", "４82915", "-48291",
        ] {
            assert_eq!(
                check_rules(wrong, six),
                Err(PinRefusal::Length(6)),
                "{wrong}"
            );
        }
        for simple in [
            "000000", "777777", "123456", "456789", "567890", "987654", "210987", "121212",
            "123123", "707070", "777771", "177777", "777177",
        ] {
            assert_eq!(
                check_rules(simple, six),
                Err(PinRefusal::TooSimple),
                "{simple}"
            );
        }
        let four = PinLength::new(4).unwrap();
        assert_eq!(check_rules("4829", four), Ok("4829"));
        for simple in ["1234", "1212", "1112", "0000"] {
            assert_eq!(
                check_rules(simple, four),
                Err(PinRefusal::TooSimple),
                "{simple}"
            );
        }
        assert!(PinLength::new(3).is_err() && PinLength::new(9).is_err());
    }

    #[test]
    fn screen_pin_policy_defaults_and_validation() {
        let default = ScreenPinPolicy::default();
        assert_eq!(default.max_attempts, 5);
        assert_eq!(default.warn_after, None);
        assert_eq!(default.pause_after, None);
        assert_eq!(default.pause_duration, Duration::zero());
        assert!(default.validate().is_ok());

        // Example reader policy: 10 attempts, warning after 3, 30s pause after 5.
        let readers = ScreenPinPolicy {
            max_attempts: 10,
            warn_after: Some(3),
            pause_after: Some(5),
            pause_duration: Duration::seconds(30),
        };
        assert!(readers.validate().is_ok());

        for invalid in [
            ScreenPinPolicy {
                max_attempts: 0,
                ..ScreenPinPolicy::default()
            },
            ScreenPinPolicy {
                max_attempts: MAX_CONFIGURABLE_WRONG_PINS + 1,
                ..ScreenPinPolicy::default()
            },
            ScreenPinPolicy {
                warn_after: Some(0),
                ..ScreenPinPolicy::default()
            },
            ScreenPinPolicy {
                warn_after: Some(5),
                ..ScreenPinPolicy::default()
            },
            ScreenPinPolicy {
                pause_after: Some(0),
                pause_duration: Duration::seconds(30),
                ..ScreenPinPolicy::default()
            },
            ScreenPinPolicy {
                pause_after: Some(5),
                pause_duration: Duration::seconds(30),
                ..ScreenPinPolicy::default()
            },
            ScreenPinPolicy {
                max_attempts: 10,
                pause_after: Some(5),
                pause_duration: Duration::zero(),
                warn_after: None,
            },
            ScreenPinPolicy {
                max_attempts: 10,
                pause_after: Some(5),
                pause_duration: Duration::seconds(MAX_PIN_PAUSE_SECS + 1),
                warn_after: None,
            },
            ScreenPinPolicy {
                max_attempts: 10,
                pause_after: None,
                pause_duration: Duration::seconds(30),
                warn_after: None,
            },
        ] {
            assert!(
                matches!(invalid.validate(), Err(AuthError::InvalidConfig(_))),
                "expected InvalidConfig for {invalid:?}"
            );
        }
    }
}
