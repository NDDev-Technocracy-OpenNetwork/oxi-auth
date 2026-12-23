//! Mark of a device a person has signed in from, after OWASP Device Cookies.
//!
//! It gives no rights. A device with a mark has its own count of attempts, so a stranger who
//! guesses a secret elsewhere does not stand in the owner's way. See [`crate::guessing`].
//!
//! Each record carries a [`DeviceLevel`]:
//! - [`DeviceLevel::FirstStep`] is issued after a password sign-in (without a second factor), a
//!   code by email, device confirmation, or a password reset. It is recognised for passwords,
//!   email-code limits, and new-device warnings, never for the second factor.
//! - [`DeviceLevel::SecondFactor`] is issued only after passing a second factor (TOTP, passkey, or
//!   a recovery code). It is recognised for both the first step and the second factor.
//!
//! Keeping the two levels apart prevents someone who reads the person's mail from resetting the
//! password over and over to mint fresh device marks and brute-force the second factor.
//!
//! # Format
//!
//! Unpadded base64url of the version byte `1` and up to five records:
//!
//! | Bytes | Field |
//! |---|---|
//! | 1 + 1..=64 | length and ASCII id of the server key |
//! | 1 | level: `1` for [`DeviceLevel::FirstStep`], `2` for [`DeviceLevel::SecondFactor`] |
//! | 16 | random number of the device |
//! | 4 | day of issue, days since 1970-01-01, big-endian |
//! | 32 | `HMAC-SHA256(key, level \|\| number \|\| day \|\| person id)` |
//!
//! `key` is [`SealingKeyRing`]'s MAC key for `oxi-auth.device-mark.v1` with an empty salt. A
//! record works for 365 days.
//!
//! # Privacy
//!
//! The mark protects the sign-in and nothing else, so it is a strictly necessary cookie. It does not
//! name anybody: the person's id takes part in the signature and is not stored in the mark, and the
//! time is cut down to a day. Someone who reads the mark on a shared computer learns how many people
//! have signed in there and on which days. The server stores nothing about marks but attempt counts.
//! Once a person is erased, their id is gone and their records match nobody.
//!
//! A shared computer keeps the last five people. The sixth takes the place of the oldest one, who
//! can still sign in, only as from an unknown device.

use std::fmt;

use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::clock::Entropy;
use crate::error::{AuthError, AuthResult};
use crate::secret::{SealingKeyRing, SecretString};

/// People one device remembers.
pub const MAX_PEOPLE_PER_DEVICE: usize = 5;
/// Days a record works.
pub const DEVICE_MARK_DAYS: u32 = 365;

const FORMAT_VERSION: u8 = 1;
const MAC_PURPOSE: &str = "oxi-auth.device-mark.v1";
const NUMBER_LEN: usize = 16;
const DAY_LEN: usize = 4;
const MAC_LEN: usize = 32;
const SECONDS_PER_DAY: i64 = 86_400;
/// Characters of five records with the longest key ids: 591 bytes in base64url.
const MAX_MARK_CHARS: usize = 788;

/// How far a person has proved themselves on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeviceLevel {
    /// Password, email code, device confirmation, or password reset. Never counts as known at the
    /// second factor.
    FirstStep,
    /// Passed a second factor (TOTP, passkey, or recovery code). Counts for both steps.
    SecondFactor,
}

impl DeviceLevel {
    const fn to_byte(self) -> u8 {
        match self {
            Self::FirstStep => 1,
            Self::SecondFactor => 2,
        }
    }

    const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::FirstStep),
            2 => Some(Self::SecondFactor),
            _ => None,
        }
    }
}

/// Random number of a device, different for every person on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceNumber([u8; NUMBER_LEN]);

impl fmt::Display for DeviceNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

#[derive(Clone)]
struct Record {
    key_id: String,
    level: DeviceLevel,
    number: DeviceNumber,
    day: u32,
    mac: [u8; MAC_LEN],
}

/// Records of a device, oldest first. Nothing in them is trusted until it is recognised.
#[derive(Clone, Default)]
pub struct DeviceMark(Vec<Record>);

impl fmt::Debug for DeviceMark {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceMark({} records)", self.0.len())
    }
}

impl DeviceMark {
    /// Read what the client sent. Anything unreadable is an unknown device, not an error.
    pub fn parse(mark: &str) -> Self {
        Self::read(mark).unwrap_or_default()
    }

    fn read(mark: &str) -> Option<Self> {
        if mark.len() > MAX_MARK_CHARS {
            return None;
        }
        let raw = URL_SAFE_NO_PAD.decode(mark).ok()?;
        let (&version, mut rest) = raw.split_first()?;
        if version != FORMAT_VERSION {
            return None;
        }
        let mut records = Vec::new();
        while let Some((&key_id_len, tail)) = rest.split_first() {
            let (key_id, tail) = tail.split_at_checked(usize::from(key_id_len))?;
            let (&level_byte, tail) = tail.split_first()?;
            let level = DeviceLevel::from_byte(level_byte)?;
            let (number, tail) = tail.split_first_chunk::<NUMBER_LEN>()?;
            let (day, tail) = tail.split_first_chunk::<DAY_LEN>()?;
            let (mac, tail) = tail.split_first_chunk::<MAC_LEN>()?;
            records.push(Record {
                key_id: str::from_utf8(key_id).ok()?.to_owned(),
                level,
                number: DeviceNumber(*number),
                day: u32::from_be_bytes(*day),
                mac: *mac,
            });
            rest = tail;
        }
        (records.len() <= MAX_PEOPLE_PER_DEVICE).then_some(Self(records))
    }

    /// Number of this device if the person has proved at least `required` on it.
    pub fn recognise(
        &self,
        ring: &SealingKeyRing,
        person: Uuid,
        required: DeviceLevel,
        now: DateTime<Utc>,
    ) -> Option<DeviceNumber> {
        let today = day_of(now)?;
        self.0
            .iter()
            .rev()
            .find(|record| {
                record.level >= required && record.is_live(today) && record.belongs_to(ring, person)
            })
            .map(|record| record.number)
    }

    /// The mark to give back after the person has proved `level`.
    ///
    /// If this device already holds a live higher-level record for `person` (for example, a
    /// [`DeviceLevel::SecondFactor`] mark when the owner resets their password), that record is
    /// kept with its existing device number and issue day rather than downgraded or replaced with a
    /// fresh second-factor number.
    pub fn remember(
        &self,
        ring: &SealingKeyRing,
        person: Uuid,
        level: DeviceLevel,
        entropy: &impl Entropy,
        now: DateTime<Utc>,
    ) -> AuthResult<Self> {
        let today = day_of(now)
            .ok_or_else(|| AuthError::InvalidConfig("clock is before 1970".to_owned()))?;
        let existing_higher = self.0.iter().rev().find(|record| {
            record.level > level && record.is_live(today) && record.belongs_to(ring, person)
        });
        let kept = match existing_higher {
            Some(higher) => Record::sign(ring, higher.level, higher.number, higher.day, person)?,
            None => {
                let mut number = [0; NUMBER_LEN];
                entropy.fill_bytes(&mut number);
                Record::sign(ring, level, DeviceNumber(number), today, person)?
            }
        };
        let mut records: Vec<Record> = self
            .0
            .iter()
            .filter(|record| record.is_live(today) && !record.belongs_to(ring, person))
            .cloned()
            .collect();
        records.push(kept);
        let extra = records.len().saturating_sub(MAX_PEOPLE_PER_DEVICE);
        records.drain(..extra);
        Ok(Self(records))
    }

    pub fn encode(&self) -> SecretString {
        let mut raw = vec![FORMAT_VERSION];
        for record in &self.0 {
            // Both ways to build a record keep the id within one byte of length.
            raw.push(u8::try_from(record.key_id.len()).unwrap_or(u8::MAX));
            raw.extend_from_slice(record.key_id.as_bytes());
            raw.push(record.level.to_byte());
            raw.extend_from_slice(&record.number.0);
            raw.extend_from_slice(&record.day.to_be_bytes());
            raw.extend_from_slice(&record.mac);
        }
        let encoded = URL_SAFE_NO_PAD.encode(&raw);
        raw.zeroize();
        SecretString::new(encoded)
    }
}

impl Record {
    fn sign(
        ring: &SealingKeyRing,
        level: DeviceLevel,
        number: DeviceNumber,
        day: u32,
        person: Uuid,
    ) -> AuthResult<Self> {
        let key_id = ring.active_key_id().to_owned();
        let key = ring
            .derive_mac_key(&key_id, &[], MAC_PURPOSE)
            .ok_or_else(|| AuthError::SealingError("active sealing key missing".to_owned()))?;
        let tag = hmac::sign(&key, &signed_message(level, number, day, person));
        let mac = tag
            .as_ref()
            .try_into()
            .map_err(|_| AuthError::SealingError("unexpected signature length".to_owned()))?;
        Ok(Self {
            key_id,
            level,
            number,
            day,
            mac,
        })
    }

    /// One day ahead is allowed: clocks of two copies of the server may differ around midnight.
    fn is_live(&self, today: u32) -> bool {
        self.day <= today.saturating_add(1) && today.saturating_sub(self.day) <= DEVICE_MARK_DAYS
    }

    fn belongs_to(&self, ring: &SealingKeyRing, person: Uuid) -> bool {
        let message = signed_message(self.level, self.number, self.day, person);
        ring.derive_mac_key(&self.key_id, &[], MAC_PURPOSE)
            .is_some_and(|key| hmac::verify(&key, &message, &self.mac).is_ok())
    }
}

/// Every field has a fixed length, so nothing separates them.
fn signed_message(level: DeviceLevel, number: DeviceNumber, day: u32, person: Uuid) -> Vec<u8> {
    [
        &[level.to_byte()],
        number.0.as_slice(),
        &day.to_be_bytes(),
        person.as_bytes(),
    ]
    .concat()
}

fn day_of(now: DateTime<Utc>) -> Option<u32> {
    u32::try_from(now.timestamp().div_euclid(SECONDS_PER_DAY)).ok()
}
