//! Whose key it is, and changing keys without a pause.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use thiserror::Error;
use uuid::Uuid;

use super::event::{KeyChange, KeyEvent};
use super::text::{KeyCode, KeyDigest, NewKey, Purpose};
use crate::delegation::Actor;

/// The old key and the new one. More would hide a forgotten key.
pub const MAX_LIVE_KEYS: usize = 2;
/// The longest time the old key works after its replacement.
pub const MAX_OVERLAP_DAYS: i64 = 30;

/// Who comes in with the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "holder", rename_all = "snake_case")]
pub enum Holder {
    Agent {
        organization: Uuid,
        agent: Uuid,
    },
    Service {
        organization: Uuid,
        service: Uuid,
    },
    /// Us. Belongs to the project and to no organization.
    Operator,
}

impl Holder {
    pub fn purpose(&self) -> Purpose {
        match self {
            Self::Agent { .. } => Purpose::Agent,
            Self::Service { .. } => Purpose::Service,
            Self::Operator => Purpose::Operator,
        }
    }
}

/// Whether the agent or the service may work at all. A status this version does not know stops it.
/// Operator is always active: it is switched off by revoking its keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HolderStatus {
    Active,
    Disabled,
    Unrecognized,
}

impl From<&str> for HolderStatus {
    fn from(code: &str) -> Self {
        match code {
            "active" => Self::Active,
            "disabled" => Self::Disabled,
            _ => Self::Unrecognized,
        }
    }
}

/// A key as a list shows it: enough to find it and nothing to sign in with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyRow {
    pub id: Uuid,
    pub code: KeyCode,
    #[serde(flatten)]
    pub holder: Holder,
    pub created_at: DateTime<Utc>,
    /// The key works until this moment, the moment itself excluded. `None` means without an end.
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    /// Exact to a minute, see [`super::Admitted::used_at`].
    pub last_used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    Live,
    Expired,
    Revoked,
}

impl KeyRow {
    pub fn state(&self, now: DateTime<Utc>) -> KeyState {
        if self.revoked_at.is_some() {
            KeyState::Revoked
        } else if self.expires_at.is_some_and(|end| end <= now) {
            KeyState::Expired
        } else {
            KeyState::Live
        }
    }

    pub fn is_live(&self, now: DateTime<Utc>) -> bool {
        self.state(now) == KeyState::Live
    }

    /// The key with one more end. Ends only shorten its life, in whatever order they are read.
    #[must_use]
    pub fn ended(mut self, end: &KeyEnd) -> Self {
        let field = match end.reason {
            KeyEndReason::Replaced => &mut self.expires_at,
            KeyEndReason::Revoked => &mut self.revoked_at,
        };
        *field = Some(field.map_or(end.works_until, |known| known.min(end.works_until)));
        self
    }
}

/// Why a key works no longer than until a moment.
///
/// A row of its own that is only added: the row of the key never changes. So no mistake revives a
/// revoked key or gives an old one more time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct KeyEnd {
    pub key: Uuid,
    pub works_until: DateTime<Utc>,
    pub reason: KeyEndReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyEndReason {
    Replaced,
    Revoked,
}

impl KeyEndReason {
    /// The code in the storage.
    pub fn code(self) -> &'static str {
        match self {
            Self::Replaced => "replaced",
            Self::Revoked => "revoked",
        }
    }
}

/// A key with its digest, read only to check a presented one.
#[derive(Debug, Clone)]
pub struct StoredKey {
    pub row: KeyRow,
    pub digest: KeyDigest,
    pub holder_status: HolderStatus,
}

/// Why a key is not changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error, Serialize)]
#[serde(tag = "refusal", rename_all = "snake_case")]
pub enum KeyChangeError {
    #[error("the holder is disabled")]
    HolderDisabled,
    #[error("two keys work already: revoke one of them first")]
    TooManyKeys,
    #[error("the end of the term has passed")]
    TermIsOver,
    #[error("the old key works between 0 and {MAX_OVERLAP_DAYS} days longer")]
    WrongOverlap,
    /// Also the answer about a key of another holder.
    #[error("there is no such key")]
    NoSuchKey,
    #[error("the key does not work any more, so there is nothing to replace")]
    KeyIsOver,
    #[error("a key of another holder is among the rows")]
    MixedHolders,
}

/// Everything to write and to show after issuing.
#[derive(Debug, Clone)]
pub struct IssuedKey {
    pub row: KeyRow,
    pub key: NewKey,
    pub event: KeyEvent,
}

/// Everything to write and to show after replacing.
#[derive(Debug, Clone)]
pub struct ReplacedKey {
    pub new: IssuedKey,
    pub old_end: KeyEnd,
}

/// Everything to write after a revocation.
#[derive(Debug, Clone)]
pub struct RevokedKey {
    pub end: KeyEnd,
    pub event: KeyEvent,
}

/// All keys of one holder, read in its queue.
#[derive(Debug, Clone)]
pub struct HolderKeys {
    holder: Holder,
    status: HolderStatus,
    keys: Vec<KeyRow>,
}

impl HolderKeys {
    pub fn new(
        holder: Holder,
        status: HolderStatus,
        keys: Vec<KeyRow>,
    ) -> Result<Self, KeyChangeError> {
        if keys.iter().any(|key| key.holder != holder) {
            return Err(KeyChangeError::MixedHolders);
        }
        Ok(Self {
            holder,
            status,
            keys,
        })
    }

    /// Issues one more key. `id` is the number of the new row.
    pub fn issue(
        &self,
        id: Uuid,
        expires_at: Option<DateTime<Utc>>,
        by: Actor,
        now: DateTime<Utc>,
    ) -> Result<IssuedKey, KeyChangeError> {
        self.may_get_a_key(&self.keys, expires_at, now)?;
        Ok(self.make(id, expires_at, None, by, now))
    }

    /// Issues a key instead of `old`, which works for `overlap` longer. With no overlap it is
    /// revoked in the same decision: so a leaked key is replaced without a pause.
    pub fn replace(
        &self,
        old: Uuid,
        id: Uuid,
        expires_at: Option<DateTime<Utc>>,
        overlap: Duration,
        by: Actor,
        now: DateTime<Utc>,
    ) -> Result<ReplacedKey, KeyChangeError> {
        if overlap < Duration::zero() || overlap > Duration::days(MAX_OVERLAP_DAYS) {
            return Err(KeyChangeError::WrongOverlap);
        }
        let old = self.find(old)?;
        if !old.is_live(now) {
            return Err(KeyChangeError::KeyIsOver);
        }
        let old_end = KeyEnd {
            key: old.id,
            works_until: now
                .checked_add_signed(overlap)
                .unwrap_or(DateTime::<Utc>::MAX_UTC),
            reason: if overlap.is_zero() {
                KeyEndReason::Revoked
            } else {
                KeyEndReason::Replaced
            },
        };
        let old = old.clone().ended(&old_end);
        let after: Vec<KeyRow> = self
            .keys
            .iter()
            .map(|key| if key.id == old.id { &old } else { key })
            .cloned()
            .collect();
        self.may_get_a_key(&after, expires_at, now)?;
        Ok(ReplacedKey {
            new: self.make(id, expires_at, Some(&old), by, now),
            old_end,
        })
    }

    /// The key stops working on the next call. `None` when it was revoked before.
    pub fn revoke(
        &self,
        key: Uuid,
        by: Actor,
        now: DateTime<Utc>,
    ) -> Result<Option<RevokedKey>, KeyChangeError> {
        let known = self.find(key)?;
        if known.revoked_at.is_some() {
            return Ok(None);
        }
        Ok(Some(RevokedKey {
            end: KeyEnd {
                key,
                works_until: now,
                reason: KeyEndReason::Revoked,
            },
            event: KeyEvent::new(known, KeyChange::Revoked, by, now),
        }))
    }

    fn find(&self, key: Uuid) -> Result<&KeyRow, KeyChangeError> {
        self.keys
            .iter()
            .find(|known| known.id == key)
            .ok_or(KeyChangeError::NoSuchKey)
    }

    fn may_get_a_key(
        &self,
        others: &[KeyRow],
        expires_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<(), KeyChangeError> {
        if self.status != HolderStatus::Active {
            return Err(KeyChangeError::HolderDisabled);
        }
        if expires_at.is_some_and(|end| end <= now) {
            return Err(KeyChangeError::TermIsOver);
        }
        if others.iter().filter(|key| key.is_live(now)).count() >= MAX_LIVE_KEYS {
            return Err(KeyChangeError::TooManyKeys);
        }
        Ok(())
    }

    fn make(
        &self,
        id: Uuid,
        expires_at: Option<DateTime<Utc>>,
        instead_of: Option<&KeyRow>,
        by: Actor,
        now: DateTime<Utc>,
    ) -> IssuedKey {
        let key = NewKey::generate(self.holder.purpose());
        let row = KeyRow {
            id,
            code: key.code.clone(),
            holder: self.holder,
            created_at: now,
            expires_at,
            revoked_at: None,
            last_used_at: None,
        };
        let change = match instead_of {
            None => KeyChange::Issued { expires_at },
            Some(old) => KeyChange::Replaced {
                expires_at,
                old: old.id,
                old_works_until: old.revoked_at.or(old.expires_at),
            },
        };
        IssuedKey {
            event: KeyEvent::new(&row, change, by, now),
            row,
            key,
        }
    }
}
