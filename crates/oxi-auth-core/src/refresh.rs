//! Refresh token of a session: format and decision. No I/O, time is an argument.
//!
//! The session row holds one number. The token carries the session, a number and a signature.
//! Nothing about spent tokens is stored: an old token is recognised by its number.
//!
//! # Token
//!
//! Unpadded base64url of
//!
//! | Bytes | Field |
//! |---|---|
//! | 1 | format version, `1` |
//! | 1 + 1..=64 | length and ASCII id of the server key |
//! | 16 | session id |
//! | 8 | number, big-endian, from 1 |
//! | 32 | `HMAC-SHA256(mac_key, all bytes above \|\| origin of the row in UTF-8)` |
//!
//! `mac_key = HKDF-SHA256(ikm = server key, salt = refresh_salt of the row, info, 32 bytes)`, where
//! `info` is `u64(2) || u64(len) || "oxi-auth.refresh-token.v1" || u64(len) || key id`, all `u64`
//! big-endian. The database alone or the server key alone is not enough to build a token.
//!
//! With the key id `seal-v1` the token takes 87 characters, with the longest id 163, so it fits a
//! cookie. The same row and key always give the same token: a repeat returns the current token
//! without storing it.
//!
//! # Decision
//!
//! | Number in the token | Condition | Result |
//! |---|---|---|
//! | equal to the row | | [`Rotate`](RefreshDecision::Rotate), the row number grows by one |
//! | one less | at most 10 s since the rotation | [`Repeat`](RefreshDecision::Repeat), not counted |
//! | one less | at most 5 min and fewer than 3 counted repeats | [`Repeat`](RefreshDecision::Repeat), counted |
//! | one less | later, or the repeats are used up | [`Theft`](RefreshDecision::Theft) |
//! | smaller | | [`Theft`](RefreshDecision::Theft) |
//! | greater | | [`Refused`](RefreshDecision::Refused) |
//!
//! A wrong signature, an unknown key and another site are a [`RefreshRefusal`] before any decision,
//! and the session stays as it was: a stranger cannot close it.
//!
//! **Clock set back.** Up to 10 s behind the rotation counts as the first seconds: clocks of two
//! replicas differ, and five requests sent at once must not use up the repeats. Further behind, a
//! repeat is counted, so there are at most 3 of them however far the clock went. A clock set back
//! never closes a session by itself.
//!
//! # What the rule promises about a thief
//!
//! Let number `k` be rotated for the first time at `T`. Presenting `k` at `t` gives a live token
//! only if `t - T` is at most 5 minutes, the row number is still `k + 1`, and it is either within
//! the first 10 seconds or one of the 3 repeats. Any other presentation of `k` closes the session
//! for everybody. So two holders of one copy stay unnoticed only if in every round both came within
//! 5 minutes of each other.
//!
//! The honest limit: if a thief stole the live token and came first, and the phone came within the
//! same 5 minutes, both get the same new pair and the theft is not visible in this round. This is
//! the price of the repeat.
//!
//! # Server keys
//!
//! Any [`SealingKeyRing`] works. New tokens are signed with its active key, every key in the ring is
//! accepted, a revoked key is one that is no longer in the ring. To change the key, first add the
//! new one to the ring of every replica, then make it active; otherwise a replica that has not seen
//! it yet refuses a good token.
//!
//! # How a store uses it
//!
//! Order: lock the row, read the clock, decide, write, commit, also after a theft.
//!
//! ```sql
//! BEGIN ISOLATION LEVEL READ COMMITTED;
//!
//! SELECT origin, refresh_salt, refresh_counter, refresh_retries, rotated_at,
//!        revoked_at IS NOT NULL AS closed
//!   FROM session WHERE id = $1 FOR UPDATE;
//!
//! -- Rotate and Repeat: write the row from the decision
//! UPDATE session SET refresh_counter = $2, refresh_retries = $3, rotated_at = $4 WHERE id = $1;
//! -- Theft: close
//! UPDATE session SET revoked_at = $2, revoke_reason = $3 WHERE id = $1;
//!
//! COMMIT;
//! ```
//!
//! Of two refreshes at once the second waits on `FOR UPDATE`, then reads the row the first one
//! committed and becomes a repeat: exactly one rotation. This needs `READ COMMITTED`; under
//! `REPEATABLE READ` the second one fails with `40001`. Lock the session row alone and read person
//! and membership after it in their own statement: joined rows that are not locked keep the values
//! from before the wait. For the same reason the time is taken after the lock: `now()` of
//! PostgreSQL is the start of the transaction.
//!
//! ```
//! # use chrono::{TimeZone, Utc};
//! # use oxi_auth_core::refresh::{RefreshDecision, RefreshLimits, RefreshRow, RefreshToken};
//! # use oxi_auth_core::{AuthResult, OsEntropy, SealingKeyRing, SecretString};
//! # fn main() -> AuthResult<()> {
//! # let ring = SealingKeyRing::generate("seal-v1")?;
//! # let start = Utc.timestamp_nanos(0);
//! # let site = "https://a.example";
//! # let session_id = uuid::Uuid::now_v7();
//! # let mut saved = RefreshRow::open(session_id, site.to_owned(), &OsEntropy, start)?;
//! # let presented = saved.issue(&ring)?;
//! # let limits = RefreshLimits::default();
//! # let clock = || start;
//! // Every refusal and a theft leave the server as one and the same answer.
//! let Ok(token) = RefreshToken::parse(&presented) else { return Ok(()) };
//!
//! // 1. SELECT ... FOR UPDATE by `token.session_id()`, then `RefreshRow::from_stored`.
//! let row = saved.clone();
//! // 2. The clock, after the lock.
//! let now = clock();
//! // 3. The decision.
//! let decision = match row.verify(&token, &ring, site) {
//!     Ok(verified) => verified.decide(&limits, now),
//!     Err(refusal) => RefreshDecision::Refused(refusal),
//! };
//! let answer: Option<SecretString> = match decision {
//!     RefreshDecision::Rotate(next) | RefreshDecision::Repeat(next) => {
//!         let token = next.issue(&ring)?;
//!         saved = next; // UPDATE ... SET refresh_counter, refresh_retries, rotated_at
//!         Some(token)
//!     }
//!     RefreshDecision::Theft(theft) => {
//!         // UPDATE ... SET revoked_at, and the security event with `theft.session_id` and
//!         // `theft.reason.code()` in the same transaction.
//!         None
//!     }
//!     RefreshDecision::Refused(refusal) => None, // nothing is written to the session
//! };
//! // 4. COMMIT in every case. A rollback after a theft would bring the session back to life.
//! # assert!(answer.is_some());
//! # assert_eq!(saved.stored().counter, 2);
//! # Ok(())
//! # }
//! ```

use std::fmt;

use aws_lc_rs::hmac;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeDelta, Utc};
use uuid::Uuid;

use crate::clock::Entropy;
use crate::error::{AuthError, AuthResult};
use crate::secret::{SealingKeyRing, SecretBytes, SecretString};

/// Length of the random addition kept in the session row.
pub const REFRESH_SALT_LEN: usize = 32;

const FORMAT_VERSION: u8 = 1;
const MAC_PURPOSE: &str = "oxi-auth.refresh-token.v1";
const MAC_LEN: usize = 32;
/// Characters of a token with the longest key id: 122 bytes in base64url.
const MAX_TOKEN_CHARS: usize = 163;

const MAX_FREE_REPEAT: TimeDelta = TimeDelta::seconds(10);
const MAX_REPEAT_WINDOW: TimeDelta = TimeDelta::minutes(5);
const MAX_COUNTED_REPEATS: i16 = 3;

/// Time and count limits of a repeat. The defaults are also the ceiling: a project may only
/// tighten them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshLimits {
    free_repeat: TimeDelta,
    repeat_window: TimeDelta,
    counted_repeats: i16,
}

impl RefreshLimits {
    /// `free_repeat`: how long after a rotation repeats are not counted, up to 10 s.
    /// `repeat_window`: how long a repeat is possible at all, from `free_repeat` up to 5 min.
    /// `counted_repeats`: how many repeats fit between the two, up to 3.
    pub fn new(
        free_repeat: TimeDelta,
        repeat_window: TimeDelta,
        counted_repeats: i16,
    ) -> AuthResult<Self> {
        if !(TimeDelta::zero()..=MAX_FREE_REPEAT).contains(&free_repeat) {
            return Err(AuthError::InvalidConfig(
                "uncounted refresh repeats must last 0..=10 seconds".to_owned(),
            ));
        }
        if !(free_repeat..=MAX_REPEAT_WINDOW).contains(&repeat_window) {
            return Err(AuthError::InvalidConfig(
                "refresh repeat window must be between the uncounted seconds and 5 minutes"
                    .to_owned(),
            ));
        }
        if !(0..=MAX_COUNTED_REPEATS).contains(&counted_repeats) {
            return Err(AuthError::InvalidConfig(
                "counted refresh repeats must be 0..=3".to_owned(),
            ));
        }
        Ok(Self {
            free_repeat,
            repeat_window,
            counted_repeats,
        })
    }
}

impl Default for RefreshLimits {
    fn default() -> Self {
        Self {
            free_repeat: MAX_FREE_REPEAT,
            repeat_window: MAX_REPEAT_WINDOW,
            counted_repeats: MAX_COUNTED_REPEATS,
        }
    }
}

/// Refresh fields of a session row, as they are stored.
#[derive(Debug, Clone)]
pub struct StoredRefresh {
    pub session_id: Uuid,
    /// Address of the site the session was issued for. Compared byte for byte.
    pub origin: String,
    pub salt: SecretBytes,
    /// Number of the live token.
    pub counter: i64,
    /// Counted repeats since the last rotation.
    pub retries: i16,
    pub rotated_at: DateTime<Utc>,
    /// The session is revoked.
    pub closed: bool,
}

/// Checked refresh fields of one session row.
#[derive(Debug, Clone)]
pub struct RefreshRow(StoredRefresh);

impl RefreshRow {
    /// Fields of a new session. Its first token is [`issue`](Self::issue) of this row.
    pub fn open(
        session_id: Uuid,
        origin: String,
        entropy: &impl Entropy,
        now: DateTime<Utc>,
    ) -> AuthResult<Self> {
        let mut salt = vec![0u8; REFRESH_SALT_LEN];
        entropy.fill_bytes(&mut salt);
        Self::from_stored(StoredRefresh {
            session_id,
            origin,
            salt: SecretBytes::new(salt),
            counter: 1,
            retries: 0,
            rotated_at: now,
            closed: false,
        })
    }

    /// Fields read from the database.
    pub fn from_stored(stored: StoredRefresh) -> AuthResult<Self> {
        let broken = if stored.origin.is_empty() {
            "origin is empty"
        } else if stored.salt.len() != REFRESH_SALT_LEN {
            "refresh salt must be 32 bytes"
        } else if !(1..i64::MAX).contains(&stored.counter) {
            "refresh counter is out of range"
        } else if !(0..=MAX_COUNTED_REPEATS).contains(&stored.retries) {
            "refresh retries are out of range"
        } else {
            return Ok(Self(stored));
        };
        Err(AuthError::Serialization(format!("session row: {broken}")))
    }

    pub fn stored(&self) -> &StoredRefresh {
        &self.0
    }

    /// The live token of this row, signed with the active key of `ring`.
    pub fn issue(&self, ring: &SealingKeyRing) -> AuthResult<SecretString> {
        let key_id = ring.active_key_id();
        let key = self
            .mac_key(ring, key_id)
            .ok_or_else(|| AuthError::SealingError("active sealing key missing".to_owned()))?;
        let key_id_len = u8::try_from(key_id.len())
            .map_err(|_| AuthError::SealingError("sealing key id is too long".to_owned()))?;

        let mut token = vec![FORMAT_VERSION, key_id_len];
        token.extend_from_slice(key_id.as_bytes());
        token.extend_from_slice(self.0.session_id.as_bytes());
        token.extend_from_slice(&self.0.counter.to_be_bytes());
        let mac = hmac::sign(&key, &self.signed_message(&token));
        token.extend_from_slice(mac.as_ref());
        let token = SecretBytes::new(token);
        Ok(SecretString::new(
            URL_SAFE_NO_PAD.encode(token.expose_secret()),
        ))
    }

    /// Check that the server issued `token` for this session and for the site `request_origin`.
    pub fn verify(
        &self,
        token: &RefreshToken,
        ring: &SealingKeyRing,
        request_origin: &str,
    ) -> Result<VerifiedRefresh<'_>, RefreshRefusal> {
        let key = self
            .mac_key(ring, &token.key_id)
            .ok_or(RefreshRefusal::UnknownKey)?;
        // `hmac::verify` compares in constant time.
        if token.session_id != self.0.session_id
            || hmac::verify(
                &key,
                &self.signed_message(&token.body),
                token.mac.expose_secret(),
            )
            .is_err()
        {
            return Err(RefreshRefusal::BadSignature);
        }
        if request_origin != self.0.origin {
            return Err(RefreshRefusal::OtherSite);
        }
        Ok(VerifiedRefresh {
            row: self,
            counter: token.counter,
        })
    }

    fn mac_key(&self, ring: &SealingKeyRing, key_id: &str) -> Option<hmac::Key> {
        ring.derive_mac_key(key_id, self.0.salt.expose_secret(), MAC_PURPOSE)
    }

    /// The body knows its own length, so the origin after it needs no separator.
    fn signed_message(&self, body: &[u8]) -> Vec<u8> {
        [body, self.0.origin.as_bytes()].concat()
    }
}

/// A token of the right shape. Its signature is not checked yet: use the session id only to find
/// the row.
#[derive(Clone)]
pub struct RefreshToken {
    key_id: String,
    session_id: Uuid,
    counter: i64,
    body: Vec<u8>,
    mac: SecretBytes,
}

impl RefreshToken {
    pub fn parse(token: &SecretString) -> Result<Self, RefreshRefusal> {
        Self::read(token.expose_secret()).ok_or(RefreshRefusal::Malformed)
    }

    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    fn read(token: &str) -> Option<Self> {
        if token.len() > MAX_TOKEN_CHARS {
            return None;
        }
        let raw = SecretBytes::new(URL_SAFE_NO_PAD.decode(token).ok()?);
        let (body, mac) = raw.expose_secret().split_last_chunk::<MAC_LEN>()?;
        let (&[version, key_id_len], rest) = body.split_first_chunk::<2>()?;
        if version != FORMAT_VERSION {
            return None;
        }
        let (key_id, rest) = rest.split_at_checked(usize::from(key_id_len))?;
        let (session_id, counter) = rest.split_first_chunk::<16>()?;
        let counter = i64::from_be_bytes(counter.try_into().ok()?);
        if counter < 1 {
            return None;
        }
        Some(Self {
            key_id: str::from_utf8(key_id).ok()?.to_owned(),
            session_id: Uuid::from_bytes(*session_id),
            counter,
            body: body.to_vec(),
            mac: SecretBytes::new(mac.to_vec()),
        })
    }
}

impl fmt::Debug for RefreshToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RefreshToken([REDACTED])")
    }
}

/// A token the server issued for exactly this row and site.
#[derive(Debug)]
pub struct VerifiedRefresh<'row> {
    row: &'row RefreshRow,
    counter: i64,
}

impl VerifiedRefresh<'_> {
    /// Decide by the number, the row and `now`, taken after the row was locked.
    pub fn decide(&self, limits: &RefreshLimits, now: DateTime<Utc>) -> RefreshDecision {
        let row = &self.row.0;
        if row.closed {
            return RefreshDecision::Refused(RefreshRefusal::Closed);
        }
        match row.counter.checked_sub(self.counter) {
            None => RefreshDecision::Refused(RefreshRefusal::AheadOfSession),
            Some(..0) => RefreshDecision::Refused(RefreshRefusal::AheadOfSession),
            Some(0) => {
                let Some(next_counter) = row.counter.checked_add(1) else {
                    return RefreshDecision::Refused(RefreshRefusal::Closed);
                };
                RefreshDecision::Rotate(RefreshRow(StoredRefresh {
                    counter: next_counter,
                    retries: 0,
                    rotated_at: now,
                    ..row.clone()
                }))
            }
            Some(1) => self.repeat(limits, now - row.rotated_at),
            Some(2..) => self.theft(RefreshTheftReason::OldToken),
        }
    }

    /// `elapsed` is negative when the clock went back since the rotation.
    fn repeat(&self, limits: &RefreshLimits, elapsed: TimeDelta) -> RefreshDecision {
        let row = &self.row.0;
        let within_free = -limits.free_repeat <= elapsed && elapsed <= limits.free_repeat;
        if within_free {
            RefreshDecision::Repeat(self.row.clone())
        } else if elapsed > limits.repeat_window {
            self.theft(RefreshTheftReason::LateRepeat)
        } else if row.retries >= limits.counted_repeats {
            self.theft(RefreshTheftReason::TooManyRepeats)
        } else {
            RefreshDecision::Repeat(RefreshRow(StoredRefresh {
                retries: row.retries.saturating_add(1),
                ..row.clone()
            }))
        }
    }

    fn theft(&self, reason: RefreshTheftReason) -> RefreshDecision {
        RefreshDecision::Theft(RefreshTheft {
            session_id: self.row.0.session_id,
            reason,
        })
    }
}

/// What to do with the session. Outside the server a theft and a refusal must look the same.
#[derive(Debug, Clone)]
pub enum RefreshDecision {
    /// Save the row and answer with a new pair. The refresh token is `issue` of this row.
    Rotate(RefreshRow),
    /// The phone lost the answer. Save the row and answer with the same refresh token again:
    /// `issue` of this row.
    Repeat(RefreshRow),
    /// Close the session and record a security event, then commit.
    Theft(RefreshTheft),
    /// Answer with an error, leave the session as it is.
    Refused(RefreshRefusal),
}

/// A spent token was used again: a security event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshTheft {
    pub session_id: Uuid,
    pub reason: RefreshTheftReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshTheftReason {
    /// The previous token after the repeat window.
    LateRepeat,
    /// The previous token when the counted repeats are used up.
    TooManyRepeats,
    /// A token older than the previous one.
    OldToken,
    /// The session belongs to the web server of a project, and somebody else had its token. The
    /// store finds it, not [`VerifiedRefresh::decide`].
    OtherSender,
}

impl RefreshTheftReason {
    /// Stable code for the audit log.
    pub fn code(self) -> &'static str {
        match self {
            Self::LateRepeat => "late_repeat",
            Self::TooManyRepeats => "too_many_repeats",
            Self::OldToken => "old_token",
            Self::OtherSender => "other_sender",
        }
    }
}

/// Why a token was not accepted. For the audit log only, never for the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshRefusal {
    /// Not a token of a known format.
    Malformed,
    /// The key is not in the ring: revoked, or not delivered to this replica yet.
    UnknownKey,
    BadSignature,
    /// The session was issued for another site.
    OtherSite,
    /// The session was closed before.
    Closed,
    /// Signed by the server, but the row has a smaller number: the database went back in time.
    AheadOfSession,
    /// The store has no such session. This and the ones below are found by the store.
    Unknown,
    Expired,
    /// The person, the membership, or a place is stopped, or somebody was signed out since.
    NotLive,
}

impl RefreshRefusal {
    /// Stable code for the audit log.
    pub fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::UnknownKey => "unknown_key",
            Self::BadSignature => "bad_signature",
            Self::OtherSite => "other_site",
            Self::Closed => "closed",
            Self::AheadOfSession => "ahead_of_session",
            Self::Unknown => "unknown_session",
            Self::Expired => "expired",
            Self::NotLive => "not_live",
        }
    }
}
