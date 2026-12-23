//! Getting an account back: a new password after a code by email, and a new address in place of a
//! lost one with the help of an employee.
//!
//! An account belongs to a person and not to an organization, so an employee helps only somebody who
//! takes part nowhere else: otherwise they would walk into another organization through it.
//!
//! An organization may ask that somebody of its own confirms every new password. Then the person
//! signs in there only after that, and everywhere else as usual.
//!
//! A recovery ends every session, opens none, and leaves old second factors alone. Under the
//! "older wins over newer" rule, a fresh entrance cannot immediately remove an older one,
//! and recovery can clean up entrances and second factors added after the recovery address and
//! within [`OLDER_WINS_GRACE`].

use std::fmt;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use ts_rs::TS;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::audit::AuditActor;
use crate::contact::{Contact, ContactKind};
use crate::error::{AuthError, AuthResult};
use crate::one_time::{ClaimedAddress, one_time_record, record_hash};
use crate::secret::{ZeroizedString, prefixed_random_zeroized};

/// How long a person has for choosing a new password after the code was right.
pub const RECOVERY_PASS_TTL: TimeDelta = TimeDelta::minutes(10);

/// Cooling-off period for the "older wins over newer" rule:
/// - A fresh entrance (added within this window) can be removed immediately while another
///   non-leaving entrance remains.
/// - An older entrance (added at least this long ago) can be removed immediately only when
///   confirmed by a second factor older than this window; otherwise removal is scheduled for
///   `now + OLDER_WINS_GRACE`.
/// - Account recovery can remove entrances and second factors added within this window (and after
///   the recovery contact).
pub const OLDER_WINS_GRACE: TimeDelta = TimeDelta::days(7);

/// Which cryptographic second factors confirmed a request to remove an entrance.
///
/// Only a factor older than [`OLDER_WINS_GRACE`] permits immediate removal of an entrance that is
/// itself older than [`OLDER_WINS_GRACE`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RemovalProof {
    pub totp: bool,
    pub passkey: bool,
}

impl RemovalProof {
    /// Extract `totp` and `passkey` confirmations from a session's `amr` methods.
    #[must_use]
    pub fn from_amr(amr: &[String]) -> Self {
        Self {
            totp: amr.iter().any(|method| method == "totp"),
            passkey: amr.iter().any(|method| method == "passkey"),
        }
    }
}

/// Snapshot of the target entrance, remaining non-leaving entrances, and active second factors
/// when deciding whether removing one entrance happens immediately or waits out
/// [`OLDER_WINS_GRACE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntranceSnapshot {
    /// Timestamp (`verified_at` for proved contacts, `linked_at` for external accounts) of the
    /// entrance being removed.
    pub target_added_at: DateTime<Utc>,
    /// Number of OTHER active `sign_in` entrances not currently scheduled to leave.
    pub other_entrances: usize,
    /// Activation time of the active TOTP credential, if enrolled.
    pub totp_activated_at: Option<DateTime<Utc>>,
    /// Creation times of every active (non-revoked) passkey.
    pub passkey_created_at: Vec<DateTime<Utc>>,
}

/// Outcome of asking to remove a proved contact or external account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalOutcome {
    /// Removed immediately.
    Removed,
    /// Scheduled to leave automatically at `leaves_at` unless cancelled first.
    Scheduled { leaves_at: DateTime<Utc> },
}

/// Pure "older wins over newer" decision for removing a proved contact or external account.
///
/// - Refuses with [`AuthError::LastAuthMethodGuard`] when no other non-leaving entrance remains.
/// - Allows immediate removal when the entrance being removed is fresh
///   (`target_added_at > now - OLDER_WINS_GRACE`), because a newly added entrance has not yet
///   matured into a protected owner entrance.
/// - For an older entrance (`target_added_at <= now - OLDER_WINS_GRACE`), allows immediate
///   removal ONLY when confirmed by a TOTP older than [`OLDER_WINS_GRACE`], or when confirmed by
///   a passkey and ALL active passkeys are older than [`OLDER_WINS_GRACE`] (because `amr` records
///   only `"passkey"`, not which specific key was used).
/// - Otherwise schedules removal for `now + OLDER_WINS_GRACE`.
pub fn decide_removal(
    snapshot: &EntranceSnapshot,
    proof: RemovalProof,
    now: DateTime<Utc>,
) -> AuthResult<RemovalOutcome> {
    if snapshot.other_entrances == 0 {
        return Err(AuthError::LastAuthMethodGuard);
    }
    let cutoff = now - OLDER_WINS_GRACE;
    let target_is_fresh = snapshot.target_added_at > cutoff;
    let older_totp = proof.totp
        && snapshot
            .totp_activated_at
            .is_some_and(|activated_at| activated_at <= cutoff);
    let older_passkeys = proof.passkey
        && !snapshot.passkey_created_at.is_empty()
        && snapshot
            .passkey_created_at
            .iter()
            .all(|created_at| *created_at <= cutoff);
    if target_is_fresh || older_totp || older_passkeys {
        Ok(RemovalOutcome::Removed)
    } else {
        Ok(RemovalOutcome::Scheduled {
            leaves_at: now + OLDER_WINS_GRACE,
        })
    }
}

/// Which address opened a password recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecoveryOrigin {
    /// Proved by a code to this verified contact of the person. Only items added strictly after
    /// this contact AND within [`OLDER_WINS_GRACE`] can be removed during recovery.
    OwnContact { contact_id: Uuid },
    /// Opened right after an employee or operator replaced a lost contact with `contact_id`.
    /// Because `contact_id` was just added, everything added within [`OLDER_WINS_GRACE`] except
    /// `contact_id` itself can be removed.
    ReplacedContact { contact_id: Uuid },
}

impl RecoveryOrigin {
    #[must_use]
    pub const fn contact_id(self) -> Uuid {
        match self {
            Self::OwnContact { contact_id } | Self::ReplacedContact { contact_id } => contact_id,
        }
    }
}

/// Compute the cutoff timestamp for "remove what was added after me" during recovery.
///
/// An item is removable iff `added_at > cutoff` (and its id is not `origin.contact_id()`).
#[must_use]
pub fn recent_additions_cutoff(
    origin: RecoveryOrigin,
    contact_added_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> DateTime<Utc> {
    let grace_cutoff = now - OLDER_WINS_GRACE;
    match origin {
        RecoveryOrigin::OwnContact { .. } => contact_added_at.max(grace_cutoff),
        RecoveryOrigin::ReplacedContact { .. } => grace_cutoff,
    }
}

/// Whether an item added at `added_at` counts as a recent addition relative to `cutoff`.
#[must_use]
pub fn is_recent_addition(added_at: DateTime<Utc>, cutoff: DateTime<Utc>) -> bool {
    added_at > cutoff
}

/// An entrance or second factor added recently that a person can choose to remove during account
/// recovery.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RecentAddition {
    Contact {
        #[schema(value_type = String)]
        #[ts(type = "\"email\" | \"phone\"")]
        contact_kind: ContactKind,
        /// Masked address without its middle.
        masked: String,
        added_at: DateTime<Utc>,
    },
    ExternalAccount {
        provider: String,
        added_at: DateTime<Utc>,
    },
    Passkey {
        added_at: DateTime<Utc>,
    },
    Totp {
        added_at: DateTime<Utc>,
    },
}

impl RecentAddition {
    #[must_use]
    pub const fn added_at(&self) -> DateTime<Utc> {
        match self {
            Self::Contact { added_at, .. }
            | Self::ExternalAccount { added_at, .. }
            | Self::Passkey { added_at }
            | Self::Totp { added_at } => *added_at,
        }
    }
}

impl fmt::Debug for RecentAddition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contact {
                contact_kind,
                added_at,
                ..
            } => f
                .debug_struct("RecentAddition::Contact")
                .field("contact_kind", contact_kind)
                .field("added_at", added_at)
                .finish_non_exhaustive(),
            Self::ExternalAccount { provider, added_at } => f
                .debug_struct("RecentAddition::ExternalAccount")
                .field("provider", provider)
                .field("added_at", added_at)
                .finish(),
            Self::Passkey { added_at } => f
                .debug_struct("RecentAddition::Passkey")
                .field("added_at", added_at)
                .finish(),
            Self::Totp { added_at } => f
                .debug_struct("RecentAddition::Totp")
                .field("added_at", added_at)
                .finish(),
        }
    }
}

/// The right to choose a new password, once. The browser holds its token.
#[derive(Clone, Serialize, Deserialize)]
pub struct RecoveryPass {
    token: ZeroizedString,
    /// Where the person has asked for it.
    pub tenant_id: Uuid,
    pub person_id: Uuid,
    /// The verified address that opened this recovery (own address or employee-replaced address).
    /// Checked again inside `reset_password` under the person lock and used to bound "remove what
    /// was added after me".
    pub origin: RecoveryOrigin,
    /// The organization whose employee has just made sure that this is the person. It does not
    /// have to confirm the new password once more.
    pub confirmed_by: Option<Uuid>,
    expires_at: DateTime<Utc>,
}

one_time_record!(RecoveryPass, "recovery_pass", token, |pass| Some(
    pass.person_id
));

impl fmt::Debug for RecoveryPass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryPass([REDACTED])")
    }
}

impl RecoveryPass {
    /// For the room that has just checked a code sent to `origin.contact_id()` of this person.
    #[must_use]
    pub fn new(
        tenant_id: Uuid,
        person_id: Uuid,
        origin: RecoveryOrigin,
        confirmed_by: Option<Uuid>,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            token: prefixed_random_zeroized("rec_", 32),
            tenant_id,
            person_id,
            origin,
            confirmed_by,
            expires_at: now
                .checked_add_signed(RECOVERY_PASS_TTL)
                .unwrap_or(DateTime::<Utc>::MAX_UTC),
        }
    }

    /// Confirmed contact that proved this recovery.
    #[must_use]
    pub const fn contact_id(&self) -> Uuid {
        self.origin.contact_id()
    }

    pub fn token(&self) -> &str {
        self.token.as_str()
    }

    /// Key of the stored record.
    #[must_use]
    pub fn id_hash(token: &str) -> String {
        record_hash::<Self>(token)
    }

    /// Read what the store has given up for a token.
    pub fn redeem(payload: serde_json::Value) -> AuthResult<Self> {
        serde_json::from_value(payload).map_err(|e| AuthError::Serialization(e.to_string()))
    }
}

/// Who has made sure that this is the person.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Helper {
    /// An employee. They help only people who take part in no other organization: the account is
    /// one for all of them, and this one must not decide for the others.
    Employee { tenant_id: Uuid, person_id: Uuid },
    /// Somebody above all organizations: the project itself, Operator, or a command of the server.
    Above(AuditActor),
}

/// A new address or phone number in place of one the person has lost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactReplacement {
    pub person_id: Uuid,
    /// Number of the lost contact. It stops signing in and gets a letter about it.
    pub lost: Uuid,
    new: ClaimedAddress,
    pub helper: Helper,
    /// The person has typed a code from a letter to the new address. An employee cannot replace an
    /// address without it. There is no code for a phone number yet.
    pub proved_by_code: bool,
}

impl ContactReplacement {
    #[must_use]
    pub fn new(person_id: Uuid, lost: Uuid, new: &Contact, helper: Helper) -> Self {
        Self {
            person_id,
            lost,
            new: new.into(),
            helper,
            proved_by_code: false,
        }
    }

    pub fn contact(&self) -> AuthResult<Contact> {
        self.new.clone().try_into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(days_ago: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap() - TimeDelta::days(days_ago)
    }

    #[test]
    fn removal_refuses_when_no_other_entrance_remains() {
        let now = t(0);
        let snap = EntranceSnapshot {
            target_added_at: t(1),
            other_entrances: 0,
            totp_activated_at: Some(t(30)),
            passkey_created_at: vec![t(30)],
        };
        let proof = RemovalProof {
            totp: true,
            passkey: true,
        };
        assert!(matches!(
            decide_removal(&snap, proof, now),
            Err(AuthError::LastAuthMethodGuard)
        ));
    }

    #[test]
    fn fresh_target_entrance_is_removed_immediately_when_another_remains() {
        let now = t(0);
        let snap = EntranceSnapshot {
            target_added_at: now - OLDER_WINS_GRACE + TimeDelta::seconds(1),
            other_entrances: 1,
            totp_activated_at: None,
            passkey_created_at: Vec::new(),
        };
        assert_eq!(
            decide_removal(&snap, RemovalProof::default(), now).unwrap(),
            RemovalOutcome::Removed
        );
    }

    #[test]
    fn old_target_entrance_defers_for_seven_days_even_when_other_entrances_remain() {
        let now = t(0);
        // Even at the exact 7-day boundary or 30 days old with multiple other entrances, removing
        // an old entrance without mature 2FA MUST wait out the full 7-day grace period.
        for age in [now - OLDER_WINS_GRACE, t(30)] {
            let snap = EntranceSnapshot {
                target_added_at: age,
                other_entrances: 2,
                totp_activated_at: None,
                passkey_created_at: Vec::new(),
            };
            assert_eq!(
                decide_removal(&snap, RemovalProof::default(), now).unwrap(),
                RemovalOutcome::Scheduled {
                    leaves_at: now + OLDER_WINS_GRACE
                }
            );
        }
    }

    #[test]
    fn mature_totp_confirmation_allows_immediate_removal_but_fresh_totp_does_not() {
        let now = t(0);
        let base = EntranceSnapshot {
            target_added_at: t(30),
            other_entrances: 1,
            totp_activated_at: Some(t(8)),
            passkey_created_at: Vec::new(),
        };
        // Without TOTP in amr, an enrolled old TOTP does not bypass the grace period.
        assert_eq!(
            decide_removal(&base, RemovalProof::default(), now).unwrap(),
            RemovalOutcome::Scheduled {
                leaves_at: now + OLDER_WINS_GRACE
            }
        );
        // With TOTP in amr and old TOTP, removal is immediate.
        let with_totp = RemovalProof::from_amr(&["pwd".to_owned(), "totp".to_owned()]);
        assert_eq!(
            decide_removal(&base, with_totp, now).unwrap(),
            RemovalOutcome::Removed
        );
        // Fresh TOTP (added by thief 2 days ago) cannot bypass the grace period.
        let fresh_totp = EntranceSnapshot {
            totp_activated_at: Some(t(2)),
            ..base
        };
        assert_eq!(
            decide_removal(&fresh_totp, with_totp, now).unwrap(),
            RemovalOutcome::Scheduled {
                leaves_at: now + OLDER_WINS_GRACE
            }
        );
    }

    #[test]
    fn passkey_confirmation_requires_every_active_passkey_to_be_mature() {
        let now = t(0);
        let with_passkey = RemovalProof::from_amr(&["passkey".to_owned()]);
        // All active passkeys older than 7 days -> immediate.
        let all_old = EntranceSnapshot {
            target_added_at: t(30),
            other_entrances: 1,
            totp_activated_at: None,
            passkey_created_at: vec![t(30), t(7)],
        };
        assert_eq!(
            decide_removal(&all_old, with_passkey, now).unwrap(),
            RemovalOutcome::Removed
        );
        // One fresh passkey added by thief next to an old one -> deferred!
        let mixed = EntranceSnapshot {
            passkey_created_at: vec![t(30), t(1)],
            ..all_old.clone()
        };
        assert_eq!(
            decide_removal(&mixed, with_passkey, now).unwrap(),
            RemovalOutcome::Scheduled {
                leaves_at: now + OLDER_WINS_GRACE
            }
        );
        // No active passkeys at all -> deferred.
        let none = EntranceSnapshot {
            passkey_created_at: Vec::new(),
            ..all_old
        };
        assert_eq!(
            decide_removal(&none, with_passkey, now).unwrap(),
            RemovalOutcome::Scheduled {
                leaves_at: now + OLDER_WINS_GRACE
            }
        );
    }

    #[test]
    fn recent_additions_cutoff_enforces_older_wins_and_seven_day_cap() {
        let now = t(0);
        let id = Uuid::now_v7();
        // Owner's 30-day-old email: cutoff is capped at 7 days ago, so 10-day-old 2FA stays safe.
        let old_owner =
            recent_additions_cutoff(RecoveryOrigin::OwnContact { contact_id: id }, t(30), now);
        assert_eq!(old_owner, t(7));
        assert!(is_recent_addition(t(1), old_owner));
        assert!(!is_recent_addition(t(7), old_owner));
        assert!(!is_recent_addition(t(10), old_owner));

        // Thief's 1-day-old email: cutoff is 1 day ago, so owner's 3-day-old email/2FA stays safe.
        let fresh_thief =
            recent_additions_cutoff(RecoveryOrigin::OwnContact { contact_id: id }, t(1), now);
        assert_eq!(fresh_thief, t(1));
        assert!(!is_recent_addition(t(3), fresh_thief));
        assert!(!is_recent_addition(t(1), fresh_thief));
        assert!(is_recent_addition(now, fresh_thief));

        // Employee-assisted replacement created right now: cutoff is 7 days ago.
        let replaced =
            recent_additions_cutoff(RecoveryOrigin::ReplacedContact { contact_id: id }, now, now);
        assert_eq!(replaced, t(7));
        assert!(is_recent_addition(t(2), replaced));
        assert!(!is_recent_addition(t(8), replaced));
    }
}
