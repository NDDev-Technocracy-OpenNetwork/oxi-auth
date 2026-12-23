//! The role Operator: everything, from inside the operator.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use uuid::Uuid;

use super::holder::{Holder, KeyRow};
use crate::rights::{MemberRows, is_last_permanent_owner};

/// Something an ordinary actor would be refused. Operator did it and learns about it in the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "warning", rename_all = "snake_case")]
pub enum Warning {
    /// Nobody can manage the organization any more, until Operator or a server command makes an owner.
    NoOwnerLeft { organization: Uuid },
}

/// What to add to the answer when Operator takes the ownership away from `person`, ends or suspends
/// their membership, or blocks them. `owners` are rows of everybody who has the owner role there,
/// read before the change.
pub fn warning_about_owners(
    person: &MemberRows,
    owners: &[MemberRows],
    now: DateTime<Utc>,
) -> Option<Warning> {
    is_last_permanent_owner(person, owners, now).then_some(Warning::NoOwnerLeft {
        organization: person.root,
    })
}

/// Days before the last key of Operator ends when we begin to say so.
pub const LAST_KEY_WARNING_DAYS: i64 = 14;

/// Whether the local operator door is open: only while some key of Operator works.
///
/// The server asks again every few seconds, so the first key opens it and the end of the last one
/// shuts it without a restart. When the database does not answer, the door stays as it is: nobody
/// comes in without the row of their key anyway.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "door", rename_all = "snake_case")]
pub enum DoorState {
    /// `until` is the moment the last key ends, `None` when one of them has no end.
    Open { until: Option<DateTime<Utc>> },
    /// There was no key yet, or somebody revoked the last one.
    Shut,
    /// The term of the last key is over and nobody issued another one. Nobody wanted that.
    ShutByTerm,
}

impl DoorState {
    pub fn of(keys: &[KeyRow], now: DateTime<Utc>) -> Self {
        let own = || keys.iter().filter(|key| key.holder == Holder::Operator);
        let ends = |key: &KeyRow| key.expires_at;
        if own().any(|key| key.is_live(now) && ends(key).is_none()) {
            return Self::Open { until: None };
        }
        if let Some(until) = own().filter(|key| key.is_live(now)).filter_map(ends).max() {
            return Self::Open { until: Some(until) };
        }
        // Of two ends of one key the earlier one counts, and of all keys the last one to go.
        let last = own().max_by_key(|key| key.revoked_at.into_iter().chain(key.expires_at).min());
        match last {
            Some(key)
                if key
                    .revoked_at
                    .is_none_or(|at| ends(key).is_some_and(|end| end <= at)) =>
            {
                Self::ShutByTerm
            }
            _ => Self::Shut,
        }
    }

    pub fn is_open(self) -> bool {
        matches!(self, Self::Open { .. })
    }

    /// Whole days until the door shuts by itself, when it is time to say so.
    pub fn ends_soon(self, now: DateTime<Utc>) -> Option<i64> {
        let Self::Open { until: Some(until) } = self else {
            return None;
        };
        let left = until - now;
        (left <= Duration::days(LAST_KEY_WARNING_DAYS)).then(|| left.num_days())
    }
}
