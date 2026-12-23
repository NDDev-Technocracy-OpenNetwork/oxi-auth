//! Checking a presented key. This runs on every call.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::holder::{Holder, HolderStatus, KeyState, StoredKey};
use super::text::{PresentedKey, Purpose};

/// The time of the last use is written once in this time, or every call would write.
const USE_IS_NOTED_EVERY: Duration = Duration::minutes(1);

/// Where the request came in. Whoever opened the listener knows it, the request itself does not
/// say: a header or an address in it proves nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Door {
    /// The ordinary address, open to the network.
    Public,
    /// The local operator door. Takes keys of Operator and nothing else.
    Operator,
}

/// Who has come in. What they may do is another question, with its own answer for each of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(tag = "caller", rename_all = "snake_case")]
pub enum Caller {
    /// May do nothing by itself. It names a delegation, and [`crate::delegation`] decides.
    Agent {
        organization: Uuid,
        agent: Uuid,
        key: Uuid,
    },
    Service {
        organization: Uuid,
        service: Uuid,
        key: Uuid,
    },
    Operator {
        key: Uuid,
    },
}

/// The key works.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Admitted {
    pub caller: Caller,
    /// Write this as the time of the last use, unless a later one is there already. `None` when
    /// it was noted less than a minute ago.
    pub used_at: Option<DateTime<Utc>>,
}

/// A refusal with two faces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyRefusal(KeyRefusalCause);

/// One answer for every refusal. Anything more helps whoever has found a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyAnswer {
    InvalidApiKey,
}

/// What really happened, for the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "cause", rename_all = "snake_case")]
pub enum KeyRefusalCause {
    UnknownKey,
    /// The code is known, the secret is not the right one. Codes are no secret, so this says
    /// nothing about the key itself.
    WrongSecret {
        key: Uuid,
    },
    WrongDoor {
        key: Uuid,
    },
    Revoked {
        key: Uuid,
    },
    Expired {
        key: Uuid,
    },
    HolderDisabled {
        key: Uuid,
    },
}

/// Worth waking somebody up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "alarm", rename_all = "snake_case")]
pub enum Alarm {
    /// A real key of Operator was shown at the ordinary address. We never do that, so somebody else has
    /// it, or it stands in a wrong setting. It also comes for a key that is over: its text has
    /// leaked all the same.
    OperatorKeyOutside { key: Uuid },
}

impl KeyRefusal {
    pub fn for_caller(&self) -> KeyAnswer {
        KeyAnswer::InvalidApiKey
    }

    pub fn for_journal(&self) -> KeyRefusalCause {
        self.0
    }

    pub fn alarm(&self) -> Option<Alarm> {
        match self.0 {
            // Only a key of Operator gets this far at the ordinary address, and only with its secret.
            KeyRefusalCause::WrongDoor { key } => Some(Alarm::OperatorKeyOutside { key }),
            _ => None,
        }
    }
}

/// Whether this key opens this door now. `stored` is the row found by the purpose and the code.
///
/// The secret is compared before anything else is told about the key, even to the journal.
pub fn check_key(
    presented: &PresentedKey,
    stored: Option<&StoredKey>,
    door: Door,
    now: DateTime<Utc>,
) -> Result<Admitted, KeyRefusal> {
    let refused = |cause| Err(KeyRefusal(cause));
    let Some(stored) = stored.filter(|stored| {
        stored.row.code == *presented.code() && stored.row.holder.purpose() == presented.purpose()
    }) else {
        return refused(KeyRefusalCause::UnknownKey);
    };
    let row = &stored.row;
    let key = row.id;
    if !stored.digest.is(presented.digest()) {
        return refused(KeyRefusalCause::WrongSecret { key });
    }
    match (door, presented.purpose()) {
        (Door::Public, Purpose::Agent | Purpose::Service) | (Door::Operator, Purpose::Operator) => {
        }
        (Door::Public, Purpose::Operator) => return refused(KeyRefusalCause::WrongDoor { key }),
        // Nobody has leaked anything: a key of the project came to a door that is not for it.
        (Door::Operator, Purpose::Agent | Purpose::Service) => {
            return refused(KeyRefusalCause::UnknownKey);
        }
    }
    match row.state(now) {
        KeyState::Live => {}
        KeyState::Revoked => return refused(KeyRefusalCause::Revoked { key }),
        KeyState::Expired => return refused(KeyRefusalCause::Expired { key }),
    }
    if stored.holder_status != HolderStatus::Active {
        return refused(KeyRefusalCause::HolderDisabled { key });
    }
    let caller = match row.holder {
        Holder::Agent {
            organization,
            agent,
        } => Caller::Agent {
            organization,
            agent,
            key,
        },
        Holder::Service {
            organization,
            service,
        } => Caller::Service {
            organization,
            service,
            key,
        },
        Holder::Operator => Caller::Operator { key },
    };
    let is_noted = row.last_used_at.is_some_and(|noted| {
        noted
            .checked_add_signed(USE_IS_NOTED_EVERY)
            .is_none_or(|until| now < until)
    });
    Ok(Admitted {
        caller,
        used_at: (!is_noted).then_some(now),
    })
}
