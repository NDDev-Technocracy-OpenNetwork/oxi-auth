//! Events for the project and commands for the storage. Numbers and codes only.

use crate::code::Code;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// `person.status` while the request waits. Versions that do not know it give no access.
pub const LEAVING_STATUS: &str = "leaving";

/// What the project hears about. An event may come twice and is recognized by `erasure`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ErasureEvent {
    Requested {
        erasure: Uuid,
        person: Uuid,
        until: DateTime<Utc>,
    },
    /// The database was restored, and the time to come back starts again. The person gets a letter
    /// with the new date: they may have come back already, and the restored copy forgot it.
    Restarted {
        erasure: Uuid,
        person: Uuid,
        until: DateTime<Utc>,
    },
    GivenBack {
        erasure: Uuid,
        person: Uuid,
    },
    Erased {
        erasure: Uuid,
        person: Uuid,
        joined: Vec<Uuid>,
    },
    /// A step keeps failing and holds the erasure. Somebody has to look.
    StepKeepsFailing {
        erasure: Uuid,
        step: Code,
        failures: u32,
        reason: Code,
    },
}

/// Where sessions, access keys and work of agents are closed. None of them comes back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    Everywhere,
    Organization(Uuid),
}

/// What the storage does in the transaction of the decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// `person.status` becomes `blocked`.
    BlockPerson(Uuid),
    /// `person.status` becomes [`LEAVING_STATUS`].
    MarkLeaving(Uuid),
    /// `person.status` becomes `active`, or `blocked` when the person was blocked.
    TakeBack {
        person: Uuid,
        blocked: bool,
    },
    EndMembership {
        person: Uuid,
        organization: Uuid,
    },
    CloseAccess {
        person: Uuid,
        reach: Reach,
    },
    Tell(ErasureEvent),
}

/// The three commands people mix up. None of them turns into another one.
///
/// | | sign-in | memberships | data | back |
/// |---|---|---|---|---|
/// | close the sign-in | closed | stay | stays | any time |
/// | end the membership | works elsewhere | one ends | stays | by a new membership |
/// | erase, see [`Erasure`](super::Erasure) | closed at once | stay until erased | erased | until the date |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closing {
    SignIn { person: Uuid },
    Membership { person: Uuid, organization: Uuid },
}

impl Closing {
    pub fn effects(self) -> Vec<Effect> {
        match self {
            Self::SignIn { person } => vec![
                Effect::BlockPerson(person),
                Effect::CloseAccess {
                    person,
                    reach: Reach::Everywhere,
                },
            ],
            Self::Membership {
                person,
                organization,
            } => vec![
                Effect::EndMembership {
                    person,
                    organization,
                },
                Effect::CloseAccess {
                    person,
                    reach: Reach::Organization(organization),
                },
            ],
        }
    }
}
