//! Who did it and on whose behalf.

use serde::Serialize;
use uuid::Uuid;

use crate::rights::Access;

/// Who did it, as it stays in a receipt and in the journal.
///
/// An agent is never alone: without the person behind it the value cannot be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "actor", rename_all = "snake_case")]
pub enum Actor {
    Person {
        person: Uuid,
    },
    Service {
        service: Uuid,
    },
    Agent {
        agent: Uuid,
        delegator: Uuid,
        delegation: Uuid,
        generation: i64,
    },
    /// Us, by a key of the operator.
    Operator {
        key: Uuid,
    },
    /// The module itself or a server command.
    System,
}

/// Who asks right now, together with the answer of [`crate::rights`] about them.
///
/// Whoever needs a permission carries the answer, so it cannot be left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acting {
    Person {
        person: Uuid,
        access: Access,
    },
    Service {
        service: Uuid,
        access: Access,
    },
    /// `agent` comes from the key of the agent, the rest from its request.
    Agent {
        agent: Uuid,
        delegation: Uuid,
        generation: i64,
        /// Asked with [`super::SubjectRow::rights_row`]. `None` when the subject has no active
        /// delegation, so there was nothing to ask about.
        access: Option<Access>,
    },
    Operator {
        key: Uuid,
    },
    System,
}

pub(super) enum RightsAnswer<'a> {
    Given(&'a Access),
    NotNeeded,
    /// Needed and not asked for: a mistake of the caller, so a refusal.
    Missing,
}

impl Acting {
    pub(super) fn access(&self) -> RightsAnswer<'_> {
        match self {
            Self::Person { access, .. } | Self::Service { access, .. } => {
                RightsAnswer::Given(access)
            }
            Self::Agent { access, .. } => access
                .as_ref()
                .map_or(RightsAnswer::Missing, RightsAnswer::Given),
            Self::Operator { .. } | Self::System => RightsAnswer::NotNeeded,
        }
    }

    /// The same one did it. Says nothing about whether they still may.
    pub(super) fn is(&self, actor: &Actor) -> bool {
        match (self, actor) {
            (Self::Person { person, .. }, Actor::Person { person: known }) => person == known,
            (Self::Service { service, .. }, Actor::Service { service: known }) => service == known,
            (
                Self::Agent {
                    agent,
                    delegation,
                    generation,
                    ..
                },
                Actor::Agent {
                    agent: known,
                    delegation: under,
                    generation: of,
                    ..
                },
            ) => (agent, delegation, generation) == (known, under, of),
            (Self::Operator { key }, Actor::Operator { key: known }) => key == known,
            (Self::System, Actor::System) => true,
            _ => false,
        }
    }
}
