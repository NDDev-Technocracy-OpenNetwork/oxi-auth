//! What each side may see of an erasure.

use chrono::{DateTime, Utc};
use serde::Serialize;
use uuid::Uuid;

use super::request::{Erasure, Stage};
use super::steps::{KnownStep, StepBook, StepState};
use crate::code::Code;

/// For the person, by the number of the request: after the point of no return they cannot sign in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "stage", rename_all = "snake_case")]
pub enum PersonSees {
    CanComeBack {
        until: DateTime<Utc>,
        /// Why the erasure does not start even after the date.
        held: Vec<Code>,
    },
    /// There is no way back.
    BeingErased {
        /// Parts kept by the law, with the reason.
        held: Vec<Code>,
    },
    Erased {
        at: DateTime<Utc>,
    },
    CameBack,
}

/// For an organization the person belongs to. No reason and no date: they are not its business.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum OrganizationSees {
    Member,
    /// The person has closed their account.
    Leaving {
        since: DateTime<Utc>,
    },
    /// A removed user. Records of the organization keep the number.
    Removed {
        person: Uuid,
    },
}

impl Erasure {
    pub fn for_person(&self, book: Option<&StepBook>, known: &[KnownStep]) -> PersonSees {
        match &self.stage {
            Stage::Waiting { until, .. } => PersonSees::CanComeBack {
                until: *until,
                held: self.holds.iter().map(|hold| hold.reason.clone()).collect(),
            },
            Stage::Sending(_) | Stage::Erasing(_) | Stage::Covered { .. } => {
                let pending = book.map(|book| book.pending(known)).unwrap_or_default();
                let held = pending.into_iter().filter_map(|step| match step.state {
                    Some(StepState::Held { reason, .. }) => Some(reason),
                    _ => None,
                });
                PersonSees::BeingErased {
                    held: held.collect(),
                }
            }
            Stage::Erased { at, .. } => PersonSees::Erased { at: *at },
            Stage::GivenBack { .. } => PersonSees::CameBack,
        }
    }

    pub fn for_organization(&self) -> OrganizationSees {
        match &self.stage {
            Stage::GivenBack { .. } => OrganizationSees::Member,
            Stage::Waiting { .. } | Stage::Sending(_) => OrganizationSees::Leaving {
                since: self.asked_at,
            },
            Stage::Erasing(_) | Stage::Erased { .. } | Stage::Covered { .. } => {
                OrganizationSees::Removed {
                    person: self.person,
                }
            }
        }
    }
}
