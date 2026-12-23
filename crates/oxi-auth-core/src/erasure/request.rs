//! The request to erase a person: the time to come back, holds, and the point of no return.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use thiserror::Error;
use uuid::Uuid;

use super::event::{Effect, ErasureEvent, Reach};
use super::journal::{Acknowledged, JournalLine, ProjectNumbers};
use super::steps::{KnownStep, PendingStep, StepBook};
use crate::code::Code;
use crate::rights::PersonStatus;

/// Who asks, gives back, or holds. The caller has checked that they may.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    /// `fresh`: they have confirmed who they are right now.
    Themself { fresh: bool },
    /// Somebody who may manage the person in every organization the person belongs to.
    Administrator(Uuid),
    /// A command on the server.
    Operator,
}

/// How long the person can come back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grace {
    /// No way back from the start. Needs a fresh confirmation or a command on the server.
    None,
    Lasts(Duration),
}

impl Grace {
    pub(super) fn length(self) -> Duration {
        match self {
            Self::None => Duration::zero(),
            Self::Lasts(length) => length.max(Duration::zero()),
        }
    }
}

/// The whole erasure waits: a dispute, a court. It is placed only before the point of no return.
/// Later only a step can hold, and only its own part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hold {
    pub id: Uuid,
    pub reason: Code,
    /// When somebody has to look again. The hold does not end by itself.
    pub review_at: DateTime<Utc>,
    pub placed_at: DateTime<Utc>,
}

/// The time to come back was started again, because the database was restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restart {
    pub recovery: Uuid,
    /// The operator has compared the holds: one placed after the copy is not in it.
    pub holds_confirmed: bool,
}

/// Where the request is.
#[derive(Debug, Clone, PartialEq)]
pub enum Stage {
    /// Nothing is erased, and the journal knows nothing. The person can come back.
    Waiting {
        until: DateTime<Utc>,
        restart: Option<Restart>,
    },
    /// The line is written down here and goes to the journal. There is no way back any more: the
    /// journal may already have it, even when it does not answer.
    Sending(JournalLine),
    /// The journal has the line, the steps go on.
    Erasing(Acknowledged),
    Erased {
        line: Acknowledged,
        at: DateTime<Utc>,
    },
    GivenBack {
        at: DateTime<Utc>,
    },
    /// The person is erased by another request.
    Covered {
        by: Uuid,
    },
}

/// A request to erase a person, one row of the storage.
#[derive(Debug, Clone, PartialEq)]
pub struct Erasure {
    pub id: Uuid,
    /// The record that stays after all merges.
    pub person: Uuid,
    pub asked_at: DateTime<Utc>,
    pub grace: Grace,
    /// The term of the law, given by the project. It is shown and never erases by itself.
    pub due_by: Option<DateTime<Utc>>,
    /// The person was blocked and stays blocked when they come back.
    pub blocked: bool,
    pub holds: Vec<Hold>,
    pub stage: Stage,
}

/// What is asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    /// The number of the erasure. Must not say when a person was registered: it is shown to people.
    pub id: Uuid,
    pub person: Uuid,
    pub status: PersonStatus,
    pub by: By,
    pub grace: Grace,
    pub due_by: Option<DateTime<Utc>>,
    /// Organizations for which
    /// [`is_last_permanent_owner`](crate::rights::is_last_permanent_owner) said yes.
    pub last_owner_of: Vec<Uuid>,
}

/// A waiting request imported from an older system, with its original
/// `asked_at` and return date `until`. Always performed by [`By::Operator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedWaiting {
    /// Random id of the erasure (never derived from `person`).
    pub id: Uuid,
    pub person: Uuid,
    pub status: PersonStatus,
    pub asked_at: DateTime<Utc>,
    pub until: DateTime<Utc>,
    pub due_by: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RequestRefusal {
    /// Ask about the record that stayed.
    #[error("the record is joined to another one")]
    Joined,
    #[error("the person is erased")]
    AlreadyErased,
    #[error("the person has asked already")]
    AlreadyAsked,
    /// Hand the organization over to another permanent owner or close it. The operator can erase
    /// such a person anyway.
    #[error("the last permanent owner hands the organization over first")]
    LastOwner { organizations: Vec<Uuid> },
    #[error("a fresh confirmation is needed")]
    NeedsConfirmation,
    #[error("the time to come back is longer than the term of the law")]
    GraceBeyondTerm,
    #[error("the date to come back is before the request")]
    ReturnBeforeRequest,
}

/// The request is not where this is possible.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StageError {
    /// It is too late to come back, to hold, or to change the date.
    #[error("the point of no return has passed")]
    TooLate,
    #[error("the request is over")]
    Over,
    #[error("there is no such hold")]
    NoSuchHold,
    #[error("a fresh confirmation is needed")]
    NeedsConfirmation,
    #[error("the request waits after another restore or after none")]
    AnotherRestore,
    #[error("the line was not sent")]
    NotSent,
    #[error("only the operator does this")]
    OnlyOperator,
    #[error("nobody holds or releases their own erasure")]
    OwnHold,
    #[error("the date is changed only after a restore, to an earlier one that is not in the past")]
    DateNotAllowed,
}

/// Why the erasure does not start yet.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NotYet {
    #[error("the person can still come back")]
    CanComeBack { until: DateTime<Utc> },
    #[error("the erasure is held")]
    Held { holds: Vec<Uuid> },
    /// The database was restored, and holds placed after the copy are lost.
    #[error("the operator has not confirmed the holds after the restore")]
    HoldsNotConfirmed { recovery: Uuid },
    /// The record was joined to another one meanwhile. Only a damaged database gives this.
    #[error("the record is joined to {kept}")]
    Joined { kept: Uuid },
    #[error("the numbers of {person} in the project are not given")]
    NumbersMissing { person: Uuid },
    #[error("the request does not wait")]
    NotWaiting,
}

/// Why the person is not erased yet.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NotFinished {
    #[error("the erasure has not started")]
    NotErasing,
    #[error("no active erasure steps are registered")]
    NoSteps,
    #[error("steps are not finished")]
    Steps(Vec<PendingStep>),
}

/// Everything the line needs, read under the lock of the person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealWith {
    /// The record that stays, from the live merges right now.
    pub kept: Uuid,
    /// Everybody joined into it.
    pub joined: Vec<Uuid>,
    /// Kind of people, the schema their numbers belong to.
    pub people: Code,
    /// What each of these people is called in the stores of the project. Everybody has an entry,
    /// an empty one if there is nothing: a joined record had its own numbers.
    pub project: BTreeMap<Uuid, ProjectNumbers>,
}

impl Erasure {
    /// Take a request. The sign-in closes at once, nothing is erased yet.
    pub fn request(ask: Ask, now: DateTime<Utc>) -> Result<(Self, Vec<Effect>), RequestRefusal> {
        match ask.status {
            PersonStatus::Active | PersonStatus::Blocked => {}
            PersonStatus::Merged => return Err(RequestRefusal::Joined),
            PersonStatus::Erased => return Err(RequestRefusal::AlreadyErased),
            PersonStatus::Leaving | PersonStatus::Unrecognized => {
                return Err(RequestRefusal::AlreadyAsked);
            }
        }
        if matches!(ask.grace, Grace::Lasts(length) if length <= Duration::zero()) {
            return Err(RequestRefusal::ReturnBeforeRequest);
        }
        let confirmed = !matches!(ask.by, By::Themself { fresh: false });
        let at_once = ask.grace.length() <= Duration::zero();
        if !confirmed || (at_once && matches!(ask.by, By::Administrator(_))) {
            return Err(RequestRefusal::NeedsConfirmation);
        }
        if !ask.last_owner_of.is_empty() && ask.by != By::Operator {
            return Err(RequestRefusal::LastOwner {
                organizations: ask.last_owner_of,
            });
        }
        let until = now
            .checked_add_signed(ask.grace.length())
            .ok_or(RequestRefusal::GraceBeyondTerm)?;
        if ask.due_by.is_some_and(|due| due < until) {
            return Err(RequestRefusal::GraceBeyondTerm);
        }
        let effects = vec![
            Effect::MarkLeaving(ask.person),
            Effect::CloseAccess {
                person: ask.person,
                reach: Reach::Everywhere,
            },
            Effect::Tell(ErasureEvent::Requested {
                erasure: ask.id,
                person: ask.person,
                until,
            }),
        ];
        let erasure = Self {
            id: ask.id,
            person: ask.person,
            asked_at: now,
            grace: ask.grace,
            due_by: ask.due_by,
            blocked: ask.status == PersonStatus::Blocked,
            holds: Vec::new(),
            stage: Stage::Waiting {
                until,
                restart: None,
            },
        };
        Ok((erasure, effects))
    }

    /// Import a waiting request from an older system with explicit `asked_at` and `until`.
    ///
    /// Runs as [`By::Operator`], so last-owner checks do not block migrating historical leaving
    /// accounts. Preserves `asked_at` and `until` verbatim, marks the person as
    /// [`LEAVING_STATUS`](super::LEAVING_STATUS), and closes any open access without re-emitting a
    /// fresh `ErasureEvent::Requested` notification.
    pub fn import_waiting(
        imported: ImportedWaiting,
    ) -> Result<(Self, Vec<Effect>), RequestRefusal> {
        match imported.status {
            PersonStatus::Active | PersonStatus::Blocked => {}
            PersonStatus::Merged => return Err(RequestRefusal::Joined),
            PersonStatus::Erased => return Err(RequestRefusal::AlreadyErased),
            PersonStatus::Leaving | PersonStatus::Unrecognized => {
                return Err(RequestRefusal::AlreadyAsked);
            }
        }
        if imported.until < imported.asked_at {
            return Err(RequestRefusal::ReturnBeforeRequest);
        }
        if imported.due_by.is_some_and(|due| due < imported.until) {
            return Err(RequestRefusal::GraceBeyondTerm);
        }
        let span = imported.until - imported.asked_at;
        let grace = if span > Duration::zero() {
            Grace::Lasts(span)
        } else {
            Grace::None
        };
        let effects = vec![
            Effect::MarkLeaving(imported.person),
            Effect::CloseAccess {
                person: imported.person,
                reach: Reach::Everywhere,
            },
        ];
        let erasure = Self {
            id: imported.id,
            person: imported.person,
            asked_at: imported.asked_at,
            grace,
            due_by: imported.due_by,
            blocked: imported.status == PersonStatus::Blocked,
            holds: Vec::new(),
            stage: Stage::Waiting {
                until: imported.until,
                restart: None,
            },
        };
        Ok((erasure, effects))
    }

    /// The person comes back. Possible until the point of no return, also after the date: what
    /// counts is whether [`seal`](Self::seal) was written, not the clock.
    pub fn give_back(&mut self, now: DateTime<Utc>) -> Result<Vec<Effect>, StageError> {
        self.waiting()?;
        self.stage = Stage::GivenBack { at: now };
        Ok(vec![
            Effect::TakeBack {
                person: self.person,
                blocked: self.blocked,
            },
            Effect::Tell(ErasureEvent::GivenBack {
                erasure: self.id,
                person: self.person,
            }),
        ])
    }

    /// The person does not want to wait for the date. A hold still holds.
    pub fn erase_now(&mut self, by: By, now: DateTime<Utc>) -> Result<(), StageError> {
        self.waiting()?;
        if !matches!(by, By::Themself { fresh: true } | By::Operator) {
            return Err(StageError::NeedsConfirmation);
        }
        self.set_until(now);
        Ok(())
    }

    pub fn place_hold(&mut self, hold: Hold, by: By) -> Result<(), StageError> {
        self.waiting()?;
        if matches!(by, By::Themself { .. }) {
            return Err(StageError::OwnHold);
        }
        self.holds.retain(|known| known.id != hold.id);
        self.holds.push(hold);
        Ok(())
    }

    /// Release a hold. When the date has passed meanwhile, the erasure starts without a new one.
    pub fn lift_hold(&mut self, hold: Uuid, by: By) -> Result<(), StageError> {
        self.waiting()?;
        if matches!(by, By::Themself { .. }) {
            return Err(StageError::OwnHold);
        }
        let known = self.holds.len();
        self.holds.retain(|placed| placed.id != hold);
        if self.holds.len() == known {
            return Err(StageError::NoSuchHold);
        }
        Ok(())
    }

    /// Pass the point of no return: fix whose data goes away and write the line down.
    ///
    /// The storage saves the result in one transaction with the check, and only then the line may
    /// be sent. People joined to the person are erased with them.
    pub fn seal(&mut self, with: SealWith, now: DateTime<Utc>) -> Result<&JournalLine, NotYet> {
        let Stage::Waiting { until, restart } = &self.stage else {
            return Err(NotYet::NotWaiting);
        };
        if let Some(restart) = restart.filter(|restart| !restart.holds_confirmed) {
            return Err(NotYet::HoldsNotConfirmed {
                recovery: restart.recovery,
            });
        }
        if !self.holds.is_empty() {
            return Err(NotYet::Held {
                holds: self.holds.iter().map(|hold| hold.id).collect(),
            });
        }
        if now < *until {
            return Err(NotYet::CanComeBack { until: *until });
        }
        if with.kept != self.person {
            return Err(NotYet::Joined { kept: with.kept });
        }
        let mut people = std::iter::once(&with.kept).chain(&with.joined);
        if let Some(person) = people.find(|person| !with.project.contains_key(person)) {
            return Err(NotYet::NumbersMissing { person: *person });
        }
        self.stage = Stage::Sending(JournalLine::new(
            self.id,
            with.people,
            self.person,
            with.joined,
            with.project,
            now,
        ));
        match &self.stage {
            Stage::Sending(line) => Ok(line),
            _ => Err(NotYet::NotWaiting),
        }
    }

    /// The journal has the line: the steps may start.
    pub fn acknowledge(&mut self, line: Acknowledged) -> Result<(), StageError> {
        match &self.stage {
            Stage::Sending(sent) if sent == line.line() => {
                self.stage = Stage::Erasing(line);
                Ok(())
            }
            // The answer came twice.
            Stage::Erasing(known) | Stage::Erased { line: known, .. }
                if known.line() == line.line() =>
            {
                Ok(())
            }
            Stage::Waiting { .. } | Stage::Sending(_) => Err(StageError::NotSent),
            _ => Err(StageError::Over),
        }
    }

    /// Every step has finished: the person is erased.
    pub fn finish(
        &mut self,
        book: &StepBook,
        known: &[KnownStep],
        now: DateTime<Utc>,
    ) -> Result<Vec<Effect>, NotFinished> {
        let line = match &self.stage {
            Stage::Erasing(line) if book.erasure() == self.id => line.clone(),
            Stage::Erased { .. } => return Ok(Vec::new()),
            _ => return Err(NotFinished::NotErasing),
        };
        if !known.iter().any(|step| !step.retired) {
            return Err(NotFinished::NoSteps);
        }
        let pending = book.pending(known);
        if !pending.is_empty() {
            return Err(NotFinished::Steps(pending));
        }
        let people = book.people().iter().copied();
        let joined = people.filter(|number| *number != self.person).collect();
        self.stage = Stage::Erased { line, at: now };
        Ok(vec![Effect::Tell(ErasureEvent::Erased {
            erasure: self.id,
            person: self.person,
            joined,
        })])
    }

    pub(super) fn set_until(&mut self, date: DateTime<Utc>) {
        if let Stage::Waiting { until, .. } = &mut self.stage {
            *until = date.min(*until);
        }
    }

    pub(super) fn waiting(&self) -> Result<(), StageError> {
        match self.stage {
            Stage::Waiting { .. } => Ok(()),
            Stage::Sending(_) | Stage::Erasing(_) => Err(StageError::TooLate),
            Stage::Erased { .. } | Stage::GivenBack { .. } | Stage::Covered { .. } => {
                Err(StageError::Over)
            }
        }
    }
}
