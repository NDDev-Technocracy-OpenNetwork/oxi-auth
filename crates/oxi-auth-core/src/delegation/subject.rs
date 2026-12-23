//! Decisions about one subject. Every decision returns the rows and the events to write.

use std::cmp::Ordering;
use std::collections::BTreeSet;

use chrono::{DateTime, SubsecRound, Utc};
use thiserror::Error;
use uuid::Uuid;

use super::actor::{Acting, Actor, RightsAnswer};
use super::event::{Event, EventKind};
use super::keys::{CommandKey, KeyError, StateKey, SubjectKey};
use super::rejection::{Rejection, RejectionCause};
use super::rows::{AcceptedState, AgentRow, AgentStatus, Delegation, EndReason, Ending, Receipt};
use crate::rights::{Access, Confirmation, DelegationRow, PermissionCatalog, PlacePath, Term};

/// Why a stored subject cannot be trusted.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SubjectError {
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("a generation or a number of the subject is out of order")]
    WrongNumber,
    #[error("the active delegation has ended or belongs to another subject or generation")]
    WrongDelegation,
}

/// The one row of a subject, under whose lock everything about the subject is decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectRow {
    key: SubjectKey,
    path: PlacePath,
    last_generation: i64,
    active: Option<Delegation>,
    accepted: Option<AcceptedState>,
}

/// A person hands a subject to an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssueRequest {
    /// Chosen by the caller. A retry sends the same request with the same id.
    pub id: Uuid,
    /// The signed-in person. Nobody else delegates, an agent least of all.
    pub delegator: Uuid,
    /// May this person delegate at the place of the subject.
    pub access: Access,
    pub agent: AgentRow,
    pub permissions: BTreeSet<String>,
    pub expires_at: DateTime<Utc>,
    pub confirmation: Confirmation,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issue {
    Issued(Box<Issued>),
    /// The same request was carried out before. The delegation may have ended since then.
    Repeated(Box<Delegation>),
}

/// Everything to write after issuing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub subject: SubjectRow,
    pub delegation: Delegation,
    pub replaced: Option<Delegation>,
    pub events: Vec<Event>,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revocation {
    Ended(Box<Ended>),
    /// It ended before. Newer delegations of the subject are not touched.
    AlreadyEnded,
}

/// Everything to write after a delegation ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ended {
    pub subject: SubjectRow,
    pub delegation: Delegation,
    pub event: Event,
}

/// Something happened outside the subject that ends delegations for good.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    AgentDisabled {
        agent: Uuid,
    },
    /// Closes everything below the place too.
    PlaceSuspended {
        place: Uuid,
    },
    MembershipSuspended {
        person: Uuid,
        organization: Uuid,
    },
    MembershipEnded {
        person: Uuid,
        organization: Uuid,
    },
    PersonBlocked {
        person: Uuid,
    },
    /// Two records were joined. `None` is every organization of the person.
    PersonMerged {
        person: Uuid,
        organization: Option<Uuid>,
    },
    /// A merge was undone.
    PersonsSeparated {
        person: Uuid,
        organization: Option<Uuid>,
    },
}

/// "From this state I came to that one."
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResultCommand {
    pub key: CommandKey,
    /// `None` only when the subject has no accepted state yet.
    pub parent: Option<AcceptedState>,
    pub result: StateKey,
}

/// Everything to write after a result was accepted. This is the moment of acceptance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedResult {
    pub subject: SubjectRow,
    pub receipt: Receipt,
}

#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acceptance {
    Accepted(Box<AcceptedResult>),
    /// The very same command was accepted before. Confirms the fact, gives no new access.
    Repeated(Box<Receipt>),
}

impl SubjectRow {
    /// A subject nobody has worked on yet.
    pub fn new(path: PlacePath, kind: String, id: String) -> Result<Self, SubjectError> {
        Self::restore(path, kind, id, 0, None, None)
    }

    /// The subject as it is stored.
    pub fn restore(
        path: PlacePath,
        kind: String,
        id: String,
        last_generation: i64,
        active: Option<Delegation>,
        accepted: Option<AcceptedState>,
    ) -> Result<Self, SubjectError> {
        let key = SubjectKey::new(&path, kind, id)?;
        if last_generation < 0 || accepted.is_some_and(|state| state.number < 1) {
            return Err(SubjectError::WrongNumber);
        }
        if active.as_ref().is_some_and(|active| {
            active.ended.is_some()
                || active.subject != key
                || active.generation != last_generation
                || active.generation < 1
        }) {
            return Err(SubjectError::WrongDelegation);
        }
        Ok(Self {
            key,
            path,
            last_generation,
            active,
            accepted,
        })
    }

    pub fn key(&self) -> &SubjectKey {
        &self.key
    }

    pub fn last_generation(&self) -> i64 {
        self.last_generation
    }

    /// The delegation that has not been ended. Its term may be over already.
    pub fn active(&self) -> Option<&Delegation> {
        self.active.as_ref()
    }

    pub fn accepted(&self) -> Option<AcceptedState> {
        self.accepted
    }

    /// The active delegation as [`crate::rights`] reads it.
    pub fn rights_row(&self) -> Option<DelegationRow> {
        self.active.as_ref().map(|active| DelegationRow {
            id: active.id,
            person_id: active.delegator,
            place: self.path.clone(),
            permissions: active.permissions.iter().cloned().collect(),
            term: Term {
                expires_at: Some(active.expires_at),
                revoked_at: None,
            },
        })
    }

    /// Hands the subject to an agent. The delegation before it ends in the same decision.
    ///
    /// `known` is the delegation with the id of the request, if there is one.
    pub fn issue(
        &self,
        catalog: &PermissionCatalog,
        request: IssueRequest,
        known: Option<&Delegation>,
        now: DateTime<Utc>,
    ) -> Result<Issue, Rejection> {
        let (now, expires_at) = (stored(now), stored(request.expires_at));
        if let Some(known) = known {
            if known.id != request.id {
                return Err(Rejection(RejectionCause::WrongRow));
            }
            if known.subject == self.key
                && known.delegator == request.delegator
                && known.agent == request.agent.id
                && known.permissions == request.permissions
                && known.expires_at == expires_at
            {
                return Ok(Issue::Repeated(Box::new(known.clone())));
            }
        }
        allowed(&request.access)?;
        if known.is_some() {
            return Err(Rejection(RejectionCause::DelegationIdTaken {
                delegation: request.id,
            }));
        }
        self.check_request(catalog, &request)?;
        if expires_at <= now {
            return Err(Rejection(RejectionCause::TermInPast));
        }
        let delegation = Delegation {
            id: request.id,
            subject: self.key.clone(),
            generation: next(self.last_generation)?,
            delegator: request.delegator,
            agent: request.agent.id,
            permissions: request.permissions,
            issued_at: now,
            expires_at,
            starts_from: self.accepted,
            ended: None,
        };
        let replaced = self.end_active(EndReason::Replaced { by: delegation.id }, now);
        let issued = Event::new(
            now,
            EventKind::DelegationIssued {
                subject: self.key.clone(),
                delegation: delegation.id,
                generation: delegation.generation,
                delegator: delegation.delegator,
                agent: delegation.agent,
                expires_at,
                starts_from: self.accepted,
            },
        );
        let (replaced, before) = replaced
            .map(|ended| (ended.delegation, ended.event))
            .unzip();
        Ok(Issue::Issued(Box::new(Issued {
            subject: Self {
                last_generation: delegation.generation,
                active: Some(delegation.clone()),
                ..self.clone()
            },
            delegation,
            replaced,
            events: before.into_iter().chain([issued]).collect(),
        })))
    }

    fn check_request(
        &self,
        catalog: &PermissionCatalog,
        request: &IssueRequest,
    ) -> Result<(), Rejection> {
        let agent = &request.agent;
        if agent.status != AgentStatus::Active || agent.organization != self.key.organization() {
            return Err(Rejection(RejectionCause::AgentUnavailable {
                agent: agent.id,
            }));
        }
        if request.permissions.is_empty() {
            return Err(Rejection(RejectionCause::NothingDelegated));
        }
        let permissions = catalog.unknown(&request.permissions);
        if !permissions.is_empty() {
            return Err(Rejection(RejectionCause::UnknownPermissions {
                permissions,
            }));
        }
        let codes: Vec<String> = request.permissions.iter().cloned().collect();
        let permissions = catalog.delegation_confirmations(&codes);
        if !permissions.is_empty() && request.confirmation == Confirmation::Absent {
            return Err(Rejection(RejectionCause::ConfirmationRequired {
                permissions,
            }));
        }
        Ok(())
    }

    /// Takes a delegation back. A late or repeated revocation of an earlier one changes nothing.
    ///
    /// `known` is the delegation with this id, if there is one. The person who delegated it and
    /// the agent itself need no permission for this; everybody else must be allowed to delegate
    /// here before learning whether the delegation exists or has already ended.
    pub fn revoke(
        &self,
        delegation: Uuid,
        generation: i64,
        by: &Acting,
        known: Option<&Delegation>,
        now: DateTime<Utc>,
    ) -> Result<Revocation, Rejection> {
        if let Some(known) = known
            && known.id != delegation
        {
            return Err(Rejection(RejectionCause::WrongRow));
        }
        let matches_target = |row: &Delegation| {
            row.id == delegation && row.generation == generation && row.subject == self.key
        };
        let active = self.active.as_ref().filter(|row| matches_target(row));
        let target = active.or_else(|| known.filter(|row| matches_target(row)));

        match by {
            Acting::Person { person, .. } if target.is_some_and(|row| row.delegator == *person) => {
            }
            Acting::Agent {
                agent,
                delegation: own,
                ..
            } if target.is_some_and(|row| (row.agent, row.id) == (*agent, *own)) => {}
            Acting::Agent { .. } => return Err(Rejection(RejectionCause::NotForAgents)),
            Acting::Person { access, .. } | Acting::Service { access, .. } => allowed(access)?,
            Acting::Operator { .. } | Acting::System => {}
        }

        if active.is_some() {
            let ended = self.end_active(EndReason::Revoked, now);
            return Ok(ended.map_or(Revocation::AlreadyEnded, |ended| {
                Revocation::Ended(Box::new(ended))
            }));
        }
        if target.is_some() {
            Ok(Revocation::AlreadyEnded)
        } else {
            Err(Rejection(RejectionCause::DelegationNotFound { delegation }))
        }
    }

    /// Ends the active delegation if the cause concerns it. Subjects it does not concern may be
    /// passed too, so the caller may choose them generously.
    pub fn end_by(&self, cause: Cause, now: DateTime<Utc>) -> Option<Ended> {
        let active = self.active.as_ref()?;
        let here = |person, organization| {
            active.delegator == person && self.key.organization() == organization
        };
        let within = |person, organization: Option<Uuid>| {
            organization.map_or(active.delegator == person, |place| here(person, place))
        };
        let (concerned, reason) = match cause {
            Cause::AgentDisabled { agent } => (active.agent == agent, EndReason::AgentDisabled),
            Cause::PlaceSuspended { place } => {
                (self.path.ids().contains(&place), EndReason::PlaceSuspended)
            }
            Cause::MembershipSuspended {
                person,
                organization,
            } => (here(person, organization), EndReason::MembershipSuspended),
            Cause::MembershipEnded {
                person,
                organization,
            } => (here(person, organization), EndReason::MembershipEnded),
            Cause::PersonBlocked { person } => {
                (active.delegator == person, EndReason::PersonBlocked)
            }
            Cause::PersonMerged {
                person,
                organization,
            } => (within(person, organization), EndReason::PersonMerged),
            Cause::PersonsSeparated {
                person,
                organization,
            } => (within(person, organization), EndReason::PersonsSeparated),
        };
        if concerned {
            self.end_active(reason, now)
        } else {
            None
        }
    }

    /// May they work on the subject at this moment? For every call that is not a result.
    pub fn may_act(&self, acting: &Acting, now: DateTime<Utc>) -> Result<(), Rejection> {
        if let Acting::Agent {
            agent,
            delegation,
            generation,
            ..
        } = acting
        {
            self.working(*agent, *delegation, *generation, now)?;
        }
        permitted(acting)
    }

    /// Accepts a result: whoever brings it, it must start from the last accepted state.
    ///
    /// `known` is the receipt of this subject with the key of the command, if there is one.
    pub fn accept(
        &self,
        command: ResultCommand,
        acting: &Acting,
        known: Option<&Receipt>,
        now: DateTime<Utc>,
    ) -> Result<Acceptance, Rejection> {
        if let Some(known) = known {
            if known.command != command.key || known.subject != self.key {
                return Err(Rejection(RejectionCause::WrongRow));
            }
            if known.parent == command.parent
                && known.result == command.result
                && acting.is(&known.actor)
            {
                return Ok(Acceptance::Repeated(Box::new(known.clone())));
            }
        }
        let actor = self.actor(acting, now)?;
        if let Some(known) = known {
            return Err(Rejection(RejectionCause::CommandTaken {
                receipt: known.number,
            }));
        }
        if command.parent != self.accepted {
            return Err(Rejection(RejectionCause::StaleParent {
                last: self.accepted,
            }));
        }
        let receipt = Receipt {
            subject: self.key.clone(),
            number: next(self.accepted.map_or(0, |state| state.number))?,
            command: command.key,
            parent: self.accepted,
            result: command.result,
            actor,
            accepted_at: stored(now),
        };
        Ok(Acceptance::Accepted(Box::new(AcceptedResult {
            subject: Self {
                accepted: Some(receipt.accepted()),
                ..self.clone()
            },
            receipt,
        })))
    }

    /// Receipts after the last state the reader has applied, for a service of the project that
    /// lost an answer. `rows` are the receipts with greater numbers in their order; they may be
    /// only the beginning of what is left, but a gap or a foreign row is an error.
    ///
    /// Returns the state the reader comes to; it has everything when that is [`Self::accepted`].
    pub fn catch_up(
        &self,
        reader: &Acting,
        applied: Option<AcceptedState>,
        rows: &[Receipt],
    ) -> Result<Option<AcceptedState>, Rejection> {
        if matches!(reader, Acting::Agent { .. }) {
            return Err(Rejection(RejectionCause::NotForAgents));
        }
        permitted(reader)?;
        let differs = Rejection(RejectionCause::ChainDiffers {
            last: self.accepted,
        });
        if applied.is_some_and(|state| state.number < 1) {
            return Err(differs);
        }
        let mut reached = applied;
        for row in rows {
            let follows = next(reached.map_or(0, |state| state.number))? == row.number;
            if row.subject != self.key || row.parent != reached || !follows {
                return Err(differs);
            }
            reached = Some(row.accepted());
        }
        let number = |state: Option<AcceptedState>| state.map_or(0, |state| state.number);
        // Nothing left but another state, more than there is, or rows were expected and none came.
        match number(self.accepted).cmp(&number(reached)) {
            Ordering::Less => return Err(differs),
            Ordering::Equal if reached != self.accepted => return Err(differs),
            Ordering::Greater if rows.is_empty() => return Err(differs),
            Ordering::Equal | Ordering::Greater => {}
        }
        Ok(reached)
    }

    fn working(
        &self,
        agent: Uuid,
        delegation: Uuid,
        generation: i64,
        now: DateTime<Utc>,
    ) -> Result<&Delegation, Rejection> {
        let active = self
            .active
            .as_ref()
            .filter(|active| (active.id, active.generation) == (delegation, generation))
            .ok_or(Rejection(RejectionCause::DelegationEnded {
                delegation,
                last_generation: self.last_generation,
            }))?;
        if active.agent != agent {
            return Err(Rejection(RejectionCause::OtherAgent { delegation, agent }));
        }
        if active.expires_at <= now {
            return Err(Rejection(RejectionCause::DelegationExpired { delegation }));
        }
        Ok(active)
    }

    /// Who will be named in the receipt, if they may act now.
    fn actor(&self, acting: &Acting, now: DateTime<Utc>) -> Result<Actor, Rejection> {
        let actor = match acting {
            Acting::Person { person, .. } => Actor::Person { person: *person },
            Acting::Service { service, .. } => Actor::Service { service: *service },
            Acting::Agent {
                agent,
                delegation,
                generation,
                ..
            } => Actor::Agent {
                agent: *agent,
                delegator: self
                    .working(*agent, *delegation, *generation, now)?
                    .delegator,
                delegation: *delegation,
                generation: *generation,
            },
            Acting::Operator { key } => Actor::Operator { key: *key },
            Acting::System => Actor::System,
        };
        self.may_act(acting, now)?;
        Ok(actor)
    }

    fn end_active(&self, reason: EndReason, now: DateTime<Utc>) -> Option<Ended> {
        let now = stored(now);
        let mut delegation = self.active.clone()?;
        delegation.ended = Some(Ending { at: now, reason });
        let subject = self.key.clone();
        let (id, generation) = (delegation.id, delegation.generation);
        let what = match reason {
            EndReason::Replaced { by } => EventKind::DelegationReplaced {
                subject,
                delegation: id,
                generation,
                by,
            },
            EndReason::Revoked
            | EndReason::AgentDisabled
            | EndReason::PlaceSuspended
            | EndReason::MembershipSuspended
            | EndReason::MembershipEnded
            | EndReason::PersonBlocked
            | EndReason::PersonMerged
            | EndReason::PersonsSeparated
            | EndReason::Unrecognized => EventKind::DelegationRevoked {
                subject,
                delegation: id,
                generation,
                reason,
            },
        };
        Some(Ended {
            subject: Self {
                active: None,
                ..self.clone()
            },
            delegation,
            event: Event::new(now, what),
        })
    }
}

/// Everything to write after an agent was disabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisabledAgent {
    pub agent: AgentRow,
    pub event: Event,
    pub ended: Vec<Ended>,
}

impl AgentRow {
    /// Disables the agent and ends everything it was doing. `subjects` are those whose active
    /// delegation is this agent's. `None` when the agent has been disabled before.
    ///
    /// Enabling the agent later brings nothing back.
    pub fn disable(&self, subjects: &[SubjectRow], now: DateTime<Utc>) -> Option<DisabledAgent> {
        if self.status == AgentStatus::Disabled {
            return None;
        }
        let cause = Cause::AgentDisabled { agent: self.id };
        let now = stored(now);
        let times_disabled = self.times_disabled.saturating_add(1);
        Some(DisabledAgent {
            agent: Self {
                status: AgentStatus::Disabled,
                times_disabled,
                ..*self
            },
            event: Event::new(
                now,
                EventKind::AgentDisabled {
                    organization: self.organization,
                    agent: self.id,
                    times_disabled,
                },
            ),
            ended: subjects
                .iter()
                .filter_map(|subject| subject.end_by(cause, now))
                .collect(),
        })
    }
}

fn allowed(access: &Access) -> Result<(), Rejection> {
    match access {
        Access::Allowed(_) => Ok(()),
        Access::Denied(denial) => Err(Rejection(denial.into())),
    }
}

fn permitted(acting: &Acting) -> Result<(), Rejection> {
    match acting.access() {
        RightsAnswer::Given(access) => allowed(access),
        RightsAnswer::NotNeeded => Ok(()),
        RightsAnswer::Missing => Err(Rejection(RejectionCause::RightsNotAsked)),
    }
}

/// The storage keeps microseconds. What a decision returns must be equal to what is read later.
fn stored(moment: DateTime<Utc>) -> DateTime<Utc> {
    moment.trunc_subsecs(6)
}

fn next(number: i64) -> Result<i64, Rejection> {
    number
        .checked_add(1)
        .ok_or(Rejection(RejectionCause::NumbersExhausted))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catch_up_rejects_extreme_applied_numbers_without_overflow() {
        let org = Uuid::now_v7();
        let row = SubjectRow::new(PlacePath::of_root(org), "trial".to_owned(), "1".to_owned())
            .expect("valid subject");
        let state = StateKey::from([0x11; 32]);
        for bad in [i64::MIN, -1, 0, 1, i64::MAX] {
            let applied = Some(AcceptedState { number: bad, state });
            let err = row
                .catch_up(&Acting::System, applied, &[])
                .expect_err("extreme applied number must be rejected");
            assert_eq!(
                err.for_caller(),
                super::super::rejection::RejectionAnswer::ChainDiffers { last: None }
            );
        }
    }
}
