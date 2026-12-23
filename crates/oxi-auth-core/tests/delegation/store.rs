//! Carries decisions out the way the storage will: reads rows, asks, writes what came back.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, TimeZone, Utc};
use oxi_auth_core::delegation::{
    Acceptance, AcceptedState, Acting, AgentRow, AgentStatus, Cause, CommandKey, Delegation, Ended,
    Event, Issue, IssueRequest, Receipt, Rejection, ResultCommand, Revocation, StateKey,
    SubjectRow,
};
use oxi_auth_core::rights::{
    Access, AssignmentRow, Confirmation, ConfirmationRule, Holder, MemberRows, MembershipStatus,
    Performer, PermissionCatalog, PermissionSpec, PersonStatus, PlacePath, PlaceRow, PlaceStatus,
    PlaceTree, Question, Rights, RoleRow, Scope, Term,
};
use uuid::Uuid;

use super::commands::{
    AGENTS, Claim, Command, Id, Member, PEOPLE, PLACES, Request, SERVICE, SUBJECTS, Spoil,
    Submission, path_of, root_of,
};

pub fn uuid(id: Id) -> Uuid {
    Uuid::from_u128(u128::from(id))
}

pub fn at(hour: i64) -> DateTime<Utc> {
    let start = Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0).single();
    start.expect("a fixed moment") + Duration::hours(hour)
}

pub fn state(byte: u8) -> StateKey {
    StateKey::from([byte; 32])
}

pub fn accepted((number, byte): (i64, u8)) -> AcceptedState {
    AcceptedState {
        number,
        state: state(byte),
    }
}

pub fn path(place: Id) -> PlacePath {
    let ids: Vec<Uuid> = path_of(place).iter().copied().map(uuid).collect();
    PlacePath::try_from(ids).expect("a correct path")
}

pub fn catalog() -> PermissionCatalog {
    PermissionCatalog::new(specs()).expect("a correct catalog")
}

/// `work.finish` brings `work.sign`, which a person confirms.
pub fn specs() -> Vec<PermissionSpec> {
    let spec = |code: &str, implies: &[&str], confirmation| PermissionSpec {
        code: code.to_owned(),
        scope: Scope::Place,
        implies: implies.iter().map(|code| (*code).to_owned()).collect(),
        confirmation,
        performers: vec![Performer::Person, Performer::Service, Performer::Agent],
    };
    let plain = ConfirmationRule::NotNeeded;
    vec![
        spec("work.do", &[], plain),
        spec("work.finish", &["work.do", "work.sign"], plain),
        spec("work.sign", &[], ConfirmationRule::PersonOrDelegation),
        spec("work.read", &[], plain),
        spec("work.delegate", &[], plain),
        spec("work.revoke", &[], plain),
    ]
}

/// The tag of the reason, the same that goes to the journal.
pub fn cause(rejection: &Rejection) -> String {
    let journal = serde_json::to_value(rejection.for_journal()).expect("a journal entry");
    journal["cause"].as_str().expect("a tag").to_owned()
}

#[derive(Debug, Clone)]
pub struct Store {
    pub hour: i64,
    closed: BTreeSet<Id>,
    members: BTreeMap<(Id, Id), MembershipStatus>,
    blocked: BTreeSet<Id>,
    roles: BTreeSet<(Id, Id)>,
    agents: Vec<AgentRow>,
    /// Last generation and last accepted state of every subject.
    heads: Vec<(i64, Option<AcceptedState>)>,
    pub delegations: Vec<Delegation>,
    pub receipts: Vec<Receipt>,
    pub events: Vec<Event>,
}

impl Default for Store {
    /// Everybody is a member of both organizations and has the role.
    fn default() -> Self {
        let mut roles = BTreeSet::new();
        let mut members = BTreeMap::new();
        for root in [1, 2] {
            for holder in PEOPLE.into_iter().chain([SERVICE]) {
                roles.insert((holder, root));
                members.insert((holder, root), MembershipStatus::Active);
            }
        }
        Self {
            hour: 0,
            closed: BTreeSet::new(),
            members,
            blocked: BTreeSet::new(),
            roles,
            agents: AGENTS
                .iter()
                .map(|(agent, root)| AgentRow {
                    id: uuid(*agent),
                    organization: uuid(*root),
                    status: AgentStatus::Active,
                    times_disabled: 0,
                })
                .collect(),
            heads: vec![(0, None); SUBJECTS.len()],
            delegations: vec![],
            receipts: vec![],
            events: vec![],
        }
    }
}

impl Store {
    pub fn subject(&self, subject: usize) -> SubjectRow {
        let (place, kind, id) = SUBJECTS[subject];
        let (kind, id) = (kind.to_owned(), id.to_owned());
        let new = SubjectRow::new(path(place), kind.clone(), id.clone()).expect("a subject");
        let mut active = self
            .delegations
            .iter()
            .filter(|row| row.subject == *new.key() && row.ended.is_none());
        let (generation, last) = self.heads[subject];
        let row = SubjectRow::restore(
            path(place),
            kind,
            id,
            generation,
            active.next().cloned(),
            last,
        );
        assert!(
            active.next().is_none(),
            "two active delegations of one subject"
        );
        row.expect("the stored subject is correct")
    }

    pub fn chain(&self, subject: usize) -> Vec<Receipt> {
        let key = self.subject(subject);
        let rows = self.receipts.iter().filter(|row| row.subject == *key.key());
        rows.cloned().collect()
    }

    fn write_subject(&mut self, row: &SubjectRow) {
        let named = |(place, kind, id): &(Id, &str, &str)| {
            let key = row.key();
            (uuid(*place), *kind, *id) == (key.place(), key.kind(), key.id())
        };
        let at = SUBJECTS.iter().position(named).expect("a subject");
        self.heads[at] = (row.last_generation(), row.accepted());
    }

    fn write_delegation(&mut self, row: Delegation) {
        match self.delegations.iter_mut().find(|known| known.id == row.id) {
            Some(known) => *known = row,
            None => self.delegations.push(row),
        }
    }

    fn write_ended(&mut self, ended: Ended) {
        self.write_delegation(ended.delegation);
        self.write_subject(&ended.subject);
        self.events.push(ended.event);
    }

    fn rows(&self, holder: Id, root: Id) -> MemberRows {
        let mut assignments = vec![];
        if self.roles.contains(&(holder, root)) {
            assignments.push(AssignmentRow {
                id: uuid(900),
                role: RoleRow {
                    id: uuid(901),
                    is_owner: false,
                    permissions: ["work.finish", "work.read", "work.delegate", "work.revoke"]
                        .map(str::to_owned)
                        .to_vec(),
                },
                place: PlacePath::of_root(uuid(root)),
                term: Term::default(),
            });
        }
        MemberRows {
            person_id: uuid(holder),
            holder: if holder == SERVICE {
                Holder::Service
            } else {
                Holder::Person
            },
            root: uuid(root),
            person: if self.blocked.contains(&holder) {
                PersonStatus::Blocked
            } else {
                PersonStatus::Active
            },
            membership: self.members[&(holder, root)],
            assignments,
            personal: vec![],
        }
    }

    fn tree(&self, root: Id) -> PlaceTree {
        let here = PLACES.iter().filter(|(_, ids)| ids[0] == root);
        let rows = here.map(|(place, _)| PlaceRow {
            path: path(*place),
            status: if self.closed.contains(place) {
                PlaceStatus::Suspended
            } else {
                PlaceStatus::Active
            },
        });
        PlaceTree::new(rows.collect()).expect("a correct tree")
    }

    fn acting(&self, who: Claim, subject: usize, permission: &str) -> Acting {
        let (catalog, root) = (catalog(), root_of(subject));
        let (tree, now) = (self.tree(root), at(self.hour));
        let question = Question {
            permission,
            place: uuid(SUBJECTS[subject].0),
            confirmation: Confirmation::Absent,
        };
        let member = |holder| -> Access {
            let rows = self.rows(holder, root);
            Rights::of_member(&catalog, &rows, now).check(&tree, question)
        };
        match who {
            Claim::Person(person) => Acting::Person {
                person: uuid(person),
                access: member(person),
            },
            Claim::Service => Acting::Service {
                service: uuid(SERVICE),
                access: member(SERVICE),
            },
            Claim::Agent {
                agent,
                delegation,
                generation,
            } => Acting::Agent {
                agent: uuid(agent),
                delegation: uuid(delegation),
                generation,
                access: self.subject(subject).rights_row().map(|row| {
                    let person = Id::try_from(row.person_id.as_u128()).expect("a person");
                    let rows = self.rows(person, root);
                    Rights::of_agent(&catalog, &rows, &row, now).check(&tree, question)
                }),
            },
            Claim::Operator => Acting::Operator { key: uuid(61) },
            Claim::System => Acting::System,
        }
    }

    /// The outcome in one word: the same words the oracle uses.
    pub fn carry_out(&mut self, command: &Command) -> String {
        let result = match command {
            Command::Issue(request) => self.issue(request),
            Command::Revoke {
                subject,
                delegation,
                generation,
                by,
            } => self.revoke(*subject, *delegation, *generation, *by),
            Command::Submit(submission) => self.submit(submission).map(|(word, _)| word),
            Command::Act { subject, who } => {
                let acting = self.acting(*who, *subject, "work.do");
                let row = self.subject(*subject);
                row.may_act(&acting, at(self.hour)).map(|()| "may act")
            }
            Command::CatchUp {
                subject,
                who,
                applied,
                limit,
                spoil,
            } => self.catch_up(*subject, *who, (*applied, *limit), *spoil),
            _ => {
                self.change_around(command);
                Ok("done")
            }
        };
        result.map_or_else(|rejection| cause(&rejection), str::to_owned)
    }

    pub fn issue(&mut self, request: &Request) -> Result<&'static str, Rejection> {
        let permissions = request
            .codes
            .iter()
            .map(|code| (*code).to_owned())
            .collect();
        let by = Claim::Person(request.person);
        let Acting::Person { person, access } = self.acting(by, request.subject, "work.delegate")
        else {
            unreachable!("a person asks");
        };
        let mut agents = self.agents.iter();
        let asked = IssueRequest {
            id: uuid(request.id),
            delegator: person,
            access,
            agent: *agents
                .find(|agent| agent.id == uuid(request.agent))
                .expect("an agent"),
            permissions,
            // Finer than the storage keeps: a retry still has to match.
            expires_at: at(request.until) + Duration::nanoseconds(400),
            confirmation: if request.fresh {
                Confirmation::Fresh
            } else {
                Confirmation::Absent
            },
        };
        let mut known = self.delegations.iter();
        let known = known.find(|row| row.id == uuid(request.id));
        let row = self.subject(request.subject);
        let now = at(self.hour);
        match row.issue(&catalog(), asked, known, now)? {
            Issue::Issued(issued) => {
                if let Some(replaced) = issued.replaced {
                    self.write_delegation(replaced);
                }
                self.write_delegation(issued.delegation);
                self.write_subject(&issued.subject);
                self.events.extend(issued.events);
                Ok("issued")
            }
            Issue::Repeated(_) => Ok("issue repeated"),
        }
    }

    fn revoke(
        &mut self,
        subject: usize,
        delegation: Id,
        generation: i64,
        by: Claim,
    ) -> Result<&'static str, Rejection> {
        let by = self.acting(by, subject, "work.revoke");
        let known = self
            .delegations
            .iter()
            .find(|row| row.id == uuid(delegation))
            .cloned();
        let row = self.subject(subject);
        match row.revoke(
            uuid(delegation),
            generation,
            &by,
            known.as_ref(),
            at(self.hour),
        )? {
            Revocation::Ended(ended) => {
                self.write_ended(*ended);
                Ok("revoked")
            }
            Revocation::AlreadyEnded => Ok("already ended"),
        }
    }

    pub fn submit(
        &mut self,
        submission: &Submission,
    ) -> Result<(&'static str, Receipt), Rejection> {
        let acting = self.acting(submission.who, submission.subject, "work.do");
        let row = self.subject(submission.subject);
        let command = ResultCommand {
            key: CommandKey::from([submission.command; 32]),
            parent: submission.parent.map(accepted),
            result: state(submission.result),
        };
        let chain = self.chain(submission.subject);
        let known = chain.iter().find(|receipt| receipt.command == command.key);
        let now = at(self.hour) + Duration::nanoseconds(700);
        match row.accept(command, &acting, known, now)? {
            Acceptance::Accepted(done) => {
                self.receipts.push(done.receipt.clone());
                self.write_subject(&done.subject);
                Ok(("accepted", done.receipt))
            }
            Acceptance::Repeated(receipt) => Ok(("result repeated", *receipt)),
        }
    }

    fn catch_up(
        &self,
        subject: usize,
        who: Claim,
        (applied, limit): (usize, usize),
        spoil: Spoil,
    ) -> Result<&'static str, Rejection> {
        let chain = self.chain(subject);
        let number = i64::try_from(applied).expect("a small number");
        let known = applied.checked_sub(1).map(|last| AcceptedState {
            number,
            state: match chain.get(last) {
                Some(receipt) if spoil != Spoil::State => receipt.result,
                _ => state(255),
            },
        });
        let mut rows: Vec<Receipt> = chain.iter().skip(applied).take(limit).cloned().collect();
        if spoil == Spoil::FirstRow && !rows.is_empty() {
            rows.remove(0);
        }
        let row = self.subject(subject);
        let reached = row.catch_up(&self.acting(who, subject, "work.read"), known, &rows)?;
        Ok(if reached == row.accepted() {
            "caught up"
        } else {
            "more to read"
        })
    }

    fn change_around(&mut self, command: &Command) {
        let cause = match *command {
            Command::Wait => {
                self.hour += 1;
                None
            }
            Command::Role {
                holder,
                organization,
                given,
            } => {
                if given {
                    self.roles.insert((holder, organization));
                } else {
                    self.roles.remove(&(holder, organization));
                }
                None
            }
            Command::Place { place, open } => {
                if open {
                    self.closed.remove(&place);
                } else {
                    self.closed.insert(place);
                }
                (!open).then_some(Cause::PlaceSuspended { place: uuid(place) })
            }
            Command::Person { person, blocked } => {
                if blocked {
                    self.blocked.insert(person);
                } else {
                    self.blocked.remove(&person);
                }
                blocked.then_some(Cause::PersonBlocked {
                    person: uuid(person),
                })
            }
            Command::Membership {
                person,
                organization,
                state,
            } => {
                let key = (person, organization);
                let (person, organization) = (uuid(person), uuid(organization));
                let (status, cause) = match state {
                    Member::Active => (MembershipStatus::Active, None),
                    Member::Suspended => (
                        MembershipStatus::Suspended,
                        Some(Cause::MembershipSuspended {
                            person,
                            organization,
                        }),
                    ),
                    Member::Ended => (
                        MembershipStatus::Ended,
                        Some(Cause::MembershipEnded {
                            person,
                            organization,
                        }),
                    ),
                };
                self.members.insert(key, status);
                cause
            }
            Command::Agent { agent, works } => {
                self.switch_agent(agent, works);
                None
            }
            _ => unreachable!("not a change around subjects"),
        };
        // Every subject is passed: a cause itself knows whom it concerns.
        if let Some(cause) = cause {
            for subject in 0..SUBJECTS.len() {
                if let Some(ended) = self.subject(subject).end_by(cause, at(self.hour)) {
                    self.write_ended(ended);
                }
            }
        }
    }

    fn switch_agent(&mut self, agent: Id, works: bool) {
        let subjects: Vec<SubjectRow> = (0..SUBJECTS.len()).map(|n| self.subject(n)).collect();
        let mut agents = self
            .agents
            .iter()
            .position(|row| row.id == uuid(agent))
            .into_iter();
        let place = agents.next().expect("an agent");
        if works {
            self.agents[place].status = AgentStatus::Active;
        } else if let Some(disabled) = self.agents[place].disable(&subjects, at(self.hour)) {
            self.agents[place] = disabled.agent;
            self.events.push(disabled.event);
            for ended in disabled.ended {
                self.write_ended(ended);
            }
        }
    }
}
