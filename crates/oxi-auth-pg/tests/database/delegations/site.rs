//! The two organizations of the histories as rows, and the commands of the histories as calls.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::delegation::{
    AcceptedState, Answered, Asker, CommandKey, Delegation, DelegationOrder, Receipt, ReceiptPage,
    ResultCommand, SubjectName,
};
use oxi_auth_core::people::NewMembership;
use oxi_auth_core::ports::{
    AgentStore, ByServer, DelegationStore, MembershipStore, PeopleStore, PlaceStore,
};
use oxi_auth_core::rights::{Confirmation, PermissionCatalog};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::PgPool;
use uuid::Uuid;

use super::commands::{
    AGENTS, Claim, Command, Id, Member, PEOPLE, PLACES, Request, SERVICE, SUBJECTS, Submission,
    path_of, root_of,
};
use super::store::{accepted, cause, specs, state};
use crate::database_tests::support::{
    Database, READER_APP, READER_APP_IDENTITY, Target, run as run_sql,
};
use crate::{AuthDb, PgAuthStore};

const ROLE: Id = 901;

/// A database for many sites. Few connections: other tests share the server and wait for it at most
/// two seconds.
pub struct Ground {
    pub store: PgAuthStore,
    pub superuser: PgPool,
    sites: AtomicU64,
    _database: Database,
}

impl Ground {
    pub async fn start() -> Self {
        let mut target = Target::reader();
        target.catalog = Arc::new(PermissionCatalog::of_project(specs(), vec![]).unwrap());
        let database = Database::with(&target).await;
        let auth = AuthDb::connect(
            target.schema.clone(),
            target.rule.clone(),
            database.separate(READER_APP, 8, READER_APP_IDENTITY, 2),
            Arc::clone(&target.catalog),
        );
        Self {
            store: PgAuthStore::new(auth.await.unwrap()),
            superuser: database.pool("postgres", 3).await,
            _database: database,
            sites: AtomicU64::new(1),
        }
    }

    /// Everybody is a member of both organizations and has the role, as in the histories.
    pub async fn site(&self) -> Site<'_> {
        let mut site = Site {
            ground: self,
            number: self.sites.fetch_add(1, Ordering::Relaxed),
            start: Utc::now(),
            hour: 0,
            roles: BTreeSet::new(),
            ended: BTreeSet::new(),
        };
        let sql = site.rows();
        run_sql(&self.superuser, sql).await;
        for root in [1, 2] {
            for holder in PEOPLE.into_iter().chain([SERVICE]) {
                site.roles.insert((holder, root));
                site.write_role(holder, root).await;
            }
        }
        site
    }
}

pub struct Site<'g> {
    pub ground: &'g Ground,
    number: u64,
    start: DateTime<Utc>,
    /// Hours that have passed. The clock of the database cannot be moved, so the rows are.
    hour: i64,
    roles: BTreeSet<(Id, Id)>,
    ended: BTreeSet<(Id, Id)>,
}

impl Site<'_> {
    /// Another number at every site: they live in one database at once.
    pub fn id(&self, id: Id) -> Uuid {
        Uuid::from_u64_pair(self.number, u64::from(id))
    }

    /// A membership, or a service at one of the two organizations.
    pub fn inside(&self, root: Id, holder: Id) -> Uuid {
        self.id(root * 1_000 + holder)
    }

    pub fn at(&self, hour: i64) -> DateTime<Utc> {
        self.start + Duration::hours(hour - self.hour)
    }

    pub fn name(&self, subject: usize) -> SubjectName {
        let (place, kind, id) = SUBJECTS[subject];
        SubjectName {
            place: self.id(place),
            kind: kind.to_owned(),
            id: id.to_owned(),
        }
    }

    pub fn organization(&self, subject: usize) -> Uuid {
        self.id(root_of(subject))
    }

    fn rows(&self) -> String {
        let mut sql = "SET search_path = auth_reader;".to_owned();
        let mut add = |line: String| writeln!(sql, "{line};").unwrap();
        for person in PEOPLE {
            add(format!(
                "INSERT INTO person (id) VALUES ('{}')",
                self.id(person)
            ));
        }
        for (place, path) in PLACES {
            let (id, root) = (self.id(place), self.id(path[0]));
            let (parent, above) = match path {
                [_] => {
                    add(format!(
                        "INSERT INTO tenant_access (tenant_id) VALUES ('{id}')"
                    ));
                    ("NULL".to_owned(), "'{}'".to_owned())
                }
                [.., parent, _] => {
                    let parent = self.id(*parent);
                    let above = format!("(SELECT path FROM place WHERE id = '{parent}')");
                    (format!("'{parent}'"), above)
                }
                [] => unreachable!("a place has a path"),
            };
            add(format!(
                "INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name)
                 VALUES ('{id}', '{root}', {parent}, {above}, 'k', 'n')"
            ));
        }
        for root in [1, 2] {
            let tenant = self.id(root);
            for person in PEOPLE {
                add(format!(
                    "INSERT INTO membership (id, tenant_id, person_id)
                     VALUES ('{}', '{tenant}', '{}')",
                    self.inside(root, person),
                    self.id(person)
                ));
            }
            let service = self.inside(root, SERVICE);
            add(format!(
                "INSERT INTO service_client (id, tenant_id, client_id, name)
                 VALUES ('{service}', '{tenant}', '{service}', 's')"
            ));
            add(format!(
                "INSERT INTO role (id, tenant_id, name, permissions)
                 VALUES ('{}', '{tenant}', 'Everything',
                         '{{work.finish,work.read,auth.work.delegate,auth.receipts.view}}')",
                self.inside(root, ROLE)
            ));
        }
        for (agent, root) in AGENTS {
            add(format!(
                "INSERT INTO agent (id, tenant_id, name) VALUES ('{}', '{}', 'agent')",
                self.id(agent),
                self.id(root)
            ));
        }
        sql
    }

    /// Bring the role of the holder to what it should be. The end of a membership takes roles away
    /// for good, the histories do not know that.
    async fn write_role(&self, holder: Id, root: Id) {
        let (tenant, who) = (self.id(root), self.inside(root, holder));
        let column = if holder == SERVICE {
            "service_client_id"
        } else {
            "membership_id"
        };
        let mut sql = format!(
            "UPDATE auth_reader.role_assignment SET revoked_at = now()
             WHERE {column} = '{who}' AND revoked_at IS NULL;"
        );
        if self.roles.contains(&(holder, root)) {
            write!(
                sql,
                "INSERT INTO auth_reader.role_assignment (id, tenant_id, {column}, role_id, place_id)
                 VALUES (uuidv7(), '{tenant}', '{who}', '{}', '{tenant}');",
                self.inside(root, ROLE)
            )
            .unwrap();
        }
        run_sql(&self.ground.superuser, sql).await;
    }

    pub fn asker(&self, who: Claim, subject: usize) -> Asker {
        match who {
            Claim::Person(person) => Asker::Person {
                person: self.id(person),
                confirmation: Confirmation::Absent,
                session: None,
            },
            Claim::Service => Asker::Service {
                client_id: self.inside(root_of(subject), SERVICE).to_string(),
            },
            Claim::Agent {
                agent,
                delegation,
                generation,
            } => Asker::Agent {
                agent: self.id(agent),
                delegation: self.id(delegation),
                generation,
            },
            Claim::Operator => Asker::Operator { key: self.id(61) },
            Claim::System => Asker::System,
        }
    }

    pub fn order(&self, request: &Request) -> DelegationOrder {
        DelegationOrder {
            id: self.id(request.id),
            subject: self.name(request.subject),
            delegator: self.id(request.person),
            confirmation: if request.fresh {
                Confirmation::Fresh
            } else {
                Confirmation::Absent
            },
            session: None,
            agent: self.id(request.agent),
            permissions: request.codes.iter().map(|&code| code.to_owned()).collect(),
            // Finer than the storage keeps: a retry still has to match.
            expires_at: self.at(request.until) + Duration::nanoseconds(400),
        }
    }

    pub async fn issue(&self, request: &Request) -> AuthResult<Answered<Delegation>> {
        let tenant = self.organization(request.subject);
        self.ground
            .store
            .delegate(tenant, self.order(request))
            .await
    }

    pub fn command(submission: &Submission) -> ResultCommand {
        ResultCommand {
            key: CommandKey::from([submission.command; 32]),
            parent: submission.parent.map(accepted),
            result: state(submission.result),
        }
    }

    pub async fn submit(&self, submission: &Submission) -> AuthResult<Answered<Receipt>> {
        self.ground
            .store
            .accept_result(
                self.organization(submission.subject),
                self.name(submission.subject),
                "work.do",
                Self::command(submission),
                self.asker(submission.who, submission.subject),
            )
            .await
    }

    pub async fn read(
        &self,
        subject: usize,
        who: Claim,
        applied: Option<AcceptedState>,
        limit: u16,
    ) -> AuthResult<ReceiptPage> {
        self.ground
            .store
            .receipts_after(
                self.organization(subject),
                self.name(subject),
                applied,
                limit,
                self.asker(who, subject),
            )
            .await
    }

    /// The outcome in one word: the same words the oracle uses. `states` are the accepted ones.
    pub async fn carry_out(&mut self, command: &Command, states: &[u8]) -> String {
        let repeated = |repeated: bool, first: &str, again: &str| {
            if repeated { again } else { first }.to_owned()
        };
        let store = &self.ground.store;
        let result = match command {
            Command::Issue(request) => self
                .issue(request)
                .await
                .map(|done| repeated(done.repeated, "issued", "issue repeated")),
            Command::Revoke {
                subject,
                delegation,
                generation,
                by,
            } => store
                .revoke_delegation(
                    self.organization(*subject),
                    self.name(*subject),
                    self.id(*delegation),
                    *generation,
                    self.asker(*by, *subject),
                )
                .await
                .map(|done| repeated(done.repeated, "revoked", "already ended")),
            Command::Submit(submission) => self
                .submit(submission)
                .await
                .map(|done| repeated(done.repeated, "accepted", "result repeated")),
            Command::Act { subject, who } => store
                .may_work(
                    self.organization(*subject),
                    self.name(*subject),
                    "work.do",
                    self.asker(*who, *subject),
                )
                .await
                .map(|()| "may act".to_owned()),
            Command::CatchUp {
                subject,
                who,
                applied,
                limit,
                spoil,
            } => {
                let known = applied.checked_sub(1).map(|last| {
                    let right = states.get(last).copied();
                    let right = right.filter(|_| *spoil != super::commands::Spoil::State);
                    accepted((i64::try_from(*applied).unwrap(), right.unwrap_or(255)))
                });
                let limit = u16::try_from(*limit).unwrap();
                self.read(*subject, *who, known, limit)
                    .await
                    .map(|page| repeated(page.reached == page.last, "more to read", "caught up"))
            }
            _ => self
                .change_around(command)
                .await
                .map(|()| "done".to_owned()),
        };
        match result {
            Ok(word) => word,
            Err(AuthError::WorkRefused(rejection)) => cause(&rejection),
            Err(other) => format!("{other:?}"),
        }
    }

    async fn change_around(&mut self, command: &Command) -> AuthResult<()> {
        let store = &self.ground.store;
        let now = Utc::now();
        match *command {
            Command::Wait => {
                self.hour += 1;
                run_sql(
                    &self.ground.superuser,
                    format!(
                        "UPDATE auth_reader.delegation
                         SET issued_at = issued_at - interval '1 hour',
                             expires_at = expires_at - interval '1 hour'
                         WHERE tenant_id IN ('{}', '{}')",
                        self.id(1),
                        self.id(2)
                    ),
                )
                .await;
                Ok(())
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
                self.write_role(holder, organization).await;
                Ok(())
            }
            Command::Place { place, open } => {
                let (tenant, id) = (self.id(path_of(place)[0]), self.id(place));
                if open {
                    store.resume_place(ByServer, tenant, id, now).await
                } else {
                    store.suspend_place(ByServer, tenant, id, now).await
                }
            }
            Command::Person { person, blocked } => {
                if blocked {
                    store.block_person(self.id(person), now).await
                } else {
                    store.unblock_person(self.id(person), now).await
                }
            }
            Command::Agent { agent, works } => {
                let mut agents = AGENTS.iter();
                let root = agents.find(|(id, _)| *id == agent).unwrap().1;
                let (tenant, id) = (self.id(root), self.id(agent));
                if works {
                    store
                        .enable_agent(tenant, id, Asker::System)
                        .await
                        .map(|_| ())
                } else {
                    store
                        .disable_agent(tenant, id, Asker::System)
                        .await
                        .map(|_| ())
                }
            }
            Command::Membership {
                person,
                organization,
                state,
            } => self.change_membership(person, organization, state).await,
            _ => unreachable!("not a change around subjects"),
        }
    }

    async fn change_membership(
        &mut self,
        person: Id,
        organization: Id,
        state: Member,
    ) -> AuthResult<()> {
        let store = &self.ground.store;
        let now = Utc::now();
        let (tenant_id, id) = (self.id(organization), self.inside(organization, person));
        if state == Member::Ended {
            self.ended.insert((person, organization));
            return store.end_member(ByServer, tenant_id, id, now).await;
        }
        if self.ended.remove(&(person, organization)) {
            let membership = NewMembership {
                tenant_id,
                requires_second_factor: false,
                role: None,
            };
            store.add_member(self.id(person), membership, now).await?;
            self.write_role(person, organization).await;
        }
        if state == Member::Active {
            store.resume_member(ByServer, tenant_id, id, now).await
        } else {
            store.suspend_member(ByServer, tenant_id, id, now).await
        }
    }
}
