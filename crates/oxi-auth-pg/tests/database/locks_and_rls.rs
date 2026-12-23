//! Lock-order concurrency torture and PostgreSQL RLS / role-boundary torture tests.
//!
//! Exercises real PostgreSQL 19 (non-superuser roles, `FORCE ROW LEVEL SECURITY`) to prove:
//! 1. 24 parallel tasks executing mixed lock-taking store operations produce zero deadlocks
//!    (`pg_stat_database.deadlocks == 0`, zero `40P01`) and zero lock timeouts (zero `55P03`).
//! 2. Under `auth_reader_tenant` with `app.tenant_id = org_a`, foreign rows of `org_b` cannot be
//!    read, inserted, modified, or deleted across every tenant table; every `Rights::None` table
//!    and every hidden column rejects access with `42501`; role escalation (`SET ROLE`) and
//!    partition bypass fail with `42501`; and `SECURITY DEFINER` functions never leak data or
//!    locks across organizations.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, Utc};
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::audit::{AuditActor, AuditEntry, AuditResult, AuthAuditAction};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::clock::{Clock, OsEntropy, SystemClock};
use oxi_auth_core::code::Code;
use oxi_auth_core::consent::{
    DocumentKey, Language, NewVersion, PendingSecret, Text, TextDigest, TextLink, VersionLabel,
    WithdrawalRule,
};
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::delegation::{
    Asker, CommandKey, DelegationOrder, ResultCommand, StateKey, SubjectName,
};
use oxi_auth_core::external::{ExternalAccount, PersonHere};
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::invitation::NewInvitation;
use oxi_auth_core::keys::{KeyDomain, KeyState};
use oxi_auth_core::letters::{DeviceName, Occasion, SecurityEvent};
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::one_time::{CodeChannel, CodePurpose, OneTimeCode, OneTimeValue, ReplayGuard};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson, PersonNow, StartingRole};
use oxi_auth_core::ports::{
    AcceptanceSpec, AccessKeyStore, Actor, AgentStore, AttemptStore, AuditStore, ByServer,
    ConsentStore, ContactStore, CredentialStore, DelegationStore, FactorStore, InvitationStore,
    KeyActor, KeyMetadataStore, LetterStore, MembershipStore, NewAgent, NewAssignment,
    NewKeyRequest, NewPersonal, NewService, OneTimeStore, PeopleStore, PlaceSpec, PlaceStore,
    RoleHolder, RoleStore, ServiceStore, SessionStore, SigningKeyMetadata, SpokenBy,
    WithdrawalSpec,
};
use oxi_auth_core::rate_limit::{CountKey, Limit};
use oxi_auth_core::recovery::RemovalProof;
use oxi_auth_core::refresh::{RefreshLimits, RefreshRow, RefreshToken};
use oxi_auth_core::rights::{
    Confirmation, ConfirmationRule, Performer, PermissionCatalog, PermissionSpec, PersonalEffect,
    Scope,
};
use oxi_auth_core::secret::{SealingKeyRing, SecretString};
use oxi_auth_core::session::{NewSession, RefreshAttempt, RefreshOutcome};
use oxi_auth_core::totp::{PendingTotpEnrollment, TotpAlgorithm, TotpSecret};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::{AssertSqlSafe, PgPool};
use tokio::time::sleep;
use uuid::Uuid;

use super::support::{
    Database, MIGRATOR, PROJECT_APP, READER_APP, READER_APP_IDENTITY, Target, code, member, run,
    tenant,
};
use crate::store::{hold_people_here, hold_person_here};
use crate::{AuthDb, AuthPools, FUNCTIONS, PgAuthStore, Rights, Rows, TABLES};

const CASES_WRITE: &str = "cases.write";
const SITE: &str = "https://torture.example";
const TORTURE_TASKS: u64 = 24;
const TORTURE_DURATION: Duration = Duration::from_secs(4);
const MAX_TORTURE_DURATION: Duration = Duration::from_secs(20);
const MIN_TORTURE_OPS: u32 = 300;
const STAT_FLUSH_WAIT: Duration = Duration::from_millis(1_150);

struct FixedClock(DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

fn target_with_cases_write() -> Target {
    let mut target = Target::reader();
    let cases_write = PermissionSpec {
        code: CASES_WRITE.to_owned(),
        scope: Scope::Place,
        implies: Vec::new(),
        confirmation: ConfirmationRule::NotNeeded,
        performers: vec![Performer::Person, Performer::Agent, Performer::Service],
    };
    target.catalog = Arc::new(PermissionCatalog::of_project(vec![cases_write], vec![]).unwrap());
    target
}

#[derive(Clone)]
struct LiveSessionHandle {
    tenant_id: Uuid,
    person_id: Uuid,
    session_id: Uuid,
    token: String,
}

#[derive(Clone)]
struct OpenInviteHandle {
    tenant_id: Uuid,
    id: Uuid,
    token_hash: String,
}

struct TortureWorld {
    store: PgAuthStore,
    shared: PgAuthStore,
    project: PgPool,
    organizations: [Uuid; 3],
    branches: [Uuid; 3],
    worker_roles: [Uuid; 3],
    agents: [Uuid; 3],
    owners: [Uuid; 2],
    owner_memberships: [[Uuid; 2]; 3],
    members: [Uuid; 4],
    /// `member_memberships[org_idx][member_idx]`
    member_memberships: [[Uuid; 4]; 3],
    /// Extra people created without memberships so `accept_invitation` can also enroll fresh users.
    fresh_invitees: Vec<Uuid>,
    privacy_doc: DocumentKey,
    refresh_keys: SealingKeyRing,
    sessions: Mutex<Vec<LiveSessionHandle>>,
    invitations: Mutex<Vec<OpenInviteHandle>>,
    letters: Mutex<Vec<Uuid>>,
    extra_contacts: Mutex<Vec<(Uuid, Uuid)>>,
    assignments: Mutex<Vec<(Uuid, Uuid)>>,
    personals: Mutex<Vec<(Uuid, Uuid)>>,
    /// Drop `Database` last so all connection pools close before `DROP DATABASE`.
    database: Database,
}

impl TortureWorld {
    async fn start() -> Self {
        let target = target_with_cases_write();
        let database = Database::with(&target).await;
        let pools = database.separate(READER_APP, 24, READER_APP_IDENTITY, 24);
        let db = AuthDb::connect(
            target.schema.clone(),
            target.rule.clone(),
            pools,
            Arc::clone(&target.catalog),
        )
        .await
        .unwrap()
        .with_statement_timeout(Duration::from_secs(10))
        .with_lock_timeout(Duration::from_secs(5));
        let store = PgAuthStore::new(db);
        let project = database.pool(PROJECT_APP, 16).await;
        let shared_db = AuthDb::connect(
            target.schema.clone(),
            target.rule.clone(),
            AuthPools::shared_login(&project.connect_options(), 2),
            Arc::clone(&target.catalog),
        )
        .await
        .unwrap()
        .with_statement_timeout(Duration::from_secs(10))
        .with_lock_timeout(Duration::from_secs(5));
        let shared = PgAuthStore::new(shared_db);

        let now = Utc::now();
        let organizations = [
            tenant(&store).await,
            tenant(&store).await,
            tenant(&store).await,
        ];
        let mut branches = [Uuid::nil(); 3];
        for (idx, &org) in organizations.iter().enumerate() {
            let branch = Uuid::now_v7();
            store
                .put_places(
                    ByServer,
                    org,
                    vec![PlaceSpec {
                        id: branch,
                        parent_id: org,
                        kind: "branch".to_owned(),
                        name: format!("Branch {idx}"),
                    }],
                    now,
                )
                .await
                .unwrap();
            branches[idx] = branch;
        }

        // Two permanent owners in every organization so `LastOwnerGuard` protects invariants.
        let mut owners = [Uuid::nil(); 2];
        let mut owner_memberships = [[Uuid::nil(); 2]; 3];
        for o_idx in 0..2 {
            let m0 = member(&store, organizations[0], &format!("owner-{o_idx}")).await;
            owners[o_idx] = m0.person_id;
            owner_memberships[0][o_idx] = m0.membership_id;
            for org_idx in 1..3 {
                let joined = store
                    .add_member(
                        m0.person_id,
                        NewMembership {
                            tenant_id: organizations[org_idx],
                            requires_second_factor: false,
                            role: Some(StartingRole::OwnerByServer),
                        },
                        now,
                    )
                    .await
                    .unwrap();
                owner_memberships[org_idx][o_idx] = joined.membership_id;
            }
        }

        let owner_actor = Actor {
            person_id: owners[0],
            confirmation: Confirmation::Fresh,
            session: None,
        }
        .into();
        let mut worker_roles = [Uuid::nil(); 3];
        let mut agents = [Uuid::nil(); 3];
        let owner_asker = Asker::Person {
            person: owners[0],
            confirmation: Confirmation::Fresh,
            session: None,
        };
        for (idx, &org) in organizations.iter().enumerate() {
            worker_roles[idx] = store
                .create_role(
                    org,
                    owner_actor,
                    "Worker".to_owned(),
                    vec![CASES_WRITE.to_owned(), "auth.work.delegate".to_owned()],
                )
                .await
                .unwrap();
            let agent_id = Uuid::now_v7();
            store
                .add_agent(
                    org,
                    NewAgent {
                        id: agent_id,
                        name: format!("Torture Agent {idx}"),
                    },
                    owner_asker.clone(),
                )
                .await
                .unwrap();
            agents[idx] = agent_id;
        }

        // Four shared ordinary members present in all three organizations.
        let mut members = [Uuid::nil(); 4];
        let mut member_memberships = [[Uuid::nil(); 4]; 3];
        for m_idx in 0..4 {
            let email = Email::parse(&format!("shared-{m_idx}@torture.example")).unwrap();
            let first = store
                .create_member(
                    NewPerson {
                        contacts: vec![NewContact::imported(email.into(), now)],
                        ..NewPerson::default()
                    },
                    NewMembership {
                        tenant_id: organizations[0],
                        requires_second_factor: false,
                        role: None,
                    },
                    now,
                )
                .await
                .unwrap();
            members[m_idx] = first.person_id;
            member_memberships[0][m_idx] = first.membership_id;
            for org_idx in 1..3 {
                let joined = store
                    .add_member(
                        first.person_id,
                        NewMembership {
                            tenant_id: organizations[org_idx],
                            requires_second_factor: false,
                            role: None,
                        },
                        now,
                    )
                    .await
                    .unwrap();
                member_memberships[org_idx][m_idx] = joined.membership_id;
            }
        }

        let mut fresh_invitees = Vec::with_capacity(24);
        for idx in 0..24 {
            let email = Email::parse(&format!("invitee-{idx}@torture.example")).unwrap();
            let pid = store
                .create_person(
                    NewPerson {
                        contacts: vec![NewContact::imported(email.into(), now)],
                        ..NewPerson::default()
                    },
                    now,
                )
                .await
                .unwrap();
            fresh_invitees.push(pid.id);
        }

        // Publish one global consent document so concurrent `accept` / `withdraw` execute real writes.
        let privacy_doc = DocumentKey {
            organization: None,
            code: Code::new("privacy_policy").unwrap(),
        };
        store
            .publish_document(
                privacy_doc.clone(),
                NewVersion {
                    label: VersionLabel::new("v1").unwrap(),
                    in_force_from: now - TimeDelta::days(1),
                    accept_again: true,
                    lasts_days: None,
                    texts: vec![Text {
                        language: Language::new("en").unwrap(),
                        digest: TextDigest::of(b"torture-privacy-v1"),
                        link: TextLink::new("https://torture.example/privacy-v1").unwrap(),
                    }],
                },
            )
            .await
            .unwrap();

        let refresh_keys = SealingKeyRing::generate("torture-k1").unwrap();
        let mut sessions = Vec::new();
        for (m_idx, &person_id) in members.iter().enumerate() {
            let org = organizations[m_idx % 3];
            let branch = branches[m_idx % 3];
            if let Some(live) = store.find_member(org, person_id).await.unwrap() {
                let refresh =
                    RefreshRow::open(Uuid::now_v7(), SITE.to_owned(), &OsEntropy, now).unwrap();
                let token = refresh.issue(&refresh_keys).unwrap();
                let sid = refresh.stored().session_id;
                store
                    .open_session(NewSession {
                        tenant_id: org,
                        place_id: branch,
                        membership_id: live.membership_id,
                        person_id,
                        refresh,
                        client_id: "web".to_owned(),
                        client: ClientKind::Browser,
                        person_epoch: live.person_epoch,
                        membership_epoch: live.session_epoch,
                        methods: vec!["pwd".to_owned()],
                        device_name: None,
                        sender_binding_hash: None,
                        dpop_jkt: None,
                        new_device: None,
                        now,
                        idle_ttl: TimeDelta::hours(12),
                        lifetime: TimeDelta::days(7),
                    })
                    .await
                    .unwrap();
                sessions.push(LiveSessionHandle {
                    tenant_id: org,
                    person_id,
                    session_id: sid,
                    token: token.expose_secret().to_owned(),
                });
            }
        }

        Self {
            store,
            shared,
            project,
            organizations,
            branches,
            worker_roles,
            agents,
            owners,
            owner_memberships,
            members,
            member_memberships,
            fresh_invitees,
            privacy_doc,
            refresh_keys,
            sessions: Mutex::new(sessions),
            invitations: Mutex::new(Vec::new()),
            letters: Mutex::new(Vec::new()),
            extra_contacts: Mutex::new(Vec::new()),
            assignments: Mutex::new(Vec::new()),
            personals: Mutex::new(Vec::new()),
            database,
        }
    }

    fn all_people(&self) -> [Uuid; 6] {
        [
            self.owners[0],
            self.owners[1],
            self.members[0],
            self.members[1],
            self.members[2],
            self.members[3],
        ]
    }

    /// Execute one operation and return `(family_index, AuthResult<()>)`.
    /// Families:
    /// 0 = change_rights / roles / personal permissions
    /// 1 = hold_person_here / hold_people_here
    /// 2 = invite / renew / revoke / accept_invitation / forget_expired_invitations
    /// 3 = suspend / resume / end / add_member / block / unblock
    /// 4 = open_session / refresh_session / revoke_session / revoke_sessions_of
    /// 5 = accept_consent / withdraw_consent / accept_early
    /// 6 = warn_person / take_letters / put_off_letter / finish_letter / drop_old_letters
    /// 7 = add_contact / confirm_contact / remove_contact / set_password
    async fn step(&self, n: usize, seq: u64) -> (usize, AuthResult<()>) {
        let now = Utc::now();
        let org_idx = n % 3;
        let org = self.organizations[org_idx];
        let branch = self.branches[org_idx];
        let role_id = self.worker_roles[org_idx];
        let member_idx = (n / 3) % 4;
        let member_person = self.members[member_idx];
        let member_mid = self.member_memberships[org_idx][member_idx];
        let owner_actor = Actor {
            person_id: self.owners[0],
            confirmation: Confirmation::Fresh,
            session: None,
        }
        .into();
        let owner_mid = self.owner_memberships[org_idx][0];
        let occasion = Occasion::at(now)
            .of_place(org, branch)
            .on_site(SITE)
            .from_device(DeviceName::from_user_agent("Firefox/145.0 (Linux)"));

        match (n / 12) % 23 {
            // Family 0: change_rights, roles, personal permissions
            0 => {
                let res = self
                    .store
                    .assign_role(
                        org,
                        owner_actor,
                        NewAssignment {
                            holder: RoleHolder::Member(member_mid),
                            role_id,
                            place_id: branch,
                            expires_at: None,
                        },
                    )
                    .await;
                if let Ok(id) = res {
                    let mut list = self.assignments.lock().unwrap();
                    if list.len() < 64 {
                        list.push((org, id));
                    }
                    (0, Ok(()))
                } else {
                    (0, res.map(|_| ()))
                }
            }
            1 => {
                let picked = {
                    let mut list = self.assignments.lock().unwrap();
                    if list.is_empty() {
                        None
                    } else {
                        let idx = n % list.len();
                        Some(list.swap_remove(idx))
                    }
                };
                match picked {
                    Some((tid, aid)) => (
                        0,
                        self.store
                            .revoke_assignment(tid, owner_actor, aid)
                            .await
                            .map(|_| ()),
                    ),
                    None => (0, self.direct_change_rights(org).await),
                }
            }
            2 => {
                if seq.is_multiple_of(2) {
                    let res = self
                        .store
                        .set_personal(
                            org,
                            owner_actor,
                            NewPersonal {
                                membership_id: member_mid,
                                permission: CASES_WRITE.to_owned(),
                                effect: PersonalEffect::Add,
                                place_id: branch,
                                expires_at: None,
                                reason: Some("torture".to_owned()),
                            },
                        )
                        .await;
                    if let Ok(id) = res {
                        let mut list = self.personals.lock().unwrap();
                        if list.len() < 64 {
                            list.push((org, id));
                        }
                        (0, Ok(()))
                    } else {
                        (0, res.map(|_| ()))
                    }
                } else {
                    let picked = {
                        let mut list = self.personals.lock().unwrap();
                        if list.is_empty() {
                            None
                        } else {
                            let idx = n % list.len();
                            Some(list.swap_remove(idx))
                        }
                    };
                    match picked {
                        Some((tid, pid)) => {
                            (0, self.store.lift_personal(tid, owner_actor, pid).await)
                        }
                        None => (0, self.direct_change_rights(org).await),
                    }
                }
            }
            3 => {
                if seq.is_multiple_of(2) {
                    let subj = SubjectName {
                        place: branch,
                        kind: "case".to_owned(),
                        id: format!("torture-case-{org_idx}"),
                    };
                    let delegator = if seq.is_multiple_of(4) {
                        member_person
                    } else {
                        self.owners[0]
                    };
                    let res = self
                        .store
                        .delegate(
                            org,
                            DelegationOrder {
                                id: Uuid::now_v7(),
                                subject: subj,
                                delegator,
                                confirmation: Confirmation::Fresh,
                                session: None,
                                agent: self.agents[org_idx],
                                permissions: BTreeSet::from([CASES_WRITE.to_owned()]),
                                expires_at: now + TimeDelta::hours(1),
                            },
                        )
                        .await
                        .map(|_| ());
                    (0, res)
                } else {
                    (0, self.direct_change_rights(org).await)
                }
            }

            // Family 1: hold_person_here & hold_people_here inside project transactions
            4 => {
                let target_person = self.all_people()[n % 6];
                let res = self.hold_one(org, target_person).await;
                (1, res)
            }
            5 => {
                // Deliberately pass unsorted / reverse order to stress sorted `FOR SHARE` locking.
                let mut batch = vec![
                    self.members[3],
                    self.owners[1],
                    self.members[0],
                    self.owners[0],
                ];
                if seq.is_multiple_of(2) {
                    batch.reverse();
                }
                let res = self.hold_many(org, &batch).await;
                (1, res)
            }

            // Family 2: invite / renew / revoke / accept_invitation / forget_expired
            6 => {
                let id = Uuid::now_v7();
                let token_hash = format!("inv-{seq}-{id}");
                let email = Email::parse(&format!("inv-{seq}-{}@torture.example", n % 97)).unwrap();
                let res = self
                    .store
                    .invite(
                        ByServer,
                        NewInvitation {
                            id,
                            tenant_id: org,
                            place_id: branch,
                            email,
                            locale: Some("en".to_owned()),
                            role_id,
                            requires_second_factor: false,
                            token_hash: token_hash.clone(),
                            invited_by: owner_mid,
                            expires_at: now + TimeDelta::hours(2),
                        },
                        now,
                    )
                    .await;
                if res.is_ok() {
                    let mut list = self.invitations.lock().unwrap();
                    if list.len() < 64 {
                        list.push(OpenInviteHandle {
                            tenant_id: org,
                            id,
                            token_hash,
                        });
                    }
                }
                (2, res)
            }
            7 => {
                let picked = {
                    let mut list = self.invitations.lock().unwrap();
                    if list.is_empty() {
                        None
                    } else {
                        let idx = n % list.len();
                        Some(list.swap_remove(idx))
                    }
                };
                match picked {
                    Some(inv) => {
                        let person = if seq.is_multiple_of(2) {
                            member_person
                        } else {
                            self.fresh_invitees[n % self.fresh_invitees.len()]
                        };
                        let res = self
                            .store
                            .accept_invitation(inv.tenant_id, &inv.token_hash, person, now)
                            .await
                            .map(|_| ());
                        (2, res)
                    }
                    None => (
                        2,
                        self.store.forget_expired_invitations(now).await.map(|_| ()),
                    ),
                }
            }
            8 => {
                let picked = {
                    let mut list = self.invitations.lock().unwrap();
                    if list.is_empty() {
                        None
                    } else {
                        let idx = n % list.len();
                        Some(list.swap_remove(idx))
                    }
                };
                match picked {
                    Some(inv) if seq.is_multiple_of(2) => {
                        let new_tok = format!("renewed-{seq}-{}", inv.id);
                        let res = self
                            .store
                            .renew_invitation(
                                inv.tenant_id,
                                inv.id,
                                new_tok.clone(),
                                now + TimeDelta::hours(3),
                                now,
                            )
                            .await;
                        if res.is_ok() {
                            self.invitations.lock().unwrap().push(OpenInviteHandle {
                                tenant_id: inv.tenant_id,
                                id: inv.id,
                                token_hash: new_tok,
                            });
                        }
                        (2, res)
                    }
                    Some(inv) => (
                        2,
                        self.store
                            .revoke_invitation(inv.tenant_id, inv.id, now)
                            .await,
                    ),
                    None => (
                        2,
                        self.store.forget_expired_invitations(now).await.map(|_| ()),
                    ),
                }
            }

            // Family 3: suspend_member / resume_member / end_member / add_member / block / unblock
            9 => (
                3,
                self.store
                    .suspend_member(ByServer, org, member_mid, now)
                    .await,
            ),
            10 => (
                3,
                self.store
                    .resume_member(ByServer, org, member_mid, now)
                    .await,
            ),
            11 => {
                // Mix owner `end_member` (hits `LastOwnerGuard`) and ordinary `end_member`.
                let mid = if seq.is_multiple_of(5) {
                    self.owner_memberships[org_idx][n % 2]
                } else {
                    member_mid
                };
                (3, self.store.end_member(ByServer, org, mid, now).await)
            }
            12 => {
                let res = match seq % 3 {
                    0 => self
                        .store
                        .add_member(
                            member_person,
                            NewMembership {
                                tenant_id: org,
                                requires_second_factor: false,
                                role: None,
                            },
                            now,
                        )
                        .await
                        .map(|_| ()),
                    1 => self.store.block_person(member_person, now).await,
                    _ => self.store.unblock_person(member_person, now).await,
                };
                (3, res)
            }

            // Family 4: open_session / refresh_session / revoke_session / revoke_sessions_of
            13 => {
                let member_opt = self.store.find_member(org, member_person).await;
                let Ok(Some(live)) = member_opt else {
                    return (4, member_opt.map(|_| ()));
                };
                let refresh =
                    RefreshRow::open(Uuid::now_v7(), SITE.to_owned(), &OsEntropy, now).unwrap();
                let token = refresh.issue(&self.refresh_keys).unwrap();
                let sid = refresh.stored().session_id;
                let res = self
                    .store
                    .open_session(NewSession {
                        tenant_id: org,
                        place_id: branch,
                        membership_id: live.membership_id,
                        person_id: member_person,
                        refresh,
                        client_id: "web".to_owned(),
                        client: ClientKind::Browser,
                        person_epoch: live.person_epoch,
                        membership_epoch: live.session_epoch,
                        methods: vec!["pwd".to_owned()],
                        device_name: None,
                        sender_binding_hash: None,
                        dpop_jkt: None,
                        new_device: Some(DeviceName::from_user_agent("Chrome/130.0")),
                        now,
                        idle_ttl: TimeDelta::hours(12),
                        lifetime: TimeDelta::days(7),
                    })
                    .await;
                if res.is_ok() {
                    let mut list = self.sessions.lock().unwrap();
                    if list.len() < 64 {
                        list.push(LiveSessionHandle {
                            tenant_id: org,
                            person_id: member_person,
                            session_id: sid,
                            token: token.expose_secret().to_owned(),
                        });
                    }
                }
                (4, res)
            }
            14 => {
                let picked = {
                    let list = self.sessions.lock().unwrap();
                    if list.is_empty() {
                        None
                    } else {
                        Some(list[n % list.len()].clone())
                    }
                };
                match picked {
                    Some(handle) => {
                        let parsed = RefreshToken::parse(&SecretString::new(handle.token)).unwrap();
                        let attempt = RefreshAttempt {
                            token: parsed,
                            origin: SITE.to_owned(),
                            sender_binding_hash: None,
                            unlock: None,
                            dpop_jkt: None,
                            keys: self.refresh_keys.clone(),
                            limits: RefreshLimits::default(),
                            idle_ttl: TimeDelta::hours(12),
                            clock: Arc::new(FixedClock(now + TimeDelta::seconds(15))),
                            client_address: None,
                            trusted_computer_hash: None,
                            trusted_places: oxi_auth_core::sign_in::TrustedPlaces::default(),
                        };
                        let res = self.store.refresh_session(attempt).await;
                        if let Ok(RefreshOutcome::Renewed(renewed)) = &res {
                            let mut list = self.sessions.lock().unwrap();
                            if let Some(slot) =
                                list.iter_mut().find(|s| s.session_id == handle.session_id)
                            {
                                slot.token = renewed.refresh_token.expose_secret().to_owned();
                            }
                        }
                        (4, res.map(|_| ()))
                    }
                    None => (4, self.store.sign_out_here(org, member_mid, now).await),
                }
            }
            15 => {
                let picked = {
                    let mut list = self.sessions.lock().unwrap();
                    if list.len() > 4 {
                        let idx = n % list.len();
                        Some(list.swap_remove(idx))
                    } else {
                        None
                    }
                };
                match picked {
                    Some(handle) => (
                        4,
                        self.store
                            .revoke_session(
                                handle.tenant_id,
                                Some(handle.person_id),
                                handle.session_id,
                                "torture",
                                now,
                            )
                            .await
                            .map(|_| ()),
                    ),
                    None => (4, self.store.sign_out_here(org, member_mid, now).await),
                }
            }
            16 => (
                4,
                self.store
                    .revoke_sessions_of(member_person, "torture", now)
                    .await
                    .map(|_| ()),
            ),

            // Family 5: accept_consent / withdraw_consent / accept_early
            17 => {
                if seq.is_multiple_of(3) {
                    let secret = PendingSecret::generate();
                    let spec = AcceptanceSpec {
                        document: self.privacy_doc.clone(),
                        request: Uuid::now_v7(),
                        version: 1,
                        language: Language::new("en").unwrap(),
                        method: Code::new("checkbox").unwrap(),
                    };
                    (
                        5,
                        self.store
                            .accept_early(&secret, spec, TimeDelta::minutes(5), &SystemClock)
                            .await,
                    )
                } else {
                    let spec = AcceptanceSpec {
                        document: self.privacy_doc.clone(),
                        request: Uuid::now_v7(),
                        version: 1,
                        language: Language::new("en").unwrap(),
                        method: Code::new("checkbox").unwrap(),
                    };
                    (
                        5,
                        self.store
                            .accept(member_person, spec, SpokenBy::Person, &SystemClock)
                            .await
                            .map(|_| ()),
                    )
                }
            }
            18 => {
                let spec = WithdrawalSpec {
                    document: self.privacy_doc.clone(),
                    request: Uuid::now_v7(),
                    method: Code::new("checkbox").unwrap(),
                };
                (
                    5,
                    self.store
                        .withdraw(
                            member_person,
                            spec,
                            SpokenBy::Person,
                            WithdrawalRule::Optional,
                            &SystemClock,
                        )
                        .await
                        .map(|_| ()),
                )
            }

            // Family 6: warn_person / take_letters / put_off_letter / finish_letter / drop_old_letters
            19 => {
                if seq.is_multiple_of(2) {
                    (
                        6,
                        self.store
                            .warn_person(member_person, SecurityEvent::NewDevice, &occasion)
                            .await,
                    )
                } else {
                    let res = self.store.take_letters(now, 10).await;
                    if let Ok(taken) = res {
                        let mut ids = self.letters.lock().unwrap();
                        for l in taken {
                            if ids.len() < 128 {
                                ids.push(l.id);
                            }
                        }
                        (6, Ok(()))
                    } else {
                        (6, res.map(|_| ()))
                    }
                }
            }
            20 => match seq % 3 {
                0 => {
                    let picked = {
                        let mut ids = self.letters.lock().unwrap();
                        if ids.is_empty() {
                            None
                        } else {
                            let idx = n % ids.len();
                            Some(ids.swap_remove(idx))
                        }
                    };
                    match picked {
                        Some(id) => (6, self.store.finish_letter(id).await),
                        None => (6, self.store.drop_old_letters(now).await.map(|_| ())),
                    }
                }
                1 => {
                    let picked = {
                        let ids = self.letters.lock().unwrap();
                        if ids.is_empty() {
                            None
                        } else {
                            Some(ids[n % ids.len()])
                        }
                    };
                    match picked {
                        Some(id) => (
                            6,
                            self.store
                                .put_off_letter(id, now + TimeDelta::seconds(1))
                                .await,
                        ),
                        None => (6, self.store.drop_old_letters(now).await.map(|_| ())),
                    }
                }
                _ => (6, self.store.drop_old_letters(now).await.map(|_| ())),
            },

            // Family 7: add_contact / confirm_contact / remove_contact / set_password
            21 => match seq % 4 {
                0 => {
                    let addr: Contact =
                        Email::parse(&format!("extra-{member_idx}-{seq}@torture.example"))
                            .unwrap()
                            .into();
                    let res = self.store.add_contact(member_person, &addr, now).await;
                    if let Ok(stored) = res {
                        let mut list = self.extra_contacts.lock().unwrap();
                        if list.len() < 64 {
                            list.push((member_person, stored.id));
                        }
                        (7, Ok(()))
                    } else {
                        (7, res.map(|_| ()))
                    }
                }
                1 => {
                    let picked = {
                        let list = self.extra_contacts.lock().unwrap();
                        if list.is_empty() {
                            None
                        } else {
                            Some(list[n % list.len()])
                        }
                    };
                    match picked {
                        Some((pid, cid)) => (
                            7,
                            self.store
                                .confirm_contact(pid, cid, &occasion)
                                .await
                                .map(|_| ()),
                        ),
                        None => (
                            7,
                            self.store
                                .set_password(
                                    member_person,
                                    SecretString::new("torture-hash".to_owned()),
                                    false,
                                    &occasion,
                                )
                                .await
                                .map(|_| ()),
                        ),
                    }
                }
                2 => {
                    let picked = {
                        let mut list = self.extra_contacts.lock().unwrap();
                        if list.is_empty() {
                            None
                        } else {
                            let idx = n % list.len();
                            Some(list.swap_remove(idx))
                        }
                    };
                    match picked {
                        Some((pid, cid)) => (
                            7,
                            self.store
                                .remove_contact(pid, cid, RemovalProof::default(), &occasion)
                                .await
                                .map(|_| ()),
                        ),
                        None => (
                            7,
                            self.store
                                .set_password(
                                    member_person,
                                    SecretString::new("torture-hash".to_owned()),
                                    false,
                                    &occasion,
                                )
                                .await
                                .map(|_| ()),
                        ),
                    }
                }
                _ => (
                    7,
                    self.store
                        .set_password(
                            member_person,
                            SecretString::new("torture-hash".to_owned()),
                            false,
                            &occasion,
                        )
                        .await
                        .map(|_| ()),
                ),
            },
            _ => {
                // Concurrent `set_password` / `remove_contact` mix against active sessions and holds.
                (
                    7,
                    self.store
                        .set_password(
                            member_person,
                            SecretString::new(format!("torture-hash-{seq}")),
                            false,
                            &occasion,
                        )
                        .await
                        .map(|_| ()),
                )
            }
        }
    }

    async fn direct_change_rights(&self, org: Uuid) -> AuthResult<()> {
        let mut tx = self.store.db().tenant_write(org).await?;
        tx.change_rights().await?;
        tx.commit().await
    }

    async fn hold_one(&self, org: Uuid, person_id: Uuid) -> AuthResult<()> {
        let mut tx = self.project.begin().await.map_err(crate::db::map_pg_err)?;
        let res = self
            .shared
            .db()
            .in_tenant(&mut tx, org, async |module| {
                hold_person_here(module, person_id).await
            })
            .await;
        match res {
            Ok(_) => {
                // Keep the `FOR SHARE` lock briefly across a yield to widen overlap with
                // concurrent `block_person` / `end_member` / `set_password` writers.
                tokio::task::yield_now().await;
                tx.commit().await.map_err(crate::db::map_pg_err)
            }
            Err(err) => {
                let _ = tx.rollback().await;
                Err(err)
            }
        }
    }

    async fn hold_many(&self, org: Uuid, people: &[Uuid]) -> AuthResult<()> {
        let mut tx = self.project.begin().await.map_err(crate::db::map_pg_err)?;
        let res = self
            .shared
            .db()
            .in_tenant(&mut tx, org, async |module| {
                hold_people_here(module, people).await
            })
            .await;
        match res {
            Ok(_) => {
                // Keep the `FOR SHARE` lock briefly across a yield to widen overlap with
                // concurrent `block_person` / `end_member` / `set_password` writers.
                tokio::task::yield_now().await;
                tx.commit().await.map_err(crate::db::map_pg_err)
            }
            Err(err) => {
                let _ = tx.rollback().await;
                Err(err)
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn lock_order_torture_24_tasks_has_zero_deadlocks_and_zero_lock_timeouts() {
    let world = Arc::new(TortureWorld::start().await);
    let ok_counts = Arc::new(Mutex::new([0_u32; 8]));
    let busy_events: Arc<Mutex<Vec<(usize, Duration)>>> = Arc::default();
    let unexpected: Arc<Mutex<BTreeMap<String, u32>>> = Arc::default();

    let now = Instant::now();
    let until = now + TORTURE_DURATION;
    let deadline = now + MAX_TORTURE_DURATION;
    let mut tasks = tokio::task::JoinSet::new();
    for task_id in 1..=TORTURE_TASKS {
        let world = Arc::clone(&world);
        let ok_counts = Arc::clone(&ok_counts);
        let busy_events = Arc::clone(&busy_events);
        let unexpected = Arc::clone(&unexpected);
        tasks.spawn(async move {
            let mut state = task_id;
            let mut seq = task_id * 100_000;
            loop {
                let tick = Instant::now();
                if tick >= until
                    && (tick >= deadline
                        || ok_counts.lock().unwrap().iter().sum::<u32>() >= MIN_TORTURE_OPS)
                {
                    break;
                }
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                seq += 1;
                let started = Instant::now();
                let (family, result) = world.step(usize::try_from(state >> 36).unwrap(), seq).await;
                let elapsed = started.elapsed();
                match result {
                    Ok(()) => ok_counts.lock().unwrap()[family] += 1,
                    Err(AuthError::Busy) => {
                        busy_events.lock().unwrap().push((family, elapsed));
                    }
                    // Domain races that are expected when 24 tasks mutate the same entities at once.
                    Err(
                        AuthError::Conflict(_)
                        | AuthError::NotFound(_)
                        | AuthError::LastOwnerGuard
                        | AuthError::InvalidSession
                        | AuthError::AccessDenied(_)
                        | AuthError::ContactTaken
                        | AuthError::InvalidCredentials
                        | AuthError::ConsentRefused(_)
                        | AuthError::Denied(_)
                        | AuthError::WorkRefused(_),
                    ) => {}
                    Err(err) => {
                        *unexpected
                            .lock()
                            .unwrap()
                            .entry(format!("family={family}: {err:?}"))
                            .or_default() += 1;
                    }
                }
            }
        });
    }
    let _ = tasks.join_all().await;

    let counts = *ok_counts.lock().unwrap();
    let total_ok: u32 = counts.iter().sum();
    let busy = busy_events.lock().unwrap().clone();
    let bad = unexpected.lock().unwrap().clone();

    assert!(
        bad.is_empty(),
        "unexpected store/database errors during lock torture: {bad:?}"
    );
    assert!(
        busy.is_empty(),
        "deadlock (40P01) or lock_timeout (55P03) / Busy detected during lock torture: {busy:?}"
    );
    assert!(
        total_ok >= MIN_TORTURE_OPS,
        "too few completed ops: {counts:?}"
    );
    for (family, count) in counts.iter().enumerate() {
        assert!(
            *count > 0,
            "operation family {family} never succeeded during torture: {counts:?}"
        );
    }

    // Close all pools so PostgreSQL flushes per-backend pgstat counters, then assert deadlocks == 0.
    world.store.close().await;
    world.shared.close().await;
    world.project.close().await;
    sleep(STAT_FLUSH_WAIT).await;

    let superuser = world.database.superuser().await;
    sqlx::query("SELECT pg_stat_clear_snapshot()")
        .execute(&superuser)
        .await
        .unwrap();
    let deadlocks: i64 = sqlx::query_scalar(
        "SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(deadlocks, 0, "pg_stat_database.deadlocks must be 0");

    // Invariant check: every organization retained at least one active permanent owner.
    let abandoned: Vec<Uuid> = sqlx::query_scalar(
        "SELECT tenant_id FROM auth_reader.tenant_access a
         WHERE NOT EXISTS (SELECT FROM auth_reader.membership m
                           JOIN auth_reader.role_assignment r ON r.membership_id = m.id
                           WHERE m.tenant_id = a.tenant_id AND m.status = 'active'
                             AND r.is_owner AND r.revoked_at IS NULL AND r.expires_at IS NULL)",
    )
    .fetch_all(&superuser)
    .await
    .unwrap();
    assert!(abandoned.is_empty(), "abandoned orgs: {abandoned:?}");
    eprintln!(
        "lock_order_torture OK: total_ok={total_ok}, families={counts:?}, deadlocks={deadlocks}, busy=0"
    );
    superuser.close().await;
}

struct RlsFixture {
    store: PgAuthStore,
    org_a: Uuid,
    org_b: Uuid,
    alice_a: Uuid,
    bob_b: Uuid,
    bob_b_old: Uuid,
    bob_b_leaving: Uuid,
    bob_b_membership: Uuid,
    org_b_branch: Uuid,
    org_b_role: Uuid,
    org_b_session: Uuid,
    org_b_service: Uuid,
    org_b_access_key: Uuid,
    org_b_agent: Uuid,
    org_b_subject: Uuid,
    org_b_delegation: Uuid,
    /// Drop `Database` last.
    database: Database,
}

impl RlsFixture {
    async fn seed() -> Self {
        let target = target_with_cases_write();
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let superuser = database.superuser().await;
        let now = Utc::now();
        let occasion = Occasion::at(now);

        let org_a = tenant(&store).await;
        let org_b = tenant(&store).await;
        let org_a_branch = Uuid::now_v7();
        let org_b_branch = Uuid::now_v7();
        for (org, branch) in [(org_a, org_a_branch), (org_b, org_b_branch)] {
            store
                .put_places(
                    ByServer,
                    org,
                    vec![PlaceSpec {
                        id: branch,
                        parent_id: org,
                        kind: "branch".to_owned(),
                        name: "Branch".to_owned(),
                    }],
                    now,
                )
                .await
                .unwrap();
        }

        let alice = member(&store, org_a, "alice-rls").await;
        let bob = member(&store, org_b, "bob-rls").await;
        let bob_old = member(&store, org_b, "bob-old-rls").await;
        let bob_leaving = member(&store, org_b, "bob-leaving-rls").await;

        let alice_staff = store
            .create_member(
                NewPerson {
                    contacts: vec![NewContact::imported(
                        Email::parse("alice-staff-rls@rls.example").unwrap().into(),
                        now,
                    )],
                    ..NewPerson::default()
                },
                NewMembership {
                    tenant_id: org_a,
                    requires_second_factor: false,
                    role: None,
                },
                now,
            )
            .await
            .unwrap();
        let bob_staff = store
            .create_member(
                NewPerson {
                    contacts: vec![NewContact::imported(
                        Email::parse("bob-staff-rls@rls.example").unwrap().into(),
                        now,
                    )],
                    ..NewPerson::default()
                },
                NewMembership {
                    tenant_id: org_b,
                    requires_second_factor: false,
                    role: None,
                },
                now,
            )
            .await
            .unwrap();

        // Mark bob_old as merged into bob and bob_leaving as leaving in org_b.
        run(
            &superuser,
            format!(
                "UPDATE auth_reader.person SET status = 'merged', merged_into = '{bob}'
                 WHERE id = '{bob_old}';
                 UPDATE auth_reader.membership SET status = 'ended', ended_at = NOW()
                 WHERE tenant_id = '{org_b}' AND person_id = '{bob_old}';
                 INSERT INTO auth_reader.person_merge
                     (id, number, kept_id, gone_id, merged_at, undo_until, record)
                 VALUES (uuidv7(), 1, '{bob}', '{bob_old}', NOW(), NOW() + interval '7 days', '{{}}'::jsonb);
                 UPDATE auth_reader.person SET status = 'leaving' WHERE id = '{bob_leaving}';",
                bob = bob.person_id,
                bob_old = bob_old.person_id,
                bob_leaving = bob_leaving.person_id,
            ),
        )
        .await;

        // Populate signing_keys, credentials, external_identity, passkey, totp_active, totp_pending.
        store
            .upsert_key_metadata(SigningKeyMetadata {
                kid: "rls-k1".to_owned(),
                domain: KeyDomain::AccessJwt,
                public_x_b64: "A".repeat(43),
                state: KeyState::Active,
                set_generation: 1,
                created_at: now,
                promoted_at: Some(now),
                retired_at: None,
                revoked_at: None,
            })
            .await
            .unwrap();

        let ring = SealingKeyRing::generate("rls-seal").unwrap();
        for (org, m, label) in [(org_a, &alice, "a"), (org_b, &bob, "b")] {
            store
                .set_password(
                    m.person_id,
                    SecretString::new(format!("hash-{label}")),
                    false,
                    &occasion,
                )
                .await
                .unwrap();
            store
                .link_external(
                    PersonHere {
                        person_id: m.person_id,
                        tenant_id: org,
                        session: None,
                    },
                    &ExternalAccount {
                        provider_kind: OAuthProviderKind::Google,
                        issuer: "https://accounts.google.com".to_owned(),
                        subject: format!("sub-{label}"),
                    },
                    &occasion,
                )
                .await
                .unwrap();
            store
                .add_passkey(
                    PasskeyRecord {
                        id: Uuid::now_v7(),
                        person_id: m.person_id,
                        rp_id: "rls.example".to_owned(),
                        credential_id: format!("cred-{label}"),
                        credential_json: serde_json::json!({}),
                        sign_count: 0,
                        backup_eligible: false,
                        backup_state: false,
                        label: "Key".to_owned(),
                        created_at: now,
                        last_used_at: None,
                        revoked_at: None,
                    },
                    &occasion,
                )
                .await
                .unwrap();
            let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
            let eid1 = Uuid::now_v7();
            store
                .stage_pending_totp(PendingTotpEnrollment {
                    enrollment_id: eid1,
                    person_id: m.person_id,
                    next_credential_version: 1,
                    algorithm: TotpAlgorithm::Sha1,
                    encrypted_seed: secret
                        .seal_at_rest(&ring, "pg-test-realm", m.person_id, 1)
                        .unwrap(),
                    recovery_code_hashes: vec!["h1".to_owned()],
                    created_at: now,
                    expires_at: now + TimeDelta::minutes(10),
                })
                .await
                .unwrap();
            store
                .confirm_pending_totp(m.person_id, eid1, 1, &occasion)
                .await
                .unwrap();
            let eid2 = Uuid::now_v7();
            store
                .stage_pending_totp(PendingTotpEnrollment {
                    enrollment_id: eid2,
                    person_id: m.person_id,
                    next_credential_version: 2,
                    algorithm: TotpAlgorithm::Sha1,
                    encrypted_seed: secret
                        .seal_at_rest(&ring, "pg-test-realm", m.person_id, 2)
                        .unwrap(),
                    recovery_code_hashes: vec!["h2".to_owned()],
                    created_at: now,
                    expires_at: now + TimeDelta::minutes(10),
                })
                .await
                .unwrap();
            store
                .warn_person(m.person_id, SecurityEvent::NewDevice, &occasion)
                .await
                .unwrap();
        }

        // Roles, personal permissions, invitations, service_clients, sessions, agents, delegations,
        // receipts, audit_log, erasure_*, event_outbox/courier, consents, one_time/attempt/used_once.
        let mut org_b_role = Uuid::nil();
        let mut org_b_session = Uuid::nil();
        let mut org_b_service = Uuid::nil();
        let mut org_b_access_key = Uuid::nil();
        let mut org_b_agent = Uuid::nil();
        let mut org_b_subject = Uuid::nil();
        let mut org_b_delegation = Uuid::nil();

        for (org, branch, m, staff_mid, label) in [
            (org_a, org_a_branch, &alice, alice_staff.membership_id, "a"),
            (org_b, org_b_branch, &bob, bob_staff.membership_id, "b"),
        ] {
            let actor = Actor {
                person_id: m.person_id,
                confirmation: Confirmation::Fresh,
                session: None,
            }
            .into();
            let role = store
                .create_role(
                    org,
                    actor,
                    format!("Worker-{label}"),
                    vec![CASES_WRITE.to_owned()],
                )
                .await
                .unwrap();
            store
                .set_personal(
                    org,
                    actor,
                    NewPersonal {
                        membership_id: staff_mid,
                        permission: CASES_WRITE.to_owned(),
                        effect: PersonalEffect::Add,
                        place_id: branch,
                        expires_at: None,
                        reason: Some("rls".to_owned()),
                    },
                )
                .await
                .unwrap();
            store
                .invite(
                    ByServer,
                    NewInvitation {
                        id: Uuid::now_v7(),
                        tenant_id: org,
                        place_id: branch,
                        email: Email::parse(&format!("inv-{label}@rls.example")).unwrap(),
                        locale: Some("en".to_owned()),
                        role_id: role,
                        requires_second_factor: false,
                        token_hash: format!("inv-tok-{label}"),
                        invited_by: m.membership_id,
                        expires_at: now + TimeDelta::days(3),
                    },
                    now,
                )
                .await
                .unwrap();
            let svc_id = Uuid::now_v7();
            store
                .add_service(
                    org,
                    KeyActor::System,
                    NewService {
                        id: svc_id,
                        client_id: format!("svc-{label}"),
                        name: format!("Service {label}"),
                        audiences: BTreeSet::from(["api".to_owned()]),
                    },
                    &SystemClock,
                )
                .await
                .unwrap();
            let svc_holder = Holder::Service {
                organization: org,
                service: svc_id,
            };
            let issued_key = store
                .issue_access_key(
                    NewKeyRequest {
                        holder: svc_holder,
                        expires_at: None,
                        by: KeyActor::System,
                    },
                    &SystemClock,
                )
                .await
                .unwrap();
            store
                .revoke_access_key(
                    svc_holder,
                    issued_key.row.id,
                    KeyActor::System,
                    &SystemClock,
                )
                .await
                .unwrap();
            if org == org_b {
                org_b_service = svc_id;
                org_b_access_key = issued_key.row.id;
            }

            let live = store.find_member(org, m.person_id).await.unwrap().unwrap();
            let sid = Uuid::now_v7();
            let refresh = RefreshRow::open(sid, SITE.to_owned(), &OsEntropy, now).unwrap();
            store
                .open_session(NewSession {
                    tenant_id: org,
                    place_id: branch,
                    membership_id: live.membership_id,
                    person_id: m.person_id,
                    refresh,
                    client_id: "web".to_owned(),
                    client: ClientKind::Browser,
                    person_epoch: live.person_epoch,
                    membership_epoch: live.session_epoch,
                    methods: vec!["pwd".to_owned()],
                    device_name: None,
                    sender_binding_hash: Some("sender-hash".to_owned()),
                    dpop_jkt: None,
                    new_device: None,
                    now,
                    idle_ttl: TimeDelta::days(1),
                    lifetime: TimeDelta::days(7),
                })
                .await
                .unwrap();

            let agent_id = Uuid::now_v7();
            let asker = Asker::Person {
                person: m.person_id,
                confirmation: Confirmation::Fresh,
                session: None,
            };
            store
                .add_agent(
                    org,
                    NewAgent {
                        id: agent_id,
                        name: format!("Agent {label}"),
                    },
                    asker.clone(),
                )
                .await
                .unwrap();
            let subj = SubjectName {
                place: branch,
                kind: "case".to_owned(),
                id: format!("case-{label}"),
            };
            let del = store
                .delegate(
                    org,
                    DelegationOrder {
                        id: Uuid::now_v7(),
                        subject: subj.clone(),
                        delegator: m.person_id,
                        confirmation: Confirmation::Fresh,
                        session: None,
                        agent: agent_id,
                        permissions: BTreeSet::from([CASES_WRITE.to_owned()]),
                        expires_at: now + TimeDelta::days(1),
                    },
                )
                .await
                .unwrap()
                .value;
            let agent_asker = Asker::Agent {
                agent: agent_id,
                delegation: del.id,
                generation: del.generation,
            };
            let _ = store
                .accept_result(
                    org,
                    subj.clone(),
                    CASES_WRITE,
                    ResultCommand {
                        key: CommandKey::from([if label == "a" { 1 } else { 2 }; 32]),
                        parent: None,
                        result: StateKey::from([if label == "a" { 3 } else { 4 }; 32]),
                    },
                    agent_asker,
                )
                .await
                .unwrap();
            let _ = store
                .revoke_delegation(org, subj, del.id, del.generation, asker)
                .await
                .unwrap();

            let subj_id: Uuid = sqlx::query_scalar(
                "SELECT id FROM auth_reader.delegation_subject WHERE tenant_id = $1 LIMIT 1",
            )
            .bind(org)
            .fetch_one(&superuser)
            .await
            .unwrap();

            store
                .record(AuditEntry::new(
                    org,
                    AuthAuditAction::LoginSucceeded.into(),
                    AuditResult::Done,
                    AuditActor::Person {
                        person: m.person_id,
                    },
                    now,
                ))
                .await
                .unwrap();

            run(
                &superuser,
                format!(
                    "SET search_path = auth_reader;
                     INSERT INTO event_outbox (id, tenant_id, event, body, at)
                     VALUES (uuidv7(), '{org}', 'test.event', '{{\"ok\":true}}'::jsonb, NOW());"
                ),
            )
            .await;

            store
                .put_value(
                    OneTimeValue {
                        kind: "rls",
                        id_hash: format!("otv-{label}"),
                        tenant_id: org,
                        person_id: Some(m.person_id),
                        payload: serde_json::json!({"ok": true}),
                        expires_at: now + TimeDelta::hours(1),
                    },
                    now,
                )
                .await
                .unwrap();
            store
                .put_code(
                    OneTimeCode {
                        id_hash: format!("otc-{label}"),
                        tenant_id: org,
                        person_id: Some(m.person_id),
                        channel: CodeChannel::Email,
                        purpose: CodePurpose::SignIn,
                        claim: None,
                        target_hash: format!("tgt-{label}"),
                        code_hash: format!("code-{label}"),
                        attempts_left: 5,
                        expires_at: now + TimeDelta::hours(1),
                    },
                    now,
                )
                .await
                .unwrap();

            run(
                &superuser,
                format!(
                    "INSERT INTO auth_reader.screen_pin (person_id, hash, version, changed_at)
                     VALUES ('{}', 'pin-hash-{label}', 1, NOW())
                     ON CONFLICT (person_id) DO NOTHING;
                     INSERT INTO auth_reader.trusted_network (id, tenant_id, cidr, label)
                     VALUES (uuidv7(), '{org}', '198.51.100.0/24', 'Office {label}');
                     INSERT INTO auth_reader.trusted_computer (id, tenant_id, label, token_hash)
                     VALUES (uuidv7(), '{org}', 'Workstation {label}', 'tc-hash-{label}');",
                    m.person_id
                ),
            )
            .await;

            if label == "b" {
                org_b_role = role;
                org_b_session = sid;
                org_b_agent = agent_id;
                org_b_subject = subj_id;
                org_b_delegation = del.id;
            }
        }

        // Consents, event_courier, attempt_counts, used_once.
        let doc = DocumentKey {
            organization: None,
            code: Code::new("rls_doc").unwrap(),
        };
        store
            .publish_document(
                doc.clone(),
                NewVersion {
                    label: VersionLabel::new("v1").unwrap(),
                    in_force_from: now - TimeDelta::hours(1),
                    accept_again: true,
                    lasts_days: None,
                    texts: vec![Text {
                        language: Language::new("en").unwrap(),
                        digest: TextDigest::of(b"rls-doc-v1"),
                        link: TextLink::new("https://rls.example/doc-v1").unwrap(),
                    }],
                },
            )
            .await
            .unwrap();
        for pid in [alice.person_id, bob.person_id] {
            store
                .accept(
                    pid,
                    AcceptanceSpec {
                        document: doc.clone(),
                        request: Uuid::now_v7(),
                        version: 1,
                        language: Language::new("en").unwrap(),
                        method: Code::new("checkbox").unwrap(),
                    },
                    SpokenBy::Person,
                    &SystemClock,
                )
                .await
                .unwrap();
        }
        let secret = PendingSecret::generate();
        store
            .accept_early(
                &secret,
                AcceptanceSpec {
                    document: doc,
                    request: Uuid::now_v7(),
                    version: 1,
                    language: Language::new("en").unwrap(),
                    method: Code::new("checkbox").unwrap(),
                },
                TimeDelta::hours(1),
                &SystemClock,
            )
            .await
            .unwrap();
        let _ = store
            .take(
                CountKey::recent("rls-attempt"),
                Limit {
                    max: 10,
                    window_secs: Some(60),
                },
            )
            .await
            .unwrap();
        assert!(
            store
                .use_once(ReplayGuard::SenderProof, "rls-digest", 300)
                .await
                .unwrap()
        );
        let erasure_id = Uuid::now_v7();
        let erasure_round = Uuid::now_v7();
        let erasure_recovery_id = Uuid::now_v7();
        let erased_person_id = Uuid::now_v7();
        let operator_key = store
            .issue_access_key(
                NewKeyRequest {
                    holder: Holder::Operator,
                    expires_at: None,
                    by: KeyActor::System,
                },
                &SystemClock,
            )
            .await
            .unwrap();
        store
            .revoke_access_key(
                Holder::Operator,
                operator_key.row.id,
                KeyActor::System,
                &SystemClock,
            )
            .await
            .unwrap();
        run(
            &superuser,
            format!(
                "SET search_path = auth_reader;
                 INSERT INTO event_courier (only_row, holder, held_until)
                 VALUES (TRUE, uuidv7(), NOW() + interval '1 minute')
                 ON CONFLICT (only_row) DO NOTHING;
                 INSERT INTO role_template (code, name, permissions, version)
                 VALUES ('rls_tpl', 'RLS Template', ARRAY['cases.write'], 1)
                 ON CONFLICT (code) DO NOTHING;
                 INSERT INTO erasure_step (name, owner)
                 VALUES ('auth_profile', 'module')
                 ON CONFLICT (name) DO NOTHING;
                 INSERT INTO erasure_recovery (
                     id, copy_made_at, started_at, access_closed, signing_keys_replaced,
                     waiting_restarted, journal_read, finished_at
                 )
                 VALUES ('{erasure_recovery_id}', NOW() - interval '1 hour', NOW(),
                         TRUE, TRUE, TRUE, TRUE, NOW());
                 INSERT INTO erasure_request (
                     id, person_id, asked_at, stage, journal_line,
                     receipt_digest, receipt_stored_at
                 )
                 VALUES ('{erasure_id}', '{erased_person_id}', NOW(), 'erasing',
                         '{{}}', 'rls-receipt-digest', NOW());
                 INSERT INTO erasure_hold (id, erasure_id, reason, review_at, placed_at)
                 VALUES (uuidv7(), '{erasure_id}', 'legal_hold', NOW() + interval '1 day', NOW());
                 INSERT INTO erasure_book (erasure_id, round_id, people)
                 VALUES ('{erasure_id}', '{erasure_round}', ARRAY['{erased_person_id}'::uuid]);
                 INSERT INTO erasure_step_run (
                     erasure_id, round_id, step_name, state, at, attempt, failures, answered
                 )
                 VALUES ('{erasure_id}', '{erasure_round}', 'auth_profile', 'done', NOW(), 1, 0, TRUE);
                 INSERT INTO erasure_person (person_id, erasure_id)
                 VALUES ('{erased_person_id}', '{erasure_id}');
                 INSERT INTO imported_person (person_id, batch_id, last_batch_id, written, imported_at)
                 VALUES ('{}', uuidv7(), uuidv7(), '{{}}', NOW());
                 INSERT INTO exchanged_session (
                     fingerprint, tenant_id, person_id, session_id, exchanged_at, old_expires_at
                 )
                 VALUES ('rls-fp-1', '{}', '{}', NULL, NOW(), NOW() + interval '30 days');",
                bob.person_id, org_b, bob.person_id
            ),
        )
        .await;
        superuser.close().await;

        Self {
            store,
            org_a,
            org_b,
            alice_a: alice.person_id,
            bob_b: bob.person_id,
            bob_b_old: bob_old.person_id,
            bob_b_leaving: bob_leaving.person_id,
            bob_b_membership: bob.membership_id,
            org_b_branch,
            org_b_role,
            org_b_session,
            org_b_service,
            org_b_access_key,
            org_b_agent,
            org_b_subject,
            org_b_delegation,
            database,
        }
    }

    /// Snapshot row counts of every tenant table for `org_b` via superuser to prove zero mutation.
    async fn org_b_counts(&self, superuser: &PgPool) -> BTreeMap<String, i64> {
        let mut counts = BTreeMap::new();
        for table in TABLES.iter().filter(|t| t.tenant != Rights::None) {
            let count: i64 = match table.rows {
                Rows::Own => sqlx::query_scalar(AssertSqlSafe(format!(
                    "SELECT count(*) FROM auth_reader.{} WHERE tenant_id = $1",
                    table.name
                )))
                .bind(self.org_b)
                .fetch_one(superuser)
                .await
                .unwrap(),
                Rows::Related(_) => sqlx::query_scalar(
                    "SELECT count(*) FROM auth_reader.person WHERE id = ANY ($1)",
                )
                .bind([self.bob_b, self.bob_b_old, self.bob_b_leaving].as_slice())
                .fetch_one(superuser)
                .await
                .unwrap(),
                Rows::Release => unreachable!(),
            };
            assert!(
                count > 0,
                "fixture must seed non-empty org_b rows in {} before testing RLS",
                table.name
            );
            counts.insert(table.name.to_owned(), count);
        }
        counts
    }
}

/// Run a statement inside a savepoint so a rejected statement does not abort the outer transaction.
async fn try_in_savepoint(conn: &mut sqlx::PgConnection, sql: String) -> Result<u64, sqlx::Error> {
    sqlx::raw_sql("SAVEPOINT rls_probe")
        .execute(&mut *conn)
        .await?;
    let outcome = sqlx::raw_sql(AssertSqlSafe(sql)).execute(&mut *conn).await;
    match outcome {
        Ok(done) => {
            sqlx::raw_sql("RELEASE SAVEPOINT rls_probe")
                .execute(&mut *conn)
                .await?;
            Ok(done.rows_affected())
        }
        Err(err) => {
            sqlx::raw_sql("ROLLBACK TO SAVEPOINT rls_probe")
                .execute(&mut *conn)
                .await?;
            sqlx::raw_sql("RELEASE SAVEPOINT rls_probe")
                .execute(&mut *conn)
                .await?;
            Err(err)
        }
    }
}

#[tokio::test]
async fn rls_role_isolation_and_security_definer_torture() {
    let fx = RlsFixture::seed().await;
    let superuser = fx.database.superuser().await;

    // Verify every single table in `TABLES` has seeded rows (non-vacuous torture!).
    for table in TABLES {
        let count: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT count(*) FROM auth_reader.{}",
            table.name
        )))
        .fetch_one(&superuser)
        .await
        .unwrap();
        assert!(
            count > 0,
            "table {} must have >= 1 row before RLS torture",
            table.name
        );
    }
    let org_b_before = fx.org_b_counts(&superuser).await;

    // -------------------------------------------------------------------------
    // Part A: Under `auth_reader_tenant` with `app.tenant_id = org_a`, probe
    // SELECT / INSERT / UPDATE / DELETE on `org_b` rows across EVERY tenant table
    // + verify every hidden column is rejected with `42501`.
    // -------------------------------------------------------------------------
    let mut tx = fx.store.db().tenant_write(fx.org_a).await.unwrap();
    for table in TABLES.iter().filter(|t| t.tenant != Rights::None) {
        let name = table.name;

        // 1. SELECT foreign rows of org_b -> strictly 0 rows!
        let visible_foreign: i64 = match table.rows {
            Rows::Own => sqlx::query_scalar(AssertSqlSafe(format!(
                "SELECT count(tenant_id) FROM {name} WHERE tenant_id = $1"
            )))
            .bind(fx.org_b)
            .fetch_one(tx.conn())
            .await
            .unwrap(),
            Rows::Related(_) => {
                sqlx::query_scalar("SELECT count(id) FROM person WHERE id = ANY ($1)")
                    .bind([fx.bob_b, fx.bob_b_old, fx.bob_b_leaving].as_slice())
                    .fetch_one(tx.conn())
                    .await
                    .unwrap()
            }
            Rows::Release => unreachable!(),
        };
        assert_eq!(
            visible_foreign, 0,
            "tenant org_a leaked {visible_foreign} row(s) of org_b from {name}"
        );

        // 2. INSERT a foreign row with tenant_id = org_b -> MUST fail with 42501!
        let insert_sql = foreign_insert_sql(&fx, name);
        let ins_err = try_in_savepoint(tx.conn(), insert_sql.clone()).await;
        assert_eq!(
            code(ins_err),
            "42501",
            "INSERT into {name} for org_b must fail with 42501: {insert_sql}"
        );

        // 3. UPDATE foreign rows of org_b -> MUST either affect 0 rows (RLS) or fail with 42501!
        let update_sql = foreign_update_sql(&fx, table);
        match try_in_savepoint(tx.conn(), update_sql.clone()).await {
            Ok(affected) => assert_eq!(
                affected, 0,
                "UPDATE on {name} for org_b must touch 0 rows, touched {affected}: {update_sql}"
            ),
            Err(err) => assert_eq!(
                code::<u64>(Err(err)),
                "42501",
                "UPDATE on {name} for org_b failed with unexpected SQLSTATE: {update_sql}"
            ),
        }

        // 3b. Cross-tenant hijack: UPDATE own org_a row to move `tenant_id` to `org_b` -> 42501!
        if matches!(table.rows, Rows::Own) {
            let hijack_sql = format!(
                "UPDATE {name} SET tenant_id = '{}' WHERE tenant_id = '{}'",
                fx.org_b, fx.org_a
            );
            let hijack_res = try_in_savepoint(tx.conn(), hijack_sql.clone()).await;
            assert_eq!(
                code(hijack_res),
                "42501",
                "moving org_a row in {name} to org_b must fail with 42501: {hijack_sql}"
            );
        }

        // 4. DELETE foreign rows of org_b -> MUST either affect 0 rows (RLS) or fail with 42501!
        let delete_sql = match table.rows {
            Rows::Own => format!("DELETE FROM {name} WHERE tenant_id = '{}'", fx.org_b),
            Rows::Related(_) => format!("DELETE FROM {name} WHERE id = '{}'", fx.bob_b),
            Rows::Release => unreachable!(),
        };
        match try_in_savepoint(tx.conn(), delete_sql.clone()).await {
            Ok(affected) => assert_eq!(
                affected, 0,
                "DELETE on {name} for org_b must touch 0 rows, touched {affected}: {delete_sql}"
            ),
            Err(err) => assert_eq!(
                code::<u64>(Err(err)),
                "42501",
                "DELETE on {name} for org_b failed with unexpected SQLSTATE: {delete_sql}"
            ),
        }

        // 5. Hidden columns must reject SELECT with 42501.
        if let Some(cols) = table.columns {
            for hidden in cols.hidden {
                let hidden_res =
                    try_in_savepoint(tx.conn(), format!("SELECT {hidden} FROM {name} LIMIT 1"))
                        .await;
                assert_eq!(
                    code(hidden_res),
                    "42501",
                    "hidden column {name}.{hidden} must fail SELECT with 42501"
                );
            }
        }
    }

    // Explicit extra checks on `session` under tenant role: cannot touch `locked_at`, cannot
    // revoke org_b's session by id, cannot read refresh_salt / sender_binding_hash.
    let lock_tamper =
        try_in_savepoint(tx.conn(), "UPDATE session SET locked_at = NOW()".to_owned()).await;
    assert_eq!(
        code(lock_tamper),
        "42501",
        "tenant must not touch session.locked_at"
    );
    let revoke_foreign_sess = try_in_savepoint(
        tx.conn(),
        format!(
            "UPDATE session SET revoked_at = NOW(), revoke_reason = 'hack' WHERE id = '{}'",
            fx.org_b_session
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        revoke_foreign_sess, 0,
        "tenant org_a must not revoke org_b session"
    );

    // -------------------------------------------------------------------------
    // Part B: Every `Rights::None` table (plus `_oxi_auth_migrations`) MUST
    // reject SELECT / INSERT / UPDATE / DELETE under `auth_reader_tenant` with 42501.
    // -------------------------------------------------------------------------
    let none_tables: Vec<&str> = TABLES
        .iter()
        .filter(|t| t.tenant == Rights::None)
        .map(|t| t.name)
        .chain(["_oxi_auth_migrations"])
        .collect();
    for must_be_closed in [
        "password_credential",
        "totp_active",
        "totp_pending",
        "passkey",
        "contact",
        "external_identity",
        "security_letter",
        "one_time_values",
        "one_time_codes",
        "attempt_counts",
        "used_once",
        "signing_keys",
        "consent_document",
        "consent_version",
        "consent_text",
        "consent_dossier",
        "consent_entry",
        "consent_pending",
        "event_courier",
        "permission_catalog",
        "permission_release",
        "role_template",
        "person_merge",
        "screen_pin",
        "audit_policy",
        "erasure_base",
        "erasure_step",
        "erasure_recovery",
        "erasure_request",
        "erasure_hold",
        "erasure_book",
        "erasure_step_run",
        "erasure_person",
        "imported_person",
        "exchanged_session",
        "operator_key",
        "operator_key_end",
    ] {
        assert!(
            none_tables.contains(&must_be_closed),
            "{must_be_closed} must be closed (Rights::None) to tenant role"
        );
    }
    for name in none_tables {
        let first_col: String = sqlx::query_scalar(
            "SELECT a.attname::text
             FROM pg_attribute a
             JOIN pg_class c ON c.oid = a.attrelid
             WHERE c.relnamespace = 'auth_reader'::regnamespace
               AND c.relname = $1 AND a.attnum > 0 AND NOT a.attisdropped
             ORDER BY a.attnum LIMIT 1",
        )
        .bind(name)
        .fetch_one(&superuser)
        .await
        .unwrap();
        for sql in [
            format!("SELECT 1 FROM {name} LIMIT 1"),
            format!("INSERT INTO {name} DEFAULT VALUES"),
            format!("UPDATE {name} SET {first_col} = {first_col}"),
            format!("DELETE FROM {name}"),
        ] {
            let res = try_in_savepoint(tx.conn(), sql.clone()).await;
            assert_eq!(code(res), "42501", "Rights::None table {name}: {sql}");
        }
    }

    // Also block direct partition reads under tenant role (partitions have no RLS policies).
    let partitions: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text
         FROM pg_inherits i
         JOIN pg_class c ON c.oid = i.inhrelid
         JOIN pg_class p ON p.oid = i.inhparent
         WHERE p.relnamespace = 'auth_reader'::regnamespace
           AND c.relkind IN ('r', 'p')",
    )
    .fetch_all(&superuser)
    .await
    .unwrap();
    assert!(!partitions.is_empty(), "expected audit_log partitions");
    for part in partitions {
        let res = try_in_savepoint(tx.conn(), format!("SELECT 1 FROM {part} LIMIT 1")).await;
        assert_eq!(
            code(res),
            "42501",
            "direct read of partition {part} must fail with 42501"
        );
    }

    // -------------------------------------------------------------------------
    // Part C: Role escalation (`SET ROLE`) denial inside `tenant_write` and on
    // raw `READER_APP` login connections + `NOSUPERUSER NOBYPASSRLS NOLOGIN` check.
    // -------------------------------------------------------------------------
    for target_role in [
        "auth_reader_identity",
        "postgres",
        MIGRATOR,
        "auth_staff_tenant",
        "auth_staff_identity",
    ] {
        let esc = try_in_savepoint(tx.conn(), format!("SET LOCAL ROLE {target_role}")).await;
        assert_eq!(
            code(esc),
            "42501",
            "tenant_write(org_a) must refuse SET ROLE {target_role}"
        );
    }
    tx.rollback().await.unwrap();

    // Raw `READER_APP` login connection: NOINHERIT (zero direct table access) and zero escalation.
    let raw_tenant_pool = fx.database.pool(READER_APP, 1).await;
    let direct_read = sqlx::query("SELECT id FROM auth_reader.place LIMIT 1")
        .fetch_all(&raw_tenant_pool)
        .await;
    assert_eq!(
        code(direct_read),
        "42501",
        "READER_APP login must have NOINHERIT and zero direct table access"
    );
    for target_role in [
        "auth_reader_identity",
        "postgres",
        MIGRATOR,
        "auth_staff_tenant",
        "auth_staff_identity",
    ] {
        let esc = sqlx::raw_sql(AssertSqlSafe(format!("SET ROLE {target_role}")))
            .execute(&raw_tenant_pool)
            .await;
        assert_eq!(
            code(esc),
            "42501",
            "READER_APP login must refuse SET ROLE {target_role}"
        );
    }

    // Verify database roles are strictly NOSUPERUSER NOBYPASSRLS NOLOGIN.
    let role_flags: Vec<(String, bool, bool, bool)> = sqlx::query_as(
        "SELECT rolname::text, rolsuper, rolbypassrls, rolcanlogin
         FROM pg_roles
         WHERE rolname IN ('auth_reader_tenant', 'auth_reader_identity')
         ORDER BY rolname",
    )
    .fetch_all(&superuser)
    .await
    .unwrap();
    assert_eq!(
        role_flags,
        vec![
            ("auth_reader_identity".to_owned(), false, false, false),
            ("auth_reader_tenant".to_owned(), false, false, false),
        ]
    );

    // Verify zero rows of org_b were modified or deleted by Parts A-C.
    let org_b_after = fx.org_b_counts(&superuser).await;
    assert_eq!(
        org_b_before, org_b_after,
        "org_b row counts changed during tenant org_a probes"
    );
    let org_b_sess_revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM auth_reader.session WHERE id = $1")
            .bind(fx.org_b_session)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert!(!org_b_sess_revoked, "org_b session was tampered with");

    // -------------------------------------------------------------------------
    // Part D: ALL SECURITY DEFINER functions in `auth_reader`:
    //   1. Match `crate::FUNCTIONS` verbatim and pin `search_path`.
    //   2. Identity-only SECURITY DEFINER (`audit_rotate`) fails with 42501 under tenant role.
    //   3. `hold_people` leaks zero foreign rows (active, merged, leaving) AND acquires zero
    //      locks on foreign people (verified concurrently with `FOR NO KEY UPDATE NOWAIT`),
    //      and fails closed (0 rows) when `app.tenant_id` is unset.
    // -------------------------------------------------------------------------
    let secdef_rows: Vec<(String, Option<Vec<String>>)> = sqlx::query_as(
        "SELECT p.proname::text, p.proconfig
         FROM pg_proc p
         WHERE p.pronamespace = 'auth_reader'::regnamespace AND p.prosecdef
         ORDER BY p.proname",
    )
    .fetch_all(&superuser)
    .await
    .unwrap();
    let discovered_names: Vec<&str> = secdef_rows.iter().map(|(n, _)| n.as_str()).collect();
    let mut expected_names: Vec<&str> = FUNCTIONS.iter().map(|f| f.name).collect();
    expected_names.sort_unstable();
    assert_eq!(
        discovered_names, expected_names,
        "unregistered SECURITY DEFINER function detected in auth_reader"
    );
    for (name, config) in &secdef_rows {
        let has_search_path = config
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .any(|item| item.starts_with("search_path="));
        assert!(
            has_search_path,
            "SECURITY DEFINER function {name} must pin search_path: {config:?}"
        );
    }

    // Under tenant role (org_a): identity-only SECURITY DEFINER functions MUST fail with 42501.
    let mut tx = fx.store.db().tenant_write(fx.org_a).await.unwrap();
    let rotate_res = try_in_savepoint(tx.conn(), "SELECT audit_rotate()".to_owned()).await;
    assert_eq!(
        code(rotate_res),
        "42501",
        "tenant role must not execute identity-only SECURITY DEFINER audit_rotate"
    );
    let rollback_res = try_in_savepoint(
        tx.conn(),
        format!(
            "SELECT rollback_imported_people('{}'::uuid, ARRAY[]::uuid[])",
            Uuid::now_v7()
        ),
    )
    .await;
    assert_eq!(
        code(rollback_res),
        "42501",
        "tenant role must not execute identity-only SECURITY DEFINER rollback_imported_people"
    );

    // `hold_people` on foreign UUIDs (active, merged, leaving, random): 0 rows AND zero locks!
    let foreign_people = [fx.bob_b, fx.bob_b_old, fx.bob_b_leaving, Uuid::now_v7()];
    let leaked_rows: Vec<Uuid> = sqlx::query_scalar("SELECT asked_id FROM hold_people($1)")
        .bind(foreign_people.as_slice())
        .fetch_all(tx.conn())
        .await
        .unwrap();
    assert!(
        leaked_rows.is_empty(),
        "hold_people leaked foreign people to org_a: {leaked_rows:?}"
    );
    let held_foreign = hold_people_here(&mut tx, &foreign_people).await.unwrap();
    assert!(held_foreign.is_empty());

    // Keep `tx` (org_a) OPEN and prove from a concurrent identity tx that NO `FOR SHARE` lock
    // was acquired on any of `org_b`'s people (`FOR NO KEY UPDATE NOWAIT` succeeds immediately!).
    let mut id_tx = fx.store.db().identity_write().await.unwrap();
    let locked_immediately: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM person WHERE id = ANY ($1) ORDER BY id FOR NO KEY UPDATE NOWAIT",
    )
    .bind([fx.bob_b, fx.bob_b_old, fx.bob_b_leaving].as_slice())
    .fetch_all(id_tx.conn())
    .await
    .expect("hold_people must not hold cross-tenant locks on foreign people");
    assert_eq!(locked_immediately.len(), 3);
    id_tx.rollback().await.unwrap();

    // Mixed batch [alice_a, bob_b, bob_b_old, bob_b_leaving] returns ONLY alice_a.
    let mixed = [fx.alice_a, fx.bob_b, fx.bob_b_old, fx.bob_b_leaving];
    let held_mixed = hold_people_here(&mut tx, &mixed).await.unwrap();
    assert_eq!(held_mixed.len(), 1);
    assert_eq!(
        held_mixed.get(&fx.alice_a),
        Some(&PersonNow::Same { blocked: false })
    );
    tx.commit().await.unwrap();

    // Fail-closed check: under `auth_reader_tenant` with NO `app.tenant_id` set, every tenant
    // table AND `hold_people` return 0 rows even for `org_a` / `alice_a`.
    let mut raw_tx = raw_tenant_pool.begin().await.unwrap();
    sqlx::raw_sql("SET LOCAL ROLE auth_reader_tenant; SET LOCAL search_path = auth_reader")
        .execute(&mut *raw_tx)
        .await
        .unwrap();
    for table in TABLES.iter().filter(|t| t.tenant != Rights::None) {
        let count_col = match table.rows {
            Rows::Own => "tenant_id",
            Rows::Related(_) => "id",
            Rows::Release => unreachable!(),
        };
        let leaked: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT count({count_col}) FROM {}",
            table.name
        )))
        .fetch_one(&mut *raw_tx)
        .await
        .unwrap();
        assert_eq!(
            leaked, 0,
            "tenant table {} must fail closed (0 rows) when app.tenant_id is unset",
            table.name
        );
    }
    let unset_rows: Vec<Uuid> = sqlx::query_scalar("SELECT asked_id FROM hold_people($1)")
        .bind([fx.alice_a, fx.bob_b].as_slice())
        .fetch_all(&mut *raw_tx)
        .await
        .unwrap();
    assert!(
        unset_rows.is_empty(),
        "hold_people must fail closed when app.tenant_id is unset: {unset_rows:?}"
    );
    raw_tx.rollback().await.unwrap();

    eprintln!(
        "rls_role_isolation_and_security_definer_torture OK: tenant_tables={}, closed_tables={}, secdef_fns={}",
        TABLES.iter().filter(|t| t.tenant != Rights::None).count(),
        TABLES.iter().filter(|t| t.tenant == Rights::None).count() + 1,
        secdef_rows.len(),
    );

    raw_tenant_pool.close().await;
    fx.store.close().await;
    superuser.close().await;
}

/// Construct a schema-valid `INSERT` targeting `org_b` for each tenant-accessible table so that
/// RLS `WITH CHECK` (or missing `INSERT` privilege) is what rejects it with `42501`, not a NOT NULL
/// or CHECK constraint error.
fn foreign_insert_sql(fx: &RlsFixture, table: &str) -> String {
    let id = Uuid::now_v7();
    let org_b = fx.org_b;
    let branch_b = fx.org_b_branch;
    let role_b = fx.org_b_role;
    let mem_b = fx.bob_b_membership;
    let bob_b = fx.bob_b;
    let svc_b = fx.org_b_service;
    let key_b = fx.org_b_access_key;
    let agent_b = fx.org_b_agent;
    let subj_b = fx.org_b_subject;
    let del_b = fx.org_b_delegation;
    match table {
        "tenant_access" => format!(
            "INSERT INTO tenant_access (tenant_id, allow_self_signup) VALUES ('{id}', FALSE)"
        ),
        "place" => format!(
            "INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name) \
             VALUES ('{id}', '{org_b}', '{org_b}', ARRAY['{org_b}'::uuid], 'branch', 'planted')"
        ),
        "person" => format!("INSERT INTO person (id, display_name) VALUES ('{id}', 'planted')"),
        "membership" => format!(
            "INSERT INTO membership (id, tenant_id, person_id) VALUES ('{id}', '{org_b}', '{bob_b}')"
        ),
        "role" => format!(
            "INSERT INTO role (id, tenant_id, name, permissions) \
             VALUES ('{id}', '{org_b}', 'Planted', ARRAY['cases.write'])"
        ),
        "role_assignment" => format!(
            "INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, place_id) \
             VALUES ('{id}', '{org_b}', '{mem_b}', '{role_b}', '{branch_b}')"
        ),
        "personal_permission" => format!(
            "INSERT INTO personal_permission \
                 (id, tenant_id, membership_id, permission, effect, place_id) \
             VALUES ('{id}', '{org_b}', '{mem_b}', 'cases.write', 'add', '{branch_b}')"
        ),
        "invitation" => format!(
            "INSERT INTO invitation \
                 (id, tenant_id, place_id, email, role_id, token_hash, invited_by, expires_at) \
             VALUES ('{id}', '{org_b}', '{branch_b}', 'p@x.example', '{role_b}', 'tok-{id}', \
                     '{mem_b}', NOW() + interval '1 day')"
        ),
        "session" => format!(
            "INSERT INTO session \
                 (id, tenant_id, place_id, membership_id, person_id, origin, platform, client_id, \
                  person_epoch, membership_epoch, methods, authenticated_at, confirmed_at, \
                  refresh_salt, rotated_at, created_at, last_seen_at, idle_expires_at, expires_at) \
             VALUES ('{id}', '{org_b}', '{branch_b}', '{mem_b}', '{bob_b}', '{SITE}', 'browser', \
                     'web', 1, 1, ARRAY['pwd'], NOW(), NOW(), \
                     decode(repeat('00', 32), 'hex'), NOW(), NOW(), NOW(), \
                     NOW() + interval '1 hour', NOW() + interval '1 day')"
        ),
        "service_client" => format!(
            "INSERT INTO service_client (id, tenant_id, client_id, name) \
             VALUES ('{id}', '{org_b}', 'planted-svc', 'Planted')"
        ),
        "access_key" => format!(
            "INSERT INTO access_key \
                 (id, tenant_id, service_client_id, code, digest, created_at) \
             VALUES ('{id}', '{org_b}', '{svc_b}', '0123456789abcdef', \
                     decode(repeat('00', 32), 'hex'), NOW())"
        ),
        "access_key_end" => format!(
            "INSERT INTO access_key_end (key_id, tenant_id, works_until, reason) \
             VALUES ('{key_b}', '{org_b}', NOW(), 'revoked')"
        ),
        "audit_log" => format!(
            "INSERT INTO audit_log (id, tenant_id, at, action, result, actor_kind) \
             VALUES ('{id}', '{org_b}', NOW(), 'auth.login_succeeded', 'done', 'system')"
        ),
        "agent" => {
            format!("INSERT INTO agent (id, tenant_id, name) VALUES ('{id}', '{org_b}', 'Planted')")
        }
        "delegation_subject" => format!(
            "INSERT INTO delegation_subject (id, tenant_id, place_id, kind, key) \
             VALUES ('{id}', '{org_b}', '{branch_b}', 'case', 'planted-{id}')"
        ),
        "delegation" => format!(
            "INSERT INTO delegation \
                 (id, tenant_id, subject_id, generation, delegator_membership_id, agent_id, \
                  permissions, issued_at, expires_at) \
             VALUES ('{id}', '{org_b}', '{subj_b}', 99, '{mem_b}', '{agent_b}', \
                     ARRAY['cases.write'], NOW(), NOW() + interval '1 hour')"
        ),
        "delegation_end" => format!(
            "INSERT INTO delegation_end (delegation_id, tenant_id, ended_at, reason) \
             VALUES ('{del_b}', '{org_b}', NOW(), 'revoked')"
        ),
        "subject_receipt" => format!(
            "INSERT INTO subject_receipt \
                 (subject_id, number, tenant_id, command, result, actor_kind, accepted_at) \
             VALUES ('{subj_b}', 1, '{org_b}', decode(repeat('11', 32), 'hex'), \
                     decode(repeat('22', 32), 'hex'), 'system', NOW())"
        ),
        "event_outbox" => format!(
            "INSERT INTO event_outbox (id, tenant_id, event, body, at) \
             VALUES ('{id}', '{org_b}', 'planted', '{{}}'::jsonb, NOW())"
        ),
        "trusted_network" => format!(
            "INSERT INTO trusted_network (id, tenant_id, cidr, label) \
             VALUES ('{id}', '{org_b}', '203.0.113.0/24', 'Planted')"
        ),
        "trusted_computer" => format!(
            "INSERT INTO trusted_computer (id, tenant_id, label, token_hash) \
             VALUES ('{id}', '{org_b}', 'Planted', 'planted-hash-{id}')"
        ),
        other => panic!("add foreign_insert_sql case for new tenant table `{other}`"),
    }
}

/// Construct an `UPDATE` targeting `org_b` using an updatable column when the table permits
/// `UPDATE`, or a real column otherwise, so RLS or privilege checks are genuinely exercised.
fn foreign_update_sql(fx: &RlsFixture, table: &crate::Table) -> String {
    let where_clause = match table.rows {
        Rows::Own => format!("WHERE tenant_id = '{}'", fx.org_b),
        Rows::Related(_) => format!("WHERE id = '{}'", fx.bob_b),
        Rows::Release => unreachable!(),
    };
    let set_clause = match table.tenant {
        Rights::Change(cols) | Rights::AppendChange(cols) => {
            let col = cols[0];
            format!("{col} = {col}")
        }
        Rights::Full | Rights::Edit => "status = status".to_owned(),
        Rights::Read | Rights::Append => match table.name {
            "person" => "display_name = 'tampered'".to_owned(),
            "audit_log" => "action = action".to_owned(),
            "delegation" => "permissions = permissions".to_owned(),
            "delegation_end" => "reason = reason".to_owned(),
            "subject_receipt" => "actor_kind = actor_kind".to_owned(),
            "event_outbox" => "event = event".to_owned(),
            "access_key" => "code = code".to_owned(),
            "access_key_end" => "reason = reason".to_owned(),
            other => panic!("add foreign_update_sql case for `{other}`"),
        },
        Rights::None => unreachable!(),
    };
    format!("UPDATE {} SET {set_clause} {where_clause}", table.name)
}
