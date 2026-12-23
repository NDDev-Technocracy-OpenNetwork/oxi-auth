//! Keys between real connections, and what no connection can do with them.

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Duration, SubsecRound, Utc};
use oxi_auth_core::access_key::{Holder, KeyChangeError, PresentedKey};
use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditCode, AuditEntry, AuditResult, AuthAuditAction,
};
use oxi_auth_core::clock::{Clock, SystemClock};
use oxi_auth_core::contact::Email;
use oxi_auth_core::delegation::{
    Asker, CommandKey, DelegationOrder, ResultCommand, StateKey, SubjectName,
};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson, StartingRole};
use oxi_auth_core::ports::{
    AccessKeyStore, AgentStore, AuditStore, ByServer, DelegationStore, ErasureStore, KeyActor,
    NewAgent, NewKeyRequest, NewOrganization, NewService, PeopleStore, PlaceSpec, PlaceStore,
    ServiceStore,
};
use oxi_auth_core::rights::{
    Confirmation, ConfirmationRule, DenialAnswer, Performer, PermissionCatalog, PermissionSpec,
    Scope, Source, auth,
};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use super::support::{Database, PROJECT_APP, READER_APP, READER_APP_IDENTITY, Target, code};
use crate::store::require_operator;
use crate::{AuthDb, AuthPools, PgAuthStore};

struct Site {
    store: PgAuthStore,
    agent: Holder,
    database: Database,
}

impl Site {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let (organization, agent) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO auth_reader.tenant_access (tenant_id) VALUES ($1)")
            .bind(organization)
            .execute(&database.superuser().await)
            .await
            .unwrap();
        let new = NewAgent {
            id: agent,
            name: "Solver".to_owned(),
        };
        store
            .add_agent(organization, new, Asker::System)
            .await
            .unwrap();
        Self {
            store,
            agent: Holder::Agent {
                organization,
                agent,
            },
            database,
        }
    }

    async fn issue(&self, holder: Holder) -> AuthResult<PresentedKey> {
        let request = NewKeyRequest {
            holder,
            expires_at: None,
            by: KeyActor::System,
        };
        let issued = self.store.issue_access_key(request, &SystemClock).await?;
        Ok(PresentedKey::parse(issued.key.text.expose_secret()).unwrap())
    }
}

#[tokio::test]
async fn eight_who_issue_at_once_leave_two_keys() {
    let site = Arc::new(Site::start().await);
    for holder in [site.agent, Holder::Operator] {
        let mut waiting = tokio::task::JoinSet::new();
        for _ in 0..8 {
            let site = Arc::clone(&site);
            waiting.spawn(async move { site.issue(holder).await });
        }
        let answers = waiting.join_all().await;
        let issued = answers.iter().filter(|answer| answer.is_ok()).count();
        assert_eq!(issued, 2, "{holder:?}: {answers:?}");
        for answer in answers.iter().filter_map(|answer| answer.as_ref().err()) {
            assert!(
                matches!(
                    answer,
                    AuthError::KeyNotChanged(KeyChangeError::TooManyKeys) | AuthError::Busy
                ),
                "{answer:?}"
            );
        }
        assert_eq!(site.store.keys_of(holder).await.unwrap().len(), 2);
    }
}

#[tokio::test]
async fn key_is_found_before_the_organization_is_known_and_by_nobody_else() {
    let site = Site::start().await;
    let shown = site.issue(site.agent).await.unwrap();
    let found = site.store.find_key(&shown).await.unwrap().unwrap();
    assert_eq!(found.row.holder, site.agent);

    let of_operator = site.issue(Holder::Operator).await.unwrap();
    let found = site.store.find_key(&of_operator).await.unwrap().unwrap();
    assert_eq!(found.row.holder, Holder::Operator);

    let Holder::Agent { agent, .. } = site.agent else {
        unreachable!()
    };
    let stranger = Holder::Agent {
        organization: Uuid::now_v7(),
        agent,
    };
    assert!(site.store.keys_of(stranger).await.unwrap().is_empty());
}

#[tokio::test]
async fn last_use_only_moves_forward() {
    let site = Site::start().await;
    for holder in [site.agent, Holder::Operator] {
        let shown = site.issue(holder).await.unwrap();
        let key = site.store.find_key(&shown).await.unwrap().unwrap().row.id;
        let later = Utc::now() + Duration::hours(1);
        for used_at in [later, Utc::now()] {
            let noted = site.store.note_key_use(shown.purpose(), key, used_at).await;
            noted.unwrap();
        }
        let kept = site.store.keys_of(holder).await.unwrap()[0].last_used_at;
        assert_eq!(kept.map(|at| at.timestamp()), Some(later.timestamp()));
    }
}

/// A key of Operator opens every organization, so each of them is told. What it is of a key of its own
/// agent, only its own log says.
#[tokio::test]
async fn every_organization_is_told_about_a_key_of_operator() {
    let site = Site::start().await;
    let superuser = site.database.superuser().await;
    sqlx::query("INSERT INTO auth_reader.tenant_access (tenant_id) SELECT uuidv7() FROM generate_series(1, 3)")
        .execute(&superuser)
        .await
        .unwrap();
    for holder in [site.agent, Holder::Operator] {
        let shown = site.issue(holder).await.unwrap();
        let key = site.store.find_key(&shown).await.unwrap().unwrap().row.id;
        for _ in 0..2 {
            let revoke = site
                .store
                .revoke_access_key(holder, key, KeyActor::System, &SystemClock);
            revoke.await.unwrap();
        }
    }
    let written: Vec<(String, i64)> = sqlx::query_as(
        "SELECT action, count(DISTINCT tenant_id) FROM auth_reader.audit_log GROUP BY 1 ORDER BY 1",
    )
    .fetch_all(&superuser)
    .await
    .unwrap();
    let expected = [
        ("auth.agent_added", 1),
        ("auth.agent_key_issued", 1),
        ("auth.agent_key_revoked", 1),
        ("auth.operator_key_issued", 4),
        ("auth.operator_key_revoked", 4),
    ];
    let expected = expected.map(|(action, count)| (action.to_owned(), count));
    assert_eq!(written, expected);
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_reader.audit_log")
        .fetch_one(&superuser)
        .await
        .unwrap();
    assert_eq!(total, 11, "a repeated revocation is not told again");
}

async fn operator_project(database: &Database) -> (sqlx::PgPool, PgAuthStore, Uuid, Uuid) {
    let pool = database.pool(PROJECT_APP, 1).await;
    let target = Target::reader();
    let db = AuthDb::connect(
        target.schema,
        target.rule,
        AuthPools::shared_login(&pool.connect_options(), 1),
        target.catalog,
    )
    .await
    .unwrap()
    .with_lock_timeout(std::time::Duration::from_millis(250));
    let store = PgAuthStore::new(db);
    let org = Uuid::now_v7();
    super::support::organization(&store, org).await;
    let issued = store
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
    (pool, store, org, issued.row.id)
}

#[tokio::test]
async fn require_operator_checks_place_and_refuses_a_revoked_key_inside_the_project() {
    let database = Database::with(&Target::reader()).await;
    let (pool, store, org, key) = operator_project(&database).await;
    let foreign = Uuid::now_v7();
    super::support::organization(&store, foreign).await;
    let mut project = pool.begin().await.unwrap();
    let db = store.db();
    let result = db
        .in_tenant(&mut project, org, async |tx| {
            require_operator(tx, key, foreign).await
        })
        .await;
    assert!(
        matches!(result, Err(AuthError::Denied(d)) if d.for_caller() == DenialAnswer::PlaceNotFound)
    );

    // The failed savepoint released its locks, even though the project is still open.
    assert!(
        store
            .revoke_access_key(Holder::Operator, key, KeyActor::System, &SystemClock)
            .await
            .unwrap()
    );
    let result = db
        .in_tenant(&mut project, org, async |tx| {
            require_operator(tx, key, org).await
        })
        .await;
    assert!(matches!(result, Err(AuthError::KeyRefused)));
    project.rollback().await.unwrap();
}

#[tokio::test]
async fn require_operator_holds_a_shared_lock_until_project_commit() {
    let database = Database::with(&Target::reader()).await;
    let (pool, store, org, key) = operator_project(&database).await;
    let db = store.db();
    let mut project = pool.begin().await.unwrap();
    db.in_tenant(&mut project, org, async |tx| {
        require_operator(tx, key, org).await
    })
    .await
    .unwrap();
    let mut other = db.tenant_read(org).await.unwrap();
    assert_eq!(
        require_operator(&mut other, key, org).await.unwrap(),
        Source::Operator { key }
    );
    other.commit().await.unwrap();
    let mut writer = db.tenant_write(org).await.unwrap();
    assert!(matches!(writer.change_rights().await, Err(AuthError::Busy)));
    writer.rollback().await.unwrap();
    assert!(matches!(
        store
            .revoke_access_key(Holder::Operator, key, KeyActor::System, &SystemClock)
            .await,
        Err(AuthError::Busy)
    ));
    project.commit().await.unwrap();
    // Auditing the revocation in every organization must not need the rights queue.
    let mut writer = pool.begin().await.unwrap();
    db.in_tenant(&mut writer, org, async |tx| tx.change_rights().await)
        .await
        .unwrap();
    assert!(
        store
            .revoke_access_key(Holder::Operator, key, KeyActor::System, &SystemClock)
            .await
            .unwrap()
    );
    writer.rollback().await.unwrap();
}

#[tokio::test]
async fn require_operator_holds_revocation_until_project_rollback() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let (pool, store, org, key) = operator_project(&database).await;
    let revoker = database.connect(&target).await.unwrap();
    let mut project = pool.begin().await.unwrap();
    store
        .db()
        .in_tenant(&mut project, org, async |tx| {
            require_operator(tx, key, org).await
        })
        .await
        .unwrap();

    // Observe the wait after the savepoint has been released, then let the same revoke finish.
    let revoke = revoker.revoke_access_key(Holder::Operator, key, KeyActor::System, &SystemClock);
    let (revoked, ()) = tokio::join!(revoke, async {
        let waiting = "SELECT EXISTS (SELECT FROM pg_catalog.pg_locks
            WHERE locktype = 'advisory' AND NOT granted
            AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))";
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !sqlx::query_scalar::<_, bool>(waiting)
                .fetch_one(&mut *project)
                .await
                .unwrap()
            {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the project must block the revocation");
        project.rollback().await.unwrap();
    });
    assert!(revoked.unwrap());

    let mut next = store.db().tenant_read(org).await.unwrap();
    assert!(matches!(
        require_operator(&mut next, key, org).await,
        Err(AuthError::KeyRefused)
    ));
    next.rollback().await.unwrap();
}

#[tokio::test]
async fn require_operator_blocks_recovery_until_project_rollback() {
    let database = Database::with(&Target::reader()).await;
    let (pool, store, org, key) = operator_project(&database).await;
    let db = store.db();
    let recovery = Uuid::now_v7();
    let now = Utc::now();
    store.begin_recovery(recovery, now, now).await.unwrap();
    let mut project = pool.begin().await.unwrap();
    db.in_tenant(&mut project, org, async |tx| {
        require_operator(tx, key, org).await
    })
    .await
    .unwrap();
    assert!(matches!(
        store.close_all_access_for_recovery(recovery, now).await,
        Err(AuthError::Busy)
    ));
    project.rollback().await.unwrap();
    store
        .close_all_access_for_recovery(recovery, now)
        .await
        .unwrap();
    assert!(!db.operator_key_is_live(key, Utc::now()).await.unwrap());
}

#[tokio::test]
async fn require_operator_uses_fresh_time_inside_an_older_transaction() {
    let database = Database::with(&Target::reader()).await;
    let (pool, store, org, _) = operator_project(&database).await;
    let mut project = pool.begin().await.unwrap();
    let end: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *project)
        .await
        .unwrap();
    // The key was live at transaction start, but has expired by the time we check it.
    let issued = store
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: Some(end),
                by: KeyActor::System,
            },
            &ManualClock::new(end - Duration::minutes(1)),
        )
        .await
        .unwrap();
    let result = store
        .db()
        .in_tenant(&mut project, org, async |tx| {
            require_operator(tx, issued.row.id, org).await
        })
        .await;
    assert!(matches!(result, Err(AuthError::KeyRefused)));
    project.rollback().await.unwrap();
}

/// Neither mode has the right, whatever the code does.
#[tokio::test]
async fn nothing_revives_a_key_or_gives_it_more_time() {
    let site = Site::start().await;
    let Holder::Agent { organization, .. } = site.agent else {
        unreachable!()
    };
    for holder in [site.agent, Holder::Operator] {
        let shown = site.issue(holder).await.unwrap();
        let key = site.store.find_key(&shown).await.unwrap().unwrap().row.id;
        let revoked = site
            .store
            .revoke_access_key(holder, key, KeyActor::System, &SystemClock)
            .await;
        assert!(revoked.unwrap());
    }
    for statement in [
        "DELETE FROM access_key_end",
        "UPDATE access_key_end SET works_until = 'infinity'",
        "UPDATE access_key SET expires_at = NULL",
        "UPDATE access_key SET digest = decode(repeat('00', 32), 'hex')",
        "DELETE FROM access_key",
        "DELETE FROM operator_key_end",
        "UPDATE operator_key_end SET works_until = 'infinity'",
        "UPDATE operator_key SET expires_at = NULL",
        "DELETE FROM operator_key",
    ] {
        let mut tenant = site.store.db().tenant_write(organization).await.unwrap();
        let refused = sqlx::query(statement).execute(tenant.conn()).await;
        assert_eq!(code(refused), "42501", "tenant: {statement}");
        let mut identity = site.store.db().identity_write().await.unwrap();
        let refused = sqlx::query(statement).execute(identity.conn()).await;
        assert_eq!(code(refused), "42501", "identity: {statement}");
    }
    for statement in [
        "SELECT 1 FROM operator_key",
        "SELECT digest FROM access_key",
    ] {
        let mut tenant = site.store.db().tenant_read(organization).await.unwrap();
        let refused = sqlx::query(statement).execute(tenant.conn()).await;
        assert_eq!(code(refused), "42501", "tenant: {statement}");
    }
}

#[tokio::test]
async fn operator_role_checks_places_skips_audit_and_cannot_manage_own_keys_or_delegate() {
    let mut target = Target::reader();
    target.catalog = Arc::new(
        PermissionCatalog::of_project(
            vec![PermissionSpec {
                code: "cases.view".to_owned(),
                scope: Scope::Place,
                implies: Vec::new(),
                confirmation: ConfirmationRule::NotNeeded,
                performers: vec![Performer::Person, Performer::Agent],
            }],
            Vec::new(),
        )
        .unwrap(),
    );
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let superuser = database.superuser().await;
    let now = Utc::now();

    let (org_a, org_b) = (Uuid::now_v7(), Uuid::now_v7());
    for (id, name) in [(org_a, "Org A"), (org_b, "Org B")] {
        store
            .create_organization(
                NewOrganization {
                    tenant_id: id,
                    kind: "organization".to_owned(),
                    name: name.to_owned(),
                    allow_self_signup: false,
                },
                now,
            )
            .await
            .unwrap();
    }
    let branch = Uuid::now_v7();
    let desk = Uuid::now_v7();
    store
        .put_places(
            ByServer,
            org_a,
            vec![
                PlaceSpec {
                    id: branch,
                    parent_id: org_a,
                    kind: "branch".to_owned(),
                    name: "Branch".to_owned(),
                },
                PlaceSpec {
                    id: desk,
                    parent_id: branch,
                    kind: "desk".to_owned(),
                    name: "Desk".to_owned(),
                },
            ],
            now,
        )
        .await
        .unwrap();
    store
        .suspend_place(ByServer, org_a, branch, now)
        .await
        .unwrap();

    // Only KeyActor::System can issue, replace, or revoke Operator keys; KeyActor::Operator cannot.
    let issued_operator = store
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
    let operator_key = issued_operator.row.id;
    let as_operator = KeyActor::Operator { key: operator_key };
    assert!(matches!(
        store
            .issue_access_key(
                NewKeyRequest {
                    holder: Holder::Operator,
                    expires_at: None,
                    by: as_operator,
                },
                &SystemClock,
            )
            .await,
        Err(AuthError::TenantIsolationViolation)
    ));
    assert!(matches!(
        store
            .replace_access_key(
                operator_key,
                Duration::hours(1),
                NewKeyRequest {
                    holder: Holder::Operator,
                    expires_at: None,
                    by: as_operator,
                },
                &SystemClock,
            )
            .await,
        Err(AuthError::TenantIsolationViolation)
    ));
    assert!(matches!(
        store
            .revoke_access_key(Holder::Operator, operator_key, as_operator, &SystemClock)
            .await,
        Err(AuthError::TenantIsolationViolation)
    ));

    // require_operator allows active places, suspended places, and descendants of suspended places,
    // while refusing places of other organizations and nonexistent places with UnknownPlace.
    let mut tx = store.db().tenant_read(org_a).await.unwrap();
    for place in [org_a, branch, desk] {
        assert_eq!(
            require_operator(&mut tx, operator_key, place)
                .await
                .unwrap(),
            Source::Operator { key: operator_key }
        );
    }
    for foreign in [org_b, Uuid::now_v7()] {
        let err = require_operator(&mut tx, operator_key, foreign)
            .await
            .unwrap_err();
        assert!(
            matches!(err, AuthError::Denied(ref d) if d.for_caller() == DenialAnswer::PlaceNotFound),
            "{err:?}"
        );
    }
    tx.commit().await.unwrap();

    // Writing an audit entry grounded on Source::Operator is strictly refused.
    let bad_entry = AuditEntry::new(
        org_a,
        ActionCode::from(AuthAuditAction::ServiceAdded),
        AuditResult::Done,
        AuditActor::System,
        now,
    )
    .on_ground(
        AuditCode::try_from(auth::SERVICES_MANAGE).unwrap(),
        Source::Operator { key: operator_key },
    );
    assert!(matches!(
        store.record(bad_entry).await,
        Err(AuthError::InvalidConfig(_))
    ));

    // Operator manages services and service/agent keys with zero rows written to client audit_log.
    let service_id = Uuid::now_v7();
    store
        .add_service(
            org_a,
            as_operator,
            NewService {
                id: service_id,
                client_id: "billing".to_owned(),
                name: "Billing".to_owned(),
                audiences: BTreeSet::new(),
            },
            &SystemClock,
        )
        .await
        .unwrap();
    assert!(
        store
            .switch_service(org_a, as_operator, service_id, false, &SystemClock)
            .await
            .unwrap()
    );
    assert!(
        store
            .switch_service(org_a, as_operator, service_id, true, &SystemClock)
            .await
            .unwrap()
    );
    let svc_holder = Holder::Service {
        organization: org_a,
        service: service_id,
    };
    let k1 = store
        .issue_access_key(
            NewKeyRequest {
                holder: svc_holder,
                expires_at: None,
                by: as_operator,
            },
            &SystemClock,
        )
        .await
        .unwrap();
    let k2 = store
        .replace_access_key(
            k1.row.id,
            Duration::zero(),
            NewKeyRequest {
                holder: svc_holder,
                expires_at: None,
                by: as_operator,
            },
            &SystemClock,
        )
        .await
        .unwrap();
    assert!(
        store
            .revoke_access_key(svc_holder, k2.row.id, as_operator, &SystemClock)
            .await
            .unwrap()
    );

    // Only the Operator key issuance itself is in org_a's audit_log; none of Operator's work is.
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM auth_reader.audit_log WHERE tenant_id = $1 ORDER BY at, id",
    )
    .bind(org_a)
    .fetch_all(&superuser)
    .await
    .unwrap();
    assert_eq!(actions, vec!["auth.operator_key_issued"]);

    // Operator cannot delegate work to an agent (delegations always require a person),
    // but Operator CAN check work, accept results, read receipts, and revoke an active delegation.
    let agent_id = Uuid::now_v7();
    store
        .add_agent(
            org_a,
            NewAgent {
                id: agent_id,
                name: "Solver".to_owned(),
            },
            Asker::Operator { key: operator_key },
        )
        .await
        .unwrap();
    let owner = store
        .create_member(
            NewPerson {
                contacts: vec![NewContact::imported(
                    Email::parse("owner@example.test").unwrap().into(),
                    now,
                )],
                ..NewPerson::default()
            },
            NewMembership {
                tenant_id: org_a,
                requires_second_factor: false,
                role: Some(StartingRole::OwnerByServer),
            },
            now,
        )
        .await
        .unwrap();
    let subject = SubjectName {
        place: org_a,
        kind: "case".to_owned(),
        id: "42".to_owned(),
    };
    let bad_order = DelegationOrder {
        id: Uuid::now_v7(),
        subject: subject.clone(),
        delegator: operator_key,
        confirmation: Confirmation::Fresh,
        session: None,
        agent: agent_id,
        permissions: BTreeSet::from(["cases.view".to_owned()]),
        expires_at: now + Duration::hours(1),
    };
    assert!(matches!(
        store.delegate(org_a, bad_order).await,
        Err(AuthError::WorkRefused(_))
    ));

    // A human owner delegates, and Operator can act on the subject and revoke the delegation.
    let order = DelegationOrder {
        id: Uuid::now_v7(),
        subject: subject.clone(),
        delegator: owner.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
        agent: agent_id,
        permissions: BTreeSet::from(["cases.view".to_owned()]),
        expires_at: now + Duration::hours(1),
    };
    let delegated = store.delegate(org_a, order).await.unwrap().value;
    let asker = Asker::Operator { key: operator_key };
    store
        .may_work(org_a, subject.clone(), "cases.view", asker.clone())
        .await
        .unwrap();
    let cmd = ResultCommand {
        key: CommandKey::from([7; 32]),
        parent: None,
        result: StateKey::from([9; 32]),
    };
    let receipt = store
        .accept_result(org_a, subject.clone(), "cases.view", cmd, asker.clone())
        .await
        .unwrap()
        .value;
    assert_eq!(receipt.number, 1);
    let page = store
        .receipts_after(org_a, subject.clone(), None, 10, asker.clone())
        .await
        .unwrap();
    assert_eq!(page.receipts.len(), 1);
    let revoked = store
        .revoke_delegation(org_a, subject, delegated.id, delegated.generation, asker)
        .await
        .unwrap();
    assert!(!revoked.repeated);
}

#[derive(Clone)]
struct ManualClock(Arc<RwLock<DateTime<Utc>>>);

impl ManualClock {
    fn new(at: DateTime<Utc>) -> Self {
        Self(Arc::new(RwLock::new(at)))
    }

    fn set(&self, at: DateTime<Utc>) {
        *self.0.write().unwrap() = at;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.read().unwrap()
    }
}

/// Waiting for the organization queue must sample `now` AFTER acquiring `change_rights`,
/// and rotating a key must record `old_key` in audit details for both tenant and Operator keys.
#[tokio::test]
async fn revocation_reads_clock_after_queue_lock_and_rotation_audits_old_key() {
    let site = Site::start().await;
    let Holder::Agent { organization, .. } = site.agent else {
        unreachable!()
    };
    let superuser = site.database.superuser().await;
    let start = Utc::now().trunc_subsecs(6);
    let clock = ManualClock::new(start);

    let first = site
        .store
        .issue_access_key(
            NewKeyRequest {
                holder: site.agent,
                expires_at: None,
                by: KeyActor::System,
            },
            &clock,
        )
        .await
        .unwrap();
    let second = site
        .store
        .replace_access_key(
            first.row.id,
            Duration::hours(1),
            NewKeyRequest {
                holder: site.agent,
                expires_at: None,
                by: KeyActor::System,
            },
            &clock,
        )
        .await
        .unwrap();

    // Hold the organization queue while a concurrent revocation waits; advance the clock before
    // releasing the queue so the recorded `revoked_at` proves `now` was read inside the lock.
    let mut blocker = site.store.db().tenant_write(organization).await.unwrap();
    blocker.change_rights().await.unwrap();

    let store_bg = site.store.clone();
    let holder = site.agent;
    let key_id = second.row.id;
    let clock_bg = clock.clone();
    let revoking = tokio::spawn(async move {
        store_bg
            .revoke_access_key(holder, key_id, KeyActor::System, &clock_bg)
            .await
    });
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let after_lock = start + Duration::seconds(15);
    clock.set(after_lock);
    blocker.commit().await.unwrap();
    assert!(revoking.await.unwrap().unwrap());

    let keys = site.store.keys_of(site.agent).await.unwrap();
    let revoked_row = keys.iter().find(|k| k.id == key_id).unwrap();
    assert_eq!(revoked_row.revoked_at, Some(after_lock));

    // Also replace an Operator key and verify `old_key` is in audit_log details for both replacements.
    let operator_1 = site
        .store
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &clock,
        )
        .await
        .unwrap();
    let _operator_2 = site
        .store
        .replace_access_key(
            operator_1.row.id,
            Duration::hours(1),
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &clock,
        )
        .await
        .unwrap();

    for (action, expected_old) in [
        ("auth.agent_key_replaced", first.row.id),
        ("auth.operator_key_replaced", operator_1.row.id),
    ] {
        let old_in_log: Option<String> = sqlx::query_scalar(
            "SELECT details->>'old_key' FROM auth_reader.audit_log
             WHERE tenant_id = $1 AND action = $2",
        )
        .bind(organization)
        .bind(action)
        .fetch_one(&superuser)
        .await
        .unwrap();
        assert_eq!(old_in_log, Some(expected_old.to_string()), "{action}");
    }
}

#[tokio::test]
async fn desk_refuses_revoked_and_expired_operator_key() {
    let site = Site::start().await;
    let Holder::Agent { organization, .. } = site.agent else {
        unreachable!()
    };
    let start = Utc::now().trunc_subsecs(6);
    let clock = ManualClock::new(start);

    // Issue Operator key 1 and use it to create a service and service key while live.
    let operator_1 = site
        .store
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &clock,
        )
        .await
        .unwrap();
    let actor_1 = KeyActor::Operator {
        key: operator_1.row.id,
    };
    let svc_id = Uuid::now_v7();
    site.store
        .add_service(
            organization,
            actor_1,
            NewService {
                id: svc_id,
                client_id: "billing".to_owned(),
                name: "Billing".to_owned(),
                audiences: BTreeSet::new(),
            },
            &clock,
        )
        .await
        .unwrap();
    let svc_holder = Holder::Service {
        organization,
        service: svc_id,
    };
    let svc_key = site
        .store
        .issue_access_key(
            NewKeyRequest {
                holder: svc_holder,
                expires_at: None,
                by: actor_1,
            },
            &clock,
        )
        .await
        .unwrap();

    // Revoke Operator key 1; every Desk::open operation must refuse it with KeyRefused.
    assert!(
        site.store
            .revoke_access_key(
                Holder::Operator,
                operator_1.row.id,
                KeyActor::System,
                &clock
            )
            .await
            .unwrap()
    );
    assert!(matches!(
        site.store
            .add_service(
                organization,
                actor_1,
                NewService {
                    id: Uuid::now_v7(),
                    client_id: "after-revoke".to_owned(),
                    name: "After Revoke".to_owned(),
                    audiences: BTreeSet::new(),
                },
                &clock,
            )
            .await,
        Err(AuthError::KeyRefused)
    ));
    assert!(matches!(
        site.store
            .switch_service(organization, actor_1, svc_id, false, &clock)
            .await,
        Err(AuthError::KeyRefused)
    ));
    assert!(matches!(
        site.store
            .issue_access_key(
                NewKeyRequest {
                    holder: svc_holder,
                    expires_at: None,
                    by: actor_1,
                },
                &clock,
            )
            .await,
        Err(AuthError::KeyRefused)
    ));
    assert!(matches!(
        site.store
            .replace_access_key(
                svc_key.row.id,
                Duration::zero(),
                NewKeyRequest {
                    holder: svc_holder,
                    expires_at: None,
                    by: actor_1,
                },
                &clock,
            )
            .await,
        Err(AuthError::KeyRefused)
    ));
    assert!(matches!(
        site.store
            .revoke_access_key(svc_holder, svc_key.row.id, actor_1, &clock)
            .await,
        Err(AuthError::KeyRefused)
    ));

    // Also test a replaced Operator key: allowed during overlap, refused once overlap expires.
    let operator_2 = site
        .store
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &clock,
        )
        .await
        .unwrap();
    let _operator_3 = site
        .store
        .replace_access_key(
            operator_2.row.id,
            Duration::seconds(30),
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &clock,
        )
        .await
        .unwrap();
    let actor_2 = KeyActor::Operator {
        key: operator_2.row.id,
    };
    clock.set(start + Duration::seconds(10));
    assert!(
        site.store
            .switch_service(organization, actor_2, svc_id, false, &clock)
            .await
            .unwrap()
    );
    clock.set(start + Duration::seconds(30));
    assert!(matches!(
        site.store
            .switch_service(organization, actor_2, svc_id, true, &clock)
            .await,
        Err(AuthError::KeyRefused)
    ));

    // Also test a time-limited Operator key expiring via `expires_at` (clock is at start+30s, so
    // operator_2 has already expired and only _operator_3 is live).
    let operator_4 = site
        .store
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: Some(start + Duration::seconds(90)),
                by: KeyActor::System,
            },
            &clock,
        )
        .await
        .unwrap();
    let actor_4 = KeyActor::Operator {
        key: operator_4.row.id,
    };
    clock.set(start + Duration::seconds(60));
    assert!(
        site.store
            .switch_service(organization, actor_4, svc_id, true, &clock)
            .await
            .unwrap()
    );
    clock.set(start + Duration::seconds(90));
    assert!(matches!(
        site.store
            .switch_service(organization, actor_4, svc_id, false, &clock)
            .await,
        Err(AuthError::KeyRefused)
    ));
}

#[tokio::test]
async fn tenant_role_has_no_operator_key_oracle_or_table_access() {
    let site = Site::start().await;
    let Holder::Agent { organization, .. } = site.agent else {
        unreachable!()
    };
    let superuser = site.database.superuser().await;

    // Neither `operator_key` nor `operator_key_end` is readable by the tenant role.
    for statement in [
        "SELECT 1 FROM operator_key",
        "SELECT 1 FROM operator_key_end",
    ] {
        let mut tenant = site.store.db().tenant_read(organization).await.unwrap();
        let refused = sqlx::query(statement).execute(tenant.conn()).await;
        assert_eq!(code(refused), "42501", "tenant: {statement}");
    }

    // No `operator_key_is_live` SECURITY DEFINER oracle may exist in the schema or registry.
    assert!(
        crate::FUNCTIONS
            .iter()
            .all(|function| function.name != "operator_key_is_live"),
        "operator_key_is_live must not be registered in schema::FUNCTIONS"
    );
    let oracle_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_proc
         WHERE pronamespace = 'auth_reader'::regnamespace
           AND proname = 'operator_key_is_live'",
    )
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(
        oracle_count, 0,
        "operator_key_is_live function must not exist for tenant or PUBLIC"
    );
}

#[tokio::test]
async fn replaced_service_key_refuses_old_tokens_only_after_overlap_expires() {
    let site = Site::start().await;
    let Holder::Agent { organization, .. } = site.agent else {
        unreachable!()
    };
    let start = Utc::now().trunc_subsecs(6);
    let clock = ManualClock::new(start);
    let svc_id = Uuid::now_v7();
    site.store
        .add_service(
            organization,
            KeyActor::System,
            NewService {
                id: svc_id,
                client_id: "reports".to_owned(),
                name: "Reports".to_owned(),
                audiences: BTreeSet::new(),
            },
            &clock,
        )
        .await
        .unwrap();
    let holder = Holder::Service {
        organization,
        service: svc_id,
    };
    let k1 = site
        .store
        .issue_access_key(
            NewKeyRequest {
                holder,
                expires_at: None,
                by: KeyActor::System,
            },
            &clock,
        )
        .await
        .unwrap();
    let old_iat = start.timestamp();

    // Replace k1 with k2 at t+5 with 60s overlap -> works_until = t+65.
    clock.set(start + Duration::seconds(5));
    let _k2 = site
        .store
        .replace_access_key(
            k1.row.id,
            Duration::seconds(60),
            NewKeyRequest {
                holder,
                expires_at: None,
                by: KeyActor::System,
            },
            &clock,
        )
        .await
        .unwrap();
    let works_until = start + Duration::seconds(65);

    // During overlap (t+10 < t+65): refuse_tokens_until is None; old and overlap tokens accepted.
    clock.set(start + Duration::seconds(10));
    let during = site
        .store
        .service_by_client_id(organization, "reports", clock.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(during.refuse_tokens_until, None);
    assert!(during.takes_token(old_iat));
    assert!(during.takes_token((start + Duration::seconds(10)).timestamp()));

    // At overlap expiry (t+65 <= now): refuse_tokens_until is works_until; old JWT refused,
    // fresh JWT issued after works_until is accepted.
    clock.set(works_until);
    let after = site
        .store
        .service_by_client_id(organization, "reports", clock.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.refuse_tokens_until, Some(works_until));
    assert!(!after.takes_token(old_iat));
    assert!(after.takes_token((works_until + Duration::seconds(1)).timestamp()));
}

/// Holding the sole connection of the main identity pool (`max_connections = 1`) must never stall
/// `AuthDb::operator_key_is_live` or `AccessKeyStore::operator_key_is_live`: both run on `side_identity`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operator_key_is_live_uses_side_pool_with_single_connection() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let start = Utc::now().trunc_subsecs(6);
    let clock = ManualClock::new(start);

    let shared_db = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        AuthPools::shared_login(&database.options(PROJECT_APP), 1)
            .with_acquire_timeout(std::time::Duration::from_secs(2)),
        Arc::clone(&target.catalog),
    )
    .await
    .unwrap();
    let shared_store = PgAuthStore::new(shared_db);

    let sep_db = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        database
            .separate(READER_APP, 1, READER_APP_IDENTITY, 1)
            .with_acquire_timeout(std::time::Duration::from_secs(2)),
        Arc::clone(&target.catalog),
    )
    .await
    .unwrap();
    let sep_store = PgAuthStore::new(sep_db);

    let issued = shared_store
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &clock,
        )
        .await
        .unwrap();
    let key_id = issued.row.id;
    let unknown_id = Uuid::now_v7();

    for (label, store) in [
        ("shared_login(1)", &shared_store),
        ("separate(1, 1)", &sep_store),
    ] {
        let held = store.db().identity_write().await.unwrap();
        assert!(
            store
                .db()
                .operator_key_is_live(key_id, start)
                .await
                .unwrap_or_else(|err| panic!(
                    "{label} AuthDb::operator_key_is_live failed: {err:?}"
                )),
            "{label}: live key must report true while main identity pool is held"
        );
        assert!(
            store
                .operator_key_is_live(key_id, start)
                .await
                .unwrap_or_else(|err| {
                    panic!("{label} AccessKeyStore::operator_key_is_live failed: {err:?}")
                }),
            "{label}: store live key must report true while main identity pool is held"
        );
        assert!(
            !store
                .db()
                .operator_key_is_live(unknown_id, start)
                .await
                .unwrap(),
            "{label}: unknown key must report false while main identity pool is held"
        );
        held.commit().await.unwrap();
    }

    assert!(
        shared_store
            .revoke_access_key(Holder::Operator, key_id, KeyActor::System, &clock)
            .await
            .unwrap()
    );

    for (label, store) in [
        ("shared_login(1)", &shared_store),
        ("separate(1, 1)", &sep_store),
    ] {
        let held = store.db().identity_write().await.unwrap();
        assert!(
            !store
                .db()
                .operator_key_is_live(key_id, start)
                .await
                .unwrap_or_else(|err| {
                    panic!("{label} AuthDb::operator_key_is_live after revoke failed: {err:?}")
                }),
            "{label}: revoked key must report false while main identity pool is held"
        );
        assert!(
            !store.operator_key_is_live(key_id, start).await.unwrap(),
            "{label}: store revoked key must report false while main identity pool is held"
        );
        held.commit().await.unwrap();
    }

    sep_store.close().await;
    shared_store.close().await;
}
