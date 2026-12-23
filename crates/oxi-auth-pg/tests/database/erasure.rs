//! Step-by-step erasure on real PostgreSQL 19: tenant isolation (`42501`),
//! recovery (real database copy + restore + replay of own & foreign lines + merge undo hook),
//! leaving/give-back/seal/tombstones, batch waiting import, and full coverage proof.

mod merge_seam;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, SubsecRound, Utc};
use oxi_auth_core::access_key::{Door, Holder, HolderStatus, PresentedKey, check_key};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::clock::OsEntropy;
use oxi_auth_core::code::Code;
use oxi_auth_core::consent::{
    DocumentKey, Language, NewVersion, Text, TextDigest, TextLink, VersionLabel,
};
use oxi_auth_core::contact::Email;
use oxi_auth_core::delegation::{Asker, DelegationOrder, SubjectName};
use oxi_auth_core::erasure::{
    ALARM_AFTER_FAILURES, BaseMark, By, DynErasureStep, Eraser, ErasureJournal, ErasureStep,
    ForeignLine, Grace, Hold, JournalCheck, JournalEntry, JournalError, JournalLine, JournalPage,
    NotReady, NotYet, PersonSees, Readiness, Receipt, RecoveryTask, ReplayStop, RequestRefusal,
    SealWith, Stage, StageError, StepAnswer, StepFailure, StepOrder, StepOwner, Treatment,
    check_coverage, readiness,
};
use oxi_auth_core::import::{
    ImportKey, ImportedContact, ImportedMembership, ImportedPassword, ImportedPerson,
    ImportedState, Standing,
};
use oxi_auth_core::invitation::{CounterDraft, NewInvitation, RegistrationDraft};
use oxi_auth_core::keys::{KeyDomain, KeyState};
use oxi_auth_core::letters::{Occasion, SecurityEvent};
use oxi_auth_core::merge::{AllowMerges, DynMergePolicy, MergeLink};
use oxi_auth_core::older_session::{
    BridgeOpenOutcome, BridgeRenewOutcome, ExchangeOlderSession, ExchangeOutcome, ExchangeRefusal,
    OlderSession, OpenBridgeSession, RenewBridgeSession,
};
use oxi_auth_core::one_time::{CodeChannel, CodePurpose, OneTimeCode, OneTimeValue};
use oxi_auth_core::people::{NewContact, NewMembership, NewName, NewPerson, StartingRole};
use oxi_auth_core::ports::{
    AcceptanceSpec, AccessKeyStore, Actor, AgentStore, ByServer, ConsentStore, CounterOnboarding,
    DelegationStore, ErasureAsk, ErasureStore, ImportStore, ImportWaitingErasure, InvitationStore,
    KeyActor, KeyMetadataStore, LetterStore, MAX_WAITING_IMPORT_BATCH, MembershipStore,
    MergeAgreement, MergeAsker, MergeOrder, MergeStore, NewAgent, NewKeyRequest, NewOrganization,
    NewPersonal, NewService, OlderSessionStore, OneTimeStore, OutboxStore, PeopleStore, PlaceStore,
    RoleStore, ScreenPinStore, ServiceStore, SessionStore, SigningKeyMetadata, SpokenBy,
};
use oxi_auth_core::refresh::{RefreshRefusal, RefreshRow};
use oxi_auth_core::rights::{
    Confirmation, ConfirmationRule, Performer, PermissionCatalog, PermissionSpec, PersonStatus,
    PersonalEffect, Scope, auth,
};
use oxi_auth_core::secret::{SealingKeyRing, SecretString};
use oxi_auth_core::session::NewSession;
use oxi_auth_core::{AuthError, AuthResult, SystemClock};
use serde_json::json;
use uuid::Uuid;

use super::support::{
    Database, PROJECT_APP, Target, code, email, member, person, run, tenant, through_proxy,
};
use crate::db::{AuthTx, Identity};
use crate::store::{
    ErasureWorkerConfig, MergeLedgerHook, NoMerges, ReplayMergeHook, check_journal_for_readiness,
    clear_recovery_stop, create_person_with_id, drive_erasure_steps, import_waiting_erasures,
    joined_people, module_erasure_steps, module_table_treatments, personal_tables,
    process_erasure_tick, reset_stopped_recovery, run_recovery, send_and_acknowledge,
    verify_erasure_coverage,
};
use crate::{AuthDb, PgAuthStore, TABLES};

fn c(text: &str) -> Code {
    Code::new(text).unwrap()
}

const CASE_WORK: &str = "cases.work";

fn target_with_agent_work() -> Target {
    let mut target = Target::reader();
    target.catalog = Arc::new(
        PermissionCatalog::of_project(
            vec![PermissionSpec {
                code: CASE_WORK.to_owned(),
                scope: Scope::Place,
                implies: vec![],
                confirmation: ConfirmationRule::NotNeeded,
                performers: vec![Performer::Person, Performer::Agent],
            }],
            vec![],
        )
        .unwrap(),
    );
    target
}

/// External erasure journal test double (only the external S3-like port; PG is 100% real).
#[derive(Default)]
struct JournalState {
    down: bool,
    lines: Vec<JournalEntry>,
    complete_since: Option<DateTime<Utc>>,
}

#[derive(Clone, Default)]
struct TestJournal {
    state: Arc<Mutex<JournalState>>,
}

impl TestJournal {
    fn set_down(&self, down: bool) {
        self.state.lock().unwrap().down = down;
    }

    fn push_foreign(&self, line: ForeignLine) {
        self.state
            .lock()
            .unwrap()
            .lines
            .push(JournalEntry::Line(JournalLine::from(line)));
    }

    fn push_entry(&self, entry: JournalEntry) {
        self.state.lock().unwrap().lines.push(entry);
    }

    fn clear_unreadable(&self) {
        self.state
            .lock()
            .unwrap()
            .lines
            .retain(|entry| matches!(entry, JournalEntry::Line(_)));
    }

    fn set_complete_since(&self, since: Option<DateTime<Utc>>) {
        self.state.lock().unwrap().complete_since = since;
    }

    fn len(&self) -> usize {
        self.state.lock().unwrap().lines.len()
    }
}

impl ErasureJournal for TestJournal {
    async fn append(&self, line: &JournalLine) -> Result<Receipt, JournalError> {
        let mut state = self.state.lock().unwrap();
        if state.down {
            return Err(JournalError {
                code: c("journal_offline"),
            });
        }
        let exists = state.lines.iter().any(|entry| match entry {
            JournalEntry::Line(known) => known.erasure() == line.erasure() && known == line,
            JournalEntry::Unreadable { .. } => false,
        });
        if !exists {
            state.lines.push(JournalEntry::Line(line.clone()));
        }
        Ok(Receipt {
            erasure: line.erasure(),
            line: line.digest().unwrap(),
            stored_at: Utc::now().trunc_subsecs(6),
        })
    }

    async fn read(&self, cursor: Option<&str>) -> Result<JournalPage, JournalError> {
        let state = self.state.lock().unwrap();
        if state.down {
            return Err(JournalError {
                code: c("journal_offline"),
            });
        }
        let from: usize = cursor.map_or(0, |s| s.parse().unwrap());
        let page: Vec<JournalEntry> = state.lines.iter().skip(from).take(2).cloned().collect();
        let next = (from + 2 < state.lines.len()).then(|| (from + 2).to_string());
        Ok(JournalPage {
            entries: page,
            next,
            complete_since: state.complete_since,
        })
    }
}

/// External project erasure step (e.g. AcmeERP / search index) that can hold, fail, or succeed,
/// and counts executions to verify idempotent retries.
#[derive(Clone)]
struct ProjectStep {
    name: &'static str,
    mode: Arc<Mutex<ProjectStepMode>>,
    erased_people: Arc<Mutex<Vec<Uuid>>>,
    calls: Arc<Mutex<u32>>,
}

#[derive(Clone)]
enum ProjectStepMode {
    Done,
    Held {
        reason: &'static str,
        review_at: DateTime<Utc>,
    },
    Failing(&'static str),
}

impl ProjectStep {
    fn new(name: &'static str, mode: ProjectStepMode) -> Self {
        Self {
            name,
            mode: Arc::new(Mutex::new(mode)),
            erased_people: Arc::new(Mutex::new(Vec::new())),
            calls: Arc::new(Mutex::new(0)),
        }
    }

    fn set_mode(&self, mode: ProjectStepMode) {
        *self.mode.lock().unwrap() = mode;
    }

    fn calls(&self) -> u32 {
        *self.calls.lock().unwrap()
    }

    fn erased(&self) -> Vec<Uuid> {
        self.erased_people.lock().unwrap().clone()
    }
}

impl ErasureStep for ProjectStep {
    fn name(&self) -> Code {
        c(self.name)
    }

    fn owner(&self) -> StepOwner {
        StepOwner::Project
    }

    async fn erase(&self, order: &StepOrder) -> Result<StepAnswer, StepFailure> {
        *self.calls.lock().unwrap() += 1;
        let mode = self.mode.lock().unwrap().clone();
        match mode {
            ProjectStepMode::Done => {
                self.erased_people
                    .lock()
                    .unwrap()
                    .extend_from_slice(order.people());
                Ok(StepAnswer::Done)
            }
            ProjectStepMode::Held { reason, review_at } => Ok(StepAnswer::Held {
                reason: c(reason),
                review_at,
            }),
            ProjectStepMode::Failing(reason) => Err(StepFailure { reason: c(reason) }),
        }
    }
}

fn build_eraser(
    db: &AuthDb,
    journal: TestJournal,
    project_steps: Vec<ProjectStep>,
) -> Eraser<TestJournal> {
    let mut steps: Vec<Arc<DynErasureStep<'static>>> = project_steps
        .into_iter()
        .map(|s| Arc::from(DynErasureStep::new_box(s)))
        .collect();
    steps.extend(module_erasure_steps(db.clone()).unwrap());
    Eraser::new(journal, steps).unwrap()
}

/// Create an ordinary non-owner member with password, session, one-time code/value, consent,
/// personal permission (with free-text reason), and active agent delegation.
async fn populate_rich_person(
    store: &PgAuthStore,
    tenant_id: Uuid,
    owner_person: Uuid,
    name: &str,
    now: DateTime<Utc>,
) -> RichPerson {
    let email_addr = email(name);
    let new_person = NewPerson {
        display_name: Some(NewName {
            text: format!("Display {name}"),
            confirmed: true,
        }),
        locale: Some("kk".to_owned()),
        contacts: vec![NewContact::imported(email_addr.clone(), now)],
        password_hash: Some(SecretString::from("argon2id-test-hash")),
    };
    let member = store
        .create_member(
            new_person,
            NewMembership {
                tenant_id,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();

    // Open a real session.
    let session_id = Uuid::now_v7();
    let refresh = RefreshRow::open(
        session_id,
        "https://app.example".to_owned(),
        &OsEntropy,
        now,
    )
    .unwrap();
    store
        .open_session(NewSession {
            tenant_id,
            place_id: tenant_id,
            membership_id: member.membership_id,
            person_id: member.person_id,
            client: ClientKind::Browser,
            client_id: "web".to_owned(),
            person_epoch: member.person_epoch,
            membership_epoch: member.session_epoch,
            methods: vec!["pwd".to_owned()],
            device_name: None,
            sender_binding_hash: None,
            dpop_jkt: None,
            new_device: None,
            refresh,
            idle_ttl: Duration::hours(24),
            lifetime: Duration::days(7),
            now,
        })
        .await
        .unwrap();

    // Store one-time value and one-time code for this person.
    store
        .put_value(
            OneTimeValue {
                kind: "test_challenge",
                id_hash: format!("val-{name}"),
                tenant_id,
                person_id: Some(member.person_id),
                payload: json!({"step": 1}),
                expires_at: now + Duration::hours(1),
            },
            now,
        )
        .await
        .unwrap();
    store
        .put_code(
            OneTimeCode {
                id_hash: format!("code-{name}"),
                tenant_id,
                person_id: Some(member.person_id),
                channel: CodeChannel::Email,
                purpose: CodePurpose::SignIn,
                claim: None,
                target_hash: format!("target-{name}"),
                code_hash: format!("hash-{name}"),
                attempts_left: 5,
                expires_at: now + Duration::hours(1),
            },
            now,
        )
        .await
        .unwrap();

    // Give personal permissions: `auth.work.delegate` (with free-text `reason`) and `CASE_WORK`
    // so the member can hand work to an agent!
    let owner_actor = Actor {
        person_id: owner_person,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    store
        .set_personal(
            tenant_id,
            owner_actor,
            NewPersonal {
                membership_id: member.membership_id,
                permission: auth::WORK_DELEGATE.to_owned(),
                effect: PersonalEffect::Add,
                place_id: tenant_id,
                expires_at: None,
                reason: Some(format!("Confidential note about {name}")),
            },
        )
        .await
        .unwrap();
    store
        .set_personal(
            tenant_id,
            owner_actor,
            NewPersonal {
                membership_id: member.membership_id,
                permission: CASE_WORK.to_owned(),
                effect: PersonalEffect::Add,
                place_id: tenant_id,
                expires_at: None,
                reason: None,
            },
        )
        .await
        .unwrap();

    // Create an agent and hand work to it!
    let agent_id = Uuid::now_v7();
    store
        .add_agent(
            tenant_id,
            NewAgent {
                id: agent_id,
                name: format!("Agent for {name}"),
            },
            Asker::System,
        )
        .await
        .unwrap();
    let subject = SubjectName {
        place: tenant_id,
        kind: "case".to_owned(),
        id: format!("case-{name}"),
    };
    let delegation = store
        .delegate(
            tenant_id,
            DelegationOrder {
                id: Uuid::now_v7(),
                subject: subject.clone(),
                delegator: member.person_id,
                agent: agent_id,
                permissions: BTreeSet::from([CASE_WORK.to_owned()]),
                expires_at: now + Duration::hours(4),
                confirmation: Confirmation::Fresh,
                session: None,
            },
        )
        .await
        .unwrap()
        .value;

    // Publish a consent document (idempotent) and accept it so `consent_dossier` exists.
    let doc = DocumentKey {
        organization: None,
        code: c("privacy_policy"),
    };
    let _ = store
        .publish_document(
            doc.clone(),
            NewVersion {
                label: VersionLabel::new("v1").unwrap(),
                in_force_from: now - Duration::hours(1),
                accept_again: true,
                lasts_days: None,
                texts: vec![Text {
                    language: Language::new("kk").unwrap(),
                    digest: TextDigest::of(b"privacy-v1-kk"),
                    link: TextLink::new("https://example.org/privacy-v1-kk").unwrap(),
                }],
            },
        )
        .await
        .unwrap();
    store
        .accept(
            member.person_id,
            AcceptanceSpec {
                document: doc,
                request: Uuid::now_v7(),
                version: 1,
                language: Language::new("kk").unwrap(),
                method: c("checkbox_web"),
            },
            SpokenBy::Person,
            &SystemClock,
        )
        .await
        .unwrap();

    // Open an invitation addressed to the person's email (tests clearing open invitations!).
    let role_id = store
        .create_role(
            tenant_id,
            owner_actor,
            format!("MemberRole-{name}"),
            vec![auth::MEMBERS_VIEW.to_owned()],
        )
        .await
        .unwrap();
    let owner_membership = store
        .find_member(tenant_id, owner_person)
        .await
        .unwrap()
        .unwrap()
        .membership_id;
    let invitation_id = Uuid::now_v7();
    store
        .invite(
            ByServer,
            NewInvitation {
                id: invitation_id,
                tenant_id,
                place_id: tenant_id,
                email: Email::parse(&format!("{name}@example.org")).unwrap(),
                locale: Some("kk".to_owned()),
                role_id,
                requires_second_factor: false,
                token_hash: format!("inv-token-{name}"),
                invited_by: owner_membership,
                expires_at: now + Duration::days(3),
            },
            now,
        )
        .await
        .unwrap();

    // Queue a pending security letter for this person (tests `security_letter` deletion on erasure).
    store
        .warn_person(
            member.person_id,
            SecurityEvent::PasswordChanged,
            &Occasion::at(now),
        )
        .await
        .unwrap();

    // Set a screen PIN row (tests `screen_pin` deletion on erasure).
    let mut pin_tx = store.db().identity_write().await.unwrap();
    sqlx::query(
        "INSERT INTO screen_pin (person_id, hash, version, changed_at)
         VALUES ($1, '$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA', 1, $2)",
    )
    .bind(member.person_id)
    .bind(now)
    .execute(pin_tx.conn())
    .await
    .unwrap();
    pin_tx.commit().await.unwrap();

    RichPerson {
        person_id: member.person_id,
        membership_id: member.membership_id,
        session_id,
        agent_id,
        delegation_id: delegation.id,
        delegation_generation: delegation.generation,
        subject,
        invitation_id,
    }
}

struct RichPerson {
    person_id: Uuid,
    membership_id: Uuid,
    session_id: Uuid,
    agent_id: Uuid,
    delegation_id: Uuid,
    delegation_generation: i64,
    subject: SubjectName,
    invitation_id: Uuid,
}

#[test]
fn check_coverage_proves_every_personal_table_in_schema_is_covered() {
    let personal = personal_tables();
    let treatments = module_table_treatments().unwrap();
    let gaps = check_coverage(&personal, &treatments);
    assert!(gaps.is_empty(), "coverage gaps: {gaps:?}");
    verify_erasure_coverage().unwrap();
    // Explicitly confirm critical tables in the erasure registry are marked `.personal()` and treated.
    for required in [
        "person",
        "contact",
        "screen_pin",
        "security_letter",
        "consent_dossier",
        "person_merge",
        "role_assignment",
        "personal_permission",
        "delegation_subject",
        "delegation",
        "delegation_end",
        "subject_receipt",
        "access_key",
        "access_key_end",
        "erasure_request",
        "erasure_person",
    ] {
        assert!(
            personal.contains(&required),
            "expected {required} in personal_tables"
        );
        assert!(
            treatments.iter().any(|t| t.table == required),
            "expected {required} in treatments"
        );
    }
    assert!(
        treatments
            .iter()
            .any(|t| t.table == "screen_pin" && t.treatment == Treatment::DeleteRows),
        "screen_pin must use Treatment::DeleteRows"
    );
    assert!(
        treatments
            .iter()
            .any(|t| t.table == "person_merge" && t.treatment == Treatment::KeepNumber),
        "person_merge must use Treatment::KeepNumber"
    );
    for key_table in ["access_key", "access_key_end"] {
        assert!(
            treatments
                .iter()
                .any(|t| t.table == key_table && t.treatment == Treatment::KeepNumber),
            "{key_table} must use Treatment::KeepNumber"
        );
    }
    let person_treatment = treatments
        .iter()
        .find(|t| t.table == "person")
        .expect("person treatment");
    match &person_treatment.treatment {
        Treatment::ClearColumns(cols) => {
            for col in [
                "display_name",
                "name_confirmed_at",
                "locale",
                "first_signed_in_at",
                "merged_into",
            ] {
                assert!(
                    cols.contains(&col),
                    "person ClearColumns must include {col}: {cols:?}"
                );
            }
        }
        other => panic!("expected person ClearColumns, got {other:?}"),
    }
}

#[tokio::test]
async fn tenant_role_is_denied_all_access_to_all_erasure_tables_and_no_pseudonyms_exist() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let org = tenant(&store).await;

    let erasure_tables: Vec<&str> = TABLES
        .iter()
        .filter(|table| table.name.starts_with("erasure_"))
        .map(|table| table.name)
        .collect();
    assert_eq!(
        erasure_tables,
        [
            "erasure_base",
            "erasure_step",
            "erasure_recovery",
            "erasure_request",
            "erasure_hold",
            "erasure_book",
            "erasure_step_run",
            "erasure_person",
        ]
    );

    // Every SELECT / INSERT / UPDATE / DELETE on every erasure_* table under the tenant role
    // MUST fail with SQLSTATE 42501 (insufficient_privilege).
    let statements = [
        ("SELECT mark FROM erasure_base", "erasure_base SELECT"),
        (
            "INSERT INTO erasure_base (mark) VALUES (uuidv7())",
            "erasure_base INSERT",
        ),
        (
            "UPDATE erasure_base SET mark = uuidv7()",
            "erasure_base UPDATE",
        ),
        ("DELETE FROM erasure_base", "erasure_base DELETE"),
        ("SELECT name FROM erasure_step", "erasure_step SELECT"),
        (
            "INSERT INTO erasure_step (name, owner) VALUES ('x', 'project')",
            "erasure_step INSERT",
        ),
        (
            "UPDATE erasure_step SET retired = TRUE",
            "erasure_step UPDATE",
        ),
        ("DELETE FROM erasure_step", "erasure_step DELETE"),
        ("SELECT id FROM erasure_recovery", "erasure_recovery SELECT"),
        (
            "INSERT INTO erasure_recovery (id, copy_made_at, started_at) VALUES (uuidv7(), now(), now())",
            "erasure_recovery INSERT",
        ),
        (
            "UPDATE erasure_recovery SET access_closed = TRUE",
            "erasure_recovery UPDATE",
        ),
        ("DELETE FROM erasure_recovery", "erasure_recovery DELETE"),
        ("SELECT id FROM erasure_request", "erasure_request SELECT"),
        (
            "INSERT INTO erasure_request (id, person_id, asked_at, stage, until) VALUES (uuidv7(), uuidv7(), now(), 'waiting', now())",
            "erasure_request INSERT",
        ),
        (
            "UPDATE erasure_request SET stage = 'covered'",
            "erasure_request UPDATE",
        ),
        ("DELETE FROM erasure_request", "erasure_request DELETE"),
        ("SELECT id FROM erasure_hold", "erasure_hold SELECT"),
        (
            "INSERT INTO erasure_hold (id, erasure_id, reason, review_at, placed_at) VALUES (uuidv7(), uuidv7(), 'x', now(), now())",
            "erasure_hold INSERT",
        ),
        (
            "UPDATE erasure_hold SET reason = 'y'",
            "erasure_hold UPDATE",
        ),
        ("DELETE FROM erasure_hold", "erasure_hold DELETE"),
        ("SELECT erasure_id FROM erasure_book", "erasure_book SELECT"),
        (
            "INSERT INTO erasure_book (erasure_id, round_id, people) VALUES (uuidv7(), uuidv7(), ARRAY[uuidv7()])",
            "erasure_book INSERT",
        ),
        (
            "UPDATE erasure_book SET round_id = uuidv7()",
            "erasure_book UPDATE",
        ),
        ("DELETE FROM erasure_book", "erasure_book DELETE"),
        (
            "SELECT step_name FROM erasure_step_run",
            "erasure_step_run SELECT",
        ),
        (
            "INSERT INTO erasure_step_run (erasure_id, round_id, step_name, state, at, attempt) VALUES (uuidv7(), uuidv7(), 'x', 'done', now(), 1)",
            "erasure_step_run INSERT",
        ),
        (
            "UPDATE erasure_step_run SET state = 'done'",
            "erasure_step_run UPDATE",
        ),
        ("DELETE FROM erasure_step_run", "erasure_step_run DELETE"),
        (
            "SELECT person_id FROM erasure_person",
            "erasure_person SELECT",
        ),
        (
            "INSERT INTO erasure_person (person_id, erasure_id) VALUES (uuidv7(), uuidv7())",
            "erasure_person INSERT",
        ),
        (
            "UPDATE erasure_person SET erasure_id = uuidv7()",
            "erasure_person UPDATE",
        ),
        ("DELETE FROM erasure_person", "erasure_person DELETE"),
    ];
    for (sql, label) in statements {
        let mut tx = store.db().tenant_write(org).await.unwrap();
        let res = sqlx::raw_sql(sql).execute(tx.conn()).await;
        assert_eq!(code(res), "42501", "{label} must be rejected by PostgreSQL");
    }

    // Verify no erasure table stores a pseudonym / fingerprint derived from person_id.
    let bad_columns: Vec<(String, String)> = sqlx::query_as(
        r#"
        SELECT c.relname::text, a.attname::text
        FROM pg_attribute a
        JOIN pg_class c ON c.oid = a.attrelid
        WHERE c.relnamespace = 'auth_reader'::regnamespace
          AND c.relname LIKE 'erasure_%'
          AND a.attnum > 0 AND NOT a.attisdropped
          AND (a.attname ~ '(pseudonym|fingerprint|tenant_id|email|phone)'
               OR a.attname = 'subject_digest')
        "#,
    )
    .fetch_all(&database.superuser().await)
    .await
    .unwrap();
    assert!(
        bad_columns.is_empty(),
        "erasure tables must not store pseudonyms or tenant_id: {bad_columns:?}"
    );
}

#[tokio::test]
async fn leaving_closes_sessions_codes_and_delegations_give_back_works_until_seal_and_erased_id_cannot_be_reused()
 {
    let target = target_with_agent_work();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let org = tenant(&store).await;
    let owner = member(&store, org, "owner").await;
    let now = Utc::now().trunc_subsecs(6);
    let alice = populate_rich_person(&store, org, owner.person_id, "alice", now).await;

    // Pre-check: session is live and agent delegation is live.
    assert!(
        store
            .check_session(org, alice.session_id, now)
            .await
            .unwrap()
            .is_some()
    );
    store
        .may_work(
            org,
            alice.subject.clone(),
            CASE_WORK,
            Asker::Agent {
                agent: alice.agent_id,
                delegation: alice.delegation_id,
                generation: alice.delegation_generation,
            },
        )
        .await
        .unwrap();

    // Last permanent owner cannot self-erase, while Operator can.
    let owner_ask = ErasureAsk {
        id: Uuid::new_v4(),
        person: owner.person_id,
        by: By::Themself { fresh: true },
        grace: Grace::Lasts(Duration::hours(24)),
        due_by: None,
    };
    assert!(matches!(
        store.request_erasure(owner_ask, now).await,
        Err(AuthError::ErasureRefused(RequestRefusal::LastOwner { .. }))
    ));

    // Request erasure for Alice (Stage::Waiting).
    let erasure_id = Uuid::new_v4();
    let erasure = store
        .request_erasure(
            ErasureAsk {
                id: erasure_id,
                person: alice.person_id,
                by: By::Themself { fresh: true },
                grace: Grace::Lasts(Duration::hours(24)),
                due_by: Some(now + Duration::days(30)),
            },
            now,
        )
        .await
        .unwrap();
    assert!(matches!(erasure.stage, Stage::Waiting { .. }));

    // Person is marked `leaving` and `until` is stored in `erasure_request`.
    let person_row = store.find_person(alice.person_id).await.unwrap().unwrap();
    assert_eq!(person_row.status, PersonStatus::Leaving);
    assert!(person_row.security_epoch >= 2);
    let stored_until: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT until FROM auth_reader.erasure_request WHERE person_id = $1 AND stage = 'waiting'",
    )
    .bind(alice.person_id)
    .fetch_optional(&database.superuser().await)
    .await
    .unwrap();
    assert_eq!(stored_until, Some(now + Duration::hours(24)));

    // Session is closed immediately.
    assert!(
        store
            .check_session(org, alice.session_id, now)
            .await
            .unwrap()
            .is_none()
    );
    // One-time value and code are deleted.
    assert!(
        store
            .read_value("test_challenge", "val-alice", now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .try_code("code-alice", CodeChannel::Email, CodePurpose::SignIn, now)
            .await
            .unwrap()
            .is_none()
    );
    // Agent delegation was ended in the same transaction via `end_work`!
    let agent_check = store
        .may_work(
            org,
            alice.subject.clone(),
            CASE_WORK,
            Asker::Agent {
                agent: alice.agent_id,
                delegation: alice.delegation_id,
                generation: alice.delegation_generation,
            },
        )
        .await;
    assert!(
        matches!(agent_check, Err(AuthError::WorkRefused(_))),
        "agent delegation must be ended when person enters leaving: {agent_check:?}"
    );

    // Person CAN come back during Stage::Waiting.
    let came_back = store
        .give_back(erasure_id, now + Duration::hours(1))
        .await
        .unwrap();
    assert!(matches!(came_back.stage, Stage::GivenBack { .. }));
    assert_eq!(
        store
            .find_person(alice.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Active
    );

    // Start a second request, pass the point of no return (`seal`), and verify `give_back` fails!
    let second_id = Uuid::new_v4();
    let t2 = now + Duration::hours(2);
    store
        .request_erasure(
            ErasureAsk {
                id: second_id,
                person: alice.person_id,
                by: By::Themself { fresh: true },
                grace: Grace::None,
                due_by: None,
            },
            t2,
        )
        .await
        .unwrap();
    let line = store
        .seal_erasure(
            second_id,
            SealWith {
                kept: alice.person_id,
                joined: vec![],
                people: c("reader"),
                project: BTreeMap::from([(alice.person_id, BTreeMap::new())]),
            },
            t2,
        )
        .await
        .unwrap();
    assert_eq!(line.erasure(), second_id);

    let too_late = store.give_back(second_id, t2 + Duration::minutes(1)).await;
    assert!(
        matches!(too_late, Err(AuthError::ErasureStage(StageError::TooLate))),
        "give_back must fail after seal: {too_late:?}"
    );

    // Acknowledge and erase through real module steps, then prove Alice's id cannot be recreated!
    let journal = TestJournal::default();
    let eraser = build_eraser(store.db(), journal, vec![]);
    store.register_steps(eraser.steps(), t2).await.unwrap();
    send_and_acknowledge(&store, &eraser, second_id, t2)
        .await
        .unwrap();
    let snap = drive_erasure_steps(&store, &eraser, second_id, Duration::minutes(10), t2)
        .await
        .unwrap();
    assert!(matches!(snap.erasure.stage, Stage::Erased { .. }));
    assert!(store.is_erased_person(alice.person_id).await.unwrap());
    let pin_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.screen_pin WHERE person_id = $1")
            .bind(alice.person_id)
            .fetch_one(&database.superuser().await)
            .await
            .unwrap();
    assert_eq!(pin_rows, 0, "screen_pin must be deleted on erasure");

    // Cannot create a person with Alice's erased id via store helper OR raw SQL.
    let mut tx = store.db().identity_write().await.unwrap();
    let recreated = create_person_with_id(&mut tx, alice.person_id, person("alice2"), t2).await;
    assert!(
        matches!(recreated, Err(AuthError::Conflict(_))),
        "erased id must never be recreated: {recreated:?}"
    );
    tx.rollback().await.unwrap();

    // Even if a person_id only exists in `erasure_person` (absent from `person`, as after a
    // restore from an older backup), the DB trigger on `person` STILL refuses `INSERT INTO person`!
    let ghost_id = Uuid::now_v7();
    let ghost_erasure = Uuid::new_v4();
    let ghost_line = JournalLine::from(ForeignLine {
        erasure: ghost_erasure,
        people: c("reader"),
        person: ghost_id,
        joined: Some(vec![]),
        sealed_at: t2,
        origin: c("v1"),
        project: BTreeMap::from([(ghost_id, BTreeMap::new())]),
        rest: Default::default(),
    });
    let rec_id = Uuid::now_v7();
    store.begin_recovery(rec_id, t2, t2).await.unwrap();
    let journal2 = TestJournal::default();
    journal2.push_entry(JournalEntry::Line(ghost_line));
    let eraser2 = build_eraser(store.db(), journal2, vec![]);
    run_recovery(
        &store,
        &eraser2,
        &NoMerges,
        rec_id,
        None,
        Duration::minutes(10),
        t2,
    )
    .await
    .unwrap();
    assert!(store.is_erased_person(ghost_id).await.unwrap());

    let mut tx = store.db().identity_write().await.unwrap();
    let raw_insert = sqlx::query("INSERT INTO person (id) VALUES ($1)")
        .bind(ghost_id)
        .execute(tx.conn())
        .await;
    assert_eq!(
        code(raw_insert),
        "23505",
        "trigger must refuse recreating a ghost erased person_id"
    );
}

/// - journal unreachable -> nothing is erased;
/// - project step held -> reason is visible and module steps finish;
/// - repeating steps is idempotent and safe.
#[tokio::test]
async fn silent_journal_held_project_step_and_safe_retry() {
    let target = target_with_agent_work();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let org = tenant(&store).await;
    let owner = member(&store, org, "owner").await;
    let now = Utc::now().trunc_subsecs(6);
    let alice = populate_rich_person(&store, org, owner.person_id, "alice", now).await;

    let journal = TestJournal::default();
    let acme_erp = ProjectStep::new(
        "acme_erp",
        ProjectStepMode::Held {
            reason: "unpaid_loans",
            review_at: now + Duration::hours(12),
        },
    );
    let eraser = build_eraser(store.db(), journal.clone(), vec![acme_erp.clone()]);
    store.register_steps(eraser.steps(), now).await.unwrap();

    // Request and seal.
    let erasure_id = Uuid::new_v4();
    store
        .request_erasure(
            ErasureAsk {
                id: erasure_id,
                person: alice.person_id,
                by: By::Themself { fresh: true },
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    store
        .seal_erasure(
            erasure_id,
            SealWith {
                kept: alice.person_id,
                joined: vec![],
                people: c("reader"),
                project: BTreeMap::from([(alice.person_id, BTreeMap::new())]),
            },
            now,
        )
        .await
        .unwrap();

    // 1. Journal is DOWN: `send_and_acknowledge` fails, nothing is erased, no steps run!
    journal.set_down(true);
    let sent = send_and_acknowledge(&store, &eraser, erasure_id, now).await;
    assert!(matches!(sent, Err(AuthError::StoreUnavailable(_))));
    let snap = drive_erasure_steps(&store, &eraser, erasure_id, Duration::minutes(10), now)
        .await
        .unwrap();
    assert!(matches!(snap.erasure.stage, Stage::Sending(_)));
    assert_eq!(acme_erp.calls(), 0);
    // Personal data is 100% untouched!
    let person_before = store.find_person(alice.person_id).await.unwrap().unwrap();
    assert_eq!(person_before.display_name.as_deref(), Some("Display alice"));
    assert_eq!(person_before.status, PersonStatus::Leaving);
    let superuser = database.superuser().await;
    let contacts_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.contact WHERE person_id = $1")
            .bind(alice.person_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(contacts_before, 1);
    let letters_before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.security_letter WHERE person_id = $1")
            .bind(alice.person_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(letters_before, 1);

    // 2. Journal recovers: first simulate 3 failures of the project step to verify alarm emission
    // and that module steps wait while a project step fails!
    journal.set_down(false);
    acme_erp.set_mode(ProjectStepMode::Failing("upstream_down"));
    send_and_acknowledge(&store, &eraser, erasure_id, now)
        .await
        .unwrap();
    let mut fail_at = now;
    for attempt in 0..ALARM_AFTER_FAILURES {
        drive_erasure_steps(&store, &eraser, erasure_id, Duration::minutes(10), fail_at)
            .await
            .unwrap();
        // While project step is failing, module steps MUST NOT erase Alice's data yet!
        assert_eq!(
            store
                .find_person(alice.person_id)
                .await
                .unwrap()
                .unwrap()
                .status,
            PersonStatus::Leaving,
            "module steps must wait on failing project step (attempt {attempt})"
        );
        fail_at += Duration::hours(7);
    }
    let alarm_events = store.waiting_events(20).await.unwrap();
    assert!(
        alarm_events
            .iter()
            .any(|e| e.event == "erasure.step_keeps_failing"),
        "expected step_keeps_failing alarm after {ALARM_AFTER_FAILURES} failures: {alarm_events:?}"
    );

    // Now the project step answers Held -> module steps run and wipe all auth data!
    acme_erp.set_mode(ProjectStepMode::Held {
        reason: "unpaid_loans",
        review_at: fail_at + Duration::hours(12),
    });
    let snap = drive_erasure_steps(&store, &eraser, erasure_id, Duration::minutes(10), fail_at)
        .await
        .unwrap();
    assert!(matches!(snap.erasure.stage, Stage::Erasing(_)));
    // Hold reason is visible to the person!
    assert_eq!(
        snap.erasure
            .for_person(snap.book.as_ref(), &snap.known_steps),
        PersonSees::BeingErased {
            held: vec![c("unpaid_loans")]
        }
    );
    // Held project step does NOT block module steps: all auth data is already wiped!
    let person_after = store.find_person(alice.person_id).await.unwrap().unwrap();
    assert_eq!(person_after.status, PersonStatus::Erased);
    assert_eq!(person_after.display_name, None);
    assert_eq!(person_after.locale, None);
    let contacts_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.contact WHERE person_id = $1")
            .bind(alice.person_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(contacts_after, 0);
    let letters_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.security_letter WHERE person_id = $1")
            .bind(alice.person_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(letters_after, 0);
    let dossiers_after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.consent_dossier WHERE person_id = $1")
            .bind(alice.person_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(dossiers_after, 0);
    let reason_after: Option<String> = sqlx::query_scalar(
        "SELECT reason FROM auth_reader.personal_permission WHERE membership_id = $1 LIMIT 1",
    )
    .bind(alice.membership_id)
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(reason_after, None);
    let inv_email_after: Option<String> =
        sqlx::query_scalar("SELECT email FROM auth_reader.invitation WHERE id = $1")
            .bind(alice.invitation_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(inv_email_after, None);

    // 3. Repeating steps before review_at is a safe no-op; once review_at passes and hold lifts,
    // step re-runs cleanly and finishes the erasure!
    let calls_after_held = acme_erp.calls();
    let before_review = fail_at + Duration::hours(6);
    drive_erasure_steps(
        &store,
        &eraser,
        erasure_id,
        Duration::minutes(10),
        before_review,
    )
    .await
    .unwrap();
    assert_eq!(acme_erp.calls(), calls_after_held);

    let at_review = fail_at + Duration::hours(12);
    acme_erp.set_mode(ProjectStepMode::Done);
    let finished = drive_erasure_steps(
        &store,
        &eraser,
        erasure_id,
        Duration::minutes(10),
        at_review,
    )
    .await
    .unwrap();
    assert_eq!(acme_erp.calls(), calls_after_held + 1);
    assert!(matches!(finished.erasure.stage, Stage::Erased { .. }));
    assert_eq!(
        finished
            .erasure
            .for_person(finished.book.as_ref(), &finished.known_steps),
        PersonSees::Erased { at: at_review }
    );
    // Running drive_erasure_steps again after completion is completely safe and idempotent.
    let again = drive_erasure_steps(
        &store,
        &eraser,
        erasure_id,
        Duration::minutes(10),
        at_review + Duration::minutes(1),
    )
    .await
    .unwrap();
    assert_eq!(again.erasure.stage, finished.erasure.stage);

    // Outbox received `erasure.requested` and `erasure.erased`.
    let events = store.waiting_events(20).await.unwrap();
    assert!(events.iter().any(|e| e.event == "erasure.requested"));
    assert!(events.iter().any(|e| e.event == "erasure.erased"));
}

/// Recording merge hook wrapping [`MergeLedgerHook`] to verify merge recovery
/// (`Replay::undo_first` called in exact reverse order before steps run and before the next line).
#[derive(Clone, Default)]
struct RecordingMergeHook {
    undone_order: Arc<Mutex<Vec<Uuid>>>,
}

impl ReplayMergeHook for RecordingMergeHook {
    async fn load_merges(&self, tx: &mut AuthTx<'_, Identity>) -> AuthResult<Vec<MergeLink>> {
        MergeLedgerHook.load_merges(tx).await
    }

    async fn undo_merge(
        &self,
        tx: &mut AuthTx<'_, Identity>,
        merge_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        self.undone_order.lock().unwrap().push(merge_id);
        MergeLedgerHook.undo_merge(tx, merge_id, now).await
    }
}

/// Test on a REAL restored PostgreSQL 19 copy:
/// - Backup DB taken BEFORE erasures of Alice (own line) and Bob (foreign line);
/// - Also includes a waiting request (Carol) not in the journal and a crossing merge (`undo_first`);
/// - Until recovery finishes, readiness is NotReady;
/// - After replay: sessions/keys/service clients closed, crossing merge undone, Carol's waiting
///   period restarted, BOTH Alice and Bob erased completely, readiness becomes Ready!
#[tokio::test]
async fn real_postgres_restore_replays_own_and_foreign_lines_and_keeps_readiness_closed() {
    let target = target_with_agent_work();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let org = tenant(&store).await;
    let owner = member(&store, org, "owner").await;
    let now = Utc::now().trunc_subsecs(6);

    let alice = populate_rich_person(&store, org, owner.person_id, "alice", now).await;
    let bob = populate_rich_person(&store, org, owner.person_id, "bob", now).await;
    let carol = populate_rich_person(&store, org, owner.person_id, "carol", now).await;
    let dave = populate_rich_person(&store, org, owner.person_id, "dave", now).await;

    // Seed a signing key and a service client before the backup.
    store
        .upsert_key_metadata(SigningKeyMetadata {
            kid: "k-before-backup".to_owned(),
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
    let svc_id = Uuid::now_v7();
    store
        .add_service(
            org,
            KeyActor::System,
            NewService {
                id: svc_id,
                client_id: "svc-before-backup".to_owned(),
                name: "Billing".to_owned(),
                audiences: BTreeSet::from(["api".to_owned()]),
            },
            &SystemClock,
        )
        .await
        .unwrap();
    let svc_key = store
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Service {
                    organization: org,
                    service: svc_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &SystemClock,
        )
        .await
        .unwrap();
    let agent_id = Uuid::now_v7();
    store
        .add_agent(
            org,
            NewAgent {
                id: agent_id,
                name: "Agent Before Backup".to_owned(),
            },
            Asker::Person {
                person: owner.person_id,
                confirmation: Confirmation::Fresh,
                session: None,
            },
        )
        .await
        .unwrap();
    let agent_key = store
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Agent {
                    organization: org,
                    agent: agent_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &SystemClock,
        )
        .await
        .unwrap();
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

    // Really merge Dave into Alice before the backup (later separated before Alice is erased alone).
    let allow_merges = DynMergePolicy::new_box(AllowMerges);
    let admin_asker = MergeAsker::Administrator {
        actor: Actor {
            person_id: owner.person_id,
            confirmation: Confirmation::Fresh,
            session: None,
        },
        second_factor: true,
    };
    let merge_order = MergeOrder {
        kept: alice.person_id,
        gone: dave.person_id,
        by: admin_asker.clone(),
    };
    let merge_plan = store
        .plan_merge(merge_order.clone(), &allow_merges)
        .await
        .unwrap();
    let merge_id = store
        .merge(
            merge_order,
            MergeAgreement {
                shown: merge_plan.draft().fingerprint().clone(),
                consents: vec![],
                undo_for: Duration::days(30),
            },
            &allow_merges,
        )
        .await
        .unwrap()
        .record
        .id;

    // Carol already asked to be erased (Stage::Waiting) BEFORE the backup.
    let carol_erasure = Uuid::new_v4();
    store
        .request_erasure(
            ErasureAsk {
                id: carol_erasure,
                person: carol.person_id,
                by: By::Themself { fresh: true },
                grace: Grace::Lasts(Duration::hours(24)),
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();

    // Register steps BEFORE the backup.
    let journal = TestJournal::default();
    let search_step = ProjectStep::new("search_index", ProjectStepMode::Done);
    let eraser_live = build_eraser(store.db(), journal.clone(), vec![search_step.clone()]);
    store
        .register_steps(eraser_live.steps(), now)
        .await
        .unwrap();

    let old_base_mark = store.readiness_state().await.unwrap().base_mark;
    let copy_made_at = now + Duration::minutes(1);

    // Take a REAL PostgreSQL backup copy before Alice and Bob are erased!
    // Close our live pools first so `CREATE DATABASE ... TEMPLATE` has zero connections to source.
    store.close().await;
    let backup_db = database.clone_copy().await;

    // Reconnect to the live database, separate Dave, erase Alice (own line), and write Bob (foreign line).
    let live_store = database.connect(&target).await.unwrap();
    let eraser_live = build_eraser(live_store.db(), journal.clone(), vec![search_step.clone()]);
    let sep_plan = live_store
        .plan_separation(merge_id, admin_asker.clone())
        .await
        .unwrap();
    live_store
        .separate(merge_id, admin_asker, sep_plan.fingerprint().clone())
        .await
        .unwrap();

    let t_erase = copy_made_at + Duration::hours(1);
    let alice_erasure = Uuid::new_v4();
    live_store
        .request_erasure(
            ErasureAsk {
                id: alice_erasure,
                person: alice.person_id,
                by: By::Themself { fresh: true },
                grace: Grace::None,
                due_by: None,
            },
            t_erase,
        )
        .await
        .unwrap();
    live_store
        .seal_erasure(
            alice_erasure,
            SealWith {
                kept: alice.person_id,
                joined: vec![],
                people: c("reader"),
                project: BTreeMap::from([(alice.person_id, BTreeMap::new())]),
            },
            t_erase,
        )
        .await
        .unwrap();
    send_and_acknowledge(&live_store, &eraser_live, alice_erasure, t_erase)
        .await
        .unwrap();
    drive_erasure_steps(
        &live_store,
        &eraser_live,
        alice_erasure,
        Duration::minutes(10),
        t_erase,
    )
    .await
    .unwrap();

    // Foreign line (legacy format, `joined: None`, extra `rest` fields) for Bob!
    let bob_erasure = Uuid::new_v4();
    let mut foreign_rest = serde_json::Map::new();
    foreign_rest.insert("legacy_seq".to_owned(), json!(42));
    journal.push_foreign(ForeignLine {
        erasure: bob_erasure,
        people: c("reader"),
        person: bob.person_id,
        joined: None,
        sealed_at: t_erase + Duration::minutes(5),
        origin: c("northwind_v1"),
        project: BTreeMap::from([(bob.person_id, BTreeMap::new())]),
        rest: foreign_rest,
    });
    assert_eq!(journal.len(), 2);
    live_store.close().await;

    // === NOW SWITCH TO THE RESTORED BACKUP DATABASE ===
    let restored = backup_db.connect(&target).await.unwrap();
    let search_restored = ProjectStep::new("search_index", ProjectStepMode::Done);
    let eraser_restored = build_eraser(
        restored.db(),
        journal.clone(),
        vec![search_restored.clone()],
    );

    // 1. Before recovery: journal has 2 unknown lines -> readiness MUST be RecoveryNeeded!
    let rstate = restored.readiness_state().await.unwrap();
    assert_eq!(rstate.base_mark, old_base_mark);
    let jcheck = check_journal_for_readiness(&journal, &restored)
        .await
        .unwrap();
    assert_eq!(jcheck, JournalCheck::UnknownLines(2));
    assert_eq!(
        readiness(
            BaseMark::Same,
            rstate.recovery.as_ref(),
            rstate.stop.as_ref(),
            jcheck
        ),
        Readiness::NotReady(NotReady::RecoveryNeeded)
    );

    // 2. Start recovery -> step-by-step verify readiness stays NotReady until finish!
    let t_recover = t_erase + Duration::hours(2);
    let rec_id = Uuid::now_v7();
    let new_mark = Uuid::now_v7();
    restored
        .begin_recovery(rec_id, copy_made_at, t_recover)
        .await
        .unwrap();

    let state = restored.readiness_state().await.unwrap();
    assert_eq!(
        readiness(
            BaseMark::Changed,
            state.recovery.as_ref(),
            state.stop.as_ref(),
            JournalCheck::Known
        ),
        Readiness::NotReady(NotReady::Recovering(RecoveryTask::CloseAllAccess))
    );

    // Record the exact merge IDs undone by the real MergeLedgerHook.
    let merge_hook = RecordingMergeHook::default();

    // Drive full recovery!
    let done = run_recovery(
        &restored,
        &eraser_restored,
        &merge_hook,
        rec_id,
        Some(new_mark),
        Duration::minutes(10),
        t_recover,
    )
    .await
    .unwrap();
    assert!(done.finished_at.is_some(), "recovery must finish: {done:?}");

    // 3. Verify EVERY invariant after replay!
    // Readiness is now Ready!
    let final_state = restored.readiness_state().await.unwrap();
    assert_eq!(final_state.base_mark, new_mark);
    let final_jcheck = check_journal_for_readiness(&journal, &restored)
        .await
        .unwrap();
    assert_eq!(final_jcheck, JournalCheck::Known);
    assert_eq!(
        readiness(
            BaseMark::Same,
            final_state.recovery.as_ref(),
            final_state.stop.as_ref(),
            final_jcheck
        ),
        Readiness::Ready
    );

    // Crossing merge (Dave -> Alice) was undone BEFORE Alice was erased, so Dave stays ALIVE!
    assert_eq!(*merge_hook.undone_order.lock().unwrap(), vec![merge_id]);
    assert_eq!(
        restored
            .find_person(dave.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Active
    );

    // BOTH Alice (own line) AND Bob (foreign line) are completely erased!
    for who in [alice.person_id, bob.person_id] {
        let p = restored.find_person(who).await.unwrap().unwrap();
        assert_eq!(p.status, PersonStatus::Erased);
        assert_eq!(p.display_name, None);
        assert_eq!(p.locale, None);
        assert!(restored.is_erased_person(who).await.unwrap());
    }
    let project_erased = search_restored.erased();
    assert!(project_erased.contains(&alice.person_id));
    assert!(project_erased.contains(&bob.person_id));
    assert!(!project_erased.contains(&dave.person_id));

    // All sessions from the copy (including Dave's and Owner's) were closed!
    assert!(
        restored
            .check_session(org, dave.session_id, t_recover)
            .await
            .unwrap()
            .is_none()
    );
    // All signing keys from the copy were revoked!
    let keys = restored
        .list_key_metadata(KeyDomain::AccessJwt)
        .await
        .unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].state, KeyState::Revoked);
    // All service clients from the copy were deactivated, and every pre-backup access key
    // (service, agent, and Operator) was revoked so post-backup revocations never resurrect!
    let svc = restored
        .service_by_client_id(org, "svc-before-backup", now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(svc.status, HolderStatus::Disabled);
    for (issued, door) in [
        (&svc_key, Door::Public),
        (&agent_key, Door::Public),
        (&operator_key, Door::Operator),
    ] {
        let shown = PresentedKey::parse(issued.key.text.expose_secret()).unwrap();
        let stored = restored.find_key(&shown).await.unwrap();
        assert!(
            check_key(&shown, stored.as_ref(), door, t_recover).is_err(),
            "pre-backup key {:?} must be revoked after recovery",
            issued.row.holder
        );
    }
    assert!(
        !restored
            .operator_key_is_live(operator_key.row.id, t_recover)
            .await
            .unwrap()
    );

    // Carol's waiting request (not in the journal) was restarted and requires operator hold confirmation!
    let carol_snap = restored.find_erasure(carol_erasure).await.unwrap().unwrap();
    let after = carol_snap.erasure.after_restore().unwrap();
    assert_eq!(after.until, t_recover + Duration::hours(24));
    assert!(!after.holds_confirmed);
    let seal_blocked = restored
        .seal_erasure(
            carol_erasure,
            SealWith {
                kept: carol.person_id,
                joined: vec![],
                people: c("reader"),
                project: BTreeMap::from([(carol.person_id, BTreeMap::new())]),
            },
            t_recover + Duration::days(10),
        )
        .await;
    assert!(matches!(
        seal_blocked,
        Err(AuthError::ErasureNotYet(NotYet::HoldsNotConfirmed { .. }))
    ));

    restored.close().await;
    drop(backup_db);
}

#[tokio::test]
async fn replay_stop_rolls_back_page_and_keeps_service_not_ready() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let now = Utc::now().trunc_subsecs(6);

    let journal = TestJournal::default();
    journal.set_complete_since(Some(now + Duration::hours(1)));
    let eraser = build_eraser(store.db(), journal, vec![]);

    let rec_id = Uuid::now_v7();
    store.begin_recovery(rec_id, now, now).await.unwrap();
    let stopped = run_recovery(
        &store,
        &eraser,
        &NoMerges,
        rec_id,
        None,
        Duration::minutes(10),
        now,
    )
    .await;
    assert!(
        matches!(
            stopped,
            Err(AuthError::ErasureStopped(ReplayStop::TooShort { .. }))
        ),
        "{stopped:?}"
    );
    let rstate = store.readiness_state().await.unwrap();
    assert!(matches!(rstate.stop, Some(ReplayStop::TooShort { .. })));
    assert!(matches!(
        readiness(
            BaseMark::Same,
            rstate.recovery.as_ref(),
            rstate.stop.as_ref(),
            JournalCheck::Known
        ),
        Readiness::NotReady(NotReady::Stopped(ReplayStop::TooShort { .. }))
    ));
}

#[tokio::test]
async fn waiting_import_closes_access_in_a_bounded_number_of_round_trips() {
    let target = target_with_agent_work();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let org = tenant(&store).await;
    let owner = member(&store, org, "owner").await;
    let now = Utc::now().trunc_subsecs(6);
    let leaving = populate_rich_person(&store, org, owner.person_id, "leaving", now).await;
    let staying = populate_rich_person(&store, org, owner.person_id, "staying", now).await;
    let mut people = vec![leaving.person_id];
    for i in 1..32 {
        people.push(member(&store, org, &format!("batch{i}")).await.person_id);
    }
    let items: Vec<_> = people
        .iter()
        .map(|&person| ImportWaitingErasure {
            id: Uuid::new_v4(),
            person,
            asked_at: now - Duration::days(1),
            until: now + Duration::days(2),
            due_by: None,
        })
        .collect();
    let (pool, trips) = through_proxy(database.options(PROJECT_APP)).await;
    let shared = database.connect_shared(&target, &pool).await;
    let mut tx = shared.db().identity_write().await.unwrap();
    trips.store(0, Ordering::SeqCst);
    let imported = import_waiting_erasures(&mut tx, &items, now).await.unwrap();
    let count = trips.load(Ordering::SeqCst);
    tx.commit().await.unwrap();
    assert_eq!(
        imported.iter().map(|e| e.person).collect::<Vec<_>>(),
        people
    );
    let superuser = database.superuser().await;
    let closed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.person
         WHERE id = ANY ($1) AND status = 'leaving' AND security_epoch = 2
           AND status_changed_at = $2 AND updated_at = $3",
    )
    .bind(&people)
    .bind(items[0].asked_at)
    .bind(now)
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(closed, 32);
    for (who, name, live) in [(&leaving, "leaving", false), (&staying, "staying", true)] {
        assert_eq!(
            store
                .check_session(org, who.session_id, now)
                .await
                .unwrap()
                .is_some(),
            live
        );
        assert_eq!(
            store
                .read_value("test_challenge", &format!("val-{name}"), now)
                .await
                .unwrap()
                .is_some(),
            live
        );
        assert_eq!(
            store
                .try_code(
                    &format!("code-{name}"),
                    CodeChannel::Email,
                    CodePurpose::SignIn,
                    now
                )
                .await
                .unwrap()
                .is_some(),
            live
        );
        let active: bool = sqlx::query_scalar(
            "SELECT active_delegation_id IS NOT NULL FROM auth_reader.delegation_subject
             WHERE key = $1",
        )
        .bind(&who.subject.id)
        .fetch_one(&superuser)
        .await
        .unwrap();
        assert_eq!(active, live);
    }
    // Include statement preparation, organization and person locks, and delegation events.
    eprintln!("waiting import round trips: {count}");
    assert!(count <= 48, "32 waiting requests took {count} round trips");
}

#[tokio::test]
async fn batch_import_waiting_erasures_preserves_explicit_asked_at_and_until_inside_identity_tx() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let org = tenant(&store).await;
    let now = Utc::now().trunc_subsecs(6);
    let asked_a = now - Duration::days(10);
    let until_a = now + Duration::days(20);
    let asked_b = now - Duration::days(5);
    let until_b = now + Duration::days(25);

    // Run inside a single `Identity` transaction right after creating the people (legacy migration).
    let mut tx = store.db().identity_write().await.unwrap();
    let p_a = create_person_with_id(&mut tx, Uuid::now_v7(), person("mig_a"), now)
        .await
        .unwrap();
    let p_b = create_person_with_id(&mut tx, Uuid::now_v7(), person("mig_b"), now)
        .await
        .unwrap();
    let id_a = Uuid::new_v4();
    let id_b = Uuid::new_v4();
    let imported = import_waiting_erasures(
        &mut tx,
        &[
            ImportWaitingErasure {
                id: id_a,
                person: p_a.id,
                asked_at: asked_a,
                until: until_a,
                due_by: Some(until_a + Duration::days(5)),
            },
            ImportWaitingErasure {
                id: id_b,
                person: p_b.id,
                asked_at: asked_b,
                until: until_b,
                due_by: None,
            },
        ],
        now,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(imported.len(), 2);
    assert_eq!(imported[0].asked_at, asked_a);
    assert_eq!(
        imported[0].stage,
        Stage::Waiting {
            until: until_a,
            restart: None
        }
    );
    assert_eq!(imported[1].asked_at, asked_b);
    assert_eq!(
        imported[1].stage,
        Stage::Waiting {
            until: until_b,
            restart: None
        }
    );
    assert_eq!(
        store.find_person(p_a.id).await.unwrap().unwrap().status,
        PersonStatus::Leaving
    );
    assert_eq!(
        store.find_person(p_b.id).await.unwrap().unwrap().status,
        PersonStatus::Leaving
    );

    // Both `until` timestamps are directly readable in `erasure_request` (for `hold_people`).
    let rows: Vec<(Uuid, DateTime<Utc>)> = sqlx::query_as(
        "SELECT person_id, until FROM auth_reader.erasure_request
         WHERE stage = 'waiting' ORDER BY asked_at",
    )
    .fetch_all(&database.superuser().await)
    .await
    .unwrap();
    assert_eq!(rows, [(p_a.id, until_a), (p_b.id, until_b)]);

    // `give_back` still works on imported waiting requests!
    store.give_back(id_a, now).await.unwrap();
    assert_eq!(
        store.find_person(p_a.id).await.unwrap().unwrap().status,
        PersonStatus::Active
    );

    // Administrator authority check: admin in org A cannot erase someone who also belongs to org B.
    let org_b = tenant(&store).await;
    let admin_a = member(&store, org, "admin_a").await;
    let multi = member(&store, org, "multi").await;
    store
        .add_member(
            multi.person_id,
            NewMembership {
                tenant_id: org_b,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    let denied = store
        .request_erasure(
            ErasureAsk {
                id: Uuid::new_v4(),
                person: multi.person_id,
                by: By::Administrator(admin_a.person_id),
                grace: Grace::Lasts(Duration::hours(24)),
                due_by: None,
            },
            now,
        )
        .await;
    assert!(
        matches!(denied, Err(AuthError::AccessDenied(_))),
        "admin of only one org must be denied: {denied:?}"
    );
    assert!(
        !denied.unwrap_err().to_string().contains(&org_b.to_string()),
        "refusal must never leak the other organization's id"
    );

    // Verify `joined_people` + erasing joined records erases both kept and joined.
    let kept = store.create_person(person("kept"), now).await.unwrap();
    let joined = store.create_person(person("joined"), now).await.unwrap();
    run(
        &database.superuser().await,
        format!(
            "UPDATE auth_reader.person SET status = 'merged', merged_into = '{}' WHERE id = '{}'",
            kept.id, joined.id
        ),
    )
    .await;
    let mut rtx = store.db().identity_read().await.unwrap();
    let (found_kept, found_joined) = joined_people(&mut rtx, kept.id).await.unwrap();
    rtx.commit().await.unwrap();
    assert_eq!(found_kept, kept.id);
    assert_eq!(found_joined, vec![joined.id]);

    let j_id = Uuid::new_v4();
    store
        .request_erasure(
            ErasureAsk {
                id: j_id,
                person: kept.id,
                by: By::Operator,
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    let line = store
        .seal_erasure(
            j_id,
            SealWith {
                kept: kept.id,
                joined: vec![joined.id],
                people: c("reader"),
                project: BTreeMap::from([(kept.id, BTreeMap::new()), (joined.id, BTreeMap::new())]),
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(line.joined(), Some([joined.id].as_slice()));
    let journal = TestJournal::default();
    let eraser = build_eraser(store.db(), journal, vec![]);
    store.register_steps(eraser.steps(), now).await.unwrap();
    send_and_acknowledge(&store, &eraser, j_id, now)
        .await
        .unwrap();
    drive_erasure_steps(&store, &eraser, j_id, Duration::minutes(10), now)
        .await
        .unwrap();
    assert_eq!(
        store.find_person(kept.id).await.unwrap().unwrap().status,
        PersonStatus::Erased
    );
    assert_eq!(
        store.find_person(joined.id).await.unwrap().unwrap().status,
        PersonStatus::Erased
    );
    assert!(store.is_erased_person(kept.id).await.unwrap());
    assert!(store.is_erased_person(joined.id).await.unwrap());

    // Importing more than MAX_WAITING_IMPORT_BATCH (500) in one batch is refused.
    let too_many: Vec<ImportWaitingErasure> = (0..=MAX_WAITING_IMPORT_BATCH)
        .map(|_| ImportWaitingErasure {
            id: Uuid::new_v4(),
            person: Uuid::now_v7(),
            asked_at: asked_a,
            until: until_a,
            due_by: None,
        })
        .collect();
    let over_limit = store.import_waiting_erasures(too_many, now).await;
    assert!(
        matches!(over_limit, Err(AuthError::InvalidConfig(_))),
        "batch > {MAX_WAITING_IMPORT_BATCH} must be refused: {over_limit:?}"
    );

    // Place and lift a hold during Stage::Waiting.
    let held_person = store.create_person(person("held_p"), now).await.unwrap();
    let h_req = Uuid::new_v4();
    store
        .request_erasure(
            ErasureAsk {
                id: h_req,
                person: held_person.id,
                by: By::Operator,
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    let hold_id = Uuid::now_v7();
    let hold_denied = store
        .place_hold(
            h_req,
            Hold {
                id: hold_id,
                reason: c("court_order"),
                review_at: now + Duration::days(30),
                placed_at: now,
            },
            By::Administrator(admin_a.person_id),
            now,
        )
        .await;
    assert!(
        matches!(hold_denied, Err(AuthError::AccessDenied(_))),
        "admin without authority must not place hold: {hold_denied:?}"
    );
    store
        .place_hold(
            h_req,
            Hold {
                id: hold_id,
                reason: c("court_order"),
                review_at: now + Duration::days(30),
                placed_at: now,
            },
            By::Operator,
            now,
        )
        .await
        .unwrap();
    let blocked = store
        .seal_erasure(
            h_req,
            SealWith {
                kept: held_person.id,
                joined: vec![],
                people: c("reader"),
                project: BTreeMap::from([(held_person.id, BTreeMap::new())]),
            },
            now,
        )
        .await;
    assert!(matches!(
        blocked,
        Err(AuthError::ErasureNotYet(NotYet::Held { .. }))
    ));
    store
        .lift_hold(h_req, hold_id, By::Operator, now)
        .await
        .unwrap();
    assert!(
        store
            .seal_erasure(
                h_req,
                SealWith {
                    kept: held_person.id,
                    joined: vec![],
                    people: c("reader"),
                    project: BTreeMap::from([(held_person.id, BTreeMap::new())]),
                },
                now,
            )
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn background_worker_seals_sends_and_erases_and_clear_recovery_stop_requires_exact_place() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let now = Utc::now().trunc_subsecs(6);

    let journal = TestJournal::default();
    let eraser = build_eraser(store.db(), journal.clone(), vec![]);
    store.register_steps(eraser.steps(), now).await.unwrap();
    let base_mark = store.readiness_state().await.unwrap().base_mark;
    // Without an explicit expected_base_mark, the worker refuses to assume BaseMark::Same.
    let unmarked_cfg = ErasureWorkerConfig::new(c("reader"));
    let unmarked_rep = process_erasure_tick(&store, &eraser, &unmarked_cfg, now)
        .await
        .unwrap();
    assert!(unmarked_rep.paused_for_recovery);
    assert_eq!(unmarked_rep.sealed, 0);

    let worker_cfg = ErasureWorkerConfig::new(c("reader")).with_expected_base_mark(base_mark);

    // One due erasure (grace none) and one future erasure (grace 24h).
    let due_person = store.create_person(person("due_p"), now).await.unwrap();
    let future_person = store.create_person(person("future_p"), now).await.unwrap();
    let due_id = Uuid::new_v4();
    let future_id = Uuid::new_v4();
    store
        .request_erasure(
            ErasureAsk {
                id: due_id,
                person: due_person.id,
                by: By::Operator,
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    store
        .request_erasure(
            ErasureAsk {
                id: future_id,
                person: future_person.id,
                by: By::Operator,
                grace: Grace::Lasts(Duration::hours(24)),
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();

    // One tick seals, sends, and finishes `due_id`, while leaving `future_id` waiting.
    let report = process_erasure_tick(&store, &eraser, &worker_cfg, now)
        .await
        .unwrap();
    assert!(!report.paused_for_recovery);
    assert_eq!(report.sealed, 1);
    assert_eq!(report.acknowledged, 1);
    assert_eq!(report.stepped, 1);
    assert_eq!(report.stalled, 0);
    assert!(matches!(
        store
            .find_erasure(due_id)
            .await
            .unwrap()
            .unwrap()
            .erasure
            .stage,
        Stage::Erased { .. }
    ));
    assert!(matches!(
        store
            .find_erasure(future_id)
            .await
            .unwrap()
            .unwrap()
            .erasure
            .stage,
        Stage::Waiting { .. }
    ));

    // Inject an unreadable journal entry and start recovery -> stops at that exact place.
    let broken_place = "chain/00000000000000000002";
    journal.push_entry(JournalEntry::Unreadable {
        place: broken_place.to_owned(),
        why: oxi_auth_core::erasure::LineError::Damaged("rogue overwrite".to_owned()),
    });
    let rec_id = Uuid::now_v7();
    store.begin_recovery(rec_id, now, now).await.unwrap();

    // Worker pauses automatically while recovery is open.
    let paused = process_erasure_tick(&store, &eraser, &worker_cfg, now)
        .await
        .unwrap();
    assert!(paused.paused_for_recovery);

    let stopped = run_recovery(
        &store,
        &eraser,
        &NoMerges,
        rec_id,
        None,
        Duration::minutes(10),
        now,
    )
    .await;
    assert!(matches!(
        stopped,
        Err(AuthError::ErasureStopped(ReplayStop::Unreadable { .. }))
    ));

    // Clearing with a DIFFERENT place or BEFORE acknowledging damage in the journal MUST fail!
    let wrong = clear_recovery_stop(&store, &journal, rec_id, "chain/00000000000000000099").await;
    assert!(matches!(wrong, Err(AuthError::Conflict(_))));
    let still_damaged = clear_recovery_stop(&store, &journal, rec_id, broken_place).await;
    assert!(
        matches!(still_damaged, Err(AuthError::Conflict(_))),
        "clear_recovery_stop must refuse while journal still reports unreadable damage: {still_damaged:?}"
    );

    // After operator acknowledges damage in the journal, clearing the exact place lets recovery complete.
    journal.clear_unreadable();
    clear_recovery_stop(&store, &journal, rec_id, broken_place)
        .await
        .unwrap();

    let finished = run_recovery(
        &store,
        &eraser,
        &NoMerges,
        rec_id,
        None,
        Duration::minutes(10),
        now,
    )
    .await
    .unwrap();
    assert!(finished.finished_at.is_some());
}

#[tokio::test]
async fn audit_regressions_separated_person_before_seal_sending_digest_reset_stop_and_concurrent_register()
 {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let now = Utc::now().trunc_subsecs(6);

    // 1. Concurrent `register_steps` across replicas is idempotent (ON CONFLICT DO NOTHING).
    let journal = TestJournal::default();
    let eraser = build_eraser(store.db(), journal.clone(), vec![]);
    let (reg_a, reg_b) = tokio::join!(
        store.register_steps(eraser.steps(), now),
        store.register_steps(eraser.steps(), now),
    );
    reg_a.unwrap();
    reg_b.unwrap();

    // 2. Separating a joined person before `seal_erasure` MUST fail with `Busy` and never erase
    // the separated person!
    let alice = store.create_person(person("alice_sep"), now).await.unwrap();
    let dave = store.create_person(person("dave_sep"), now).await.unwrap();
    run(
        &database.superuser().await,
        format!(
            "UPDATE auth_reader.person SET status = 'merged', merged_into = '{}' WHERE id = '{}'",
            alice.id, dave.id
        ),
    )
    .await;
    let req_id = Uuid::new_v4();
    store
        .request_erasure(
            ErasureAsk {
                id: req_id,
                person: alice.id,
                by: By::Operator,
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    // Caller read joined=[dave], then Dave was separated before `seal_erasure` ran!
    run(
        &database.superuser().await,
        format!(
            "UPDATE auth_reader.person SET status = 'active', merged_into = NULL WHERE id = '{}'",
            dave.id
        ),
    )
    .await;
    let stale_seal = store
        .seal_erasure(
            req_id,
            SealWith {
                kept: alice.id,
                joined: vec![dave.id],
                people: c("reader"),
                project: BTreeMap::from([(alice.id, BTreeMap::new()), (dave.id, BTreeMap::new())]),
            },
            now,
        )
        .await;
    assert!(
        matches!(stale_seal, Err(AuthError::Busy)),
        "stale joined set after separation must return Busy: {stale_seal:?}"
    );
    // Sealing with the fresh exact set (`joined: []`) succeeds and leaves Dave alive!
    let line = store
        .seal_erasure(
            req_id,
            SealWith {
                kept: alice.id,
                joined: vec![],
                people: c("reader"),
                project: BTreeMap::from([(alice.id, BTreeMap::new())]),
            },
            now,
        )
        .await
        .unwrap();
    assert_eq!(line.joined(), Some(&[][..]));

    // 3. `unknown_journal_lines` recognizes `Stage::Sending` when digest matches, and flags a
    // conflicting digest for the same erasure_id!
    journal.append(&line).await.unwrap();
    assert_eq!(
        check_journal_for_readiness(&journal, &store).await.unwrap(),
        JournalCheck::Known
    );
    let conflict_digest = store
        .unknown_journal_lines(vec![(req_id, "0".repeat(64))])
        .await
        .unwrap();
    assert_eq!(conflict_digest, vec![req_id]);

    // 4. `reset_stopped_recovery` refuses `ReplayStop::Unreadable` (requires S3
    // `acknowledge-journal-damage`), while letting an operator recover from `TooShort` and
    // durably recording the operator note in `event_outbox`.
    let rec_id = Uuid::now_v7();
    journal.set_complete_since(Some(now + Duration::hours(1)));
    store.begin_recovery(rec_id, now, now).await.unwrap();
    let stopped = run_recovery(
        &store,
        &eraser,
        &NoMerges,
        rec_id,
        None,
        Duration::minutes(10),
        now,
    )
    .await;
    assert!(matches!(
        stopped,
        Err(AuthError::ErasureStopped(ReplayStop::TooShort { .. }))
    ));

    let mut tx = store.db().identity_write().await.unwrap();
    reset_stopped_recovery(&mut tx, rec_id, "inc-too-short-retry", now)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let cleared_notes: Vec<String> = sqlx::query_scalar(
        "SELECT body->>'note' FROM auth_reader.event_outbox \
         WHERE event = 'erasure.recovery_stop_cleared' ORDER BY at",
    )
    .fetch_all(&database.superuser().await)
    .await
    .unwrap();
    assert_eq!(cleared_notes, vec!["inc-too-short-retry"]);

    // Still `TooShort` -> stops again immediately (never silently opens!).
    let still_stopped = run_recovery(
        &store,
        &eraser,
        &NoMerges,
        rec_id,
        None,
        Duration::minutes(10),
        now,
    )
    .await;
    assert!(matches!(
        still_stopped,
        Err(AuthError::ErasureStopped(ReplayStop::TooShort { .. }))
    ));

    // Once the cause is resolved, resetting and running `recover` finishes cleanly!
    journal.set_complete_since(None);
    let mut tx = store.db().identity_write().await.unwrap();
    reset_stopped_recovery(&mut tx, rec_id, "inc-too-short-resolved", now)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let recovered = run_recovery(
        &store,
        &eraser,
        &NoMerges,
        rec_id,
        None,
        Duration::minutes(10),
        now,
    )
    .await
    .unwrap();
    assert!(recovered.finished_at.is_some());
    assert_eq!(
        store.find_person(dave.id).await.unwrap().unwrap().status,
        PersonStatus::Active
    );
}

#[tokio::test]
async fn erasure_clears_personal_data_and_respects_worker_and_journal_gates() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let superuser = database.superuser().await;
    let now = Utc::now().trunc_subsecs(6);
    let org = Uuid::now_v7();
    store
        .create_organization(
            NewOrganization {
                tenant_id: org,
                kind: "organization".to_owned(),
                name: "Erasure Test".to_owned(),
                allow_self_signup: false,
            },
            now,
        )
        .await
        .unwrap();
    // Keep one permanent owner so members can be erased.
    let _owner = store
        .create_member(
            person("erasure_owner"),
            NewMembership {
                tenant_id: org,
                requires_second_factor: false,
                role: Some(StartingRole::OwnerByServer),
            },
            now,
        )
        .await
        .unwrap();

    // 1. `person.first_signed_in_at` and `membership.recovery_pending_since` (plus
    //    `security_letter`) are erased by module steps and verified by `verify_erasure_coverage`.
    verify_erasure_coverage().unwrap();
    let member = store
        .create_member(
            person("erased_member"),
            NewMembership {
                tenant_id: org,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    run(
        &superuser,
        format!(
            "UPDATE auth_reader.person SET first_signed_in_at = NOW() WHERE id = '{}'",
            member.person_id
        ),
    )
    .await;
    run(
        &superuser,
        format!(
            "UPDATE auth_reader.membership SET recovery_pending_since = NOW() WHERE id = '{}'",
            member.membership_id
        ),
    )
    .await;
    store
        .set_pin(member.person_id, "argon2id-screen-pin-hash", now)
        .await
        .unwrap();
    run(
        &superuser,
        format!(
            "INSERT INTO auth_reader.security_letter \
             (id, person_id, address, event, detail, at, site, device, next_try_at) \
             VALUES ('{}', '{}', '{}', 'password_changed', '{{}}', NOW(), \
                     'auth.example', '{{}}', NOW())",
            Uuid::now_v7(),
            member.person_id,
            email("erased_member").key()
        ),
    )
    .await;

    let journal = TestJournal::default();
    let eraser = build_eraser(store.db(), journal.clone(), vec![]);
    store.register_steps(eraser.steps(), now).await.unwrap();
    let base_mark = store.readiness_state().await.unwrap().base_mark;
    let worker_cfg = ErasureWorkerConfig::new(c("reader")).with_expected_base_mark(base_mark);

    let req1 = Uuid::new_v4();
    store
        .request_erasure(
            ErasureAsk {
                id: req1,
                person: member.person_id,
                by: By::Operator,
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    let rep1 = process_erasure_tick(&store, &eraser, &worker_cfg, now)
        .await
        .unwrap();
    assert_eq!(rep1.sealed, 1);
    assert_eq!(rep1.stepped, 1);
    let first_signed_in: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT first_signed_in_at FROM auth_reader.person WHERE id = $1")
            .bind(member.person_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    let recovery_pending: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT recovery_pending_since FROM auth_reader.membership WHERE id = $1",
    )
    .bind(member.membership_id)
    .fetch_one(&superuser)
    .await
    .unwrap();
    let letters_left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.security_letter WHERE person_id = $1")
            .bind(member.person_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    let pins_left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.screen_pin WHERE person_id = $1")
            .bind(member.person_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(first_signed_in, None, "first_signed_in_at must be scrubbed");
    assert_eq!(
        recovery_pending, None,
        "recovery_pending_since must be scrubbed"
    );
    assert_eq!(letters_left, 0, "security_letter rows must be deleted");
    assert_eq!(pins_left, 0, "screen_pin rows must be deleted");
    assert!(
        store.find_pin(member.person_id).await.unwrap().is_none(),
        "erased person must have no screen PIN"
    );

    // 2. Worker gate blocks sealing expired `Waiting` when:
    //    (a) `erasure_base.mark` differs from expected (restored backup before `recover`),
    //    (b) journal is unreachable (`ReadyWithoutJournal`),
    //    (c) journal contains unknown lines (restored backup on same mark before `recover`).
    let waiting_person = store
        .create_person(person("gated_person"), now)
        .await
        .unwrap();
    let gated_id = Uuid::new_v4();
    store
        .request_erasure(
            ErasureAsk {
                id: gated_id,
                person: waiting_person.id,
                by: By::Operator,
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();

    // (a) Changed base_mark -> paused_for_recovery, NOT sealed!
    let wrong_mark_cfg =
        ErasureWorkerConfig::new(c("reader")).with_expected_base_mark(Uuid::now_v7());
    let rep_mark = process_erasure_tick(&store, &eraser, &wrong_mark_cfg, now)
        .await
        .unwrap();
    assert!(rep_mark.paused_for_recovery);
    assert_eq!(rep_mark.sealed, 0);
    assert!(matches!(
        store
            .find_erasure(gated_id)
            .await
            .unwrap()
            .unwrap()
            .erasure
            .stage,
        Stage::Waiting { .. }
    ));

    // (b) Unreachable journal -> journal_unreachable, NOT sealed!
    journal.set_down(true);
    let rep_down = process_erasure_tick(&store, &eraser, &worker_cfg, now)
        .await
        .unwrap();
    assert!(rep_down.journal_unreachable);
    assert!(!rep_down.paused_for_recovery);
    assert_eq!(rep_down.sealed, 0);
    assert!(matches!(
        store
            .find_erasure(gated_id)
            .await
            .unwrap()
            .unwrap()
            .erasure
            .stage,
        Stage::Waiting { .. }
    ));
    journal.set_down(false);

    // (c) Unknown line in journal -> paused_for_recovery, NOT sealed!
    let unknown_person = store
        .create_person(person("unknown_line"), now)
        .await
        .unwrap();
    let unknown_journal = TestJournal::default();
    unknown_journal.push_foreign(ForeignLine {
        erasure: Uuid::new_v4(),
        people: c("reader"),
        person: unknown_person.id,
        joined: None,
        sealed_at: now,
        origin: c("northwind_v1"),
        project: BTreeMap::from([(unknown_person.id, BTreeMap::new())]),
        rest: Default::default(),
    });
    let unknown_eraser = build_eraser(store.db(), unknown_journal, vec![]);
    let rep_unknown = process_erasure_tick(&store, &unknown_eraser, &worker_cfg, now)
        .await
        .unwrap();
    assert!(rep_unknown.paused_for_recovery);
    assert_eq!(rep_unknown.sealed, 0);
    assert!(matches!(
        store
            .find_erasure(gated_id)
            .await
            .unwrap()
            .unwrap()
            .erasure
            .stage,
        Stage::Waiting { .. }
    ));

    // 3. (worker error isolation): a broken row that fails `seal_erasure` must NOT
    //    starve the valid `gated_id` waiting request in the same tick!
    let orphan_id = Uuid::new_v4();
    let nonexistent_person = Uuid::now_v7();
    sqlx::query(
        r#"
        INSERT INTO auth_reader.erasure_request (
            id, person_id, asked_at, grace_micros, was_blocked, stage, until
        )
        VALUES ($1, $2, $3, NULL, FALSE, 'waiting', $3)
        "#,
    )
    .bind(orphan_id)
    .bind(nonexistent_person)
    .bind(now - Duration::seconds(5))
    .execute(&superuser)
    .await
    .unwrap();
    let rep_iso = process_erasure_tick(&store, &eraser, &worker_cfg, now)
        .await
        .unwrap();
    assert_eq!(rep_iso.errors, 1, "orphan row must be counted as error");
    assert_eq!(rep_iso.sealed, 1, "valid request must still be sealed");
    assert_eq!(rep_iso.stepped, 1, "valid request must still be erased");
    assert!(matches!(
        store
            .find_erasure(gated_id)
            .await
            .unwrap()
            .unwrap()
            .erasure
            .stage,
        Stage::Erased { .. }
    ));
    sqlx::query("DELETE FROM auth_reader.erasure_request WHERE id = $1")
        .bind(orphan_id)
        .execute(&superuser)
        .await
        .unwrap();

    // 4. covering a `Sending` request whose line is already in the journal preserves
    //    `journal_line` so `check_journal_for_readiness` stays `JournalCheck::Known` (no false 503).
    let cov_a = store
        .create_person(person("sending_person"), now)
        .await
        .unwrap();
    let cov_b = store
        .create_person(person("covering_person"), now)
        .await
        .unwrap();
    let req_sending = Uuid::new_v4();
    store
        .request_erasure(
            ErasureAsk {
                id: req_sending,
                person: cov_a.id,
                by: By::Operator,
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    let line_a = store
        .seal_erasure(
            req_sending,
            SealWith {
                kept: cov_a.id,
                joined: vec![],
                people: c("reader"),
                project: BTreeMap::from([(cov_a.id, BTreeMap::new())]),
            },
            now,
        )
        .await
        .unwrap();
    journal.append(&line_a).await.unwrap();

    // A second request covers `cov_a` (for example after a merge of cov_a into cov_b).
    run(
        &superuser,
        format!(
            "UPDATE auth_reader.person SET status = 'merged', merged_into = '{}' WHERE id = '{}'",
            cov_b.id, cov_a.id
        ),
    )
    .await;
    let req_covering = Uuid::new_v4();
    store
        .request_erasure(
            ErasureAsk {
                id: req_covering,
                person: cov_b.id,
                by: By::Operator,
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    let line_b = store
        .seal_erasure(
            req_covering,
            SealWith {
                kept: cov_b.id,
                joined: vec![cov_a.id],
                people: c("reader"),
                project: BTreeMap::from([(cov_b.id, BTreeMap::new()), (cov_a.id, BTreeMap::new())]),
            },
            now,
        )
        .await
        .unwrap();
    let ack_b = eraser.send(&line_b).await.unwrap();
    store
        .acknowledge_erasure(req_covering, ack_b, now)
        .await
        .unwrap();

    assert!(matches!(
        store
            .find_erasure(req_sending)
            .await
            .unwrap()
            .unwrap()
            .erasure
            .stage,
        Stage::Covered { by } if by == req_covering
    ));
    assert_eq!(
        check_journal_for_readiness(&journal, &store).await.unwrap(),
        JournalCheck::Known,
        "covered Sending line already in journal must NOT trigger false recovery_needed"
    );

    // 5. `ReplayStop::Unreadable` sanitizes raw PII before persisting into
    //    `erasure_recovery.stop`, and `reset_stopped_recovery` strictly refuses `Unreadable`.
    let pii_email = "leaked.pii@example.com";
    let pii_journal = TestJournal::default();
    pii_journal.push_entry(JournalEntry::Unreadable {
        place: "chain/00000000000000000009".to_owned(),
        why: oxi_auth_core::erasure::LineError::UnknownFormat {
            found: pii_email.to_owned(),
        },
    });
    let pii_eraser = build_eraser(store.db(), pii_journal, vec![]);
    let rec_unreadable = Uuid::now_v7();
    store
        .begin_recovery(rec_unreadable, now, now)
        .await
        .unwrap();
    let stopped = run_recovery(
        &store,
        &pii_eraser,
        &NoMerges,
        rec_unreadable,
        None,
        Duration::minutes(10),
        now,
    )
    .await;
    assert!(matches!(
        stopped,
        Err(AuthError::ErasureStopped(ReplayStop::Unreadable { .. }))
    ));

    let raw_stop: String =
        sqlx::query_scalar("SELECT stop::text FROM auth_reader.erasure_recovery WHERE id = $1")
            .bind(rec_unreadable)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert!(
        !raw_stop.contains(pii_email),
        "erasure_recovery.stop must never store raw PII: {raw_stop}"
    );
    assert!(raw_stop.contains("non_integer"), "{raw_stop}");

    // `reset_stopped_recovery` MUST refuse `ReplayStop::Unreadable`!
    let mut tx = store.db().identity_write().await.unwrap();
    let refused = reset_stopped_recovery(&mut tx, rec_unreadable, "try-bypass", now).await;
    assert!(
        matches!(refused, Err(AuthError::Conflict(_))),
        "clear-recovery-stop must refuse ReplayStop::Unreadable: {refused:?}"
    );
    tx.rollback().await.unwrap();
}

/// Multi-page test journal that succeeds on page 1 (returning an unknown line) and fails with
/// `offline` on page 2, proving `check_journal_for_readiness` never downgrades already-discovered
/// unknown lines into `JournalCheck::Unreachable`.
struct FailingSecondPageJournal {
    first_page_entry: JournalEntry,
}

impl ErasureJournal for FailingSecondPageJournal {
    async fn append(&self, _line: &JournalLine) -> Result<Receipt, JournalError> {
        Err(JournalError { code: c("offline") })
    }

    async fn read(&self, cursor: Option<&str>) -> Result<JournalPage, JournalError> {
        if cursor.is_none() {
            Ok(JournalPage {
                entries: vec![self.first_page_entry.clone()],
                next: Some("page-2".to_owned()),
                complete_since: None,
            })
        } else {
            Err(JournalError { code: c("offline") })
        }
    }
}

#[tokio::test]
async fn erasure_scopes_invites_and_one_time_records_and_handles_recovery_races() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let superuser = database.superuser().await;
    let org = tenant(&store).await;
    let owner = member(&store, org, "invite_owner").await;
    let now = Utc::now().trunc_subsecs(6);

    // 1. `person_id IS NULL` one-time rows referencing erased contacts are purged,
    //    while UNVERIFIED contacts must NEVER clear open invitations addressed to a victim's email!
    let role_id = store
        .create_role(
            org,
            Actor {
                person_id: owner.person_id,
                confirmation: Confirmation::Fresh,
                session: None,
            }
            .into(),
            "inviteviewer".to_owned(),
            vec![auth::MEMBERS_VIEW.to_owned()],
        )
        .await
        .unwrap();
    let victim_email = "victim.invite@example.org";
    let victim_inv_id = Uuid::now_v7();
    store
        .invite(
            ByServer,
            NewInvitation {
                id: victim_inv_id,
                tenant_id: org,
                place_id: org,
                email: Email::parse(victim_email).unwrap(),
                locale: Some("en".to_owned()),
                role_id,
                requires_second_factor: false,
                token_hash: format!("victim-tok-{victim_inv_id}"),
                invited_by: owner.membership_id,
                expires_at: now + Duration::days(3),
            },
            now,
        )
        .await
        .unwrap();

    let attacker_verified_email = "attacker.verified@example.org";
    let attacker_inv_id = Uuid::now_v7();
    store
        .invite(
            ByServer,
            NewInvitation {
                id: attacker_inv_id,
                tenant_id: org,
                place_id: org,
                email: Email::parse(attacker_verified_email).unwrap(),
                locale: Some("en".to_owned()),
                role_id,
                requires_second_factor: false,
                token_hash: format!("attacker-tok-{attacker_inv_id}"),
                invited_by: owner.membership_id,
                expires_at: now + Duration::days(3),
            },
            now,
        )
        .await
        .unwrap();

    let attacker = store
        .create_member(
            NewPerson {
                contacts: vec![
                    NewContact::imported(
                        Email::parse(attacker_verified_email).unwrap().into(),
                        now,
                    ),
                    NewContact::unverified(Email::parse(victim_email).unwrap().into()),
                ],
                ..NewPerson::default()
            },
            NewMembership {
                tenant_id: org,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();

    // Seed `person_id IS NULL` rows in `one_time_codes` (AddressValidation) and `one_time_values`
    // (AddressProof + OAuth login state) referencing the attacker's verified email, plus unrelated
    // stranger rows that MUST survive erasure.
    let stranger_email = "stranger.keep@example.org";
    let att_contact =
        oxi_auth_core::contact::Contact::Email(Email::parse(attacker_verified_email).unwrap());
    let str_contact = oxi_auth_core::contact::Contact::Email(Email::parse(stranger_email).unwrap());
    store
        .put_code(
            OneTimeCode {
                id_hash: "erased-code-id".to_owned(),
                tenant_id: org,
                person_id: None,
                channel: CodeChannel::Email,
                purpose: CodePurpose::AddressValidation,
                claim: Some(oxi_auth_core::one_time::CodeClaim::Address(
                    (&att_contact).into(),
                )),
                target_hash: "erased-target".to_owned(),
                code_hash: "erased-code".to_owned(),
                attempts_left: 5,
                expires_at: now + Duration::minutes(10),
            },
            now,
        )
        .await
        .unwrap();
    store
        .put_code(
            OneTimeCode {
                id_hash: "retained-code-id".to_owned(),
                tenant_id: org,
                person_id: None,
                channel: CodeChannel::Email,
                purpose: CodePurpose::AddressValidation,
                claim: Some(oxi_auth_core::one_time::CodeClaim::Address(
                    (&str_contact).into(),
                )),
                target_hash: "retained-target".to_owned(),
                code_hash: "retained-code".to_owned(),
                attempts_left: 5,
                expires_at: now + Duration::minutes(10),
            },
            now,
        )
        .await
        .unwrap();
    store
        .put_value(
            OneTimeValue {
                kind: "address_proof",
                id_hash: "erased-address".to_owned(),
                tenant_id: org,
                person_id: None,
                payload: json!({
                    "token": "addr_test",
                    "tenant_id": org,
                    "address": { "kind": "email", "entered": attacker_verified_email, "key": attacker_verified_email }
                }),
                expires_at: now + Duration::minutes(10),
            },
            now,
        )
        .await
        .unwrap();
    store
        .put_value(
            OneTimeValue {
                kind: "oauth_state",
                id_hash: "erased-oauth".to_owned(),
                tenant_id: org,
                person_id: None,
                payload: json!({
                    "state": "st-att",
                    "intent": "login",
                    "email": attacker_verified_email
                }),
                expires_at: now + Duration::minutes(10),
            },
            now,
        )
        .await
        .unwrap();
    store
        .put_value(
            OneTimeValue {
                kind: "address_proof",
                id_hash: "retained-address".to_owned(),
                tenant_id: org,
                person_id: None,
                payload: json!({
                    "token": "addr_str",
                    "tenant_id": org,
                    "address": { "kind": "email", "entered": stranger_email, "key": stranger_email }
                }),
                expires_at: now + Duration::minutes(10),
            },
            now,
        )
        .await
        .unwrap();

    // Erase the attacker completely.
    let journal = TestJournal::default();
    let eraser = build_eraser(store.db(), journal.clone(), vec![]);
    store.register_steps(eraser.steps(), now).await.unwrap();
    let base_mark = store.readiness_state().await.unwrap().base_mark;
    let worker_cfg = ErasureWorkerConfig::new(c("reader")).with_expected_base_mark(base_mark);

    let att_erasure = Uuid::new_v4();
    store
        .request_erasure(
            ErasureAsk {
                id: att_erasure,
                person: attacker.person_id,
                by: By::Operator,
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    let rep = process_erasure_tick(&store, &eraser, &worker_cfg, now)
        .await
        .unwrap();
    assert_eq!(rep.sealed, 1);
    assert_eq!(rep.stepped, 1);

    // Victim's open invitation MUST remain intact (unverified contact cannot wipe it)!
    let victim_inv_email: Option<String> =
        sqlx::query_scalar("SELECT email FROM auth_reader.invitation WHERE id = $1")
            .bind(victim_inv_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(victim_inv_email.as_deref(), Some(victim_email));

    // Attacker's verified email invitation MUST be cleared!
    let attacker_inv_email: Option<String> =
        sqlx::query_scalar("SELECT email FROM auth_reader.invitation WHERE id = $1")
            .bind(attacker_inv_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(attacker_inv_email, None);

    // Attacker's `person_id IS NULL` one-time rows MUST be purged; stranger's rows MUST remain!
    let att_codes_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.one_time_codes WHERE id_hash = 'erased-code-id'",
    )
    .fetch_one(&superuser)
    .await
    .unwrap();
    let str_codes_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.one_time_codes WHERE id_hash = 'retained-code-id'",
    )
    .fetch_one(&superuser)
    .await
    .unwrap();
    let att_vals_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.one_time_values \
         WHERE id_hash IN ('erased-address', 'erased-oauth')",
    )
    .fetch_one(&superuser)
    .await
    .unwrap();
    let str_vals_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.one_time_values WHERE id_hash = 'retained-address'",
    )
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(att_codes_left, 0, "null person_id code must be erased");
    assert_eq!(
        att_vals_left, 0,
        "null person_id proof/oauth must be erased"
    );
    assert_eq!(str_codes_left, 1, "stranger code must remain");
    assert_eq!(str_vals_left, 1, "stranger proof must remain");

    // 2. `open_session` and `warn_person` refuse leaving/erased people cleanly and
    //    never leave behind sessions, `first_signed_in_at`, or `security_letter` rows.
    let refresh = RefreshRow::open(
        Uuid::now_v7(),
        "https://app.example.test".to_owned(),
        &OsEntropy,
        now,
    )
    .unwrap();
    let open_erased = store
        .open_session(NewSession {
            tenant_id: org,
            place_id: org,
            membership_id: attacker.membership_id,
            person_id: attacker.person_id,
            client: ClientKind::Browser,
            client_id: "web".to_owned(),
            person_epoch: 1,
            membership_epoch: 1,
            methods: vec!["pwd".to_owned()],
            device_name: None,
            sender_binding_hash: None,
            dpop_jkt: None,
            refresh,
            idle_ttl: Duration::hours(1),
            lifetime: Duration::hours(24),
            new_device: None,
            now,
        })
        .await;
    assert!(matches!(open_erased, Err(AuthError::InvalidSession)));

    // Also test a `leaving` person who still has a verified email contact!
    let leaving_m = member(&store, org, "leaving_member").await;
    store
        .request_erasure(
            ErasureAsk {
                id: Uuid::new_v4(),
                person: leaving_m.person_id,
                by: By::Operator,
                grace: Grace::Lasts(Duration::days(7)),
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    store
        .warn_person(
            leaving_m.person_id,
            SecurityEvent::PasswordChanged,
            &Occasion::at(now).of_place(org, org),
        )
        .await
        .unwrap();
    let leaving_letters: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.security_letter WHERE person_id = $1")
            .bind(leaving_m.person_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(
        leaving_letters, 0,
        "warn_person must not enqueue letters for leaving/erased people"
    );

    // 3. multi-page journal with unknown line on page 1 and failure on page 2 MUST
    //    return `JournalCheck::UnknownLines(1)`, NEVER `JournalCheck::Unreachable`.
    let partial_journal = FailingSecondPageJournal {
        first_page_entry: JournalEntry::Line(JournalLine::from(ForeignLine {
            erasure: Uuid::new_v4(),
            people: c("reader"),
            person: Uuid::now_v7(),
            joined: None,
            sealed_at: now,
            origin: c("northwind_v1"),
            project: BTreeMap::new(),
            rest: Default::default(),
        })),
    };
    assert_eq!(
        check_journal_for_readiness(&partial_journal, &store)
            .await
            .unwrap(),
        JournalCheck::UnknownLines(1)
    );

    // 4. (`read_readiness_state` ordering + place/Damaged sanitization):
    //    An open recovery with an older `started_at` MUST still win over a newer finished row,
    //    and unrecognized `place` / free-form `LineError::Damaged` MUST be replaced with fixed
    //    placeholders (`unrecognized_place`, `damaged_journal_line`).
    let newer_finished_id = Uuid::now_v7();
    let older_open_id = Uuid::now_v7();
    run(
        &superuser,
        format!(
            "INSERT INTO auth_reader.erasure_recovery (
                 id, copy_made_at, started_at, access_closed, signing_keys_replaced,
                 waiting_restarted, journal_read, finished_at
             )
             VALUES ('{newer_finished_id}', NOW() - interval '1 hour', NOW() + interval '5 minutes',
                     TRUE, TRUE, TRUE, TRUE, NOW() + interval '6 minutes')"
        ),
    )
    .await;
    store
        .begin_recovery(older_open_id, now - Duration::hours(1), now)
        .await
        .unwrap();
    let state_open = store.readiness_state().await.unwrap();
    assert_eq!(
        state_open.recovery.as_ref().map(|r| r.id),
        Some(older_open_id),
        "open recovery must take priority over any finished recovery"
    );

    let rogue_pii = "rogue.person@secret.example";
    let bad_journal = TestJournal::default();
    bad_journal.push_entry(JournalEntry::Unreadable {
        place: format!("rogue/{rogue_pii}"),
        why: oxi_auth_core::erasure::LineError::Damaged(format!("raw detail {rogue_pii}")),
    });
    let bad_eraser = build_eraser(store.db(), bad_journal, vec![]);
    let stopped = run_recovery(
        &store,
        &bad_eraser,
        &NoMerges,
        older_open_id,
        None,
        Duration::minutes(10),
        now,
    )
    .await;
    assert!(matches!(
        stopped,
        Err(AuthError::ErasureStopped(ReplayStop::Unreadable { .. }))
    ));
    let stored_stop: String =
        sqlx::query_scalar("SELECT stop::text FROM auth_reader.erasure_recovery WHERE id = $1")
            .bind(older_open_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert!(!stored_stop.contains(rogue_pii), "{stored_stop}");
    assert!(stored_stop.contains("unrecognized_place"), "{stored_stop}");
    assert!(
        stored_stop.contains("damaged_journal_line"),
        "{stored_stop}"
    );
}

#[tokio::test]
async fn erasure_deletes_exchanged_session_rows_and_leaving_refuses_exchange() {
    const HASH: &str = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const SITE: &str = "https://acme.example";

    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let org = tenant(&store).await;
    let superuser = database.superuser().await;
    let now = Utc::now().trunc_subsecs(6);
    let key = ImportKey::new(&SecretString::new("erasure-exchanged-salt")).unwrap();
    let ring = SealingKeyRing::generate("k1").unwrap();

    let active_id = Uuid::now_v7();
    let leaving_id = Uuid::now_v7();
    let mk_person = |id: Uuid, addr: &str, state: ImportedState| ImportedPerson {
        id,
        state,
        display_name: None,
        locale: Some("ru".to_owned()),
        created_at: now - Duration::days(90),
        contacts: vec![ImportedContact {
            contact: email(addr),
            standing: Standing::Proved {
                at: now - Duration::days(90),
            },
        }],
        password: ImportedPassword::from_hash(HASH),
        password_version: Some(1),
        memberships: vec![ImportedMembership {
            tenant_id: org,
            suspended: false,
            requires_second_factor: false,
            roles: Vec::new(),
        }],
        consents: Vec::new(),
        left_out: Vec::new(),
    };
    let answers = store
        .import_people(
            &key,
            &[
                mk_person(active_id, "erased-exchanged", ImportedState::Active),
                mk_person(
                    leaving_id,
                    "leaving-exchanged",
                    ImportedState::Leaving {
                        asked_at: now - Duration::days(2),
                        until: now + Duration::days(28),
                    },
                ),
            ],
            now,
        )
        .await
        .unwrap();
    assert_eq!(answers.len(), 2);

    // A person imported directly into `leaving` cannot exchange an older token or open a bridge
    // session.
    let leaving_old = OlderSession {
        person_id: leaving_id,
        fingerprint: "fp-leaving-1".to_owned(),
        authenticated_at: now - Duration::days(10),
        expires_at: now + Duration::days(300),
    };
    let leaving_ex = store
        .exchange_older_session(ExchangeOlderSession {
            dpop_jkt: None,
            tenant_id: org,
            place_id: org,
            origin: SITE.to_owned(),
            client_id: "northwind-ios".to_owned(),
            client: ClientKind::App,
            sender_binding_hash: None,
            older: leaving_old.clone(),
            keys: ring.clone(),
            idle_ttl: Duration::days(7),
            lifetime: Duration::days(30),
            clock: Arc::new(SystemClock),
        })
        .await
        .unwrap();
    assert!(matches!(
        leaving_ex,
        ExchangeOutcome::Refused(ExchangeRefusal::NotLive)
    ));
    let leaving_bridge = store
        .open_bridge_session(OpenBridgeSession {
            tenant_id: org,
            place_id: org,
            origin: SITE.to_owned(),
            client_id: "northwind-legacy".to_owned(),
            older: leaving_old,
            idle_ttl: Duration::days(7),
            lifetime: Duration::days(30),
            now,
        })
        .await
        .unwrap();
    assert!(matches!(
        leaving_bridge,
        BridgeOpenOutcome::Refused(ExchangeRefusal::NotLive)
    ));

    // Active imported person exchanges an older token, populating both `exchanged_session` and
    // `session`.
    let active_fp = "fp-erase-me-1";
    let active_old = OlderSession {
        person_id: active_id,
        fingerprint: active_fp.to_owned(),
        authenticated_at: now - Duration::days(15),
        expires_at: now + Duration::days(300),
    };
    let ExchangeOutcome::Exchanged(exchanged) = store
        .exchange_older_session(ExchangeOlderSession {
            dpop_jkt: None,
            tenant_id: org,
            place_id: org,
            origin: SITE.to_owned(),
            client_id: "northwind-ios".to_owned(),
            client: ClientKind::App,
            sender_binding_hash: None,
            older: active_old.clone(),
            keys: ring.clone(),
            idle_ttl: Duration::days(7),
            lifetime: Duration::days(30),
            clock: Arc::new(SystemClock),
        })
        .await
        .unwrap()
    else {
        panic!("expected exchange for active imported person to succeed");
    };

    let before_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.exchanged_session WHERE person_id = $1",
    )
    .bind(active_id)
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(before_count, 1);

    // Run full step-by-step erasure for `active_id`.
    let journal = TestJournal::default();
    let eraser = build_eraser(store.db(), journal, Vec::new());
    store.register_steps(eraser.steps(), now).await.unwrap();
    let req_id = Uuid::now_v7();
    store
        .request_erasure(
            ErasureAsk {
                id: req_id,
                person: active_id,
                by: By::Operator,
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    store
        .seal_erasure(
            req_id,
            SealWith {
                kept: active_id,
                joined: Vec::new(),
                people: c("reader"),
                project: BTreeMap::from([(active_id, BTreeMap::new())]),
            },
            now,
        )
        .await
        .unwrap();
    send_and_acknowledge(&store, &eraser, req_id, now)
        .await
        .unwrap();
    let snap = drive_erasure_steps(&store, &eraser, req_id, Duration::minutes(10), now)
        .await
        .unwrap();
    assert!(matches!(snap.erasure.stage, Stage::Erased { .. }));

    // Zero rows left in `exchanged_session` (by person_id OR fingerprint), `session`, or
    // `imported_person`.
    let after_by_person: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.exchanged_session WHERE person_id = $1",
    )
    .bind(active_id)
    .fetch_one(&superuser)
    .await
    .unwrap();
    let after_by_fp: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.exchanged_session WHERE fingerprint = $1",
    )
    .bind(active_fp)
    .fetch_one(&superuser)
    .await
    .unwrap();
    let sessions_left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.session WHERE person_id = $1")
            .bind(active_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    let imported_left: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.imported_person WHERE person_id = $1")
            .bind(active_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(after_by_person, 0, "exchanged_session must be wiped");
    assert_eq!(
        after_by_fp, 0,
        "exchanged_session fingerprint must be wiped"
    );
    assert_eq!(sessions_left, 0, "session must be wiped");
    assert_eq!(imported_left, 0, "imported_person must be wiped");
    assert_eq!(
        store.find_person(active_id).await.unwrap().unwrap().status,
        PersonStatus::Erased
    );

    // Post-erasure exchange and bridge calls are refused.
    let retry_ex = store
        .exchange_older_session(ExchangeOlderSession {
            dpop_jkt: None,
            tenant_id: org,
            place_id: org,
            origin: SITE.to_owned(),
            client_id: "northwind-ios".to_owned(),
            client: ClientKind::App,
            sender_binding_hash: None,
            older: active_old,
            keys: ring,
            idle_ttl: Duration::days(7),
            lifetime: Duration::days(30),
            clock: Arc::new(SystemClock),
        })
        .await
        .unwrap();
    assert!(matches!(
        retry_ex,
        ExchangeOutcome::Refused(ExchangeRefusal::ImportFinished | ExchangeRefusal::NotLive)
    ));
    assert!(
        store
            .check_bridge_session(org, exchanged.session_id, now)
            .await
            .unwrap()
            .is_none()
    );
    let renew = store
        .renew_bridge_session(RenewBridgeSession {
            tenant_id: org,
            session_id: exchanged.session_id,
            origin: SITE.to_owned(),
            idle_ttl: Duration::days(7),
            now,
        })
        .await
        .unwrap();
    assert!(matches!(
        renew,
        BridgeRenewOutcome::Refused(RefreshRefusal::Unknown)
    ));
}

/// erasing a person removes `RegistrationDraft` (`display_name`, `locale`) and
/// `CounterDraft` (`email`, `display_name`, `locale`) rows in `one_time_values` across all
/// organizations for their verified email, without touching drafts belonging to strangers or
/// victims whose email the erased person only held unverified.
#[tokio::test]
async fn erasure_wipes_registration_draft_and_counter_draft_across_orgs_without_touching_unverified_or_strangers()
 {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let superuser = database.superuser().await;
    let org_a = tenant(&store).await;
    let org_b = tenant(&store).await;
    let _owner_a = member(&store, org_a, "owner_a").await;
    let owner_b = member(&store, org_b, "owner_b").await;
    let now = Utc::now().trunc_subsecs(6);

    let owner_b_actor = Actor {
        person_id: owner_b.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    };
    let role_b = store
        .create_role(
            org_b,
            owner_b_actor.into(),
            "ReaderRole".to_owned(),
            vec![auth::MEMBERS_VIEW.to_owned()],
        )
        .await
        .unwrap();

    let alice_email = "alice.draft.erasure@example.org";
    let victim_email = "victim.draft.keep@example.org";
    let stranger_email = "stranger.draft.keep@example.org";

    // Alice belongs only to org_a; she has her own verified email plus an unverified copy of
    // victim_email (testing that unverified contacts cannot wipe victim's drafts in org_b).
    let alice = store
        .create_member(
            NewPerson {
                display_name: Some(NewName {
                    text: "Alice Draft".to_owned(),
                    confirmed: true,
                }),
                contacts: vec![
                    NewContact::imported(Email::parse(alice_email).unwrap().into(), now),
                    NewContact::unverified(Email::parse(victim_email).unwrap().into()),
                ],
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

    // Seed BOTH a role-bearing invitation + RegistrationDraft AND a roleless CounterDraft in org_b
    // for Alice (verified), Victim (unverified on Alice), and Stranger (unrelated).
    let seed_both_drafts = |email_addr: &'static str, name: &'static str, tag: &'static str| {
        let store = store.clone();
        async move {
            let role_inv_id = Uuid::now_v7();
            let role_tok = format!("tok-role-{tag}-{role_inv_id}");
            store
                .onboard_by_actor(
                    owner_b_actor,
                    CounterOnboarding {
                        invitation_id: role_inv_id,
                        tenant_id: org_b,
                        place_id: org_b,
                        email: Email::parse(email_addr).unwrap(),
                        display_name: Some(name.to_owned()),
                        locale: Some("kk".to_owned()),
                        role_id: Some(role_b),
                        requires_second_factor: false,
                        token_hash: role_tok,
                        expires_at: now + Duration::days(3),
                    },
                    now,
                )
                .await
                .unwrap();

            let counter_inv_id = Uuid::now_v7();
            let counter_tok = format!("tok-counter-{tag}-{counter_inv_id}");
            store
                .onboard_by_actor(
                    owner_b_actor,
                    CounterOnboarding {
                        invitation_id: counter_inv_id,
                        tenant_id: org_b,
                        place_id: org_b,
                        email: Email::parse(email_addr).unwrap(),
                        display_name: Some(format!("{name} Counter")),
                        locale: Some("ru".to_owned()),
                        role_id: None,
                        requires_second_factor: false,
                        token_hash: counter_tok.clone(),
                        expires_at: now + Duration::days(3),
                    },
                    now,
                )
                .await
                .unwrap();

            (
                RegistrationDraft::id_hash(role_inv_id),
                CounterDraft::id_hash(&counter_tok),
            )
        }
    };

    let (alice_reg_hash, alice_counter_hash) =
        seed_both_drafts("ALICE.DRAFT.ERASURE@Example.ORG", "Alice Secret Name", "a").await;
    let (victim_reg_hash, victim_counter_hash) =
        seed_both_drafts(victim_email, "Victim Keep Name", "v").await;
    let (stranger_reg_hash, stranger_counter_hash) =
        seed_both_drafts(stranger_email, "Stranger Keep Name", "s").await;

    // Erase Alice completely.
    let journal = TestJournal::default();
    let eraser = build_eraser(store.db(), journal, vec![]);
    store.register_steps(eraser.steps(), now).await.unwrap();
    let base_mark = store.readiness_state().await.unwrap().base_mark;
    let worker_cfg = ErasureWorkerConfig::new(c("reader")).with_expected_base_mark(base_mark);

    store
        .request_erasure(
            ErasureAsk {
                id: Uuid::new_v4(),
                person: alice.person_id,
                by: By::Operator,
                grace: Grace::None,
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    let rep = process_erasure_tick(&store, &eraser, &worker_cfg, now)
        .await
        .unwrap();
    assert_eq!(rep.sealed, 1);
    assert_eq!(rep.stepped, 1);

    // Zero RegistrationDraft or CounterDraft rows with Alice's data remain in one_time_values.
    let alice_drafts_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.one_time_values WHERE id_hash = ANY ($1)",
    )
    .bind(vec![alice_reg_hash, alice_counter_hash])
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(
        alice_drafts_left, 0,
        "erased person's registration_draft and counter_draft must be wiped"
    );

    let alice_pii_left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.one_time_values \
         WHERE payload::text ILIKE '%Alice Secret Name%' OR payload::text ILIKE '%alice.draft.erasure%'",
    )
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(
        alice_pii_left, 0,
        "no draft PII of erased person may remain"
    );

    // Victim's (unverified on Alice) and stranger's drafts must BOTH survive untouched!
    let survivor_drafts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.one_time_values WHERE id_hash = ANY ($1)",
    )
    .bind(vec![
        victim_reg_hash,
        victim_counter_hash,
        stranger_reg_hash,
        stranger_counter_hash,
    ])
    .fetch_one(&superuser)
    .await
    .unwrap();
    assert_eq!(
        survivor_drafts, 4,
        "unverified victim and stranger drafts must survive"
    );
}
