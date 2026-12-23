//! Pre-0.2.0 `pg_dump` / `pg_restore` rehearsal on real PostgreSQL 19.
//!
//! Exercises full custom-format dump and restore into a clean database, proving:
//! 1. `pg_dump --format=custom` + `pg_restore --exit-on-error` preserve schema, partitions,
//!    `FORCE ROW LEVEL SECURITY`, policies, `auth_tenant`/`auth_identity`/`PUBLIC` privileges,
//!    `SECURITY DEFINER search_path`, function comments, and trigger `PUBLIC EXECUTE` revocations
//!    with zero catalog drift even BEFORE `migrate` runs again.
//! 2. `oxi_auth_pg::migrate` is idempotent on the restored database (zero new migrations, zero
//!    errors) and `inspect_access` / `inspect_functions` remain clean.
//! 3. Restored credentials work end to end: Argon2id password verification, TOTP seed unsealing
//!    with the sealing key + live TOTP verification, session check & refresh, audit log and
//!    cross-organization RLS isolation, and fresh post-restore writes.
//! 4. Restoring with `--no-privileges` (managed-cloud ACL strip) fails closed on startup until
//!    `migrate` repairs privileges, policies, and function execution boundaries.

use std::collections::BTreeSet;
use std::process::Command;
use std::sync::Arc;

use chrono::{DateTime, Duration, SubsecRound, TimeDelta, Utc};
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::audit::{
    AuditAbout, AuditActor, AuditEntry, AuditQuery, AuditResult, AuthAuditAction,
};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::clock::{Clock, OsEntropy};
use oxi_auth_core::code::Code;
use oxi_auth_core::consent::{
    DocumentKey, Language, NewVersion, Text, TextDigest, TextLink, VersionLabel,
};
use oxi_auth_core::contact::{Contact, DefaultCountry, Email, Phone};
use oxi_auth_core::invitation::NewInvitation;
use oxi_auth_core::letters::{Occasion, SecurityEvent};
use oxi_auth_core::merge::{AllowMerges, DynMergePolicy};
use oxi_auth_core::password::{PasswordEnrollmentContext, PasswordGate, PasswordHasher};
use oxi_auth_core::people::{NewContact, NewMembership, NewName, NewPerson, PersonNow};
use oxi_auth_core::ports::{
    AcceptanceSpec, AccessKeyStore, Actor, AuditStore, BreachChecker, BreachListKind, BreachLookup,
    ByServer, ConsentStore, ContactStore, CredentialStore, DynBreachChecker, FactorStore,
    InvitationStore, KeyActor, LetterStore, MembershipStore, MergeAgreement, MergeAsker,
    MergeOrder, MergeStore, NewAssignment, NewKeyRequest, NewPersonal, NewService, PeopleStore,
    PlaceSpec, PlaceStore, RoleHolder, RoleStore, ScreenPinStore, ServiceStore, SessionStore,
    SpokenBy, TrustedPlaceStore,
};
use oxi_auth_core::refresh::{RefreshLimits, RefreshRow, RefreshToken};
use oxi_auth_core::rights::{Confirmation, PersonalEffect, auth};
use oxi_auth_core::secret::{SealingKeyRing, SecretString};
use oxi_auth_core::session::{NewSession, RefreshAttempt, RefreshOutcome};
use oxi_auth_core::sign_in::{Network, TrustedPlaces};
use oxi_auth_core::totp::{
    PendingTotpEnrollment, TotpAlgorithm, TotpConfig, TotpEngine, TotpSecret,
};
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_core::{AuthResult, SystemClock};
use sqlx::{AssertSqlSafe, Connection, PgConnection};
use uuid::Uuid;

use super::support::{Database, Target, code, member, run, tenant};
use crate::functions::inspect_functions;
use crate::migrate::Release;
use crate::store::hold_people_here;
use crate::verify::{inspect_access, read_journal, verify_roles};
use crate::{FUNCTIONS, PgAuthStore, Rights, TABLES};

const ALICE_EMAIL: &str = "alice.rehearsal@org-a.example";
const ALICE_PHONE: &str = "+12025550100";
const ALICE_PASSWORD: &str = "restore-rehearsal-passphrase-2026!";
const BOB_EMAIL: &str = "bob.rehearsal@org-b.example";
const SITE: &str = "https://auth.rehearsal.example";

struct CleanBreachChecker;

impl BreachChecker for CleanBreachChecker {
    async fn lookup(&self, _password: &SecretString) -> AuthResult<BreachLookup> {
        Ok(BreachLookup::NotListed)
    }

    fn list_kind(&self) -> BreachListKind {
        BreachListKind::Test
    }
}

struct FixedClock(DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

/// Removes the temporary dump file inside the PostgreSQL 19 container on drop.
struct ContainerDumpGuard {
    container: String,
    path: String,
}

impl Drop for ContainerDumpGuard {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["exec", &self.container, "rm", "-f", &self.path])
            .status();
    }
}

/// Holds live stores above `Database` handles so pools close before `DROP DATABASE`.
struct RehearsalFixture {
    source_store: PgAuthStore,
    target: Target,
    org_a: Uuid,
    org_b: Uuid,
    branch_a: Uuid,
    branch_b: Uuid,
    owner_a_membership: Uuid,
    alice_id: Uuid,
    alice_membership: Uuid,
    bob_id: Uuid,
    bob_membership: Uuid,
    role_a: Uuid,
    alice_session_id: Uuid,
    alice_refresh_token: SecretString,
    bob_session_id: Uuid,
    inv_a_id: Uuid,
    inv_b_id: Uuid,
    net_b_id: Uuid,
    comp_b_id: Uuid,
    svc_b_id: Uuid,
    merged_kept_id: Uuid,
    merged_gone_id: Uuid,
    erased_ghost_id: Uuid,
    sealing_ring: SealingKeyRing,
    refresh_ring: SealingKeyRing,
    doc_key: DocumentKey,
    now: DateTime<Utc>,
    /// Drop `Database` handles last.
    restored: Database,
    restored_no_priv: Database,
    source: Database,
}

impl RehearsalFixture {
    async fn seed() -> Self {
        let target = Target::reader();
        let source = Database::with(&target).await;
        let restored = Database::create().await;
        let restored_no_priv = Database::create().await;
        let source_store = source.connect(&target).await.unwrap();
        let now = Utc::now().trunc_subsecs(6);
        let occasion = Occasion::at(now);

        let org_a = tenant(&source_store).await;
        let org_b = tenant(&source_store).await;
        let owner_a_member = member(&source_store, org_a, "owner_a").await;
        let owner_b_member = member(&source_store, org_b, "owner_b").await;
        let owner_a_actor = Actor {
            person_id: owner_a_member.person_id,
            confirmation: Confirmation::Fresh,
            session: None,
        };
        let owner_b_actor = Actor {
            person_id: owner_b_member.person_id,
            confirmation: Confirmation::Fresh,
            session: None,
        };

        let branch_a = Uuid::now_v7();
        source_store
            .put_places(
                ByServer,
                org_a,
                vec![PlaceSpec {
                    id: branch_a,
                    parent_id: org_a,
                    kind: "branch".to_owned(),
                    name: "West Hub".to_owned(),
                }],
                now,
            )
            .await
            .unwrap();
        let branch_b = Uuid::now_v7();
        source_store
            .put_places(
                ByServer,
                org_b,
                vec![PlaceSpec {
                    id: branch_b,
                    parent_id: org_b,
                    kind: "branch".to_owned(),
                    name: "East Hub".to_owned(),
                }],
                now,
            )
            .await
            .unwrap();

        let role_a = source_store
            .create_role(
                org_a,
                owner_a_actor.into(),
                "CaseLead".to_owned(),
                vec![auth::MEMBERS_VIEW.to_owned()],
            )
            .await
            .unwrap();
        let role_b = source_store
            .create_role(
                org_b,
                owner_b_actor.into(),
                "OrgBLead".to_owned(),
                vec![auth::MEMBERS_VIEW.to_owned()],
            )
            .await
            .unwrap();

        // Hash Alice's real password through PasswordGate + OWASP Argon2id PasswordHasher.
        let gate = PasswordGate::new(
            Arc::from(DynBreachChecker::new_box(CleanBreachChecker)),
            WeakPasswordList::builtin(),
        );
        let alice_secret = SecretString::new(ALICE_PASSWORD);
        let admitted = gate
            .admit(
                &alice_secret,
                &PasswordEnrollmentContext {
                    mfa_enforced: true,
                    contextual_terms: vec![ALICE_EMAIL],
                },
            )
            .await
            .unwrap();
        let alice_hash = PasswordHasher::default()
            .hash_new_password(&admitted)
            .unwrap();

        let kz: DefaultCountry = "KZ".parse().unwrap();
        let alice_member = source_store
            .create_member(
                NewPerson {
                    display_name: Some(NewName {
                        text: "Alice Rehearsal".to_owned(),
                        confirmed: true,
                    }),
                    locale: Some("en".to_owned()),
                    contacts: vec![
                        NewContact::imported(Email::parse(ALICE_EMAIL).unwrap().into(), now),
                        NewContact::imported(Phone::parse(ALICE_PHONE, kz).unwrap().into(), now),
                    ],
                    password_hash: Some(SecretString::new(alice_hash)),
                },
                NewMembership {
                    tenant_id: org_a,
                    requires_second_factor: true,
                    role: None,
                },
                now,
            )
            .await
            .unwrap();

        let bob_member = source_store
            .create_member(
                NewPerson {
                    display_name: Some(NewName {
                        text: "Bob Rehearsal".to_owned(),
                        confirmed: true,
                    }),
                    locale: Some("ru".to_owned()),
                    contacts: vec![NewContact::imported(
                        Email::parse(BOB_EMAIL).unwrap().into(),
                        now,
                    )],
                    password_hash: None,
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

        // Roles & personal permissions.
        source_store
            .assign_role(
                org_a,
                owner_a_actor.into(),
                NewAssignment {
                    holder: RoleHolder::Member(alice_member.membership_id),
                    role_id: role_a,
                    place_id: branch_a,
                    expires_at: None,
                },
            )
            .await
            .unwrap();
        source_store
            .set_personal(
                org_a,
                owner_a_actor.into(),
                NewPersonal {
                    membership_id: alice_member.membership_id,
                    permission: auth::JOURNAL_VIEW.to_owned(),
                    effect: PersonalEffect::Add,
                    place_id: org_a,
                    expires_at: None,
                    reason: Some("backup-rehearsal-auditor".to_owned()),
                },
            )
            .await
            .unwrap();

        // Sealed TOTP credential for Alice.
        let sealing_ring = SealingKeyRing::generate("rehearsal-seal-v1").unwrap();
        let totp_secret = TotpSecret::generate(TotpAlgorithm::Sha1);
        let enrollment_id = Uuid::now_v7();
        let initial_step = u64::try_from(now.timestamp()).unwrap() / 30 - 1;
        source_store
            .stage_pending_totp(PendingTotpEnrollment {
                enrollment_id,
                person_id: alice_member.person_id,
                next_credential_version: 1,
                algorithm: TotpAlgorithm::Sha1,
                encrypted_seed: totp_secret
                    .seal_at_rest(&sealing_ring, "rehearsal-realm", alice_member.person_id, 1)
                    .unwrap(),
                recovery_code_hashes: vec!["rec-hash-1".to_owned(), "rec-hash-2".to_owned()],
                created_at: now,
                expires_at: now + Duration::minutes(10),
            })
            .await
            .unwrap();
        source_store
            .confirm_pending_totp(
                alice_member.person_id,
                enrollment_id,
                initial_step,
                &occasion.clone().of_place(org_a, branch_a),
            )
            .await
            .unwrap();

        // Refresh Alice's membership/person epoch after TOTP/password setup, then open sessions.
        let alice_live = source_store
            .find_member(org_a, alice_member.person_id)
            .await
            .unwrap()
            .unwrap();
        let bob_live = source_store
            .find_member(org_b, bob_member.person_id)
            .await
            .unwrap()
            .unwrap();

        let refresh_ring = SealingKeyRing::generate("rehearsal-refresh-v1").unwrap();
        let alice_session_id = Uuid::now_v7();
        let alice_refresh =
            RefreshRow::open(alice_session_id, SITE.to_owned(), &OsEntropy, now).unwrap();
        let alice_refresh_token = alice_refresh.issue(&refresh_ring).unwrap();
        source_store
            .open_session(NewSession {
                tenant_id: org_a,
                place_id: branch_a,
                membership_id: alice_live.membership_id,
                person_id: alice_live.person_id,
                client: ClientKind::Browser,
                client_id: "web".to_owned(),
                person_epoch: alice_live.person_epoch,
                membership_epoch: alice_live.session_epoch,
                methods: vec!["pwd".to_owned(), "totp".to_owned()],
                device_name: None,
                sender_binding_hash: None,
                dpop_jkt: None,
                refresh: alice_refresh,
                idle_ttl: TimeDelta::days(7),
                lifetime: TimeDelta::days(30),
                new_device: None,
                now,
            })
            .await
            .unwrap();

        let bob_session_id = Uuid::now_v7();
        let bob_refresh =
            RefreshRow::open(bob_session_id, SITE.to_owned(), &OsEntropy, now).unwrap();
        source_store
            .open_session(NewSession {
                tenant_id: org_b,
                place_id: branch_b,
                membership_id: bob_live.membership_id,
                person_id: bob_live.person_id,
                client: ClientKind::Browser,
                client_id: "web".to_owned(),
                person_epoch: bob_live.person_epoch,
                membership_epoch: bob_live.session_epoch,
                methods: vec!["pwd".to_owned()],
                device_name: None,
                sender_binding_hash: None,
                dpop_jkt: None,
                refresh: bob_refresh,
                idle_ttl: TimeDelta::days(7),
                lifetime: TimeDelta::days(30),
                new_device: None,
                now,
            })
            .await
            .unwrap();

        // Explicit audit entries in both organizations.
        for (org, person_id) in [(org_a, alice_live.person_id), (org_b, bob_live.person_id)] {
            source_store
                .record(AuditEntry::new(
                    org,
                    AuthAuditAction::LoginSucceeded.into(),
                    AuditResult::Done,
                    AuditActor::Person { person: person_id },
                    now,
                ))
                .await
                .unwrap();
        }

        // Security letters in both organizations.
        source_store
            .warn_person(
                alice_live.person_id,
                SecurityEvent::NewDevice,
                &occasion.clone().of_place(org_a, branch_a),
            )
            .await
            .unwrap();
        source_store
            .warn_person(
                bob_live.person_id,
                SecurityEvent::NewDevice,
                &occasion.clone().of_place(org_b, branch_b),
            )
            .await
            .unwrap();

        // Consents.
        let doc_key = DocumentKey {
            organization: None,
            code: Code::new("privacy_policy").unwrap(),
        };
        source_store
            .publish_document(
                doc_key.clone(),
                NewVersion {
                    label: VersionLabel::new("v1").unwrap(),
                    in_force_from: now - Duration::hours(1),
                    accept_again: true,
                    lasts_days: None,
                    texts: vec![Text {
                        language: Language::new("en").unwrap(),
                        digest: TextDigest::of(b"rehearsal-privacy-v1"),
                        link: TextLink::new("https://example.org/privacy/v1").unwrap(),
                    }],
                },
            )
            .await
            .unwrap();
        source_store
            .accept(
                alice_live.person_id,
                AcceptanceSpec {
                    document: doc_key.clone(),
                    request: Uuid::now_v7(),
                    version: 1,
                    language: Language::new("en").unwrap(),
                    method: Code::new("checkbox_web").unwrap(),
                },
                SpokenBy::Person,
                &SystemClock,
            )
            .await
            .unwrap();

        // Open invitations in both organizations.
        let inv_a_id = Uuid::now_v7();
        source_store
            .invite(
                ByServer,
                NewInvitation {
                    id: inv_a_id,
                    tenant_id: org_a,
                    place_id: branch_a,
                    email: Email::parse("invitee.a@org-a.example").unwrap(),
                    locale: Some("en".to_owned()),
                    role_id: role_a,
                    requires_second_factor: false,
                    token_hash: format!("inv-a-{inv_a_id}"),
                    invited_by: owner_a_member.membership_id,
                    expires_at: now + Duration::days(3),
                },
                now,
            )
            .await
            .unwrap();
        let inv_b_id = Uuid::now_v7();
        source_store
            .invite(
                ByServer,
                NewInvitation {
                    id: inv_b_id,
                    tenant_id: org_b,
                    place_id: branch_b,
                    email: Email::parse("invitee.b@org-b.example").unwrap(),
                    locale: Some("ru".to_owned()),
                    role_id: role_b,
                    requires_second_factor: false,
                    token_hash: format!("inv-b-{inv_b_id}"),
                    invited_by: owner_b_member.membership_id,
                    expires_at: now + Duration::days(3),
                },
                now,
            )
            .await
            .unwrap();

        // Wave 1 & Wave 2 rooms: screen_pin, trusted_network / trusted_computer,
        // service_client + access_key + access_key_end + operator_key + operator_key_end,
        // person_merge, role_template, and erasure_* + tombstone trigger.
        source_store
            .set_pin(alice_live.person_id, "argon2id-rehearsal-pin-hash", now)
            .await
            .unwrap();

        let _net_a = source_store
            .add_network(
                org_a,
                "198.51.100.0/24".parse::<Network>().unwrap(),
                "OrgA Office".to_owned(),
                Some(owner_a_member.person_id),
                now,
            )
            .await
            .unwrap();
        let net_b = source_store
            .add_network(
                org_b,
                "203.0.113.0/24".parse::<Network>().unwrap(),
                "OrgB Office".to_owned(),
                Some(owner_b_member.person_id),
                now,
            )
            .await
            .unwrap();
        let _comp_a = source_store
            .register_computer(
                org_a,
                "OrgA Desk".to_owned(),
                "rehearsal-comp-hash-a".to_owned(),
                Some(owner_a_member.person_id),
                now,
            )
            .await
            .unwrap();
        let comp_b = source_store
            .register_computer(
                org_b,
                "OrgB Desk".to_owned(),
                "rehearsal-comp-hash-b".to_owned(),
                Some(owner_b_member.person_id),
                now,
            )
            .await
            .unwrap();

        let mut svc_b_id = Uuid::nil();
        for (org, label) in [(org_a, "a"), (org_b, "b")] {
            let svc_id = Uuid::now_v7();
            source_store
                .add_service(
                    org,
                    KeyActor::System,
                    NewService {
                        id: svc_id,
                        client_id: format!("rehearsal-svc-{label}"),
                        name: format!("Rehearsal Service {label}"),
                        audiences: BTreeSet::from(["api".to_owned()]),
                    },
                    &SystemClock,
                )
                .await
                .unwrap();
            let holder = Holder::Service {
                organization: org,
                service: svc_id,
            };
            let issued = source_store
                .issue_access_key(
                    NewKeyRequest {
                        holder,
                        expires_at: None,
                        by: KeyActor::System,
                    },
                    &SystemClock,
                )
                .await
                .unwrap();
            source_store
                .revoke_access_key(holder, issued.row.id, KeyActor::System, &SystemClock)
                .await
                .unwrap();
            if org == org_b {
                svc_b_id = svc_id;
            }
        }
        let operator_key = source_store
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
        source_store
            .revoke_access_key(
                Holder::Operator,
                operator_key.row.id,
                KeyActor::System,
                &SystemClock,
            )
            .await
            .unwrap();

        // Real merge in org_a so `person_merge` and `hold_people` merge-following survive dump.
        let merged_kept = source_store
            .create_member(
                NewPerson {
                    contacts: vec![NewContact::imported(
                        Email::parse("kept.rehearsal@org-a.example").unwrap().into(),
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
        let merged_gone = source_store
            .create_member(
                NewPerson {
                    contacts: vec![NewContact::imported(
                        Email::parse("gone.rehearsal@org-a.example").unwrap().into(),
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
        let allow_merges = DynMergePolicy::new_box(AllowMerges);
        let merge_order = MergeOrder {
            kept: merged_kept.person_id,
            gone: merged_gone.person_id,
            by: MergeAsker::Administrator {
                actor: owner_a_actor,
                second_factor: true,
            },
        };
        let merge_plan = source_store
            .plan_merge(merge_order.clone(), &allow_merges)
            .await
            .unwrap();
        source_store
            .merge(
                merge_order,
                MergeAgreement {
                    shown: merge_plan.draft().fingerprint().clone(),
                    consents: vec![],
                    undo_for: Duration::days(14),
                },
                &allow_merges,
            )
            .await
            .unwrap();

        // Seed erasure tombstone + role_template so `erasure_person` immutability and
        // `oxi_auth_forbid_recreating_erased_person` triggers are exercised across dump/restore.
        let erased_ghost_id = Uuid::now_v7();
        let erasure_id = Uuid::now_v7();
        let erasure_round = Uuid::now_v7();
        let superuser = source.superuser().await;
        run(
            &superuser,
            format!(
                "SET search_path = auth_reader;
                 INSERT INTO role_template (code, name, permissions, version)
                 VALUES ('rehearsal_tpl', 'Rehearsal Template', ARRAY['auth.members.view'], 1)
                 ON CONFLICT (code) DO NOTHING;
                 INSERT INTO erasure_step (name, owner)
                 VALUES ('auth_profile', 'module')
                 ON CONFLICT (name) DO NOTHING;
                 INSERT INTO erasure_request (
                     id, person_id, asked_at, stage, journal_line,
                     receipt_digest, receipt_stored_at, finished_at
                 )
                 VALUES ('{erasure_id}', '{erased_ghost_id}', NOW(), 'erased',
                         '{{}}', 'rehearsal-digest', NOW(), NOW());
                 INSERT INTO erasure_book (erasure_id, round_id, people)
                 VALUES ('{erasure_id}', '{erasure_round}', ARRAY['{erased_ghost_id}'::uuid]);
                 INSERT INTO erasure_step_run (
                     erasure_id, round_id, step_name, state, at, attempt, failures, answered
                 )
                 VALUES ('{erasure_id}', '{erasure_round}', 'auth_profile', 'done', NOW(), 1, 0, TRUE);
                 INSERT INTO erasure_person (person_id, erasure_id)
                 VALUES ('{erased_ghost_id}', '{erasure_id}');"
            ),
        )
        .await;
        superuser.close().await;

        Self {
            source_store,
            target,
            org_a,
            org_b,
            branch_a,
            branch_b,
            owner_a_membership: owner_a_member.membership_id,
            alice_id: alice_live.person_id,
            alice_membership: alice_live.membership_id,
            bob_id: bob_live.person_id,
            bob_membership: bob_live.membership_id,
            role_a,
            alice_session_id,
            alice_refresh_token,
            bob_session_id,
            inv_a_id,
            inv_b_id,
            net_b_id: net_b.id,
            comp_b_id: comp_b.id,
            svc_b_id,
            merged_kept_id: merged_kept.person_id,
            merged_gone_id: merged_gone.person_id,
            erased_ghost_id,
            sealing_ring,
            refresh_ring,
            doc_key,
            now,
            restored,
            restored_no_priv,
            source,
        }
    }
}

fn pg_dump_custom(container: &str, db_name: &str, dump_path: &str) {
    let out = Command::new("docker")
        .args([
            "exec",
            container,
            "pg_dump",
            "--format=custom",
            "--no-password",
            "--username=postgres",
            "--dbname",
            db_name,
            "--file",
            dump_path,
        ])
        .output()
        .expect("spawn docker exec pg_dump");
    assert!(
        out.status.success(),
        "pg_dump failed ({:?}):\nSTDOUT: {}\nSTDERR: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn pg_restore_custom(container: &str, db_name: &str, dump_path: &str, extra_args: &[&str]) {
    let mut cmd = Command::new("docker");
    cmd.args([
        "exec",
        container,
        "pg_restore",
        "--no-password",
        "--username=postgres",
        "--exit-on-error",
        "--dbname",
        db_name,
    ]);
    cmd.args(extra_args);
    cmd.arg(dump_path);
    let out = cmd.output().expect("spawn docker exec pg_restore");
    assert!(
        out.status.success(),
        "pg_restore {:?} failed ({:?}):\nSTDOUT: {}\nSTDERR: {}",
        extra_args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// Assert zero drift in migration journal, roles, table/column/schema/partition privileges,
/// RLS policies, SECURITY DEFINER functions, and trigger function `search_path` / `PUBLIC EXECUTE`.
async fn assert_catalog_and_access_clean(db: &Database, target: &Target, phase: &str) {
    let mut conn = PgConnection::connect_with(&db.options("postgres"))
        .await
        .unwrap();
    // Match the search_path used by `migrate` and `AuthDb::identity_read` so `pg_get_expr`
    // deparses intra-schema policy references (such as `person` -> `membership`) identically.
    sqlx::query("SELECT set_config('search_path', $1, false)")
        .bind(target.schema.search_path())
        .execute(&mut conn)
        .await
        .unwrap();

    let journal = read_journal(&mut conn, &target.schema, Release::current())
        .await
        .unwrap();
    assert!(
        journal.findings.is_empty() && !journal.database_is_newer,
        "{phase}: journal drift: {journal:?}"
    );

    verify_roles(&mut conn, &target.schema, &target.rule)
        .await
        .unwrap_or_else(|err| panic!("{phase}: verify_roles failed: {err}"));

    let access_findings = inspect_access(
        &mut conn,
        &target.schema,
        &target.rule,
        Release::current(),
        false,
    )
    .await
    .unwrap();
    assert!(
        access_findings.is_empty(),
        "{phase}: inspect_access drift: {access_findings:#?}"
    );

    let fn_findings = inspect_functions(&mut conn, &target.schema, &target.rule, FUNCTIONS, false)
        .await
        .unwrap();
    assert!(
        fn_findings.is_empty(),
        "{phase}: inspect_functions drift: {fn_findings:#?}"
    );

    // Every module function (including trigger functions like `oxi_auth_forbid_append_only_mutation`)
    // MUST retain pinned `search_path` and revoked `PUBLIC EXECUTE` after restore!
    let unsafe_procs: Vec<(String, Option<Vec<String>>, bool)> = sqlx::query_as(
        r#"
        SELECT
            p.proname::text,
            p.proconfig,
            has_function_privilege('public', p.oid, 'EXECUTE')
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = $1
          AND (
              has_function_privilege('public', p.oid, 'EXECUTE')
              OR p.proconfig IS NULL
              OR NOT EXISTS (
                  SELECT 1 FROM unnest(p.proconfig) cfg
                  WHERE cfg LIKE 'search\_path=%'
              )
          )
        "#,
    )
    .bind(target.schema.as_str())
    .fetch_all(&mut conn)
    .await
    .unwrap();
    assert!(
        unsafe_procs.is_empty(),
        "{phase}: functions lost search_path or gained PUBLIC EXECUTE after restore: {unsafe_procs:?}"
    );
    let present_procs: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT p.proname::text
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = $1
        "#,
    )
    .bind(target.schema.as_str())
    .fetch_all(&mut conn)
    .await
    .unwrap();
    for required_fn in [
        "audit_rotate",
        "hold_people",
        "rollback_imported_people",
        "oxi_auth_forbid_append_only_mutation",
        "oxi_auth_forbid_recreating_erased_person",
    ] {
        assert!(
            present_procs.iter().any(|name| name == required_fn),
            "{phase}: missing module function {required_fn} after restore (found {present_procs:?})"
        );
    }

    conn.close().await.unwrap();
}

#[tokio::test]
async fn pg_dump_custom_and_pg_restore_preserve_rls_privileges_functions_sealing_and_runtime_operations()
 {
    let fx = RehearsalFixture::seed().await;
    let container = fx.source.container_name().to_owned();
    let dump_path = format!("/tmp/oxi-auth-rehearsal-{}.dump", Uuid::now_v7().simple());
    let _dump_guard = ContainerDumpGuard {
        container: container.clone(),
        path: dump_path.clone(),
    };

    // 1. Real custom-format pg_dump from populated source DB -> real pg_restore into clean DB.
    pg_dump_custom(&container, fx.source.name(), &dump_path);
    pg_restore_custom(&container, fx.restored.name(), &dump_path, &[]);

    // 2. BEFORE running `migrate`, prove pg_dump/pg_restore preserved all RLS, privileges,
    //    SECURITY DEFINER search_path + comments, and trigger PUBLIC EXECUTE revocations cleanly,
    //    and that `AuthDb::connect` opens immediately without needing any repair!
    assert_catalog_and_access_clean(&fx.restored, &fx.target, "immediately after pg_restore").await;
    let pre_migrate_store = fx
        .restored
        .connect(&fx.target)
        .await
        .expect("AuthDb::connect must succeed immediately after full pg_restore");
    pre_migrate_store.close().await;

    // 3. Re-running `migrate` on the restored DB MUST be completely idempotent (0 new migrations).
    let report = fx.restored.migrate(&fx.target).await;
    assert!(
        report.applied.is_empty(),
        "migrate must be idempotent after restore: {report:?}"
    );
    assert!(!report.database_is_newer);
    assert!(report.unmentioned_permissions.is_empty());
    assert_catalog_and_access_clean(&fx.restored, &fx.target, "after idempotent migrate").await;

    // 4. Connect runtime non-superuser `PgAuthStore` to the restored DB and verify sign-in,
    //    TOTP unsealing, sessions, data preservation, RLS isolation, and post-restore writes.
    let restored_store = fx.restored.connect(&fx.target).await.unwrap();

    // 4a. Existing user authenticates by password (Argon2id verification against restored hash).
    let alice_email: Contact = Email::parse(ALICE_EMAIL).unwrap().into();
    let subject = restored_store
        .find_for_password(fx.org_a, &alice_email)
        .await
        .unwrap()
        .expect("Alice must be found by verified email after restore");
    assert_eq!(subject.member.person_id, fx.alice_id);
    let stored_pw = subject.password.expect("Alice password hash must survive");
    PasswordHasher::default()
        .verify_password(
            &SecretString::new(ALICE_PASSWORD),
            stored_pw.hash.expose_secret(),
        )
        .expect("Alice password must verify cleanly after restore");
    assert!(
        PasswordHasher::default()
            .verify_password(
                &SecretString::new("wrong-password-after-restore"),
                stored_pw.hash.expose_secret(),
            )
            .is_err(),
        "wrong password must be rejected after restore"
    );

    // 4b. Existing user authenticates by TOTP (unsealing encrypted seed with the sealing key).
    let active_totp = restored_store
        .get_active_totp(fx.alice_id)
        .await
        .unwrap()
        .expect("Alice active TOTP credential must survive restore");
    let unsealed_secret = TotpSecret::open_from_rest(
        &fx.sealing_ring,
        &active_totp.encrypted_seed,
        "rehearsal-realm",
        fx.alice_id,
        active_totp.credential_version,
        fx.now + Duration::seconds(60),
    )
    .expect("sealed TOTP seed must unseal cleanly with sealing key after restore");
    let totp_time = fx.now + Duration::seconds(60);
    let engine = TotpEngine::new(TotpConfig::new("rehearsal", TotpAlgorithm::Sha1).unwrap());
    let live_code = engine.generate_code(&unsealed_secret, totp_time).unwrap();
    let matched_step = engine
        .verify_code_pure(
            &unsealed_secret,
            &live_code,
            totp_time,
            active_totp.last_accepted_step,
        )
        .expect("live TOTP code must verify against unsealed restored seed");
    restored_store
        .record_totp_step_durable(fx.alice_id, active_totp.credential_version, matched_step)
        .await
        .unwrap();

    // 4c. Restored session is live and rotates cleanly via refresh_session.
    let live_session = restored_store
        .check_session(
            fx.org_a,
            fx.alice_session_id,
            fx.now + Duration::seconds(30),
        )
        .await
        .unwrap()
        .expect("Alice session must stay live after restore");
    assert_eq!(live_session.person_id, fx.alice_id);
    let refreshed = restored_store
        .refresh_session(RefreshAttempt {
            token: RefreshToken::parse(&fx.alice_refresh_token).unwrap(),
            origin: SITE.to_owned(),
            sender_binding_hash: None,
            unlock: None,
            dpop_jkt: None,
            keys: fx.refresh_ring.clone(),
            limits: RefreshLimits::default(),
            idle_ttl: TimeDelta::days(7),
            clock: Arc::new(FixedClock(fx.now + Duration::seconds(30))),
            client_address: None,
            trusted_computer_hash: None,
            trusted_places: TrustedPlaces::default(),
        })
        .await
        .unwrap();
    assert!(
        matches!(refreshed, RefreshOutcome::Renewed(_)),
        "Alice refresh token must rotate cleanly after restore: {refreshed:?}"
    );

    // 4d. Contacts, screen_pin, trusted places, roles, consents, invitations, security_letter,
    //     and audit_log all survived.
    let alice_pin = restored_store
        .find_pin(fx.alice_id)
        .await
        .unwrap()
        .expect("Alice screen_pin must survive restore");
    assert_eq!(
        alice_pin.hash.expose_secret(),
        "argon2id-rehearsal-pin-hash"
    );
    assert_eq!(
        restored_store
            .list_active_networks(fx.org_a)
            .await
            .unwrap()
            .len(),
        1,
        "org_a trusted_network must survive restore"
    );
    assert_eq!(
        restored_store
            .list_active_computers(fx.org_a)
            .await
            .unwrap()
            .len(),
        1,
        "org_a trusted_computer must survive restore"
    );

    let alice_contacts = restored_store.contacts_of(fx.alice_id).await.unwrap();
    assert_eq!(alice_contacts.len(), 2, "Alice email + phone must survive");
    let alice_consents = restored_store.consents_of(fx.alice_id).await.unwrap();
    assert_eq!(
        alice_consents.entries().count(),
        1,
        "Alice consent record must survive"
    );
    let audit_a = restored_store
        .read_audit(fx.org_a, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    let audit_b = restored_store
        .read_audit(fx.org_b, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    assert!(
        audit_a.iter().any(|row| row.actor_id == Some(fx.alice_id))
            && !audit_a.iter().any(|row| row.actor_id == Some(fx.bob_id)),
        "org_a audit log must contain Alice and zero Bob records"
    );
    assert!(
        audit_b.iter().any(|row| row.actor_id == Some(fx.bob_id))
            && !audit_b.iter().any(|row| row.actor_id == Some(fx.alice_id)),
        "org_b audit log must contain Bob and zero Alice records"
    );
    let letters = restored_store
        .take_letters(fx.now + Duration::seconds(1), 10)
        .await
        .unwrap();
    assert!(
        letters.iter().any(|l| l.person_id == fx.alice_id)
            && letters.iter().any(|l| l.person_id == fx.bob_id),
        "security_letter rows for both orgs must survive restore"
    );

    // 4e. Own org_a data (roles, personal permissions, invitations) survived AND cross-org RLS
    //     isolation & closed secret tables hold under tenant role.
    let mut tx = restored_store.db().tenant_write(fx.org_a).await.unwrap();
    let own_role_assignments: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM role_assignment WHERE membership_id = $1 AND role_id = $2",
    )
    .bind(fx.alice_membership)
    .bind(fx.role_a)
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert_eq!(
        own_role_assignments, 1,
        "Alice role assignment must survive restore"
    );
    let own_personal_perms: i64 =
        sqlx::query_scalar("SELECT count(*) FROM personal_permission WHERE membership_id = $1")
            .bind(fx.alice_membership)
            .fetch_one(tx.conn())
            .await
            .unwrap();
    assert_eq!(
        own_personal_perms, 1,
        "Alice personal permission must survive restore"
    );
    let own_invitation: i64 =
        sqlx::query_scalar("SELECT count(*) FROM invitation WHERE id = $1 AND email IS NOT NULL")
            .bind(fx.inv_a_id)
            .fetch_one(tx.conn())
            .await
            .unwrap();
    assert_eq!(own_invitation, 1, "org_a invitation must survive restore");
    for (table, foreign_id) in [
        ("place", fx.branch_b),
        ("membership", fx.bob_membership),
        ("session", fx.bob_session_id),
        ("invitation", fx.inv_b_id),
        ("trusted_network", fx.net_b_id),
        ("trusted_computer", fx.comp_b_id),
        ("service_client", fx.svc_b_id),
    ] {
        let foreign_rows: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE id = $1"
        )))
        .bind(foreign_id)
        .fetch_one(tx.conn())
        .await
        .unwrap();
        assert_eq!(
            foreign_rows, 0,
            "tenant org_a must see 0 rows of org_b in {table} after restore"
        );
    }
    let foreign_audit_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE tenant_id = $1")
            .bind(fx.org_b)
            .fetch_one(tx.conn())
            .await
            .unwrap();
    assert_eq!(
        foreign_audit_rows, 0,
        "tenant org_a must see 0 rows of org_b in audit_log after restore"
    );
    // Cross-tenant INSERT must be rejected by RLS WITH CHECK (`42501`).
    sqlx::raw_sql("SAVEPOINT sp_rls_insert")
        .execute(tx.conn())
        .await
        .unwrap();
    let cross_insert = sqlx::query(
        "INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name) \
         VALUES ($1, $2, $2, ARRAY[$2::uuid], 'branch', 'CrossTenant')",
    )
    .bind(Uuid::now_v7())
    .bind(fx.org_b)
    .execute(tx.conn())
    .await;
    assert_eq!(
        code(cross_insert),
        "42501",
        "cross-tenant INSERT must fail with 42501 after restore"
    );
    sqlx::raw_sql("ROLLBACK TO SAVEPOINT sp_rls_insert")
        .execute(tx.conn())
        .await
        .unwrap();

    // `hold_people` SECURITY DEFINER works cleanly under tenant role after restore, resolves
    // merged records inside org_a, and hides foreign org_b people completely.
    let held = hold_people_here(&mut tx, &[fx.alice_id, fx.merged_gone_id, fx.bob_id])
        .await
        .unwrap();
    assert_eq!(
        held.get(&fx.alice_id),
        Some(&PersonNow::Same { blocked: false })
    );
    assert_eq!(
        held.get(&fx.merged_gone_id),
        Some(&PersonNow::Merged {
            into: fx.merged_kept_id,
            blocked: false,
        })
    );
    assert!(
        !held.contains_key(&fx.bob_id),
        "hold_people must never leak org_b person after restore"
    );

    // Closed secret tables (`Rights::None`) must reject SELECT with `42501`.
    for secret_table in TABLES
        .iter()
        .filter(|t| t.tenant == Rights::None)
        .map(|t| t.name)
    {
        sqlx::raw_sql("SAVEPOINT sp_secret")
            .execute(tx.conn())
            .await
            .unwrap();
        let probe = sqlx::query(AssertSqlSafe(format!(
            "SELECT 1 FROM {secret_table} LIMIT 1"
        )))
        .fetch_optional(tx.conn())
        .await;
        assert_eq!(
            code(probe),
            "42501",
            "closed table {secret_table} must stay inaccessible to tenant after restore"
        );
        sqlx::raw_sql("ROLLBACK TO SAVEPOINT sp_secret")
            .execute(tx.conn())
            .await
            .unwrap();
    }
    tx.rollback().await.unwrap();

    // 4e-bis. Erasure tombstone trigger (`oxi_auth_forbid_recreating_erased_person`) still rejects
    //         recreating an erased person_id (`23505`) after restore!
    let mut id_tx = restored_store.db().identity_write().await.unwrap();
    let recreate_err = sqlx::query("INSERT INTO person (id) VALUES ($1)")
        .bind(fx.erased_ghost_id)
        .execute(id_tx.conn())
        .await;
    assert_eq!(
        code(recreate_err),
        "23505",
        "oxi_auth_forbid_recreating_erased_person trigger must fire after restore"
    );
    id_tx.rollback().await.unwrap();

    // 4f. Fresh records can be created cleanly on the restored DB (member, session, audit,
    //     consent, invitation, security_letter).
    let post_now = fx.now + Duration::minutes(5);
    let carol = restored_store
        .create_member(
            NewPerson {
                display_name: Some(NewName {
                    text: "Carol PostRestore".to_owned(),
                    confirmed: true,
                }),
                locale: Some("en".to_owned()),
                contacts: vec![NewContact::imported(
                    Email::parse("carol.post@org-a.example").unwrap().into(),
                    post_now,
                )],
                password_hash: None,
            },
            NewMembership {
                tenant_id: fx.org_a,
                requires_second_factor: false,
                role: None,
            },
            post_now,
        )
        .await
        .unwrap();
    let carol_sid = Uuid::now_v7();
    let carol_refresh = RefreshRow::open(carol_sid, SITE.to_owned(), &OsEntropy, post_now).unwrap();
    restored_store
        .open_session(NewSession {
            tenant_id: fx.org_a,
            place_id: fx.branch_a,
            membership_id: carol.membership_id,
            person_id: carol.person_id,
            client: ClientKind::Browser,
            client_id: "web".to_owned(),
            person_epoch: carol.person_epoch,
            membership_epoch: carol.session_epoch,
            methods: vec!["code".to_owned()],
            device_name: None,
            sender_binding_hash: None,
            dpop_jkt: None,
            refresh: carol_refresh,
            idle_ttl: TimeDelta::days(1),
            lifetime: TimeDelta::days(7),
            new_device: None,
            now: post_now,
        })
        .await
        .unwrap();
    assert!(
        restored_store
            .check_session(fx.org_a, carol_sid, post_now + Duration::seconds(1))
            .await
            .unwrap()
            .is_some()
    );
    restored_store
        .accept(
            carol.person_id,
            AcceptanceSpec {
                document: fx.doc_key.clone(),
                request: Uuid::now_v7(),
                version: 1,
                language: Language::new("en").unwrap(),
                method: Code::new("checkbox_web").unwrap(),
            },
            SpokenBy::Person,
            &SystemClock,
        )
        .await
        .unwrap();
    let post_inv = Uuid::now_v7();
    restored_store
        .invite(
            ByServer,
            NewInvitation {
                id: post_inv,
                tenant_id: fx.org_a,
                place_id: fx.branch_a,
                email: Email::parse("post.invite@org-a.example").unwrap(),
                locale: Some("en".to_owned()),
                role_id: fx.role_a,
                requires_second_factor: false,
                token_hash: format!("post-inv-{post_inv}"),
                invited_by: fx.owner_a_membership,
                expires_at: post_now + Duration::days(3),
            },
            post_now,
        )
        .await
        .unwrap();
    restored_store
        .warn_person(
            carol.person_id,
            SecurityEvent::PasswordChanged,
            &Occasion::at(post_now).of_place(fx.org_a, fx.branch_a),
        )
        .await
        .unwrap();
    restored_store
        .record(AuditEntry::new(
            fx.org_a,
            AuthAuditAction::LoginSucceeded.into(),
            AuditResult::Done,
            AuditActor::Person {
                person: carol.person_id,
            },
            post_now,
        ))
        .await
        .unwrap();

    let alice_view = restored_store
        .find_member(fx.org_a, fx.alice_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice_view.person_id, fx.alice_id);
    restored_store.close().await;

    // 5. Managed-cloud ACL-strip rehearsal: `pg_restore --no-privileges` MUST fail closed on
    //    startup until `migrate` repairs all rights, RLS policies, and function ACLs!
    pg_restore_custom(
        &container,
        fx.restored_no_priv.name(),
        &dump_path,
        &["--no-privileges"],
    );
    assert!(
        fx.restored_no_priv.connect(&fx.target).await.is_err(),
        "restored DB without privileges must fail closed before migrate repairs access"
    );
    let repair_report = fx.restored_no_priv.migrate(&fx.target).await;
    assert!(
        repair_report.applied.is_empty(),
        "repair migrate must apply 0 new migrations: {repair_report:?}"
    );
    assert_catalog_and_access_clean(
        &fx.restored_no_priv,
        &fx.target,
        "after migrate repairs --no-privileges restore",
    )
    .await;
    let repaired_store = fx.restored_no_priv.connect(&fx.target).await.unwrap();
    assert!(
        repaired_store
            .find_for_password(fx.org_a, &alice_email)
            .await
            .unwrap()
            .is_some(),
        "repaired restored DB must serve restored users cleanly"
    );
    let mut repaired_id_tx = repaired_store.db().identity_write().await.unwrap();
    let repaired_recreate = sqlx::query("INSERT INTO person (id) VALUES ($1)")
        .bind(fx.erased_ghost_id)
        .execute(repaired_id_tx.conn())
        .await;
    assert_eq!(
        code(repaired_recreate),
        "23505",
        "oxi_auth_forbid_recreating_erased_person trigger must still fire after --no-privileges + migrate repair"
    );
    repaired_id_tx.rollback().await.unwrap();
    repaired_store.close().await;
    fx.source_store.close().await;
}
