//! End-to-end (merge/separation) × (erasure/post-restore replay) tests on real
//! PostgreSQL 19.
//!
//! Proves that [`MergeLedgerHook`] reads the real `person_merge` ledger and executes the real
//! separation pipeline before erasure steps run during post-restore recovery — returning contacts,
//! external accounts, memberships, roles, personal permissions, and limits (and keeping passwords,
//! passkeys, TOTP, and consents alive) for the surviving record while completely erasing the target
//! record, even after `undo_until` has expired, across chains of merges, and when `kept` was
//! `leaving` in the backup.

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, Mutex};

use chrono::{DateTime, Duration, SubsecRound, Utc};
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::clock::OsEntropy;
use oxi_auth_core::consent::{
    DocumentKey, Language, NewVersion, Text, TextDigest, TextLink, VersionLabel,
};
use oxi_auth_core::contact::Email;
use oxi_auth_core::erasure::{BaseMark, By, Grace, Readiness, SealWith, readiness};
use oxi_auth_core::external::{ExternalAccount, ExternalProfile, ExternalVisit, PersonHere};
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::invitation::NewInvitation;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::merge::{AllowMerges, DynMergePolicy, MergeLink};
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::people::{
    EntranceUse, Member, NewContact, NewMembership, NewName, NewPerson, StartingRole,
};
use oxi_auth_core::ports::{
    AcceptanceSpec, Actor, AuditStore, ByServer, ConsentStore, ContactStore, CredentialStore,
    ErasureAsk, ErasureStore, FactorStore, InvitationStore, MembershipStore, MergeAgreement,
    MergeAsker, MergeOrder, MergeStore, NewAssignment, NewPersonal, OutboxStore, PeopleStore,
    RoleHolder, RoleStore, SessionStore, SpokenBy,
};
use oxi_auth_core::refresh::RefreshRow;
use oxi_auth_core::rights::{Confirmation, PersonStatus, PersonalEffect, auth};
use oxi_auth_core::secret::{SealingKeyRing, SecretString};
use oxi_auth_core::session::NewSession;
use oxi_auth_core::totp::{PendingTotpEnrollment, TotpAlgorithm, TotpSecret};
use oxi_auth_core::{AuthResult, SystemClock};
use serde_json::json;
use uuid::Uuid;

use super::{ProjectStep, ProjectStepMode, TestJournal, build_eraser, c, target_with_agent_work};
use crate::PgAuthStore;
use crate::database_tests::support::{Database, email, member, role_names, tenant};
use crate::db::{AuthTx, Identity};
use crate::store::{
    MergeLedgerHook, ReplayMergeHook, add_member, check_journal_for_readiness, drive_erasure_steps,
    run_recovery, send_and_acknowledge,
};

fn allowed() -> &'static DynMergePolicy<'static> {
    static RULE: LazyLock<Box<DynMergePolicy<'static>>> =
        LazyLock::new(|| DynMergePolicy::new_box(AllowMerges));
    &RULE
}

fn admin(owner: Uuid) -> MergeAsker {
    MergeAsker::Administrator {
        actor: Actor {
            person_id: owner,
            confirmation: Confirmation::Fresh,
            session: None,
        },
        second_factor: true,
    }
}

async fn merge_as_admin(
    store: &PgAuthStore,
    owner: Uuid,
    kept: Uuid,
    gone: Uuid,
    undo_for: Duration,
) -> Uuid {
    let order = MergeOrder {
        kept,
        gone,
        by: admin(owner),
    };
    let plan = store.plan_merge(order.clone(), allowed()).await.unwrap();
    let agreement = MergeAgreement {
        shown: plan.draft().fingerprint().clone(),
        consents: vec![],
        undo_for,
    };
    store
        .merge(order, agreement, allowed())
        .await
        .unwrap()
        .record
        .id
}

async fn separate_as_admin(store: &PgAuthStore, owner: Uuid, merge_id: Uuid) {
    let by = admin(owner);
    let plan = store.plan_separation(merge_id, by.clone()).await.unwrap();
    store
        .separate(merge_id, by, plan.fingerprint().clone())
        .await
        .unwrap();
}

async fn add_totp_and_passkey(
    store: &PgAuthStore,
    person_id: Uuid,
    label: &str,
    now: DateTime<Utc>,
) {
    let ring = SealingKeyRing::generate("test-k1").unwrap();
    let secret = TotpSecret::from_bytes(vec![0x11_u8; 20]).unwrap();
    let encrypted_seed = secret
        .seal_at_rest(&ring, "pg-test-realm", person_id, 1)
        .unwrap();
    let enrollment_id = Uuid::now_v7();
    store
        .stage_pending_totp(PendingTotpEnrollment {
            enrollment_id,
            person_id,
            next_credential_version: 1,
            algorithm: TotpAlgorithm::Sha1,
            encrypted_seed,
            recovery_code_hashes: vec![format!("rec-hash-{label}")],
            created_at: now,
            expires_at: now + Duration::minutes(10),
        })
        .await
        .unwrap();
    let occasion = Occasion::at(now);
    store
        .confirm_pending_totp(person_id, enrollment_id, 100, &occasion)
        .await
        .unwrap();
    store
        .add_passkey(
            PasskeyRecord {
                id: Uuid::now_v7(),
                person_id,
                rp_id: "app.example".to_owned(),
                credential_id: format!("cred-{label}"),
                credential_json: json!({"id": format!("cred-{label}")}),
                sign_count: 1,
                backup_eligible: true,
                backup_state: false,
                label: format!("Key of {label}"),
                created_at: now,
                last_used_at: None,
                revoked_at: None,
            },
            &occasion,
        )
        .await
        .unwrap();
}

async fn open_live_session(store: &PgAuthStore, member: &Member, now: DateTime<Utc>) -> Uuid {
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
            tenant_id: member.tenant_id,
            place_id: member.tenant_id,
            membership_id: member.membership_id,
            person_id: member.person_id,
            client: ClientKind::Browser,
            client_id: "web".to_owned(),
            person_epoch: member.person_epoch,
            membership_epoch: member.session_epoch,
            methods: vec!["pwd".to_owned(), "totp".to_owned()],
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
    session_id
}

async fn publish_and_accept_consent(
    store: &PgAuthStore,
    person_id: Uuid,
    doc_code: &str,
    now: DateTime<Utc>,
) {
    let doc = DocumentKey {
        organization: None,
        code: c(doc_code),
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
                    digest: TextDigest::of(doc_code.as_bytes()),
                    link: TextLink::new(format!("https://example.org/{doc_code}")).unwrap(),
                }],
            },
        )
        .await
        .unwrap();
    store
        .accept(
            person_id,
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
}

/// Real PostgreSQL 19 end-to-end test for finding (merge × erasure recovery):
/// - Dave and Alice really merge (Dave's verified email, Google account, shared-org roles
///   & personal permissions, `requires_second_factor`, and Dave-only org membership move to Alice);
/// - A real PostgreSQL backup copy is cloned via `CREATE DATABASE ... TEMPLATE` (with RAII Drop
///   reaper);
/// - In production after the backup, Dave and Alice separate and ONLY Alice is erased;
/// - Recovery replays the journal on the restored backup AFTER `undo_until` has expired (+45 days):
///   `MergeLedgerHook` calls the real separation pipeline, returning all of Dave's data
///   before Alice's erasure steps run;
/// - After recovery, Dave still signs in with his email and password (and via his Google account),
///   keeps his passkey, TOTP, consent dossier, shared-org role & `requires_second_factor`, and his
///   own-org membership; Alice's data is completely erased and `person_merge` contains zero PII.
#[tokio::test]
async fn real_merge_backup_restore_undoes_crossing_merge_and_preserves_dave_while_erasing_alice() {
    let target = target_with_agent_work();
    let live_db = Database::with(&target).await;
    let store = live_db.connect(&target).await.unwrap();
    let shared_org = tenant(&store).await;
    let dave_only_org = tenant(&store).await;
    let now = Utc::now().trunc_subsecs(6);
    let occasion = Occasion::at(now);

    // One owner across both organizations so the administrator can merge and separate cleanly.
    let owner = member(&store, shared_org, "owner").await;
    {
        let mut tx = store.db().identity_write().await.unwrap();
        let added = add_member(
            &mut tx,
            owner.person_id,
            NewMembership {
                tenant_id: dave_only_org,
                requires_second_factor: false,
                role: Some(StartingRole::OwnerByServer),
            },
            now,
        )
        .await;
        tx.finish(added).await.unwrap();
    }
    let owner_actor = Actor {
        person_id: owner.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();

    // Create Alice (in shared_org) and Dave (in shared_org with requires_second_factor = true AND
    // in dave_only_org).
    let alice_hash = "argon2id-alice-secret-hash";
    let dave_hash = "argon2id-dave-secret-hash";
    let alice = store
        .create_member(
            NewPerson {
                display_name: Some(NewName {
                    text: "Alice Wonder".to_owned(),
                    confirmed: true,
                }),
                locale: Some("kk".to_owned()),
                contacts: vec![NewContact::imported(email("alice"), now)],
                password_hash: Some(SecretString::from(alice_hash)),
            },
            NewMembership {
                tenant_id: shared_org,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    let dave_shared = store
        .create_member(
            NewPerson {
                display_name: Some(NewName {
                    text: "Dave Survivor".to_owned(),
                    confirmed: true,
                }),
                locale: Some("en".to_owned()),
                contacts: vec![NewContact::imported(email("dave"), now)],
                password_hash: Some(SecretString::from(dave_hash)),
            },
            NewMembership {
                tenant_id: shared_org,
                requires_second_factor: true,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    let dave_own = {
        let mut tx = store.db().identity_write().await.unwrap();
        let added = add_member(
            &mut tx,
            dave_shared.person_id,
            NewMembership {
                tenant_id: dave_only_org,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await;
        tx.finish(added).await.unwrap()
    };

    // Both Alice and Dave have TOTP, passkey, Google external account, consents, roles, personal
    // permissions, open invitations, and live sessions.
    add_totp_and_passkey(&store, alice.person_id, "alice", now).await;
    add_totp_and_passkey(&store, dave_shared.person_id, "dave", now).await;

    let alice_google = ExternalAccount {
        provider_kind: OAuthProviderKind::Google,
        issuer: "https://accounts.google.com".to_owned(),
        subject: "sub-alice-001".to_owned(),
    };
    let dave_google = ExternalAccount {
        provider_kind: OAuthProviderKind::Google,
        issuer: "https://accounts.google.com".to_owned(),
        subject: "sub-dave-002".to_owned(),
    };
    store
        .link_external(
            PersonHere {
                person_id: alice.person_id,
                tenant_id: shared_org,
                session: None,
            },
            &alice_google,
            &occasion,
        )
        .await
        .unwrap();
    store
        .link_external(
            PersonHere {
                person_id: dave_shared.person_id,
                tenant_id: shared_org,
                session: None,
            },
            &dave_google,
            &occasion,
        )
        .await
        .unwrap();

    publish_and_accept_consent(&store, alice.person_id, "alice_terms", now).await;
    publish_and_accept_consent(&store, dave_shared.person_id, "dave_terms", now).await;

    let role_alice = store
        .create_role(
            shared_org,
            owner_actor,
            "AliceRole".to_owned(),
            vec![auth::MEMBERS_VIEW.to_owned()],
        )
        .await
        .unwrap();
    let role_dave_shared = store
        .create_role(
            shared_org,
            owner_actor,
            "DaveSharedRole".to_owned(),
            vec![auth::MEMBERS_VIEW.to_owned()],
        )
        .await
        .unwrap();
    let role_dave_own = store
        .create_role(
            dave_only_org,
            owner_actor,
            "DaveOwnRole".to_owned(),
            vec![auth::MEMBERS_VIEW.to_owned()],
        )
        .await
        .unwrap();
    store
        .assign_role(
            shared_org,
            owner_actor,
            NewAssignment {
                holder: RoleHolder::Member(alice.membership_id),
                role_id: role_alice,
                place_id: shared_org,
                expires_at: None,
            },
        )
        .await
        .unwrap();
    store
        .assign_role(
            shared_org,
            owner_actor,
            NewAssignment {
                holder: RoleHolder::Member(dave_shared.membership_id),
                role_id: role_dave_shared,
                place_id: shared_org,
                expires_at: None,
            },
        )
        .await
        .unwrap();
    store
        .assign_role(
            dave_only_org,
            owner_actor,
            NewAssignment {
                holder: RoleHolder::Member(dave_own.membership_id),
                role_id: role_dave_own,
                place_id: dave_only_org,
                expires_at: None,
            },
        )
        .await
        .unwrap();
    store
        .set_personal(
            shared_org,
            owner_actor,
            NewPersonal {
                membership_id: dave_shared.membership_id,
                permission: auth::WORK_DELEGATE.to_owned(),
                effect: PersonalEffect::Add,
                place_id: shared_org,
                expires_at: None,
                reason: Some("Dave delegate grant".to_owned()),
            },
        )
        .await
        .unwrap();

    let alice_inv = Uuid::now_v7();
    let dave_inv = Uuid::now_v7();
    for (inv_id, addr, tok) in [
        (alice_inv, "alice@example.org", "tok-alice-inv"),
        (dave_inv, "dave@example.org", "tok-dave-inv"),
    ] {
        store
            .invite(
                ByServer,
                NewInvitation {
                    id: inv_id,
                    tenant_id: shared_org,
                    place_id: shared_org,
                    email: Email::parse(addr).unwrap(),
                    locale: Some("en".to_owned()),
                    role_id: role_alice,
                    requires_second_factor: false,
                    token_hash: tok.to_owned(),
                    invited_by: owner.membership_id,
                    expires_at: now + Duration::days(7),
                },
                now,
            )
            .await
            .unwrap();
    }

    let _alice_sess = open_live_session(&store, &alice, now).await;
    let _dave_sess = open_live_session(&store, &dave_shared, now).await;

    // 1. REAL merge: join Dave into Alice (`undo_for = 30 days`).
    let merge_id = merge_as_admin(
        &store,
        owner.person_id,
        alice.person_id,
        dave_shared.person_id,
        Duration::days(30),
    )
    .await;

    // Confirm Dave's data REALLY moved onto Alice before the backup!
    assert_eq!(
        store
            .find_person(dave_shared.person_id)
            .await
            .unwrap()
            .unwrap()
            .merged_into,
        Some(alice.person_id)
    );
    let alice_contacts_merged = store.contacts_of(alice.person_id).await.unwrap();
    assert!(
        alice_contacts_merged
            .iter()
            .any(|c| c.contact.key() == "dave@example.org" && c.used_for == EntranceUse::Former),
        "Dave's email must be on Alice as former before backup"
    );
    assert!(
        store
            .find_for_password(shared_org, &email("dave"))
            .await
            .unwrap()
            .is_none(),
        "Dave cannot sign in while merged"
    );
    assert_eq!(
        store
            .find_member(dave_only_org, alice.person_id)
            .await
            .unwrap()
            .unwrap()
            .membership_id,
        dave_own.membership_id
    );

    // Register erasure steps before the backup.
    let journal = TestJournal::default();
    let project_live = ProjectStep::new("search_index", ProjectStepMode::Done);
    let eraser_live = build_eraser(store.db(), journal.clone(), vec![project_live]);
    store
        .register_steps(eraser_live.steps(), now)
        .await
        .unwrap();

    let copy_made_at = now + Duration::minutes(1);

    // 2. Take a REAL PostgreSQL backup copy (RAII Drop reaper guarantees cleanup even on panic).
    store.close().await;
    let backup_db = live_db.clone_copy().await;

    // 3. In production (live DB): separate Dave & Alice, then erase ONLY Alice!
    let live_store = live_db.connect(&target).await.unwrap();
    let eraser_live = build_eraser(
        live_store.db(),
        journal.clone(),
        vec![ProjectStep::new("search_index", ProjectStepMode::Done)],
    );
    separate_as_admin(&live_store, owner.person_id, merge_id).await;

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
    assert_eq!(journal.len(), 1);
    live_store.close().await;

    // 4. Restore the backup copy and run post-restore recovery AFTER the 30-day `undo_until`
    //    term has expired (+45 days), proving merge recovery works regardless of term!
    struct RestoredScope {
        restored: PgAuthStore,
        superuser: sqlx::PgPool,
        // Drop databases LAST so pools close first.
        _backup_db: Database,
        _live_db: Database,
    }
    let restored = backup_db.connect(&target).await.unwrap();
    let superuser = backup_db.superuser().await;
    let scope = RestoredScope {
        restored,
        superuser,
        _backup_db: backup_db,
        _live_db: live_db,
    };

    let project_restored = ProjectStep::new("search_index", ProjectStepMode::Done);
    let eraser_restored = build_eraser(
        scope.restored.db(),
        journal.clone(),
        vec![project_restored.clone()],
    );
    let t_recover = now + Duration::days(45);
    let rec_id = Uuid::now_v7();
    let new_mark = Uuid::now_v7();
    scope
        .restored
        .begin_recovery(rec_id, copy_made_at, t_recover)
        .await
        .unwrap();

    let done = run_recovery(
        &scope.restored,
        &eraser_restored,
        &MergeLedgerHook,
        rec_id,
        Some(new_mark),
        Duration::minutes(10),
        t_recover,
    )
    .await
    .unwrap();
    assert!(done.finished_at.is_some(), "recovery must finish: {done:?}");

    // Readiness is back to Ready!
    let final_state = scope.restored.readiness_state().await.unwrap();
    assert_eq!(final_state.base_mark, new_mark);
    let jcheck = check_journal_for_readiness(&journal, &scope.restored)
        .await
        .unwrap();
    assert_eq!(
        readiness(
            BaseMark::Same,
            final_state.recovery.as_ref(),
            final_state.stop.as_ref(),
            jcheck
        ),
        Readiness::Ready
    );

    // === 5. VERIFY DAVE IS 100% PRESERVED AND CAN SIGN IN AGAIN ===
    let dave_person = scope
        .restored
        .find_person(dave_shared.person_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dave_person.status, PersonStatus::Active);
    assert_eq!(dave_person.merged_into, None);
    assert_eq!(dave_person.display_name.as_deref(), Some("Dave Survivor"));
    assert!(
        !scope
            .restored
            .is_erased_person(dave_shared.person_id)
            .await
            .unwrap()
    );

    // Dave signs in with his email and password in BOTH organizations!
    for org in [shared_org, dave_only_org] {
        let subject = scope
            .restored
            .find_for_password(org, &email("dave"))
            .await
            .unwrap()
            .expect("Dave must be found by email+password after recovery");
        assert_eq!(subject.member.person_id, dave_shared.person_id);
        assert_eq!(
            subject.password.as_ref().map(|p| p.hash.expose_secret()),
            Some(dave_hash)
        );
        let fresh_session = open_live_session(&scope.restored, &subject.member, t_recover).await;
        assert!(
            scope
                .restored
                .check_session(org, fresh_session, t_recover)
                .await
                .unwrap()
                .is_some()
        );
    }

    // Dave's verified primary email returned as active sign-in contact.
    let dave_contacts = scope
        .restored
        .contacts_of(dave_shared.person_id)
        .await
        .unwrap();
    assert_eq!(dave_contacts.len(), 1);
    assert_eq!(dave_contacts[0].contact.key(), "dave@example.org");
    assert!(dave_contacts[0].is_primary);
    assert_eq!(dave_contacts[0].used_for, EntranceUse::SignIn);

    // Dave's Google external account returned as active `sign_in` and still signs him in!
    let ext_sign_in = scope
        .restored
        .sign_in_externally(
            &ExternalVisit {
                tenant_id: shared_org,
                account: dave_google.clone(),
                invitation: None,
                is_new_person: false,
                profile: ExternalProfile::default(),
            },
            t_recover,
        )
        .await
        .unwrap();
    assert!(!ext_sign_in.is_new);
    assert_eq!(ext_sign_in.member.person_id, dave_shared.person_id);

    // Dave's TOTP and Passkey remain intact.
    assert!(
        scope
            .restored
            .get_active_totp(dave_shared.person_id)
            .await
            .unwrap()
            .is_some()
    );
    let dave_passkeys = scope
        .restored
        .list_passkeys(dave_shared.person_id)
        .await
        .unwrap();
    assert_eq!(dave_passkeys.len(), 1);
    assert_eq!(dave_passkeys[0].credential_id, "cred-dave");

    // Dave's consent dossier survived untouched.
    let dave_consents = scope
        .restored
        .consents_of(dave_shared.person_id)
        .await
        .unwrap();
    assert!(
        dave_consents
            .entries()
            .any(|entry| entry.document.code.as_str() == "dave_terms"),
        "Dave's consent must remain after recovery: {dave_consents:?}"
    );

    // Dave's shared-org membership, role, personal permission, and `requires_second_factor = true`,
    // plus his own-org membership & role are ALL restored!
    let dave_shared_after = scope
        .restored
        .find_member(shared_org, dave_shared.person_id)
        .await
        .unwrap()
        .unwrap();
    assert!(dave_shared_after.requires_second_factor);
    assert_eq!(
        role_names(&scope.restored, &dave_shared_after).await,
        vec!["DaveSharedRole".to_owned()]
    );
    let dave_personal_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.personal_permission
         WHERE membership_id = $1 AND permission = $2 AND revoked_at IS NULL",
    )
    .bind(dave_shared.membership_id)
    .bind(auth::WORK_DELEGATE)
    .fetch_one(&scope.superuser)
    .await
    .unwrap();
    assert_eq!(dave_personal_count, 1);

    let dave_own_after = scope
        .restored
        .find_member(dave_only_org, dave_shared.person_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dave_own_after.membership_id, dave_own.membership_id);
    assert_eq!(
        role_names(&scope.restored, &dave_own_after).await,
        vec!["DaveOwnRole".to_owned()]
    );

    // Open invitation to Dave's email was NOT cleared or revoked!
    let (dave_inv_email, dave_inv_revoked): (Option<String>, Option<DateTime<Utc>>) =
        sqlx::query_as("SELECT email, revoked_at FROM auth_reader.invitation WHERE id = $1")
            .bind(dave_inv)
            .fetch_one(&scope.superuser)
            .await
            .unwrap();
    assert_eq!(dave_inv_email.as_deref(), Some("dave@example.org"));
    assert!(dave_inv_revoked.is_none());

    // `person_merge` row was marked undone, `persons_separated` emitted to outbox, and
    // `auth.member_records_separated` audited with `system` actor in both organizations.
    let undone_at: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT undone_at FROM auth_reader.person_merge WHERE id = $1")
            .bind(merge_id)
            .fetch_one(&scope.superuser)
            .await
            .unwrap();
    assert_eq!(undone_at, Some(t_recover));
    let events = scope.restored.waiting_events(50).await.unwrap();
    assert!(events.iter().any(|e| e.event == "persons_separated"));
    for org in [shared_org, dave_only_org] {
        let audit = scope
            .restored
            .read_audit(org, AuditQuery::new(AuditAbout::Everything, 50))
            .await
            .unwrap();
        assert!(
            audit
                .iter()
                .any(|e| e.action == "auth.member_records_separated" && e.actor_kind == "system"),
            "expected system MemberRecordsSeparated audit in {org}: {audit:?}"
        );
    }

    // === 6. VERIFY ALICE IS 100% ERASED AND `person_merge` CONTAINS ZERO PII ===
    let alice_person = scope
        .restored
        .find_person(alice.person_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(alice_person.status, PersonStatus::Erased);
    assert_eq!(alice_person.display_name, None);
    assert_eq!(alice_person.locale, None);
    assert_eq!(alice_person.merged_into, None);
    assert!(
        scope
            .restored
            .is_erased_person(alice.person_id)
            .await
            .unwrap()
    );
    assert!(
        scope
            .restored
            .find_for_password(shared_org, &email("alice"))
            .await
            .unwrap()
            .is_none()
    );
    for table in [
        "contact",
        "password_credential",
        "passkey",
        "totp_active",
        "totp_pending",
        "external_identity",
        "consent_dossier",
        "session",
        "one_time_values",
        "one_time_codes",
        "security_letter",
    ] {
        let sql = format!("SELECT count(*) FROM auth_reader.{table} WHERE person_id = $1");
        let left: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(alice.person_id)
            .fetch_one(&scope.superuser)
            .await
            .unwrap();
        assert_eq!(left, 0, "Alice must have 0 rows left in {table}");
    }
    let alice_role_open: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM auth_reader.role_assignment
         WHERE membership_id = $1 AND revoked_at IS NULL",
    )
    .bind(alice.membership_id)
    .fetch_one(&scope.superuser)
    .await
    .unwrap();
    assert_eq!(alice_role_open, 0);
    let (alice_inv_email, alice_inv_revoked): (Option<String>, Option<DateTime<Utc>>) =
        sqlx::query_as("SELECT email, revoked_at FROM auth_reader.invitation WHERE id = $1")
            .bind(alice_inv)
            .fetch_one(&scope.superuser)
            .await
            .unwrap();
    assert_eq!(alice_inv_email, None);
    assert!(alice_inv_revoked.is_some());

    // Project erasure step ran ONLY for Alice, never for Dave.
    let project_erased = project_restored.erased();
    assert!(project_erased.contains(&alice.person_id));
    assert!(!project_erased.contains(&dave_shared.person_id));

    // `person_merge` contains ZERO PII (only random UUIDs, states, and timestamps).
    let merge_dump: String = sqlx::query_scalar(
        "SELECT COALESCE(string_agg(t::text, E'\\n'), '') FROM auth_reader.person_merge t",
    )
    .fetch_one(&scope.superuser)
    .await
    .unwrap();
    for forbidden in [
        "alice",
        "dave",
        "Wonder",
        "Survivor",
        "@example.org",
        "sub-",
    ] {
        assert!(
            !merge_dump.contains(forbidden),
            "PII `{forbidden}` leaked into person_merge: {merge_dump}"
        );
    }

    scope.restored.close().await;
    scope.superuser.close().await;
}

/// Wrapper around [`MergeLedgerHook`] that records the exact order of undone merge IDs.
#[derive(Clone, Default)]
struct OrderRecordingLedgerHook {
    undone_order: Arc<Mutex<Vec<Uuid>>>,
}

impl ReplayMergeHook for OrderRecordingLedgerHook {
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

/// Multi-hop merge chain (`Carol -> Bob -> Alice`) where `Alice` is ALREADY `leaving` in the
/// backup, alongside an unrelated live merge (`Frank -> Eve`):
/// - Production cancels Alice's leaving, unwinds the chain, and erases ONLY Carol;
/// - Replay unwinds `[m2 (Bob->Alice), m1 (Carol->Bob)]` in exact reverse order, erases Carol,
///   restores Bob as `active` with his email/password, keeps Alice `leaving` with a restarted
///   waiting window, and leaves the unrelated live merge `Frank -> Eve` completely intact!
#[tokio::test]
async fn replay_undoes_merge_chain_and_leaving_kept_without_breaking_live_merges() {
    let target = target_with_agent_work();
    let live_db = Database::with(&target).await;
    let store = live_db.connect(&target).await.unwrap();
    let org = tenant(&store).await;
    let owner = member(&store, org, "owner").await;
    let now = Utc::now().trunc_subsecs(6);

    let make = |name: &'static str, pw: &'static str| {
        let store = store.clone();
        async move {
            store
                .create_member(
                    NewPerson {
                        display_name: Some(NewName {
                            text: format!("Person {name}"),
                            confirmed: true,
                        }),
                        locale: Some("en".to_owned()),
                        contacts: vec![NewContact::imported(email(name), now)],
                        password_hash: Some(SecretString::from(pw)),
                    },
                    NewMembership {
                        tenant_id: org,
                        requires_second_factor: false,
                        role: None,
                    },
                    now,
                )
                .await
                .unwrap()
        }
    };
    let alice = make("alice", "pw-alice").await;
    let bob = make("bob", "pw-bob").await;
    let carol = make("carol", "pw-carol").await;
    let eve = make("eve", "pw-eve").await;
    let frank = make("frank", "pw-frank").await;

    // Chain: m1 joins Carol into Bob, then m2 joins Bob into Alice; m3 is unrelated (Frank -> Eve).
    let m1 = merge_as_admin(
        &store,
        owner.person_id,
        bob.person_id,
        carol.person_id,
        Duration::days(7),
    )
    .await;
    let m2 = merge_as_admin(
        &store,
        owner.person_id,
        alice.person_id,
        bob.person_id,
        Duration::days(7),
    )
    .await;
    let m3 = merge_as_admin(
        &store,
        owner.person_id,
        eve.person_id,
        frank.person_id,
        Duration::days(7),
    )
    .await;

    // Alice starts a waiting erasure BEFORE the backup (`alice.status = 'leaving'`).
    let alice_waiting = Uuid::new_v4();
    store
        .request_erasure(
            ErasureAsk {
                id: alice_waiting,
                person: alice.person_id,
                by: By::Themself { fresh: true },
                grace: Grace::Lasts(Duration::hours(24)),
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();

    let journal = TestJournal::default();
    let eraser_live = build_eraser(store.db(), journal.clone(), vec![]);
    store
        .register_steps(eraser_live.steps(), now)
        .await
        .unwrap();

    let copy_made_at = now + Duration::minutes(1);
    store.close().await;
    let backup_db = live_db.clone_copy().await;

    // In production: Alice cancels leaving, m2 and m1 separate, ONLY Carol is erased.
    let live_store = live_db.connect(&target).await.unwrap();
    let eraser_live = build_eraser(live_store.db(), journal.clone(), vec![]);
    let t_live = copy_made_at + Duration::minutes(10);
    live_store.give_back(alice_waiting, t_live).await.unwrap();
    separate_as_admin(&live_store, owner.person_id, m2).await;
    separate_as_admin(&live_store, owner.person_id, m1).await;

    let carol_erasure = Uuid::new_v4();
    live_store
        .request_erasure(
            ErasureAsk {
                id: carol_erasure,
                person: carol.person_id,
                by: By::Themself { fresh: true },
                grace: Grace::None,
                due_by: None,
            },
            t_live,
        )
        .await
        .unwrap();
    live_store
        .seal_erasure(
            carol_erasure,
            SealWith {
                kept: carol.person_id,
                joined: vec![],
                people: c("reader"),
                project: BTreeMap::from([(carol.person_id, BTreeMap::new())]),
            },
            t_live,
        )
        .await
        .unwrap();
    send_and_acknowledge(&live_store, &eraser_live, carol_erasure, t_live)
        .await
        .unwrap();
    drive_erasure_steps(
        &live_store,
        &eraser_live,
        carol_erasure,
        Duration::minutes(10),
        t_live,
    )
    .await
    .unwrap();
    live_store.close().await;

    // Restore backup and replay past the 7-day undo term (+30 days).
    struct Scope {
        restored: PgAuthStore,
        superuser: sqlx::PgPool,
        _backup_db: Database,
        _live_db: Database,
    }
    let scope = Scope {
        restored: backup_db.connect(&target).await.unwrap(),
        superuser: backup_db.superuser().await,
        _backup_db: backup_db,
        _live_db: live_db,
    };

    let eraser_restored = build_eraser(scope.restored.db(), journal.clone(), vec![]);
    let t_recover = now + Duration::days(30);
    let rec_id = Uuid::now_v7();
    scope
        .restored
        .begin_recovery(rec_id, copy_made_at, t_recover)
        .await
        .unwrap();
    let hook = OrderRecordingLedgerHook::default();
    let done = run_recovery(
        &scope.restored,
        &eraser_restored,
        &hook,
        rec_id,
        Some(Uuid::now_v7()),
        Duration::minutes(10),
        t_recover,
    )
    .await
    .unwrap();
    assert!(done.finished_at.is_some());

    // Exact reverse order: m2 first, then m1; unrelated m3 NEVER touched!
    assert_eq!(*hook.undone_order.lock().unwrap(), vec![m2, m1]);

    // Carol is completely erased.
    assert_eq!(
        scope
            .restored
            .find_person(carol.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Erased
    );
    assert!(
        scope
            .restored
            .find_for_password(org, &email("carol"))
            .await
            .unwrap()
            .is_none()
    );

    // Bob is Active again and can sign in with his own email and password!
    assert_eq!(
        scope
            .restored
            .find_person(bob.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Active
    );
    let bob_login = scope
        .restored
        .find_for_password(org, &email("bob"))
        .await
        .unwrap()
        .expect("Bob must still sign in after chain unwind");
    assert_eq!(bob_login.member.person_id, bob.person_id);
    assert_eq!(
        bob_login.password.as_ref().map(|p| p.hash.expose_secret()),
        Some("pw-bob")
    );

    // Alice stays `Leaving` with her waiting period restarted (`RestartWaiting`) and keeps her own
    // email and password!
    assert_eq!(
        scope
            .restored
            .find_person(alice.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Leaving
    );
    let alice_snap = scope
        .restored
        .find_erasure(alice_waiting)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        alice_snap.erasure.after_restore().unwrap().until,
        t_recover + Duration::hours(24)
    );
    let alice_contacts = scope.restored.contacts_of(alice.person_id).await.unwrap();
    assert_eq!(alice_contacts.len(), 1);
    assert_eq!(alice_contacts[0].contact.key(), "alice@example.org");

    // Unrelated live merge `m3` (Frank -> Eve) is completely untouched!
    let m3_undone: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT undone_at FROM auth_reader.person_merge WHERE id = $1")
            .bind(m3)
            .fetch_one(&scope.superuser)
            .await
            .unwrap();
    assert_eq!(m3_undone, None);
    let frank_person = scope
        .restored
        .find_person(frank.person_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frank_person.status, PersonStatus::Merged);
    assert_eq!(frank_person.merged_into, Some(eve.person_id));

    scope.restored.close().await;
    scope.superuser.close().await;
}
