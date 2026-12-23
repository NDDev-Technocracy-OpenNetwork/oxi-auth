//! Second factors belong to a person: every organization asks for the same ones.

use std::collections::BTreeMap;
use std::ops::ControlFlow;

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::external::PersonHere;
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::letters::{Occasion, SecurityEvent};
use oxi_auth_core::one_time::{self, CodeChannel, CodePurpose, OneTimeCode, hash_code_id};
use oxi_auth_core::people::NewMembership;
use oxi_auth_core::ports::{
    AuditStore, FactorStore, LetterStore, MembershipStore, OneTimeStore, SealedSecretKind,
    UpdatePasskeyAuthSpec, verify_sealed_totp_samples,
};
use oxi_auth_core::secret::{SealingKey, SealingKeyRing};
use oxi_auth_core::sign_in::Ways;
use oxi_auth_core::totp::{
    MfaChallengeRecord, PendingTotpEnrollment, TotpAlgorithm, TotpConfig, TotpEngine, TotpSecret,
};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::support::{Database, PROJECT_APP, Target, member, tenant};
use crate::PgAuthStore;
use crate::store::{
    add_passkey, confirm_pending_totp, remove_passkey, remove_totp, stage_pending_totp,
};

/// Alice takes part in both organizations, and only the second one requires a second factor. Bob
/// takes part in the first one.
struct World {
    store: PgAuthStore,
    /// The pool of the project the module works on.
    project: PgPool,
    first: Uuid,
    second: Uuid,
    alice: Uuid,
    bob: Uuid,
    _database: Database,
}

impl World {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let project = database.pool(PROJECT_APP, 4).await;
        let store = database.connect_shared(&target, &project).await;
        let (first, second) = (tenant(&store).await, tenant(&store).await);
        let alice = member(&store, first, "alice").await.person_id;
        let strict = NewMembership {
            tenant_id: second,
            requires_second_factor: true,
            role: None,
        };
        store.add_member(alice, strict, Utc::now()).await.unwrap();
        let bob = member(&store, first, "bob").await.person_id;
        Self {
            store,
            project,
            first,
            second,
            alice,
            bob,
            _database: database,
        }
    }

    async fn ways(&self, tenant_id: Uuid) -> Ways {
        let ways = self.store.ways_of(tenant_id, self.alice).await.unwrap();
        ways.unwrap()
    }

    /// The person is gone: merged into Bob, or erased.
    async fn remove_alice(&self, status: &str) {
        let mut tx = self.store.db().identity_write().await.unwrap();
        sqlx::query(
            "UPDATE person SET status = $2, merged_into = CASE $2 WHEN 'merged' THEN $3 END
             WHERE id = $1",
        )
        .bind(self.alice)
        .bind(status)
        .bind(self.bob)
        .execute(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
}

fn enrollment(person_id: Uuid, version: u64, now: DateTime<Utc>) -> PendingTotpEnrollment {
    let ring = SealingKeyRing::generate("key").unwrap();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id,
        next_credential_version: version,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: secret
            .seal_at_rest(&ring, "pg-test-realm", person_id, version)
            .unwrap(),
        recovery_code_hashes: vec!["one".to_owned(), "two".to_owned()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    }
}

fn passkey(person_id: Uuid, credential_id: &str) -> PasskeyRecord {
    PasskeyRecord {
        id: Uuid::now_v7(),
        person_id,
        rp_id: "example.org".to_owned(),
        credential_id: credential_id.to_owned(),
        credential_json: serde_json::json!({ "key": "first" }),
        sign_count: 1,
        backup_eligible: true,
        backup_state: false,
        label: "Phone".to_owned(),
        created_at: Utc::now(),
        last_used_at: None,
        revoked_at: None,
    }
}

#[tokio::test]
async fn every_organization_sees_the_factors_of_the_person() {
    let world = World::start().await;
    let (store, now) = (&world.store, Utc::now());
    // The helper gives everybody a proved address.
    let nothing = Ways {
        email: true,
        ..Ways::default()
    };
    let required = Ways {
        second_step_required: true,
        ..nothing
    };
    assert_eq!(world.ways(world.first).await, nothing);
    assert_eq!(world.ways(world.second).await, required);
    let stranger = store.ways_of(world.second, world.bob).await;
    assert_eq!(stranger.unwrap(), None);

    let started = enrollment(world.alice, 1, now);
    store.stage_pending_totp(started.clone()).await.unwrap();
    assert_eq!(world.ways(world.first).await, nothing, "not confirmed");
    store
        .confirm_pending_totp(world.alice, started.enrollment_id, 7, &Occasion::at(now))
        .await
        .unwrap();
    store
        .add_passkey(passkey(world.alice, "a"), &Occasion::at(Utc::now()))
        .await
        .unwrap();
    for (organization, before) in [(world.first, nothing), (world.second, required)] {
        let both = Ways {
            totp: true,
            passkey: true,
            ..before
        };
        assert_eq!(world.ways(organization).await, both);
    }

    // A code that was used at one organization is used up at the other one as well.
    let again = store.record_totp_step_durable(world.alice, 1, 7).await;
    assert!(
        matches!(again, Err(AuthError::TotpReplayDetected)),
        "{again:?}"
    );
    store
        .record_totp_step_durable(world.alice, 1, 8)
        .await
        .unwrap();
    let left = store.burn_recovery_code(world.alice, "one").await;
    assert_eq!(left.unwrap(), 1);
    let burned = store.burn_recovery_code(world.alice, "one").await;
    assert!(
        matches!(burned, Err(AuthError::InvalidRecoveryCode)),
        "{burned:?}"
    );
}

#[tokio::test]
async fn new_enrollment_takes_the_place_of_the_started_one() {
    let world = World::start().await;
    let (store, now) = (&world.store, Utc::now());
    let (old, new) = (
        enrollment(world.alice, 1, now),
        enrollment(world.alice, 1, now),
    );
    store.stage_pending_totp(old.clone()).await.unwrap();
    store.stage_pending_totp(new.clone()).await.unwrap();
    let occasion = Occasion::at(now);
    let confirm = |id| store.confirm_pending_totp(world.alice, id, 1, &occasion);
    let dropped = confirm(old.enrollment_id).await;
    assert!(
        matches!(dropped, Err(AuthError::PendingFactorExpired)),
        "{dropped:?}"
    );

    // Two requests confirm the same enrollment: one factor, one success.
    let (one, two) = tokio::join!(confirm(new.enrollment_id), confirm(new.enrollment_id));
    assert!(one.is_ok() != two.is_ok(), "{one:?} {two:?}");
    let active = store.get_active_totp(world.alice).await.unwrap().unwrap();
    assert_eq!(active.encrypted_seed, new.encrypted_seed);

    // A replacement prepared for a version that is active already does not go back.
    let late = enrollment(world.alice, 1, now);
    store.stage_pending_totp(late.clone()).await.unwrap();
    let refused = confirm(late.enrollment_id).await;
    assert!(
        matches!(refused, Err(AuthError::Conflict(_))),
        "{refused:?}"
    );
    let kept = store.get_active_totp(world.alice).await.unwrap().unwrap();
    assert_eq!(kept.encrypted_seed, new.encrypted_seed);
}

#[tokio::test]
async fn passkey_belongs_to_one_person_and_remembers_its_counter() {
    let world = World::start().await;
    let store = &world.store;
    store
        .add_passkey(passkey(world.alice, "a"), &Occasion::at(Utc::now()))
        .await
        .unwrap();
    let taken = store
        .add_passkey(passkey(world.bob, "a"), &Occasion::at(Utc::now()))
        .await;
    assert!(matches!(taken, Err(AuthError::Conflict(_))), "{taken:?}");

    let used = |person_id, before, after| UpdatePasskeyAuthSpec {
        person_id,
        rp_id: "example.org".to_owned(),
        credential_id: "a".to_owned(),
        expected_prev_sign_count: before,
        new_sign_count: after,
        new_backup_state: true,
        updated_credential_json: serde_json::json!({ "key": "second" }),
        now: Utc::now(),
    };
    for refused in [
        used(world.bob, 1, 2),
        used(world.alice, 0, 2),
        used(world.alice, 1, 1),
    ] {
        let answer = store.update_passkey_after_auth(refused).await;
        assert!(
            matches!(answer, Err(AuthError::PasskeyError(_))),
            "{answer:?}"
        );
    }
    let updated = store
        .update_passkey_after_auth(used(world.alice, 1, 2))
        .await
        .unwrap();
    let stored = store.list_passkeys(world.alice).await.unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        (stored[0].sign_count, stored[0].backup_state),
        (updated.sign_count, updated.backup_state)
    );
    assert_eq!(stored[0].credential_json, updated.credential_json);
    assert!(store.list_passkeys(world.bob).await.unwrap().is_empty());
}

#[tokio::test]
async fn nobody_gives_a_factor_to_a_record_that_is_gone() {
    for status in ["merged", "erased"] {
        let world = World::start().await;
        let (store, now) = (&world.store, Utc::now());
        let started = enrollment(world.alice, 1, now);
        store.stage_pending_totp(started.clone()).await.unwrap();
        world.remove_alice(status).await;
        let answers: [AuthResult<()>; 3] = [
            store
                .confirm_pending_totp(world.alice, started.enrollment_id, 1, &Occasion::at(now))
                .await
                .map(|_| ()),
            store
                .stage_pending_totp(enrollment(world.alice, 1, now))
                .await,
            store
                .add_passkey(passkey(world.alice, "a"), &Occasion::at(Utc::now()))
                .await,
        ];
        for answer in answers {
            assert!(matches!(answer, Err(AuthError::NotFound(_))), "{answer:?}");
        }
        assert_eq!(store.get_active_totp(world.alice).await.unwrap(), None);
        assert!(store.list_passkeys(world.alice).await.unwrap().is_empty());
    }
}

/// A project adds a factor together with its own data: both appear or neither does.
#[tokio::test]
async fn factors_follow_the_transaction_of_the_project() {
    let world = World::start().await;
    let (store, now) = (&world.store, Utc::now());
    let started = enrollment(world.alice, 1, now);
    let occasion = Occasion::at(now);
    for keep in [false, true] {
        let mut tx = world.project.begin().await.unwrap();
        store
            .db()
            .in_identity(&mut tx, async |module| {
                stage_pending_totp(module, &started).await?;
                confirm_pending_totp(module, world.alice, started.enrollment_id, 1, &occasion)
                    .await?;
                add_passkey(module, &passkey(world.alice, "a"), &occasion).await
            })
            .await
            .unwrap();
        if keep {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        let factors = world.ways(world.first).await;
        assert_eq!((factors.totp, factors.passkey), (keep, keep));
    }
}

/// What the person has not proved, has lost, or got from a merged record is no way of theirs.
#[tokio::test]
async fn only_what_works_counts_as_a_way() {
    let world = World::start().await;
    let person = world.alice;
    let change = async |sql: String| {
        let mut tx = world.store.db().identity_write().await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(tx.conn())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        world.ways(world.first).await
    };
    let nothing = Ways::default();
    let address = |state| format!("UPDATE contact SET {state} WHERE person_id = '{person}'");
    let ways = change(address("is_primary = false, use = 'former'")).await;
    assert_eq!(ways, nothing, "an address of a merged record");
    let ways = change(address("use = 'sign_in', verified_at = NULL")).await;
    assert_eq!(ways, nothing, "an address nobody proved");
    let ways = change(address("verified_at = now(), kind = 'phone'")).await;
    assert_eq!(
        ways,
        Ways {
            phone: true,
            ..nothing
        },
        "a proved phone counts as a phone way and gets no letters"
    );
    let ways = change(address("is_primary = false, use = 'former'")).await;
    assert_eq!(ways, nothing, "a phone of a merged record");
    let ways = change(address("use = 'sign_in', verified_at = NULL")).await;
    assert_eq!(ways, nothing, "an unproved phone");

    let account = format!(
        "INSERT INTO external_identity (id, person_id, provider_kind, issuer, subject, use)
         VALUES (uuidv7(), '{person}', 'google', 'https://accounts.google.com', '1', 'former')"
    );
    assert_eq!(change(account).await, nothing);
    let external = Ways {
        external: true,
        ..nothing
    };
    let ways = change("UPDATE external_identity SET use = 'sign_in'".to_owned()).await;
    assert_eq!(ways, external);

    let pin = format!("INSERT INTO screen_pin VALUES ('{person}', NULL, 2, now())");
    assert_eq!(change(pin).await, external, "a PIN that was removed");
    let all = format!(
        "UPDATE screen_pin SET hash = 'x';
         INSERT INTO password_credential (person_id, hash) VALUES ('{person}', 'x')"
    );
    let with_both = Ways {
        password: true,
        screen_pin: true,
        ..external
    };
    assert_eq!(change(all).await, with_both);
}

#[tokio::test]
async fn rewrap_10000_secrets_interruptible_idempotent_and_safe_under_live_use() {
    let world = World::start().await;
    let store = &world.store;
    let now = Utc::now();

    let key1 = SealingKey::from_bytes("seal-1", [0x11; 32]).unwrap();
    let key2 = SealingKey::from_bytes("seal-2", [0x22; 32]).unwrap();
    let ring1 = SealingKeyRing::new(key1.clone());
    let mut overlap = SealingKeyRing::new(key2.clone());
    overlap.add_decryption_key(key1).unwrap();
    let ring2_only = SealingKeyRing::new(key2);

    // Seed 10,000 synthetic active TOTP secrets sealed under `seal-1`.
    const TOTAL_ACTIVE: usize = 10_000;
    let mut person_ids = Vec::with_capacity(TOTAL_ACTIVE);
    let mut versions = Vec::with_capacity(TOTAL_ACTIVE);
    let mut seeds = Vec::with_capacity(TOTAL_ACTIVE);
    let mut sampled: Vec<(usize, Uuid, TotpSecret)> = Vec::new();

    for i in 0..TOTAL_ACTIVE {
        let person_id = Uuid::now_v7();
        let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
        let envelope = secret
            .seal_at_rest(&ring1, "pg-test-realm", person_id, 1)
            .unwrap();
        if matches!(i, 0 | 250 | 4_999 | 7_500 | 9_999) {
            sampled.push((i, person_id, secret));
        }
        person_ids.push(person_id);
        versions.push(1_i64);
        seeds.push(serde_json::to_value(&envelope).unwrap());
    }
    // Sort sampled by person_id so we know which ones belong to early vs late batches.
    sampled.sort_by_key(|(_, id, _)| *id);

    {
        let mut tx = store.db().identity_write().await.unwrap();
        sqlx::query("INSERT INTO person (id) SELECT id FROM unnest($1::uuid[]) AS p (id)")
            .bind(&person_ids)
            .execute(tx.conn())
            .await
            .unwrap();
        sqlx::query(
            r#"
            INSERT INTO totp_active (
                person_id, credential_version, algorithm, encrypted_seed,
                recovery_code_hashes, activated_at
            )
            SELECT t.person_id, t.credential_version, 'SHA1', t.encrypted_seed,
                   '["rec-a","rec-b"]'::jsonb, $4
            FROM unnest($1::uuid[], $2::bigint[], $3::jsonb[])
                 AS t (person_id, credential_version, encrypted_seed)
            "#,
        )
        .bind(&person_ids)
        .bind(&versions)
        .bind(&seeds)
        .bind(now)
        .execute(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    // Also add 1 live pending enrollment (Alice) and 1 expired pending enrollment (Bob) on `seal-1`.
    let alice_pending_secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    let alice_pending = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: world.alice,
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: alice_pending_secret
            .seal_at_rest(&ring1, "pg-test-realm", world.alice, 1)
            .unwrap(),
        recovery_code_hashes: vec!["alice-r1".to_owned()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    store
        .stage_pending_totp(alice_pending.clone())
        .await
        .unwrap();

    let bob_expired_secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    let bob_expired = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: world.bob,
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: bob_expired_secret
            .seal_at_rest(&ring1, "pg-test-realm", world.bob, 1)
            .unwrap(),
        recovery_code_hashes: vec!["bob-r1".to_owned()],
        created_at: now - Duration::minutes(30),
        expires_at: now - Duration::minutes(5),
    };
    store.stage_pending_totp(bob_expired).await.unwrap();

    // Counts reflect all 10,000 active + 1 unexpired pending + 1 expired pending.
    let counts = store.sealed_secret_counts(now).await.unwrap();
    assert_eq!(
        counts.active,
        BTreeMap::from([("seal-1".to_owned(), 10_000)])
    );
    assert_eq!(counts.pending, BTreeMap::from([("seal-1".to_owned(), 1)]));
    assert_eq!(
        counts.expired_pending,
        BTreeMap::from([("seal-1".to_owned(), 1)])
    );

    // Attempting to rewrap with `ring2_only` (missing `seal-1`) fails with exact remaining count.
    let missing_err = store
        .rewrap_totp_secrets(&ring2_only, "pg-test-realm", 500, now)
        .await
        .unwrap_err();
    let msg = missing_err.to_string();
    assert!(
        msg.contains("seal-1") && msg.contains("10002"),
        "expected missing key and exact count 10002, got: {msg}"
    );

    // Pass 1: interrupt mid-way after 7 committed batches (1 expired + 1 live pending + 5 active = 2,500 active).
    let partial = store
        .rewrap_totp_secrets_with(&overlap, "pg-test-realm", 500, now, |progress| {
            if progress.batches >= 7 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .await
        .unwrap();
    assert!(!partial.completed);
    assert_eq!(partial.batches, 7);
    assert_eq!(partial.expired_pending_removed, 1);
    assert_eq!(partial.rewrapped_pending, 1);
    assert_eq!(partial.rewrapped_active, 2_500);
    assert_eq!(
        partial.remaining.active,
        BTreeMap::from([("seal-1".to_owned(), 7_500), ("seal-2".to_owned(), 2_500)])
    );
    assert_eq!(
        partial.remaining.pending,
        BTreeMap::from([("seal-2".to_owned(), 1)])
    );

    // During the interruption: TOTP verification, replay tracking, recovery code burn, AND
    // concurrent version replacement all work on both already-rewrapped and not-yet-rewrapped rows.
    let engine = TotpEngine::new(TotpConfig::new("OxiAuth", TotpAlgorithm::Sha1).unwrap());
    let (_, early_id, ref early_secret) = sampled[0];
    let (_, late_id, ref late_secret) = *sampled.last().unwrap();

    for (person_id, expected_secret, expected_key) in [
        (early_id, early_secret, "seal-2"),
        (late_id, late_secret, "seal-1"),
    ] {
        let active = store.get_active_totp(person_id).await.unwrap().unwrap();
        assert_eq!(active.encrypted_seed.key_id, expected_key);
        let opened = TotpSecret::open_from_rest(
            &overlap,
            &active.encrypted_seed,
            "pg-test-realm",
            person_id,
            active.credential_version,
            now,
        )
        .unwrap();
        assert_eq!(opened.expose_bytes(), expected_secret.expose_bytes());
        let code = engine.generate_code(&opened, now).unwrap();
        let step = engine
            .verify_code_pure(&opened, &code, now, active.last_accepted_step)
            .unwrap();
        store
            .record_totp_step_durable(person_id, active.credential_version, step)
            .await
            .unwrap();
    }
    assert_eq!(store.burn_recovery_code(late_id, "rec-a").await.unwrap(), 1);

    // Resume and finish rewrapping the remaining 7,500 active rows.
    let resumed = store
        .rewrap_totp_secrets(&overlap, "pg-test-realm", 500, now)
        .await
        .unwrap();
    assert!(resumed.completed);
    assert_eq!(resumed.expired_pending_removed, 0);
    assert_eq!(resumed.rewrapped_pending, 0);
    assert_eq!(resumed.rewrapped_active, 7_500);
    assert_eq!(resumed.batches, 15);
    assert_eq!(resumed.remaining.outside("seal-2"), 0);
    assert_eq!(
        resumed.remaining.active,
        BTreeMap::from([("seal-2".to_owned(), 10_000)])
    );
    assert_eq!(
        resumed.remaining.pending,
        BTreeMap::from([("seal-2".to_owned(), 1)])
    );

    // Verify expired pending row is truly gone from the table (0 old-key ciphertexts left anywhere).
    {
        let mut tx = store.db().identity_read().await.unwrap();
        let old_pending: i64 = sqlx::query(
            "SELECT COUNT(*)::bigint AS c FROM totp_pending WHERE encrypted_seed->>'key_id' = 'seal-1'",
        )
        .fetch_one(tx.conn())
        .await
        .unwrap()
        .try_get("c")
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(old_pending, 0);
    }

    // Running again is strictly idempotent (zero rows touched).
    let repeated = store
        .rewrap_totp_secrets(&overlap, "pg-test-realm", 500, now)
        .await
        .unwrap();
    assert!(repeated.completed);
    assert_eq!(repeated.rewrapped_active, 0);
    assert_eq!(repeated.rewrapped_pending, 0);
    assert_eq!(repeated.expired_pending_removed, 0);
    assert_eq!(repeated.batches, 0);
    assert_eq!(repeated.remaining.outside("seal-2"), 0);

    // Remove `seal-1` completely: every sampled user and Alice's pending enrollment work with `ring2_only`,
    // and `last_accepted_step` + `recovery_code_hashes` were never clobbered.
    let later = now + Duration::seconds(60);
    for (_, person_id, expected_secret) in &sampled {
        let active = store.get_active_totp(*person_id).await.unwrap().unwrap();
        assert_eq!(active.encrypted_seed.key_id, "seal-2");
        let opened = TotpSecret::open_from_rest(
            &ring2_only,
            &active.encrypted_seed,
            "pg-test-realm",
            *person_id,
            active.credential_version,
            later,
        )
        .unwrap();
        assert_eq!(opened.expose_bytes(), expected_secret.expose_bytes());
        let code = engine.generate_code(&opened, later).unwrap();
        let step = engine
            .verify_code_pure(&opened, &code, later, active.last_accepted_step)
            .unwrap();
        store
            .record_totp_step_durable(*person_id, active.credential_version, step)
            .await
            .unwrap();
    }
    let late_active = store.get_active_totp(late_id).await.unwrap().unwrap();
    assert_eq!(late_active.recovery_code_hashes, vec!["rec-b".to_owned()]);
    assert!(late_active.last_accepted_step.is_some());

    // Confirm Alice's pending enrollment (originally sealed under `seal-1`, rewrapped to `seal-2`)
    // using ONLY `ring2_only`.
    let pending = store
        .get_pending_totp(world.alice, alice_pending.enrollment_id, now)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.encrypted_seed.key_id, "seal-2");
    let opened_pending = TotpSecret::open_from_rest(
        &ring2_only,
        &pending.encrypted_seed,
        "pg-test-realm",
        world.alice,
        pending.next_credential_version,
        now,
    )
    .unwrap();
    assert_eq!(
        opened_pending.expose_bytes(),
        alice_pending_secret.expose_bytes()
    );
    let confirmed = store
        .confirm_pending_totp(
            world.alice,
            alice_pending.enrollment_id,
            10,
            &Occasion::at(now),
        )
        .await
        .unwrap();
    assert_eq!(confirmed.encrypted_seed.key_id, "seal-2");
}

#[tokio::test]
async fn sealed_secret_samples_verify_key_bytes_and_expired_pending_is_counted_and_purged() {
    let world = World::start().await;
    let store = &world.store;
    let now = Utc::now();

    let key1 = SealingKey::from_bytes("seal-1", [0x11; 32]).unwrap();
    let key2 = SealingKey::from_bytes("seal-2", [0x22; 32]).unwrap();
    let key_old = SealingKey::from_bytes("seal-old", [0x33; 32]).unwrap();
    let ring1 = SealingKeyRing::new(key1.clone());
    let ring2 = SealingKeyRing::new(key2.clone());
    let ring_old = SealingKeyRing::new(key_old.clone());

    let mut all_keys = SealingKeyRing::new(key2.clone());
    all_keys.add_decryption_key(key1.clone()).unwrap();
    all_keys.add_decryption_key(key_old).unwrap();

    // Seed: Alice active on `seal-2`, Alice live pending on `seal-1`, Bob expired pending on `seal-old`.
    let alice_active_pending = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: world.alice,
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: TotpSecret::generate(TotpAlgorithm::Sha1)
            .seal_at_rest(&ring2, "pg-test-realm", world.alice, 1)
            .unwrap(),
        recovery_code_hashes: vec!["r1".to_owned()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    store
        .stage_pending_totp(alice_active_pending.clone())
        .await
        .unwrap();
    store
        .confirm_pending_totp(
            world.alice,
            alice_active_pending.enrollment_id,
            1,
            &Occasion::at(now),
        )
        .await
        .unwrap();

    let alice_live_pending = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: world.alice,
        next_credential_version: 2,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: TotpSecret::generate(TotpAlgorithm::Sha1)
            .seal_at_rest(&ring1, "pg-test-realm", world.alice, 2)
            .unwrap(),
        recovery_code_hashes: vec!["r2".to_owned()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    store.stage_pending_totp(alice_live_pending).await.unwrap();

    let bob_expired = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: world.bob,
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: TotpSecret::generate(TotpAlgorithm::Sha1)
            .seal_at_rest(&ring_old, "pg-test-realm", world.bob, 1)
            .unwrap(),
        recovery_code_hashes: vec!["r3".to_owned()],
        created_at: now - Duration::minutes(30),
        expires_at: now - Duration::minutes(5),
    };
    store.stage_pending_totp(bob_expired).await.unwrap();

    // Counts distinguish active, live pending, and expired pending while including expired in `by_key()`.
    let counts = store.sealed_secret_counts(now).await.unwrap();
    assert_eq!(counts.active, BTreeMap::from([("seal-2".to_owned(), 1)]));
    assert_eq!(counts.pending, BTreeMap::from([("seal-1".to_owned(), 1)]));
    assert_eq!(
        counts.expired_pending,
        BTreeMap::from([("seal-old".to_owned(), 1)])
    );
    assert_eq!(counts.by_key().get("seal-old"), Some(&1));
    assert_eq!(counts.live_by_key().get("seal-old"), None);

    // Samples return 1 row per `(kind, key_id)` and all decrypt under the matching ring.
    let samples = store.sealed_secret_samples(now).await.unwrap();
    let sample_keys: BTreeMap<&str, SealedSecretKind> = samples
        .iter()
        .map(|s| (s.encrypted_seed.key_id.as_str(), s.kind))
        .collect();
    assert_eq!(samples.len(), 3);
    assert_eq!(
        sample_keys,
        BTreeMap::from([
            ("seal-2", SealedSecretKind::Active),
            ("seal-1", SealedSecretKind::Pending),
            ("seal-old", SealedSecretKind::ExpiredPending),
        ])
    );
    assert!(verify_sealed_totp_samples(&all_keys, "pg-test-realm", &samples, now).is_empty());
    assert_eq!(
        verify_sealed_totp_samples(&all_keys, "other-realm", &samples, now).len(),
        3
    );

    // Wrong bytes under the active key `seal-2` fail closed even before modifying any row.
    let mut bad_key2_bytes = [0x22; 32];
    bad_key2_bytes[0] ^= 0x01;
    let mut bad_active_ring =
        SealingKeyRing::new(SealingKey::from_bytes("seal-2", bad_key2_bytes).unwrap());
    bad_active_ring.add_decryption_key(key1.clone()).unwrap();
    let bad_err = store
        .rewrap_totp_secrets(&bad_active_ring, "pg-test-realm", 500, now)
        .await
        .unwrap_err();
    assert!(
        bad_err.to_string().contains("seal-2") && bad_err.to_string().contains("totp_active"),
        "{bad_err}"
    );

    // Rewrap with valid keys but wrong or empty `deployment_realm` fails closed before touching rows.
    let mut overlap = SealingKeyRing::new(key2);
    overlap.add_decryption_key(key1).unwrap();
    assert!(matches!(
        store.rewrap_totp_secrets(&overlap, "", 500, now).await,
        Err(AuthError::InvalidConfig(_))
    ));
    let wrong_realm_err = store
        .rewrap_totp_secrets(&overlap, "other-realm", 500, now)
        .await
        .unwrap_err();
    assert!(
        wrong_realm_err.to_string().contains("deployment_realm"),
        "{wrong_realm_err}"
    );

    // Rewrap with `seal-2` active + `seal-1` overlap (WITHOUT `seal-old`!) succeeds because
    // `seal-old` only encrypts an expired pending row that Pass 1 deletes.
    let report = store
        .rewrap_totp_secrets(&overlap, "pg-test-realm", 500, now)
        .await
        .unwrap();
    assert!(report.completed);
    assert_eq!(report.expired_pending_removed, 1);
    assert_eq!(report.rewrapped_pending, 1);
    assert_eq!(report.rewrapped_active, 0);
    assert!(report.remaining.expired_pending.is_empty());
    assert_eq!(report.remaining.outside("seal-2"), 0);

    // Even when 0 rows need rewrapping (all rows are already on `seal-2`), passing wrong bytes for
    // `seal-2` or a mismatched `deployment_realm` STILL fails closed instead of silently reporting 0 touched.
    let bad_ring2_only =
        SealingKeyRing::new(SealingKey::from_bytes("seal-2", bad_key2_bytes).unwrap());
    let still_bad = store
        .rewrap_totp_secrets(&bad_ring2_only, "pg-test-realm", 500, now)
        .await
        .unwrap_err();
    assert!(
        still_bad.to_string().contains("seal-2") && still_bad.to_string().contains("totp_active"),
        "{still_bad}"
    );
    let still_wrong_realm = store
        .rewrap_totp_secrets(&overlap, "other-realm", 500, now)
        .await
        .unwrap_err();
    assert!(
        still_wrong_realm.to_string().contains("seal-2")
            && still_wrong_realm.to_string().contains("deployment_realm"),
        "{still_wrong_realm}"
    );
}

#[tokio::test]
async fn concurrent_totp_replay_in_same_window_allows_exactly_one_and_blocks_ciphertext_swap() {
    let world = World::start().await;
    let store = &world.store;
    let now = Utc::now();
    let occasion = Occasion::at(now);

    let ring = SealingKeyRing::generate("seal-audit-pg").unwrap();
    let engine = TotpEngine::new(TotpConfig::new("OxiAuth", TotpAlgorithm::Sha1).unwrap());

    // Enroll both Alice and Bob with TOTP seeds sealed under `ring`.
    let alice_secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    let alice_pending = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: world.alice,
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: alice_secret
            .seal_at_rest(&ring, "pg-test-realm", world.alice, 1)
            .unwrap(),
        recovery_code_hashes: vec!["alice-rec".to_owned()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    store
        .stage_pending_totp(alice_pending.clone())
        .await
        .unwrap();
    store
        .confirm_pending_totp(world.alice, alice_pending.enrollment_id, 100, &occasion)
        .await
        .unwrap();

    let bob_secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    let bob_pending = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: world.bob,
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: bob_secret
            .seal_at_rest(&ring, "pg-test-realm", world.bob, 1)
            .unwrap(),
        recovery_code_hashes: vec!["bob-rec".to_owned()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    store.stage_pending_totp(bob_pending.clone()).await.unwrap();
    store
        .confirm_pending_totp(world.bob, bob_pending.enrollment_id, 100, &occasion)
        .await
        .unwrap();

    // 4 concurrent verification attempts on the exact same 30s TOTP step: exactly 1 succeeds and
    // the remaining 3 fail with `TotpReplayDetected`.
    let step_time = now + Duration::seconds(60);
    let code = engine.generate_code(&alice_secret, step_time).unwrap();
    let step = engine
        .verify_code_pure(&alice_secret, &code, step_time, Some(100))
        .unwrap();
    let attempt = || store.record_totp_step_durable(world.alice, 1, step);
    let (r1, r2, r3, r4) = tokio::join!(attempt(), attempt(), attempt(), attempt());
    let results = [r1, r2, r3, r4];
    let ok_count = results.iter().filter(|r| r.is_ok()).count();
    let replay_count = results
        .iter()
        .filter(|r| matches!(r, Err(AuthError::TotpReplayDetected)))
        .count();
    assert_eq!(ok_count, 1, "expected exactly one winner, got: {results:?}");
    assert_eq!(
        replay_count, 3,
        "expected 3 replay refusals, got: {results:?}"
    );

    // DB-level cross-person ciphertext swap: copying Alice's `encrypted_seed` into Bob's row must
    // fail AEAD opening because AAD and HKDF info bind `person_id` and `credential_version`.
    let alice_row = store.get_active_totp(world.alice).await.unwrap().unwrap();
    let alice_opened = TotpSecret::open_from_rest(
        &ring,
        &alice_row.encrypted_seed,
        "pg-test-realm",
        world.alice,
        alice_row.credential_version,
        now,
    )
    .unwrap();
    assert_eq!(alice_opened.expose_bytes(), alice_secret.expose_bytes());
    assert!(matches!(
        TotpSecret::open_from_rest(
            &ring,
            &alice_row.encrypted_seed,
            "pg-other-realm",
            world.alice,
            alice_row.credential_version,
            now,
        ),
        Err(AuthError::SealingError(_))
    ));
    assert!(matches!(
        TotpSecret::open_from_rest(
            &ring,
            &alice_row.encrypted_seed,
            "pg-test-realm",
            world.alice,
            alice_row.credential_version + 1,
            now,
        ),
        Err(AuthError::SealingError(_))
    ));

    {
        let mut tx = store.db().identity_write().await.unwrap();
        sqlx::query(
            "UPDATE totp_active SET encrypted_seed = (SELECT encrypted_seed FROM totp_active WHERE person_id = $1) WHERE person_id = $2",
        )
        .bind(world.alice)
        .bind(world.bob)
        .execute(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let bob_tampered = store.get_active_totp(world.bob).await.unwrap().unwrap();
    assert_eq!(bob_tampered.encrypted_seed, alice_row.encrypted_seed);
    assert!(matches!(
        TotpSecret::open_from_rest(
            &ring,
            &bob_tampered.encrypted_seed,
            "pg-test-realm",
            world.bob,
            bob_tampered.credential_version,
            now,
        ),
        Err(AuthError::SealingError(_))
    ));
}

#[tokio::test]
async fn removing_totp_clears_active_and_pending_and_writes_a_letter() {
    let world = World::start().await;
    let (store, now) = (&world.store, Utc::now());
    let occasion = Occasion::at(now);
    let sid = Uuid::now_v7();
    let alice_here = PersonHere {
        person_id: world.alice,
        tenant_id: world.first,
        session: Some(sid),
    };

    // Add a third organization where Alice's membership has ended: must NOT receive audit entries.
    let ended_tenant = tenant(store).await;
    let ended_member = store
        .add_member(
            world.alice,
            NewMembership {
                tenant_id: ended_tenant,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    let mut end_tx = store.db().identity_write().await.unwrap();
    sqlx::query("UPDATE membership SET status = 'ended', ended_at = $2 WHERE id = $1")
        .bind(ended_member.membership_id)
        .bind(now)
        .execute(end_tx.conn())
        .await
        .unwrap();
    end_tx.commit().await.unwrap();

    let missing = store.remove_totp(alice_here, &occasion).await;
    assert!(
        matches!(missing, Err(AuthError::NotFound(_))),
        "{missing:?}"
    );

    let first = enrollment(world.alice, 1, now);
    store.stage_pending_totp(first.clone()).await.unwrap();
    store
        .confirm_pending_totp(world.alice, first.enrollment_id, 7, &occasion)
        .await
        .unwrap();
    let replacement = enrollment(world.alice, 2, now);
    store.stage_pending_totp(replacement.clone()).await.unwrap();
    // Drain the setup letter so we check only the removal letter below.
    let _ = store.take_letters(now, 10).await.unwrap();

    // A rolled-back project transaction removes nothing and writes neither letters nor audit rows.
    let mut tx = world.project.begin().await.unwrap();
    store
        .db()
        .in_identity(&mut tx, async |module| {
            remove_totp(module, alice_here, &occasion).await
        })
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert!(store.get_active_totp(world.alice).await.unwrap().is_some());
    assert!(store.take_letters(now, 10).await.unwrap().is_empty());
    for org in [world.first, world.second] {
        let audit = store
            .read_audit(org, AuditQuery::new(AuditAbout::Everything, 20))
            .await
            .unwrap();
        assert!(
            !audit.iter().any(|e| e.action == "auth.totp_removed"),
            "rolled-back remove_totp must write no audit row in {org}: {audit:?}"
        );
    }

    store.remove_totp(alice_here, &occasion).await.unwrap();
    assert_eq!(store.get_active_totp(world.alice).await.unwrap(), None);
    assert_eq!(
        store
            .get_pending_totp(world.alice, replacement.enrollment_id, now)
            .await
            .unwrap(),
        None,
        "staged replacement must be cleared together with active TOTP"
    );
    assert!(!world.ways(world.first).await.totp);
    let letters = store.take_letters(now, 10).await.unwrap();
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].event, SecurityEvent::SecondFactorRemoved);
    assert_eq!(letters[0].detail.as_deref(), Some("totp"));

    // Transactional audit recorded for every active tenant (session_id scoped to caller's tenant),
    // and NOT for ended memberships.
    for (org, expected_session) in [(world.first, Some(sid)), (world.second, None)] {
        let audit = store
            .read_audit(org, AuditQuery::new(AuditAbout::DoneBy(world.alice), 20))
            .await
            .unwrap();
        let hits: Vec<_> = audit
            .iter()
            .filter(|e| e.action == "auth.totp_removed")
            .collect();
        assert_eq!(hits.len(), 1, "expected 1 totp_removed in {org}: {audit:?}");
        assert_eq!(hits[0].result, "done");
        assert_eq!(hits[0].actor_kind, "person");
        assert_eq!(hits[0].actor_id, Some(world.alice));
        assert_eq!(hits[0].session_id, expected_session);
    }
    let ended_audit = store
        .read_audit(ended_tenant, AuditQuery::new(AuditAbout::Everything, 20))
        .await
        .unwrap();
    assert!(
        !ended_audit.iter().any(|e| e.action == "auth.totp_removed"),
        "ended tenant must not receive totp_removed audit: {ended_audit:?}"
    );

    let again = store.remove_totp(alice_here, &occasion).await;
    assert!(matches!(again, Err(AuthError::NotFound(_))), "{again:?}");
    assert!(store.take_letters(now, 10).await.unwrap().is_empty());

    for status in ["merged", "erased"] {
        let gone = World::start().await;
        let started = enrollment(gone.alice, 1, now);
        gone.store
            .stage_pending_totp(started.clone())
            .await
            .unwrap();
        gone.store
            .confirm_pending_totp(gone.alice, started.enrollment_id, 1, &occasion)
            .await
            .unwrap();
        gone.remove_alice(status).await;
        let refused = gone
            .store
            .remove_totp(
                PersonHere {
                    person_id: gone.alice,
                    tenant_id: gone.first,
                    session: None,
                },
                &occasion,
            )
            .await;
        assert!(
            matches!(refused, Err(AuthError::NotFound(_))),
            "{refused:?}"
        );
    }
}

#[tokio::test]
async fn removing_a_passkey_revokes_only_that_key_and_writes_a_letter() {
    let world = World::start().await;
    let (store, now) = (&world.store, Utc::now());
    let occasion = Occasion::at(now);
    let sid = Uuid::now_v7();
    let alice_here = PersonHere {
        person_id: world.alice,
        tenant_id: world.first,
        session: Some(sid),
    };
    let bob_here = PersonHere {
        person_id: world.bob,
        tenant_id: world.first,
        session: None,
    };

    let key_a = passkey(world.alice, "a");
    let key_b = passkey(world.alice, "b");
    let bob_key = passkey(world.bob, "bob-key");
    store.add_passkey(key_a.clone(), &occasion).await.unwrap();
    store.add_passkey(key_b.clone(), &occasion).await.unwrap();
    store.add_passkey(bob_key.clone(), &occasion).await.unwrap();
    let _ = store.take_letters(now, 10).await.unwrap();

    // Another person cannot revoke Alice's passkey.
    let foreign = store.remove_passkey(bob_here, key_a.id, &occasion).await;
    assert!(
        matches!(foreign, Err(AuthError::NotFound(_))),
        "{foreign:?}"
    );
    assert_eq!(store.list_passkeys(world.alice).await.unwrap().len(), 2);

    // Rolled-back project transaction revokes nothing and writes no audit entry.
    let mut tx = world.project.begin().await.unwrap();
    store
        .db()
        .in_identity(&mut tx, async |module| {
            remove_passkey(module, alice_here, key_a.id, &occasion).await
        })
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert_eq!(store.list_passkeys(world.alice).await.unwrap().len(), 2);
    for org in [world.first, world.second] {
        let audit = store
            .read_audit(org, AuditQuery::new(AuditAbout::Everything, 20))
            .await
            .unwrap();
        assert!(
            !audit.iter().any(|e| e.action == "auth.passkey_removed"),
            "rolled-back remove_passkey must write no audit row in {org}: {audit:?}"
        );
    }

    store
        .remove_passkey(alice_here, key_a.id, &occasion)
        .await
        .unwrap();
    let left = store.list_passkeys(world.alice).await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, key_b.id);
    assert!(world.ways(world.first).await.passkey);

    // Both active organizations received `auth.passkey_removed` atomically inside the transaction.
    for (org, expected_session) in [(world.first, Some(sid)), (world.second, None)] {
        let audit = store
            .read_audit(org, AuditQuery::new(AuditAbout::DoneBy(world.alice), 20))
            .await
            .unwrap();
        let hits: Vec<_> = audit
            .iter()
            .filter(|e| e.action == "auth.passkey_removed")
            .collect();
        assert_eq!(
            hits.len(),
            1,
            "expected 1 passkey_removed in {org}: {audit:?}"
        );
        assert_eq!(hits[0].result, "done");
        assert_eq!(hits[0].actor_kind, "person");
        assert_eq!(hits[0].actor_id, Some(world.alice));
        assert_eq!(hits[0].session_id, expected_session);
    }

    // The revoked key cannot finish authentication, and removing it twice returns NotFound.
    let auth_after_revoke = store
        .update_passkey_after_auth(UpdatePasskeyAuthSpec {
            person_id: world.alice,
            rp_id: key_a.rp_id.clone(),
            credential_id: key_a.credential_id.clone(),
            expected_prev_sign_count: 1,
            new_sign_count: 2,
            new_backup_state: false,
            updated_credential_json: serde_json::json!({ "key": "second" }),
            now,
        })
        .await;
    assert!(
        matches!(auth_after_revoke, Err(AuthError::PasskeyError(_))),
        "{auth_after_revoke:?}"
    );
    let twice = store.remove_passkey(alice_here, key_a.id, &occasion).await;
    assert!(matches!(twice, Err(AuthError::NotFound(_))), "{twice:?}");

    let letters = store.take_letters(now, 10).await.unwrap();
    assert_eq!(letters.len(), 1);
    assert_eq!(letters[0].event, SecurityEvent::SecondFactorRemoved);
    assert_eq!(letters[0].detail.as_deref(), Some("passkey"));

    store
        .remove_passkey(alice_here, key_b.id, &occasion)
        .await
        .unwrap();
    assert!(store.list_passkeys(world.alice).await.unwrap().is_empty());
    assert!(!world.ways(world.first).await.passkey);
    assert_eq!(store.list_passkeys(world.bob).await.unwrap().len(), 1);
}

#[tokio::test]
async fn removing_totp_or_passkey_cancels_pending_one_time_records_atomically() {
    let world = World::start().await;
    let (store, now) = (&world.store, Utc::now());
    let occasion = Occasion::at(now);
    let alice_here = PersonHere {
        person_id: world.alice,
        tenant_id: world.first,
        session: None,
    };

    let put_pending = |person_id: Uuid, code_id: &str| {
        let mfa = MfaChallengeRecord {
            challenge_id: MfaChallengeRecord::generate_id(),
            tenant_id: world.first,
            person_id,
            client_id: "web".to_owned(),
            client: ClientKind::Browser,
            issue_id_token: false,
            nonce: None,
            person_epoch: Some(1),
            membership_epoch: Some(1),
            sender_binding_hash: None,
            methods: vec!["totp".to_owned()],
            primary_amr: vec!["pwd".to_owned()],
            expires_at: now + Duration::minutes(5),
        };
        let code_id_hash = hash_code_id(code_id);
        let code = OneTimeCode {
            id_hash: code_id_hash.clone(),
            tenant_id: world.first,
            person_id: Some(person_id),
            channel: CodeChannel::Email,
            purpose: CodePurpose::AccountRecovery,
            claim: None,
            target_hash: format!("target-{code_id}"),
            code_hash: format!("hash-{code_id}"),
            attempts_left: 5,
            expires_at: now + Duration::minutes(10),
        };
        async move {
            let mfa_id = mfa.challenge_id.clone();
            one_time::put(store, mfa, now).await.unwrap();
            store.put_code(code, now).await.unwrap();
            (mfa_id, code_id_hash)
        }
    };

    // Enroll TOTP and add a passkey for Alice.
    let started = enrollment(world.alice, 1, now);
    store.stage_pending_totp(started.clone()).await.unwrap();
    store
        .confirm_pending_totp(world.alice, started.enrollment_id, 7, &occasion)
        .await
        .unwrap();
    let alice_key = passkey(world.alice, "alice-cancel-key");
    store
        .add_passkey(alice_key.clone(), &occasion)
        .await
        .unwrap();

    // Seed pending MFA challenge + recovery code for both Alice and Bob.
    let (alice_mfa_1, alice_code_1) = put_pending(world.alice, "alice-code-1").await;
    let (bob_mfa, bob_code) = put_pending(world.bob, "bob-code-1").await;

    // A rolled-back remove_passkey preserves Alice's pending one-time records.
    let mut tx = world.project.begin().await.unwrap();
    store
        .db()
        .in_identity(&mut tx, async |module| {
            remove_passkey(module, alice_here, alice_key.id, &occasion).await
        })
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert!(
        one_time::read::<_, MfaChallengeRecord>(store, &alice_mfa_1, now)
            .await
            .unwrap()
            .is_some()
    );

    // Committed remove_passkey clears Alice's pending challenge & code, keeping Bob's untouched.
    store
        .remove_passkey(alice_here, alice_key.id, &occasion)
        .await
        .unwrap();
    assert!(
        one_time::read::<_, MfaChallengeRecord>(store, &alice_mfa_1, now)
            .await
            .unwrap()
            .is_none(),
        "passkey removal must clear pending MFA challenge"
    );
    assert!(
        store
            .try_code(
                &alice_code_1,
                CodeChannel::Email,
                CodePurpose::AccountRecovery,
                now,
            )
            .await
            .unwrap()
            .is_none(),
        "passkey removal must clear pending one-time codes"
    );
    assert!(
        one_time::read::<_, MfaChallengeRecord>(store, &bob_mfa, now)
            .await
            .unwrap()
            .is_some(),
        "other people's MFA challenges must stay intact"
    );

    // Seed fresh pending records for Alice, verify remove_totp rollback preserves and commit clears.
    let (alice_mfa_2, alice_code_2) = put_pending(world.alice, "alice-code-2").await;
    let mut tx = world.project.begin().await.unwrap();
    store
        .db()
        .in_identity(&mut tx, async |module| {
            remove_totp(module, alice_here, &occasion).await
        })
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    assert!(
        one_time::read::<_, MfaChallengeRecord>(store, &alice_mfa_2, now)
            .await
            .unwrap()
            .is_some()
    );

    store.remove_totp(alice_here, &occasion).await.unwrap();
    assert!(
        one_time::read::<_, MfaChallengeRecord>(store, &alice_mfa_2, now)
            .await
            .unwrap()
            .is_none(),
        "TOTP removal must clear pending MFA challenge"
    );
    assert!(
        store
            .try_code(
                &alice_code_2,
                CodeChannel::Email,
                CodePurpose::AccountRecovery,
                now,
            )
            .await
            .unwrap()
            .is_none(),
        "TOTP removal must clear pending one-time codes"
    );
    assert!(
        one_time::read::<_, MfaChallengeRecord>(store, &bob_mfa, now)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .try_code(
                &bob_code,
                CodeChannel::Email,
                CodePurpose::AccountRecovery,
                now,
            )
            .await
            .unwrap()
            .is_some(),
        "other people's one-time codes must stay intact"
    );
}

#[tokio::test]
async fn sealed_secret_samples_distinct_by_envelope_version_catches_mixed_v1_and_v2() {
    let world = World::start().await;
    let store = &world.store;
    let now = Utc::now();
    let occasion = Occasion::at(now);

    // Ensure the valid v2 row always sorts BEFORE the legacy v1 row by `person_id` so a query
    // missing `encrypted_seed->>'version'` in `DISTINCT ON` would return only v2 and miss v1.
    let (v2_person, v1_person) = if world.alice < world.bob {
        (world.alice, world.bob)
    } else {
        (world.bob, world.alice)
    };

    let active_key = SealingKey::from_bytes("seal-mix", [0x41; 32]).unwrap();
    let pending_key = SealingKey::from_bytes("seal-pend", [0x42; 32]).unwrap();
    let active_ring = SealingKeyRing::new(active_key.clone());
    let pending_ring = SealingKeyRing::new(pending_key.clone());
    let mut full_ring = SealingKeyRing::new(active_key);
    full_ring.add_decryption_key(pending_key).unwrap();

    // Active TOTP: v2 row on `v2_person` + legacy v1 row on `v1_person`, both under `seal-mix`.
    let active_v2 = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: v2_person,
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: TotpSecret::generate(TotpAlgorithm::Sha1)
            .seal_at_rest(&active_ring, "pg-test-realm", v2_person, 1)
            .unwrap(),
        recovery_code_hashes: vec!["r1".to_owned()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    store.stage_pending_totp(active_v2.clone()).await.unwrap();
    store
        .confirm_pending_totp(v2_person, active_v2.enrollment_id, 1, &occasion)
        .await
        .unwrap();

    let mut active_v1_env = TotpSecret::generate(TotpAlgorithm::Sha1)
        .seal_at_rest(&active_ring, "pg-test-realm", v1_person, 1)
        .unwrap();
    active_v1_env.version = 1;
    let active_v1 = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: v1_person,
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: active_v1_env,
        recovery_code_hashes: vec!["r2".to_owned()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    store.stage_pending_totp(active_v1.clone()).await.unwrap();
    store
        .confirm_pending_totp(v1_person, active_v1.enrollment_id, 1, &occasion)
        .await
        .unwrap();

    // Live pending TOTP: v2 row on `v2_person` + legacy v1 row on `v1_person`, both under `seal-pend`.
    let pending_v2 = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: v2_person,
        next_credential_version: 2,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: TotpSecret::generate(TotpAlgorithm::Sha1)
            .seal_at_rest(&pending_ring, "pg-test-realm", v2_person, 2)
            .unwrap(),
        recovery_code_hashes: vec!["p1".to_owned()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    store.stage_pending_totp(pending_v2).await.unwrap();

    let mut pending_v1_env = TotpSecret::generate(TotpAlgorithm::Sha1)
        .seal_at_rest(&pending_ring, "pg-test-realm", v1_person, 2)
        .unwrap();
    pending_v1_env.version = 1;
    let pending_v1 = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: v1_person,
        next_credential_version: 2,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: pending_v1_env,
        recovery_code_hashes: vec!["p2".to_owned()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    store.stage_pending_totp(pending_v1).await.unwrap();

    let samples = store.sealed_secret_samples(now).await.unwrap();
    let sample_tuples: std::collections::BTreeSet<(&str, String, u16)> = samples
        .iter()
        .map(|s| {
            (
                s.kind.as_str(),
                s.encrypted_seed.key_id.clone(),
                s.encrypted_seed.version,
            )
        })
        .collect();
    assert_eq!(
        sample_tuples,
        std::collections::BTreeSet::from([
            ("totp_active", "seal-mix".to_owned(), 1),
            ("totp_active", "seal-mix".to_owned(), 2),
            ("totp_pending", "seal-pend".to_owned(), 1),
            ("totp_pending", "seal-pend".to_owned(), 2),
        ])
    );

    let unreadable = verify_sealed_totp_samples(&full_ring, "pg-test-realm", &samples, now);
    assert_eq!(
        unreadable,
        BTreeMap::from([
            ("seal-mix".to_owned(), SealedSecretKind::Active),
            ("seal-pend".to_owned(), SealedSecretKind::Pending),
        ])
    );

    // `rewrap_totp_secrets` must also fail closed up front when mixed v1/v2 envelopes share a key.
    let rewrap_err = store
        .rewrap_totp_secrets(&full_ring, "pg-test-realm", 500, now)
        .await
        .unwrap_err();
    let msg = rewrap_err.to_string();
    assert!(
        msg.contains("seal-mix") && msg.contains("seal-pend"),
        "expected both mixed-version keys to fail self-test, got: {msg}"
    );
}
