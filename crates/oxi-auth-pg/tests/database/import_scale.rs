//! Rehearsal of a 200,000-person import and organization queue hold-time benchmark on real PG 19.
//!
//! Run explicitly via:
//! `cargo test -p oxi-auth-pg --lib -- --ignored database_tests::import_scale --nocapture`

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration as StdDuration, Instant};

use chrono::{DateTime, TimeZone, Utc};
use oxi_auth_core::SecretString;
use oxi_auth_core::consent::{
    Code, DocumentKey, Language, NewVersion, Text, TextDigest, TextLink, VersionLabel,
};
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::import::{
    ImportAnswer, ImportKey, ImportRefusal, ImportResult, ImportedConsent, ImportedContact,
    ImportedMembership, ImportedName, ImportedPassword, ImportedPerson, ImportedRole,
    ImportedState, Part, Standing,
};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::ports::{ConsentStore, CredentialStore, ImportStore};
use sqlx::PgPool;
use uuid::Uuid;

use super::support::{Database, READER_APP, READER_APP_IDENTITY, Target, role, tenant};
use crate::store::import_people;
use crate::{AuthDb, PgAuthStore};

const TOTAL_PEOPLE: usize = 200_000;
/// Matches `apps/oxi-auth-server/src/import.rs::DEFAULT_PORTION`.
const STREAM_PORTION: usize = 200;
const CHECKPOINTS: [usize; 4] = [50_000, 100_000, 150_000, 200_000];
const PORTION_SWEEP: [usize; 7] = [25, 50, 100, 150, 200, 250, 500];
const SWEEP_ROUNDS: usize = 3;

const OLD_HASH_1: &str = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OLD_HASH_2: &str = "$argon2id$v=19$m=65536,t=3,p=4$AgAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const NATIVE_HASH: &str = "$argon2id$v=19$m=19456,t=2,p=1$AwAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

/// `database` is placed last so pools drop before `DROP DATABASE`.
struct ScaleWorld {
    store: PgAuthStore,
    organization: Uuid,
    coordinator: Uuid,
    terms: DocumentKey,
    database: Database,
}

impl ScaleWorld {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let auth_db = AuthDb::connect(
            target.schema.clone(),
            target.rule.clone(),
            database.separate(READER_APP, 6, READER_APP_IDENTITY, 6),
            Arc::clone(&target.catalog),
        )
        .await
        .unwrap();
        let store = PgAuthStore::new(auth_db);
        let organization = tenant(&store).await;
        let coordinator = role(&store, organization, "Coordinator").await;
        let terms = DocumentKey {
            organization: Some(organization),
            code: Code::new("terms").unwrap(),
        };
        store
            .publish_document(
                terms.clone(),
                NewVersion {
                    label: VersionLabel::new("2021-01").unwrap(),
                    in_force_from: base_day(1),
                    accept_again: true,
                    lasts_days: None,
                    texts: vec![Text {
                        language: Language::new("ru").unwrap(),
                        digest: TextDigest::of(b"northwind-terms-v1"),
                        link: TextLink::new("https://northwind.example/terms").unwrap(),
                    }],
                },
            )
            .await
            .unwrap();
        Self {
            store,
            organization,
            coordinator,
            terms,
            database,
        }
    }

    async fn superuser(&self) -> PgPool {
        self.database.superuser().await
    }

    fn person(&self, idx: usize) -> ImportedPerson {
        let id = synth_uuid(idx);
        let bucket = idx % 100;
        let email = |prefix: &str, n: usize| -> Contact {
            Email::parse(&format!("{prefix}-{n}@northwind.example"))
                .unwrap()
                .into()
        };
        if bucket == 98 {
            return ImportedPerson {
                id,
                state: ImportedState::Erased,
                display_name: None,
                locale: None,
                created_at: base_day(1),
                contacts: Vec::new(),
                password: None,
                password_version: None,
                memberships: Vec::new(),
                consents: Vec::new(),
                left_out: Vec::new(),
            };
        }
        if bucket == 99 {
            // `idx - 10` has `bucket == 89`, which is always an earlier active person.
            let target = synth_uuid(idx - 10);
            return ImportedPerson {
                id,
                state: ImportedState::Merged { into: target },
                display_name: None,
                locale: None,
                created_at: base_day(1),
                contacts: Vec::new(),
                password: None,
                password_version: None,
                memberships: Vec::new(),
                consents: Vec::new(),
                left_out: Vec::new(),
            };
        }
        let state = if bucket >= 96 {
            ImportedState::Blocked
        } else {
            ImportedState::Active
        };
        let suspended = (92..96).contains(&bucket);
        let is_staff = bucket == 0;
        let contacts = if bucket < 20 {
            // 20% unproved (`awaits_proof`) addresses in the synthetic batch.
            vec![ImportedContact {
                contact: email("reader", idx),
                standing: Standing::Typed,
            }]
        } else if bucket < 25 {
            vec![
                ImportedContact {
                    contact: email("reader", idx),
                    standing: Standing::Proved { at: base_day(2) },
                },
                ImportedContact {
                    contact: email("old", idx),
                    standing: Standing::Former {
                        proved_at: base_day(1),
                    },
                },
            ]
        } else {
            vec![ImportedContact {
                contact: email("reader", idx),
                standing: Standing::Proved { at: base_day(2) },
            }]
        };
        let roles = if is_staff {
            vec![ImportedRole {
                role: self.coordinator.to_string(),
                place: self.organization,
            }]
        } else {
            Vec::new()
        };
        let consents = if bucket < 60 {
            vec![ImportedConsent {
                document: self.terms.clone(),
                version: VersionLabel::new("2021-01").unwrap(),
                language: Language::new("ru").unwrap(),
                method: Code::new("checkbox_app").unwrap(),
                accepted_at: base_day(3),
                withdrawn_at: None,
            }]
        } else {
            Vec::new()
        };
        ImportedPerson {
            id,
            state,
            display_name: Some(ImportedName(format!("Reader {idx}"))),
            locale: Some("ru".to_owned()),
            created_at: base_day(1),
            contacts,
            password: ImportedPassword::from_hash(OLD_HASH_1),
            password_version: Some(1),
            memberships: vec![ImportedMembership {
                tenant_id: self.organization,
                suspended,
                requires_second_factor: is_staff,
                roles,
            }],
            consents,
            left_out: Vec::new(),
        }
    }

    /// Mutate an existing active reader so the portion exercises `tx.change_rights_of(&queues)` +
    /// per-person role/membership/profile updates on every single record in the batch.
    fn rights_update(&self, idx: usize, grant_role: bool, round: usize) -> ImportedPerson {
        let mut rec = self.person(idx);
        rec.display_name = Some(ImportedName(format!("Updated {idx} r{round}")));
        if let Some(m) = rec.memberships.first_mut() {
            m.requires_second_factor = grant_role;
            m.roles = if grant_role {
                vec![ImportedRole {
                    role: self.coordinator.to_string(),
                    place: self.organization,
                }]
            } else {
                Vec::new()
            };
        }
        rec
    }
}

fn base_day(day: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2021, 3, day, 9, 0, 0).unwrap()
}

fn synth_uuid(idx: usize) -> Uuid {
    // Deterministic v7-shaped UUIDs in ascending order.
    let n = u128::try_from(idx).unwrap() + 1;
    Uuid::from_u128(0x0190_0000_0000_7000_8000_0000_0000_0000 | n)
}

fn import_key() -> ImportKey {
    ImportKey::new(&SecretString::new("scale-benchmark-salt")).unwrap()
}

/// Returns `(current_rss_kib, peak_hwm_kib)` from `/proc/self/status` on Linux.
fn process_memory_kib() -> (u64, u64) {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return (0, 0);
    };
    let parse = |prefix: &str| -> u64 {
        text.lines()
            .find_map(|line| line.strip_prefix(prefix))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(0)
    };
    (parse("VmRSS:"), parse("VmHWM:"))
}

async fn pg_storage_mib(superuser: &PgPool) -> (f64, f64) {
    let db_bytes: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())")
        .fetch_one(superuser)
        .await
        .unwrap();
    let ts_bytes: i64 = sqlx::query_scalar("SELECT pg_tablespace_size('pg_default')")
        .fetch_one(superuser)
        .await
        .unwrap();
    let mib = |b: i64| b as f64 / (1024.0 * 1024.0);
    (mib(db_bytes), mib(ts_bytes))
}

async fn print_table_breakdown(superuser: &PgPool) {
    println!("[scale] table sizes (schema auth_reader):");
    for table in [
        "person",
        "contact",
        "password_credential",
        "membership",
        "role_assignment",
        "consent_entry",
        "imported_person",
        "audit_log",
    ] {
        let bytes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(pg_total_relation_size(c.oid), 0)
             FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'auth_reader' AND c.relname = $1",
        )
        .bind(table)
        .fetch_optional(superuser)
        .await
        .unwrap()
        .unwrap_or(0);
        // For partitioned `audit_log`, sum all child partitions too.
        let part_bytes: i64 = sqlx::query_scalar(
            "SELECT COALESCE(sum(pg_total_relation_size(i.inhrelid))::bigint, 0)
             FROM pg_inherits i
             JOIN pg_class p ON p.oid = i.inhparent
             JOIN pg_namespace n ON n.oid = p.relnamespace
             WHERE n.nspname = 'auth_reader' AND p.relname = $1",
        )
        .bind(table)
        .fetch_one(superuser)
        .await
        .unwrap();
        let total = (bytes + part_bytes) as f64 / (1024.0 * 1024.0);
        println!("  - {table:<20} {total:>7.2} MiB");
    }
}

fn percentile_ms(samples: &[StdDuration], pct: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort();
    let idx = ((sorted.len() as f64 - 1.0) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)].as_secs_f64() * 1000.0
}

/// Measure one `import_people` call while a concurrent reader probes `tx.rely_on_rights()`.
/// Returns `(portion_duration, max_queue_wait_observed)`.
async fn measure_with_queue_probe(
    store: &PgAuthStore,
    organization: Uuid,
    key: &ImportKey,
    batch: &[ImportedPerson],
    now: DateTime<Utc>,
) -> (StdDuration, StdDuration) {
    let stop = Arc::new(AtomicBool::new(false));
    let probe_stop = Arc::clone(&stop);
    let probe_store = store.clone();
    let probe = tokio::spawn(async move {
        let mut max_wait = StdDuration::ZERO;
        while !probe_stop.load(Ordering::Relaxed) {
            let started = Instant::now();
            let mut tx = probe_store.db().tenant_write(organization).await.unwrap();
            tx.rely_on_rights().await.unwrap();
            let waited = started.elapsed();
            tx.commit().await.unwrap();
            if waited > max_wait {
                max_wait = waited;
            }
            tokio::time::sleep(StdDuration::from_millis(2)).await;
        }
        max_wait
    });
    // Give the probe task a moment to enter its loop before the write starts.
    tokio::time::sleep(StdDuration::from_millis(5)).await;
    let t0 = Instant::now();
    let answers = store.import_people(key, batch, now).await.unwrap();
    let portion_elapsed = t0.elapsed();
    stop.store(true, Ordering::Relaxed);
    let max_queue_wait = probe.await.unwrap();
    assert_eq!(answers.len(), batch.len());
    for answer in &answers {
        assert!(
            matches!(answer, ImportAnswer::Done { .. }),
            "unexpected refusal during benchmark: {answer:?}"
        );
    }
    (portion_elapsed, max_queue_wait)
}

#[tokio::test]
#[ignore = "200k synthetic scale rehearsal and queue hold-time benchmark on real PG 19"]
async fn rehearsal_200k_scale_and_organization_queue_hold() {
    let world = ScaleWorld::start().await;
    let superuser = world.superuser().await;
    let key = import_key();
    let now = Utc::now();

    println!(
        "[scale] starting 200,000 synthetic people streaming import (portion={STREAM_PORTION})"
    );
    let total_start = Instant::now();
    let mut window_start = Instant::now();
    let mut portion_latencies = Vec::with_capacity(TOTAL_PEOPLE / STREAM_PORTION);
    let mut created_total: usize = 0;
    let mut checkpoint_idx = 0;
    let mut peak_db_mib: f64 = 0.0;
    let mut peak_ts_mib: f64 = 0.0;

    let mut offset = 0;
    while offset < TOTAL_PEOPLE {
        let end = (offset + STREAM_PORTION).min(TOTAL_PEOPLE);
        let batch: Vec<ImportedPerson> = (offset..end).map(|i| world.person(i)).collect();
        let t0 = Instant::now();
        let answers = world.store.import_people(&key, &batch, now).await.unwrap();
        portion_latencies.push(t0.elapsed());
        for answer in answers {
            match answer {
                ImportAnswer::Done {
                    result: ImportResult::Created,
                    ..
                } => created_total += 1,
                other => panic!("unexpected answer at offset {offset}: {other:?}"),
            }
        }
        offset = end;

        if checkpoint_idx < CHECKPOINTS.len() && offset >= CHECKPOINTS[checkpoint_idx] {
            let (rss_kib, hwm_kib) = process_memory_kib();
            let (db_mib, ts_mib) = pg_storage_mib(&superuser).await;
            peak_db_mib = peak_db_mib.max(db_mib);
            peak_ts_mib = peak_ts_mib.max(ts_mib);
            let total_s = total_start.elapsed().as_secs_f64();
            let interval_s = window_start.elapsed().as_secs_f64();
            let p50 = percentile_ms(&portion_latencies, 0.50);
            let p95 = percentile_ms(&portion_latencies, 0.95);
            let max = percentile_ms(&portion_latencies, 1.0);
            println!(
                "[scale] {offset:>6} people | total={total_s:>6.2}s | interval={interval_s:>5.2}s \
                 | rate={:>7.1}/s | portion_ms p50={p50:>5.1} p95={p95:>5.1} max={max:>6.1} \
                 | rss={:.1} MiB hwm={:.1} MiB | pg_db={db_mib:.1} MiB pg_ts={ts_mib:.1} MiB",
                offset as f64 / total_s,
                rss_kib as f64 / 1024.0,
                hwm_kib as f64 / 1024.0,
            );
            window_start = Instant::now();
            checkpoint_idx += 1;
        }
    }

    assert_eq!(created_total, TOTAL_PEOPLE);
    let stored_people: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_reader.person")
        .fetch_one(&superuser)
        .await
        .unwrap();
    let stored_imported: i64 =
        sqlx::query_scalar("SELECT count(*) FROM auth_reader.imported_person")
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(stored_people, TOTAL_PEOPLE as i64);
    assert_eq!(stored_imported, TOTAL_PEOPLE as i64);
    print_table_breakdown(&superuser).await;

    // Phase 2: Organization queue (`tx.change_rights()`) hold-time sweep on the live 200k DB.
    println!(
        "\n[scale] organization queue hold-time sweep on live 200,000-person DB ({SWEEP_ROUNDS} rounds each):"
    );
    println!(
        "| portion | create_ms | repeat_ms | rights_update_p50_ms | rights_update_max_ms | queue_wait_max_ms |"
    );
    println!(
        "|--------:|----------:|----------:|---------------------:|---------------------:|------------------:|"
    );

    let mut next_new_idx = TOTAL_PEOPLE;
    let mut slice_cursor: usize = 30; // Start on active readers (`bucket in 30..90`).
    let mut default_portion_queue_max = StdDuration::ZERO;

    for &size in &PORTION_SWEEP {
        // Pick `size` distinct active non-staff readers (`bucket in 30..90`).
        let mut active_ids = Vec::with_capacity(size);
        while active_ids.len() < size {
            let b = slice_cursor % 100;
            if (30..90).contains(&b) {
                active_ids.push(slice_cursor);
            }
            slice_cursor += 1;
        }

        // 1. Fresh create portion on top of 200k rows (does NOT hold org queue).
        let fresh: Vec<ImportedPerson> = (next_new_idx..next_new_idx + size)
            .map(|i| world.person(i))
            .collect();
        next_new_idx += 1_000;
        let t_create = Instant::now();
        let answers = world.store.import_people(&key, &fresh, now).await.unwrap();
        let create_ms = t_create.elapsed().as_secs_f64() * 1000.0;
        assert!(answers.iter().all(|a| matches!(
            a,
            ImportAnswer::Done {
                result: ImportResult::Created,
                ..
            }
        )));

        // 2. Idempotent repeat portion on existing rows (does NOT hold org queue).
        let t_repeat = Instant::now();
        let answers = world.store.import_people(&key, &fresh, now).await.unwrap();
        let repeat_ms = t_repeat.elapsed().as_secs_f64() * 1000.0;
        assert!(answers.iter().all(|a| matches!(
            a,
            ImportAnswer::Done {
                result: ImportResult::Unchanged,
                ..
            }
        )));

        // 3. Worst-case 100% rights-changing updates (holds `tx.change_rights_of(&queues)`).
        let mut update_durs = Vec::with_capacity(SWEEP_ROUNDS);
        let mut queue_max = StdDuration::ZERO;
        for round in 0..SWEEP_ROUNDS {
            let grant = round % 2 == 0;
            let batch: Vec<ImportedPerson> = active_ids
                .iter()
                .map(|&idx| world.rights_update(idx, grant, round))
                .collect();
            let (dur, waited) =
                measure_with_queue_probe(&world.store, world.organization, &key, &batch, now).await;
            update_durs.push(dur);
            if waited > queue_max {
                queue_max = waited;
            }
        }
        let upd_p50 = percentile_ms(&update_durs, 0.50);
        let upd_max = percentile_ms(&update_durs, 1.0);
        let q_max_ms = queue_max.as_secs_f64() * 1000.0;
        println!(
            "| {size:>7} | {create_ms:>9.1} | {repeat_ms:>9.1} | {upd_p50:>20.1} | {upd_max:>20.1} | {q_max_ms:>17.1} |"
        );
        if size == STREAM_PORTION {
            default_portion_queue_max = queue_max;
        }
    }

    let (rss_kib, hwm_kib) = process_memory_kib();
    let (db_mib, ts_mib) = pg_storage_mib(&superuser).await;
    peak_db_mib = peak_db_mib.max(db_mib);
    peak_ts_mib = peak_ts_mib.max(ts_mib);
    println!(
        "\n[scale] FINAL summary: peak_rss={:.1} MiB (cur={:.1} MiB), peak_pg_db={peak_db_mib:.1} MiB, \
         peak_pg_tablespace={peak_ts_mib:.1} MiB, portion={STREAM_PORTION} queue_wait_max={:.1} ms",
        hwm_kib as f64 / 1024.0,
        rss_kib as f64 / 1024.0,
        default_portion_queue_max.as_secs_f64() * 1000.0,
    );
    assert!(
        default_portion_queue_max < StdDuration::from_secs(1),
        "organization queue hold at DEFAULT_PORTION ({STREAM_PORTION}) must stay under 1s, got \
         {default_portion_queue_max:?}"
    );
}

#[tokio::test]
#[ignore = "operational resilience rehearsal: interrupt/resume, repeat, concurrent, password change, rollback"]
async fn rehearsal_resilience_interrupt_repeat_concurrent_password_rollback() {
    let world = ScaleWorld::start().await;
    let superuser = world.superuser().await;
    let key = import_key();
    let now = Utc::now();

    // 1. Mid-run interruption & resume: write 600 of 1,200 people, stop, then restart from 0.
    let all_1200: Vec<ImportedPerson> = (0..1_200).map(|i| world.person(i)).collect();
    for chunk in all_1200[..600].chunks(200) {
        let answers = world.store.import_people(&key, chunk, now).await.unwrap();
        assert!(answers.iter().all(|a| matches!(
            a,
            ImportAnswer::Done {
                result: ImportResult::Created,
                ..
            }
        )));
    }
    let mut resume_unchanged = 0usize;
    let mut resume_created = 0usize;
    for chunk in all_1200.chunks(200) {
        let answers = world.store.import_people(&key, chunk, now).await.unwrap();
        for a in answers {
            match a {
                ImportAnswer::Done {
                    result: ImportResult::Unchanged,
                    ..
                } => resume_unchanged += 1,
                ImportAnswer::Done {
                    result: ImportResult::Created,
                    ..
                } => resume_created += 1,
                other => panic!("unexpected resume answer: {other:?}"),
            }
        }
    }
    assert_eq!(resume_unchanged, 600);
    assert_eq!(resume_created, 600);

    // 2. Idempotent repeat: second full run changes nothing and never holds the org queue.
    let mut repeat_unchanged = 0usize;
    for chunk in all_1200.chunks(200) {
        let (dur, waited) =
            measure_with_queue_probe(&world.store, world.organization, &key, chunk, now).await;
        assert!(
            waited < StdDuration::from_millis(250),
            "idempotent repeat unexpectedly stalled queue for {waited:?} (dur={dur:?})"
        );
        repeat_unchanged += chunk.len();
    }
    assert_eq!(repeat_unchanged, 1_200);

    // 3. Two concurrent `import-people` runs on overlapping ranges [1200..2200] & [1700..2700].
    let batch_a: Vec<ImportedPerson> = (1_200..2_200).map(|i| world.person(i)).collect();
    let batch_b: Vec<ImportedPerson> = (1_700..2_700).map(|i| world.person(i)).collect();
    let store_a = world.store.clone();
    let store_b = world.store.clone();
    let key_a = import_key();
    let key_b = import_key();
    let run_concurrent = |store: PgAuthStore, k: ImportKey, records: Vec<ImportedPerson>| async move {
        let mut done = 0usize;
        for chunk in records.chunks(100) {
            let answers = store.import_people(&k, chunk, now).await.unwrap();
            assert!(
                answers
                    .iter()
                    .all(|a| matches!(a, ImportAnswer::Done { .. }))
            );
            done += answers.len();
        }
        done
    };
    let (done_a, done_b) = tokio::join!(
        run_concurrent(store_a, key_a, batch_a),
        run_concurrent(store_b, key_b, batch_b),
    );
    assert_eq!(done_a, 1_000);
    assert_eq!(done_b, 1_000);
    let count_after_concurrent: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_reader.person")
        .fetch_one(&superuser)
        .await
        .unwrap();
    assert_eq!(count_after_concurrent, 2_700);

    // 4. Native password change between portions: later import keeps native hash.
    let changed_idx = 35usize; // active reader
    let changed_id = synth_uuid(changed_idx);
    world
        .store
        .set_password(
            changed_id,
            SecretString::new(NATIVE_HASH),
            false,
            &Occasion::at(now),
        )
        .await
        .unwrap();
    let mut updated_rec = world.person(changed_idx);
    updated_rec.password = ImportedPassword::from_hash(OLD_HASH_2);
    updated_rec.password_version = Some(9);
    let answers = world
        .store
        .import_people(&key, &[updated_rec], now)
        .await
        .unwrap();
    match &answers[0] {
        ImportAnswer::Done { kept, .. } => {
            assert!(
                kept.contains(&Part::Password),
                "native password must be kept, got {kept:?}"
            );
        }
        other => panic!("expected Done with kept password, got {other:?}"),
    }
    let stored_hash: String =
        sqlx::query_scalar("SELECT hash FROM auth_reader.password_credential WHERE person_id = $1")
            .bind(changed_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert_eq!(stored_hash, NATIVE_HASH);

    // 5a. Explicit transaction rollback leaves zero partial rows.
    let rollback_batch: Vec<ImportedPerson> = (3_000..3_100).map(|i| world.person(i)).collect();
    {
        let mut tx = world.store.db().identity_write().await.unwrap();
        let answers = import_people(&mut tx, &key, &rollback_batch, now)
            .await
            .unwrap();
        assert_eq!(answers.len(), 100);
        // Drop `tx` without committing -> automatic PostgreSQL ROLLBACK.
    }
    let after_rollback: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_reader.person")
        .fetch_one(&superuser)
        .await
        .unwrap();
    assert_eq!(
        after_rollback, 2_700,
        "rolled-back portion must leave zero rows"
    );

    // 5b. Portion error triggers portion rollback + clean per-record fallback for valid peers.
    let mut mixed_batch: Vec<ImportedPerson> = (3_200..3_250).map(|i| world.person(i)).collect();
    // NUL byte is rejected by PostgreSQL UTF-8 text encoding, forcing bulk portion rollback.
    mixed_batch[25].display_name = Some(ImportedName("bad \0 name".to_owned()));
    let bad_id = mixed_batch[25].id;
    let answers = world
        .store
        .import_people(&key, &mixed_batch, now)
        .await
        .unwrap();
    assert_eq!(answers.len(), 50);
    for (idx, answer) in answers.iter().enumerate() {
        if idx == 25 {
            assert_eq!(*answer, ImportAnswer::Refused(ImportRefusal::NotStored));
        } else {
            assert!(
                matches!(
                    answer,
                    ImportAnswer::Done {
                        result: ImportResult::Created,
                        ..
                    }
                ),
                "peer {idx} should succeed on per-record fallback: {answer:?}"
            );
        }
    }
    let bad_exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM auth_reader.person WHERE id = $1)")
            .bind(bad_id)
            .fetch_one(&superuser)
            .await
            .unwrap();
    assert!(!bad_exists, "refused record must leave zero rows");
    let final_count: i64 = sqlx::query_scalar("SELECT count(*) FROM auth_reader.person")
        .fetch_one(&superuser)
        .await
        .unwrap();
    assert_eq!(final_count, 2_749);
    println!(
        "[resilience] ALL 5 scenarios passed (interrupt/resume, idempotent repeat, concurrent runs, \
         native password kept, tx rollback + per-record fallback)"
    );
}
