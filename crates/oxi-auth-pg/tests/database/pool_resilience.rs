//! Connection pool resilience, `lock_timeout`/`statement_timeout` handling, connection hygiene,
//! and fail-closed credential redaction in `oxi-auth-pg`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{TimeDelta, Utc};
use oxi_auth_core::audit::{AuditActor, AuditEntry, AuditResult, AuthAuditAction};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::clock::OsEntropy;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::ports::{
    AuditStore, ByServer, CredentialStore, MembershipStore, PeopleStore, PlaceSpec, PlaceStore,
    RoleStore, SessionStore,
};
use oxi_auth_core::refresh::RefreshRow;
use oxi_auth_core::rights::{Confirmation, PermissionCatalog};
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::session::NewSession;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::postgres::PgConnectOptions;
use sqlx::{PgPool, Row};
use tokio::net::TcpListener;
use tokio::time::sleep;
use uuid::Uuid;

use super::support::{
    Database, PROJECT_APP, PROJECT_ROLE, READER_APP, READER_APP_IDENTITY, Target, member, run,
    tenant,
};
use crate::{AuthDb, AuthPools, PgAuthStore};

const SITE: &str = "https://pool-resilience.example";
const SENTINEL_PASSWORD: &str = "s3cr3t-pg-p4ss-9f8e7d6c5b4a";

struct PoolFixture {
    store: PgAuthStore,
    org_a: Uuid,
    org_b: Uuid,
    branch_a: Uuid,
    branch_b: Uuid,
    alice_person: Uuid,
    alice_membership: Uuid,
    bob_person: Uuid,
    /// Drop `Database` last so pools close before `DROP DATABASE`.
    database: Database,
}

impl PoolFixture {
    async fn start(max_connections: u32, acquire_timeout: Duration) -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let pools = database
            .separate(
                READER_APP,
                max_connections,
                READER_APP_IDENTITY,
                max_connections,
            )
            .with_acquire_timeout(acquire_timeout);
        let db = AuthDb::connect(
            target.schema.clone(),
            target.rule.clone(),
            pools,
            Arc::clone(&target.catalog),
        )
        .await
        .unwrap();
        let store = PgAuthStore::new(db);
        let now = Utc::now();

        let org_a = tenant(&store).await;
        let org_b = tenant(&store).await;
        let branch_a = Uuid::now_v7();
        let branch_b = Uuid::now_v7();
        for (org, branch) in [(org_a, branch_a), (org_b, branch_b)] {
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
        let alice = member(&store, org_a, "alice-pool").await;
        let bob = member(&store, org_b, "bob-pool").await;

        Self {
            store,
            org_a,
            org_b,
            branch_a,
            branch_b,
            alice_person: alice.person_id,
            alice_membership: alice.membership_id,
            bob_person: bob.person_id,
            database,
        }
    }
}

async fn count_backends(superuser: &PgPool, login: &str) -> (i64, i64) {
    let row = sqlx::query(
        "SELECT
             count(*) AS total,
             count(*) FILTER (WHERE state LIKE 'idle in transaction%') AS idle_in_tx
         FROM pg_stat_activity
         WHERE datname = current_database() AND usename = $1",
    )
    .bind(login)
    .fetch_one(superuser)
    .await
    .unwrap();
    (row.get("total"), row.get("idle_in_tx"))
}

async fn wait_pool_idle(pool: &PgPool, deadline: Duration) {
    let until = Instant::now() + deadline;
    loop {
        let size = usize::try_from(pool.size()).unwrap();
        if pool.num_idle() == size {
            return;
        }
        assert!(
            Instant::now() < until,
            "pool leaked checked-out connections: size={size}, idle={}",
            pool.num_idle()
        );
        sleep(Duration::from_millis(10)).await;
    }
}

fn assert_no_secret(err: &AuthError, context: &str) {
    let display = format!("{err}");
    let debug = format!("{err:?}");
    for secret in [SENTINEL_PASSWORD, "test_password"] {
        assert!(
            !display.contains(secret),
            "{context}: Display leaked database password: {display}"
        );
        assert!(
            !debug.contains(secret),
            "{context}: Debug leaked database password: {debug}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn small_pool_exhaustion_backpressure_and_immediate_recovery() {
    let fx = PoolFixture::start(4, Duration::from_secs(5)).await;
    let superuser = fx.database.superuser().await;

    // -------------------------------------------------------------------------
    // Phase A: Genuine backpressure — 24 concurrent store calls over a 4-conn
    // pool with normal acquire timeout all complete cleanly without panics or leaks.
    // -------------------------------------------------------------------------
    let store = Arc::new(fx.store.clone());
    let mut backpressure_tasks = tokio::task::JoinSet::new();
    for idx in 0..24_u32 {
        let store = Arc::clone(&store);
        let (org, branch, person_id, membership_id) = if idx % 2 == 0 {
            (fx.org_a, fx.branch_a, fx.alice_person, fx.alice_membership)
        } else {
            (fx.org_b, fx.branch_b, fx.bob_person, Uuid::nil())
        };
        backpressure_tasks.spawn(async move {
            let now = Utc::now();
            match idx % 4 {
                0 => {
                    let found = store.find_member(org, person_id).await?;
                    assert!(found.is_some());
                    Ok(())
                }
                1 => {
                    let _policy = store.policy_of(org).await?;
                    Ok(())
                }
                2 => {
                    store
                        .record(AuditEntry::new(
                            org,
                            AuthAuditAction::LoginSucceeded.into(),
                            AuditResult::Done,
                            AuditActor::Person { person: person_id },
                            now,
                        ))
                        .await
                }
                _ => {
                    if membership_id.is_nil() {
                        let found = store.find_person(person_id).await?;
                        assert!(found.is_some());
                        Ok(())
                    } else {
                        let live = store.find_member(org, person_id).await?.unwrap();
                        let refresh =
                            RefreshRow::open(Uuid::now_v7(), SITE.to_owned(), &OsEntropy, now)
                                .unwrap();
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
                                idle_ttl: TimeDelta::hours(1),
                                lifetime: TimeDelta::days(1),
                            })
                            .await
                    }
                }
            }
        });
    }
    let mut bp_ok = 0_usize;
    while let Some(joined) = backpressure_tasks.join_next().await {
        let res: AuthResult<()> = joined.expect("task must not panic under pool backpressure");
        res.expect("24 concurrent calls with 5s acquire timeout must succeed via backpressure");
        bp_ok += 1;
    }
    assert_eq!(bp_ok, 24);
    wait_pool_idle(fx.store.db().pools.tenant(), Duration::from_secs(1)).await;
    wait_pool_idle(fx.store.db().pools.identity(), Duration::from_secs(1)).await;
    assert!(fx.store.db().pools.tenant().size() <= 4);
    assert!(fx.store.db().pools.identity().size() <= 4);
    let (total_tenant, idle_in_tx_tenant) = count_backends(&superuser, READER_APP).await;
    let (total_id, idle_in_tx_id) = count_backends(&superuser, READER_APP_IDENTITY).await;
    assert!(
        total_tenant <= 4,
        "tenant pool exceeded max_connections=4: {total_tenant}"
    );
    assert_eq!(idle_in_tx_tenant, 0, "leaked tenant transactions");
    assert!(
        total_id <= 4,
        "identity pool exceeded max_connections=4: {total_id}"
    );
    assert_eq!(idle_in_tx_id, 0, "leaked identity transactions");

    // Close Phase A store first so `pg_stat_activity` in Phase B reflects ONLY the tight pool.
    drop(store);
    fx.store.close().await;

    // -------------------------------------------------------------------------
    // Phase B: Forced small-pool exhaustion — 4 pre-warmed connections, 600ms acquire
    // timeout, 24 concurrent callers holding each slot for 900ms -> clean backpressure +
    // `AuthError::StoreUnavailable`, 0 panics, 0 connection leaks, immediate recovery.
    // -------------------------------------------------------------------------
    let target = Target::reader();
    let tight_pools = fx
        .database
        .separate(READER_APP, 4, READER_APP_IDENTITY, 4)
        .with_acquire_timeout(Duration::from_millis(600));
    let tight_db = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        tight_pools,
        Arc::clone(&target.catalog),
    )
    .await
    .unwrap();
    let tight_store = Arc::new(PgAuthStore::new(tight_db));

    // Pre-warm all 4 tenant connections so connection setup on a busy runner never eats the
    // acquire_timeout budget before the burst begins.
    {
        let mut warm = Vec::with_capacity(4);
        for _ in 0..4 {
            warm.push(
                tight_store
                    .db()
                    .pools
                    .tenant()
                    .acquire()
                    .await
                    .expect("pre-warming all 4 tenant pool slots must succeed"),
            );
        }
        assert_eq!(tight_store.db().pools.tenant().size(), 4);
    }
    wait_pool_idle(tight_store.db().pools.tenant(), Duration::from_secs(1)).await;

    let mut burst_tasks = tokio::task::JoinSet::new();
    for idx in 0..24_u32 {
        let store = Arc::clone(&tight_store);
        let org = if idx % 2 == 0 { fx.org_a } else { fx.org_b };
        burst_tasks.spawn(async move {
            let mut tx = store.db().tenant_read(org).await?;
            let count: i64 = sqlx::query_scalar(
                "SELECT (SELECT count(id) FROM membership WHERE tenant_id = $1)
                 FROM pg_sleep(0.9)",
            )
            .bind(org)
            .fetch_one(tx.conn())
            .await
            .map_err(crate::db::map_pg_err)?;
            assert_eq!(count, 1);
            tx.commit().await
        });
    }

    let mut ok_count = 0_usize;
    let mut unavailable_count = 0_usize;
    while let Some(joined) = burst_tasks.join_next().await {
        match joined.expect("task must not panic under pool exhaustion") {
            Ok(()) => ok_count += 1,
            Err(err @ AuthError::StoreUnavailable(_)) => {
                assert_no_secret(&err, "pool exhaustion");
                unavailable_count += 1;
            }
            Err(other) => panic!("unexpected error during pool exhaustion: {other:?}"),
        }
    }
    assert!(
        ok_count >= 4,
        "at least 4 concurrent slots must complete: ok={ok_count}, unavailable={unavailable_count}"
    );
    assert!(
        unavailable_count > 0,
        "expected PoolTimedOut -> StoreUnavailable under 24 callers on 4-conn/600ms pool: ok={ok_count}"
    );
    assert_eq!(ok_count + unavailable_count, 24);

    // Zero leaked connections after the spike.
    wait_pool_idle(tight_store.db().pools.tenant(), Duration::from_secs(1)).await;
    assert!(tight_store.db().pools.tenant().size() <= 4);
    let (total_after, idle_in_tx_after) = count_backends(&superuser, READER_APP).await;
    assert!(
        total_after <= 4,
        "tight tenant pool exceeded max_connections=4: {total_after}"
    );
    assert_eq!(
        idle_in_tx_after, 0,
        "pool exhaustion left idle-in-transaction backends"
    );

    // Immediate recovery after the spike on the exact same exhausted pool.
    let recovery_started = Instant::now();
    for idx in 0..8_u32 {
        let (org, person_id) = if idx % 2 == 0 {
            (fx.org_a, fx.alice_person)
        } else {
            (fx.org_b, fx.bob_person)
        };
        let member = tight_store
            .find_member(org, person_id)
            .await
            .expect("pool must recover immediately after exhaustion spike");
        assert!(member.is_some());
    }
    let recovery_elapsed = recovery_started.elapsed();
    assert!(
        recovery_elapsed < Duration::from_millis(500),
        "post-spike recovery took too long: {recovery_elapsed:?}"
    );

    eprintln!(
        "small_pool_exhaustion OK: phase_a_ok={bp_ok}, phase_b_ok={ok_count}, \
         phase_b_unavailable={unavailable_count}, recovery={recovery_elapsed:?}"
    );

    tight_store.close().await;
    superuser.close().await;
}

#[tokio::test]
async fn lock_timeout_returns_busy_and_leaves_single_connection_pool_clean() {
    let fx = PoolFixture::start(1, Duration::from_secs(5)).await;
    let superuser = fx.database.superuser().await;

    // Pin and record the single backend PID for tenant and identity pools.
    let tenant_pid: i32 = {
        let mut tx = fx.store.db().tenant_read(fx.org_a).await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        pid
    };
    let identity_pid: i32 = {
        let mut tx = fx.store.db().identity_read().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        pid
    };

    // -------------------------------------------------------------------------
    // Subtest A: Tenant mode `lock_timeout` (2s) on locked `tenant_access` row
    // -> `AuthError::Busy`, single-connection pool NOT poisoned, zero GUC leakage.
    // -------------------------------------------------------------------------
    let mut blocker = superuser.begin().await.unwrap();
    let locked_org: Uuid = sqlx::query_scalar(
        "SELECT tenant_id FROM auth_reader.tenant_access WHERE tenant_id = $1 FOR UPDATE",
    )
    .bind(fx.org_a)
    .fetch_one(&mut *blocker)
    .await
    .unwrap();
    assert_eq!(locked_org, fx.org_a);

    let started = Instant::now();
    let actor = oxi_auth_core::ports::Actor {
        person_id: fx.alice_person,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let res = fx
        .store
        .create_role(fx.org_a, actor, "BlockedRole".to_owned(), Vec::new())
        .await;
    let elapsed = started.elapsed();
    assert!(
        matches!(res, Err(AuthError::Busy)),
        "lock_timeout on tenant_access must map to AuthError::Busy, got {res:?}"
    );
    assert!(
        elapsed >= Duration::from_millis(1_800) && elapsed < Duration::from_secs(6),
        "unexpected lock_timeout duration: {elapsed:?}"
    );
    blocker.rollback().await.unwrap();

    wait_pool_idle(fx.store.db().pools.tenant(), Duration::from_secs(1)).await;
    let (_tot, idle_in_tx) = count_backends(&superuser, READER_APP).await;
    assert_eq!(idle_in_tx, 0, "lock_timeout leaked open tenant transaction");

    // Inspect raw connection state outside any `AuthTx`: no leftover role, tenant GUC, or aborted tx.
    {
        let mut raw = fx.store.db().pools.tenant().acquire().await.unwrap();
        let row = sqlx::query(
            "SELECT pg_backend_pid() AS pid,
                    current_setting('role') AS role,
                    coalesce(current_setting('app.tenant_id', true), '') AS tenant",
        )
        .fetch_one(&mut *raw)
        .await
        .unwrap();
        let pid: i32 = row.get("pid");
        let role: String = row.get("role");
        let tenant_guc: String = row.get("tenant");
        assert_eq!(
            pid, tenant_pid,
            "single-connection tenant pool should reuse backend cleanly"
        );
        assert_eq!(role, "none", "role leaked outside timed-out transaction");
        assert!(
            tenant_guc.is_empty(),
            "app.tenant_id leaked outside timed-out transaction: {tenant_guc:?}"
        );
    }

    // Subsequent transaction for `org_b` on the exact same connection succeeds with clean isolation.
    {
        let mut tx = fx.store.db().tenant_read(fx.org_b).await.unwrap();
        let row = sqlx::query(
            "SELECT pg_backend_pid() AS pid,
                    current_setting('role') AS role,
                    current_setting('app.tenant_id') AS tenant,
                    current_setting('lock_timeout') AS lock_wait",
        )
        .fetch_one(tx.conn())
        .await
        .unwrap();
        assert_eq!(row.get::<i32, _>("pid"), tenant_pid);
        assert_eq!(row.get::<String, _>("role"), "auth_reader_tenant");
        assert_eq!(row.get::<String, _>("tenant"), fx.org_b.to_string());
        assert_eq!(row.get::<String, _>("lock_wait"), "2s");
        let people: Vec<Uuid> = sqlx::query_scalar("SELECT person_id FROM membership")
            .fetch_all(tx.conn())
            .await
            .unwrap();
        assert_eq!(people, vec![fx.bob_person]);
        tx.commit().await.unwrap();
    }

    // -------------------------------------------------------------------------
    // Subtest B: Identity mode `lock_timeout` (2s) on locked `person` row
    // -> `AuthError::Busy`, single-connection identity pool stays clean.
    // -------------------------------------------------------------------------
    let mut blocker = superuser.begin().await.unwrap();
    let locked_person: Uuid =
        sqlx::query_scalar("SELECT id FROM auth_reader.person WHERE id = $1 FOR UPDATE")
            .bind(fx.alice_person)
            .fetch_one(&mut *blocker)
            .await
            .unwrap();
    assert_eq!(locked_person, fx.alice_person);

    let occasion = Occasion::at(Utc::now());
    let started = Instant::now();
    let pwd_res = fx
        .store
        .set_password(
            fx.alice_person,
            SecretString::new("hash-blocked".to_owned()),
            false,
            &occasion,
        )
        .await;
    let id_elapsed = started.elapsed();
    assert!(
        matches!(pwd_res, Err(AuthError::Busy)),
        "lock_timeout on person must map to AuthError::Busy, got {pwd_res:?}"
    );
    assert!(
        id_elapsed >= Duration::from_millis(1_800) && id_elapsed < Duration::from_secs(6),
        "unexpected identity lock_timeout duration: {id_elapsed:?}"
    );
    blocker.rollback().await.unwrap();

    wait_pool_idle(fx.store.db().pools.identity(), Duration::from_secs(1)).await;
    let (_tot_id, idle_in_tx_id) = count_backends(&superuser, READER_APP_IDENTITY).await;
    assert_eq!(
        idle_in_tx_id, 0,
        "lock_timeout leaked open identity transaction"
    );

    // Exact same single identity connection works immediately after release.
    {
        let mut tx = fx.store.db().identity_read().await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        assert_eq!(pid, identity_pid);
        tx.commit().await.unwrap();
    }
    fx.store
        .set_password(
            fx.alice_person,
            SecretString::new("hash-recovered".to_owned()),
            false,
            &occasion,
        )
        .await
        .expect("identity pool must recover immediately after lock_timeout");

    eprintln!(
        "lock_timeout OK: tenant_wait={elapsed:?} (pid={tenant_pid}), \
         identity_wait={id_elapsed:?} (pid={identity_pid})"
    );

    fx.store.close().await;
    superuser.close().await;
}

#[tokio::test]
async fn statement_timeout_cancels_slow_query_and_keeps_pool_and_nested_tx_clean() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let superuser = database.superuser().await;

    let pools = database
        .separate(READER_APP, 1, READER_APP_IDENTITY, 1)
        .with_acquire_timeout(Duration::from_secs(5));
    let db = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        pools,
        Arc::clone(&target.catalog),
    )
    .await
    .unwrap()
    .with_statement_timeout(Duration::from_millis(150));
    let store = PgAuthStore::new(db);

    let org_a = tenant(&store).await;
    let org_b = tenant(&store).await;
    let _alice = member(&store, org_a, "alice-stmt").await;
    let bob = member(&store, org_b, "bob-stmt").await;

    // -------------------------------------------------------------------------
    // Part A: Own single-connection pool cancels query at 150ms (`57014`) and
    // stays completely clean for subsequent requests on the same connection.
    // -------------------------------------------------------------------------
    let pid_before: i32 = {
        let mut tx = store.db().tenant_read(org_a).await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        tx.commit().await.unwrap();
        pid
    };

    let started = Instant::now();
    let mut tx = store.db().tenant_read(org_a).await.unwrap();
    let slow_err = sqlx::query("SELECT pg_sleep(2.0)")
        .execute(tx.conn())
        .await
        .unwrap_err();
    let elapsed = started.elapsed();
    let sqlstate = slow_err
        .as_database_error()
        .and_then(|e| e.code())
        .unwrap_or_default();
    assert_eq!(
        sqlstate.as_ref(),
        "57014",
        "expected query_canceled (57014), got {slow_err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "statement_timeout=150ms did not cancel promptly: {elapsed:?}"
    );
    let mapped = crate::db::map_pg_err(slow_err);
    assert!(matches!(mapped, AuthError::StoreUnavailable(_)));
    assert_no_secret(&mapped, "statement_timeout");
    // Drop the aborted transaction without explicit rollback to verify automatic cleanup too.
    drop(tx);

    wait_pool_idle(store.db().pools.tenant(), Duration::from_secs(1)).await;
    let (_tot, idle_in_tx) = count_backends(&superuser, READER_APP).await;
    assert_eq!(idle_in_tx, 0, "statement_timeout leaked open transaction");

    // Next call on the same single-connection pool works cleanly with `org_b`.
    {
        let mut tx = store.db().tenant_read(org_b).await.unwrap();
        let row = sqlx::query(
            "SELECT pg_backend_pid() AS pid,
                    current_setting('statement_timeout') AS stmt_timeout,
                    current_setting('app.tenant_id') AS tenant",
        )
        .fetch_one(tx.conn())
        .await
        .unwrap();
        assert_eq!(row.get::<i32, _>("pid"), pid_before);
        assert_eq!(row.get::<String, _>("stmt_timeout"), "150ms");
        assert_eq!(row.get::<String, _>("tenant"), org_b.to_string());
        let people: Vec<Uuid> = sqlx::query_scalar("SELECT person_id FROM membership")
            .fetch_all(tx.conn())
            .await
            .unwrap();
        assert_eq!(people, vec![bob.person_id]);
        tx.commit().await.unwrap();
    }

    // -------------------------------------------------------------------------
    // Part B: Nested `in_tenant` cancels at 150ms, rolls back savepoint, and
    // restores all outer project transaction settings cleanly.
    // -------------------------------------------------------------------------
    let project_pool = database.pool(PROJECT_APP, 2).await;
    let shared_db = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        AuthPools::shared_login(&project_pool.connect_options(), 2),
        Arc::clone(&target.catalog),
    )
    .await
    .unwrap()
    .with_statement_timeout(Duration::from_millis(150));

    let mut project_tx = project_pool.begin().await.unwrap();
    sqlx::query(
        "SELECT pg_catalog.set_config('role', $1, true),
                pg_catalog.set_config('app.tenant_id', $2, true),
                pg_catalog.set_config('statement_timeout', '3s', true),
                pg_catalog.set_config('lock_timeout', '4s', true)",
    )
    .bind(PROJECT_ROLE)
    .bind(org_b.to_string())
    .execute(&mut *project_tx)
    .await
    .unwrap();

    let nested_res: AuthResult<()> = shared_db
        .in_tenant(&mut project_tx, org_a, async |module| {
            sqlx::query("SELECT pg_sleep(2.0)")
                .execute(module.conn())
                .await
                .map_err(crate::db::map_pg_err)?;
            Ok(())
        })
        .await;
    assert!(
        matches!(nested_res, Err(AuthError::StoreUnavailable(_))),
        "nested statement_timeout must return StoreUnavailable, got {nested_res:?}"
    );

    // Outer project transaction must remain healthy with its original role, tenant, and timeouts.
    let restored = sqlx::query(
        "SELECT current_setting('role') AS role,
                current_setting('app.tenant_id') AS tenant,
                current_setting('statement_timeout') AS stmt_timeout,
                current_setting('lock_timeout') AS lock_timeout",
    )
    .fetch_one(&mut *project_tx)
    .await
    .expect("outer project transaction must remain usable after nested statement_timeout");
    assert_eq!(restored.get::<String, _>("role"), PROJECT_ROLE);
    assert_eq!(restored.get::<String, _>("tenant"), org_b.to_string());
    assert_eq!(restored.get::<String, _>("stmt_timeout"), "3s");
    assert_eq!(restored.get::<String, _>("lock_timeout"), "4s");
    project_tx.commit().await.unwrap();

    eprintln!("statement_timeout OK: cancelled_in={elapsed:?}, pid={pid_before}");

    shared_db.close().await;
    project_pool.close().await;
    store.close().await;
    superuser.close().await;
}

#[tokio::test]
async fn connect_fails_closed_and_never_leaks_password_in_display_or_debug() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let superuser = database.superuser().await;

    // Case 1: Wrong password on tenant login (`AuthPools::separate`).
    let wrong_tenant = database.options(READER_APP).password(SENTINEL_PASSWORD);
    let good_identity = database.options(READER_APP_IDENTITY);
    let err = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        AuthPools::separate(&wrong_tenant, 1, &good_identity, 1)
            .with_acquire_timeout(Duration::from_secs(2)),
        Arc::clone(&target.catalog),
    )
    .await
    .expect_err("AuthDb::connect with wrong tenant password must fail closed");
    assert!(
        matches!(err, AuthError::StoreUnavailable(_)),
        "expected StoreUnavailable for wrong tenant password, got {err:?}"
    );
    assert_no_secret(&err, "wrong tenant password");

    // Case 2: Wrong password on identity login only (`AuthPools::separate`).
    let good_tenant = database.options(READER_APP);
    let wrong_identity = database
        .options(READER_APP_IDENTITY)
        .password(SENTINEL_PASSWORD);
    let err = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        AuthPools::separate(&good_tenant, 1, &wrong_identity, 1)
            .with_acquire_timeout(Duration::from_secs(2)),
        Arc::clone(&target.catalog),
    )
    .await
    .expect_err("AuthDb::connect with wrong identity password must fail closed");
    assert!(
        matches!(err, AuthError::StoreUnavailable(_)),
        "expected StoreUnavailable for wrong identity password, got {err:?}"
    );
    assert_no_secret(&err, "wrong identity password");

    // Case 3: Wrong password with `AuthPools::shared_login`.
    let wrong_shared = database.options(PROJECT_APP).password(SENTINEL_PASSWORD);
    let err = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        AuthPools::shared_login(&wrong_shared, 1).with_acquire_timeout(Duration::from_secs(2)),
        Arc::clone(&target.catalog),
    )
    .await
    .expect_err("AuthDb::connect with wrong shared password must fail closed");
    assert!(matches!(err, AuthError::StoreUnavailable(_)));
    assert_no_secret(&err, "wrong shared password");

    // Case 4: Unreachable host/port (ephemeral closed loopback port) parsed from DSN containing
    // the sentinel password -> fails closed promptly and never prints password.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let unreachable_dsn = format!(
        "postgres://{READER_APP}:{SENTINEL_PASSWORD}@127.0.0.1:{closed_port}/{}",
        database.name()
    );
    let unreachable_opts: PgConnectOptions = unreachable_dsn.parse().unwrap();
    let started = Instant::now();
    let err = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        AuthPools::shared_login(&unreachable_opts, 1)
            .with_acquire_timeout(Duration::from_millis(500)),
        Arc::clone(&target.catalog),
    )
    .await
    .expect_err("AuthDb::connect to unreachable port must fail closed");
    let elapsed = started.elapsed();
    assert!(
        matches!(err, AuthError::StoreUnavailable(_)),
        "expected StoreUnavailable for unreachable port, got {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "unreachable connect did not fail within timeout: {elapsed:?}"
    );
    assert_no_secret(&err, "unreachable port");

    // Case 5: Non-existent database name with sentinel password.
    let missing_db_opts = database
        .options(READER_APP)
        .password(SENTINEL_PASSWORD)
        .database("nonexistent_db_for_resilience_check");
    let err = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        AuthPools::shared_login(&missing_db_opts, 1).with_acquire_timeout(Duration::from_secs(2)),
        Arc::clone(&target.catalog),
    )
    .await
    .expect_err("AuthDb::connect to nonexistent database must fail closed");
    assert!(matches!(err, AuthError::StoreUnavailable(_)));
    assert_no_secret(&err, "nonexistent database");

    // Case 6: `Debug` of `AuthPools` and a live connected `AuthDb` configured with
    // `SENTINEL_PASSWORD` never leaks the password either.
    let secret_login = format!("secret_login_{}", Uuid::now_v7().simple());
    run(
        &superuser,
        format!(
            "CREATE ROLE {secret_login} LOGIN PASSWORD '{SENTINEL_PASSWORD}';
             GRANT auth_reader_tenant, auth_reader_identity TO {secret_login}
                 WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;"
        ),
    )
    .await;
    let secret_opts = database
        .options(PROJECT_APP)
        .username(&secret_login)
        .password(SENTINEL_PASSWORD);
    let secret_pools =
        AuthPools::shared_login(&secret_opts, 2).with_acquire_timeout(Duration::from_secs(5));
    let pools_debug = format!("{secret_pools:?}");
    assert!(
        !pools_debug.contains(SENTINEL_PASSWORD),
        "AuthPools Debug leaked database password: {pools_debug}"
    );
    let secret_db = AuthDb::connect(
        target.schema.clone(),
        target.rule.clone(),
        secret_pools,
        Arc::new(PermissionCatalog::module_only().unwrap()),
    )
    .await
    .unwrap();
    let db_debug = format!("{secret_db:?}");
    assert!(
        !db_debug.contains(SENTINEL_PASSWORD),
        "AuthDb Debug leaked database password: {db_debug}"
    );

    eprintln!("connect_fails_closed OK: 6 credential/unreachable/Debug cases verified");

    secret_db.close().await;
    run(&superuser, format!("DROP ROLE IF EXISTS {secret_login}")).await;
    superuser.close().await;
}
