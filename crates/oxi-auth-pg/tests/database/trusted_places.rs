//! Automatic idle expiration of revocable trusted computers.

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, SubsecRound, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditAbout, AuditQuery, AuthAuditAction};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::ports::{
    AuditStore, EventsNotNeeded, NewOrganization, PlaceStore, TrustedPlaceStore,
};
use oxi_auth_core::sign_in::{
    MAX_TRUSTED_COMPUTER_IDLE_DAYS, generate_trusted_computer_token, hash_trusted_computer_token,
};
use uuid::Uuid;

use super::audit::log::{LogCapture, listen};
use super::support::{Database, Target};
use crate::store::idle_sweep_sleep_after;
use crate::{BackgroundConfig, PgAuthStore};

#[derive(Clone)]
struct ShiftedClock {
    now: Arc<RwLock<DateTime<Utc>>>,
}

impl ShiftedClock {
    fn new(start: DateTime<Utc>) -> Self {
        Self {
            now: Arc::new(RwLock::new(start)),
        }
    }

    fn advance(&self, delta: Duration) {
        let mut guard = self.now.write().unwrap();
        *guard += delta;
    }
}

impl Clock for ShiftedClock {
    fn now(&self) -> DateTime<Utc> {
        *self.now.read().unwrap()
    }
}

/// Test fixture; `database` MUST stay last so pools drop before the database is reaped.
struct World {
    store: PgAuthStore,
    org_a: Uuid,
    org_b: Uuid,
    _database: Database,
}

impl World {
    async fn start(t0: DateTime<Utc>) -> Self {
        let target = Target::staff();
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let org_a = Uuid::now_v7();
        let org_b = Uuid::now_v7();
        for (tenant_id, name) in [(org_a, "Northwind Main"), (org_b, "Northwind Branch")] {
            store
                .create_organization(
                    NewOrganization {
                        tenant_id,
                        kind: "library".to_owned(),
                        name: name.to_owned(),
                        allow_self_signup: false,
                    },
                    t0,
                )
                .await
                .unwrap();
        }
        Self {
            store,
            org_a,
            org_b,
            _database: database,
        }
    }

    async fn register(&self, tenant: Uuid, label: &str, at: DateTime<Utc>) -> (Uuid, String) {
        let token = generate_trusted_computer_token();
        let hash = hash_trusted_computer_token(token.expose_secret());
        let record = self
            .store
            .register_computer(tenant, label.to_owned(), hash.clone(), None, at)
            .await
            .unwrap();
        (record.id, hash)
    }

    async fn audit_revocations(&self, tenant: Uuid) -> Vec<oxi_auth_core::audit::AuditRecord> {
        let mut all = Vec::new();
        let mut before = None;
        loop {
            let query = AuditQuery {
                about: AuditAbout::Everything,
                places: None,
                include_placeless: true,
                action: Some(AuthAuditAction::TrustedComputerRevoked.into()),
                since: None,
                until: None,
                before,
                limit: 500,
            };
            let page = self.store.read_audit(tenant, query).await.unwrap();
            let count = page.len();
            before = page.last().map(oxi_auth_core::audit::AuditRecord::cursor);
            all.extend(page);
            if count < 500 {
                break;
            }
        }
        all
    }
}

#[tokio::test]
async fn revoke_idle_trusted_computers_revokes_stale_used_and_never_used_and_keeps_fresh() {
    let t0 = Utc::now().trunc_subsecs(6);
    let world = World::start(t0).await;

    // 1. Used 1 day after registration -> idle for 365 days at t0 + 366 days -> MUST be revoked.
    let (used_old_id, used_old_hash) = world.register(world.org_a, "Old Desk", t0).await;
    assert!(
        world
            .store
            .is_trusted_computer(world.org_a, &used_old_hash, t0 + Duration::days(1))
            .await
            .unwrap()
    );

    // 2. Registered at t0 and NEVER used (`last_used_at IS NULL`) -> MUST be revoked.
    let (never_used_id, never_used_hash) = world.register(world.org_a, "Spare Desk", t0).await;

    // 3. Registered at t0, but used "today" (`t0 + 366 days`) -> MUST remain active!
    let (used_today_id, used_today_hash) = world.register(world.org_a, "Active Desk", t0).await;
    let check_now = t0 + Duration::days(366);
    assert!(
        world
            .store
            .is_trusted_computer(world.org_a, &used_today_hash, check_now)
            .await
            .unwrap()
    );

    // 4. Manually revoked earlier -> stays revoked with original timestamp, NO duplicate audit!
    let (manual_revoked_id, _) = world.register(world.org_a, "Retired Desk", t0).await;
    assert!(
        world
            .store
            .revoke_computer(world.org_a, manual_revoked_id, t0 + Duration::days(10))
            .await
            .unwrap()
    );

    // 5. Second tenant stale computer -> revoked independently into org_b's audit log.
    let (org_b_stale_id, org_b_stale_hash) = world.register(world.org_b, "Branch Desk", t0).await;

    let revoked = world
        .store
        .revoke_idle_trusted_computers(Duration::days(365), check_now)
        .await
        .unwrap();
    assert_eq!(revoked, 3);

    // Running again at the same time is a clean no-op (no duplicate audit entries).
    assert_eq!(
        world
            .store
            .revoke_idle_trusted_computers(Duration::days(365), check_now)
            .await
            .unwrap(),
        0
    );

    // Active lists match expectations.
    let active_a: Vec<Uuid> = world
        .store
        .list_active_computers(world.org_a)
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.id)
        .collect();
    assert_eq!(active_a, vec![used_today_id]);
    assert!(
        world
            .store
            .list_active_computers(world.org_b)
            .await
            .unwrap()
            .is_empty()
    );

    // Revoked computers no longer authenticate, while today's computer still does.
    assert!(
        !world
            .store
            .is_trusted_computer(
                world.org_a,
                &used_old_hash,
                check_now + Duration::seconds(1)
            )
            .await
            .unwrap()
    );
    assert!(
        !world
            .store
            .is_trusted_computer(
                world.org_a,
                &never_used_hash,
                check_now + Duration::seconds(1)
            )
            .await
            .unwrap()
    );
    assert!(
        !world
            .store
            .is_trusted_computer(
                world.org_b,
                &org_b_stale_hash,
                check_now + Duration::seconds(1)
            )
            .await
            .unwrap()
    );
    assert!(
        world
            .store
            .is_trusted_computer(
                world.org_a,
                &used_today_hash,
                check_now + Duration::seconds(1)
            )
            .await
            .unwrap()
    );

    // Audit log entries in org_a: exactly the 2 auto-expired computers, with system actor and reason.
    let audit_a = world.audit_revocations(world.org_a).await;
    assert_eq!(audit_a.len(), 2, "{audit_a:?}");
    let mut logged_a = BTreeSet::new();
    for entry in &audit_a {
        assert_eq!(entry.result, "done");
        assert_eq!(entry.actor_kind, "system");
        assert!(entry.actor_id.is_none());
        assert_eq!(entry.reason.as_deref(), Some("idle_expired"));
        assert_eq!(entry.at, check_now);
        let id = entry.details["computer_id"]
            .as_str()
            .expect("computer_id in audit details")
            .parse::<Uuid>()
            .unwrap();
        logged_a.insert(id);
    }
    assert_eq!(logged_a, BTreeSet::from([used_old_id, never_used_id]));

    // Audit log entries in org_b: strictly isolated to org_b_stale_id.
    let audit_b = world.audit_revocations(world.org_b).await;
    assert_eq!(audit_b.len(), 1, "{audit_b:?}");
    assert_eq!(audit_b[0].actor_kind, "system");
    assert!(audit_b[0].actor_id.is_none());
    assert_eq!(audit_b[0].reason.as_deref(), Some("idle_expired"));
    assert_eq!(
        audit_b[0].details["computer_id"].as_str(),
        Some(org_b_stale_id.to_string().as_str())
    );
}

#[tokio::test]
async fn revoke_idle_trusted_computers_rejects_invalid_durations_and_config() {
    let t0 = Utc::now().trunc_subsecs(6);
    let world = World::start(t0).await;

    for bad_days in [0u32, MAX_TRUSTED_COMPUTER_IDLE_DAYS + 1, u32::MAX] {
        assert!(
            matches!(
                BackgroundConfig::default().with_trusted_computer_idle_days(bad_days),
                Err(AuthError::InvalidConfig(_))
            ),
            "days={bad_days}"
        );
        assert!(
            matches!(
                world
                    .store
                    .clone()
                    .with_trusted_computer_idle_days(bad_days),
                Err(AuthError::InvalidConfig(_))
            ),
            "store days={bad_days}"
        );
    }
    let ok_cfg = BackgroundConfig::default()
        .with_trusted_computer_idle_days(365)
        .unwrap();
    assert_eq!(ok_cfg.trusted_computer_idle_days(), Some(365));
    assert_eq!(
        ok_cfg.trusted_computer_idle_for(),
        Some(Duration::days(365))
    );

    for bad_duration in [
        Duration::zero(),
        Duration::seconds(-1),
        Duration::days(i64::from(MAX_TRUSTED_COMPUTER_IDLE_DAYS) + 1),
    ] {
        assert!(
            matches!(
                world
                    .store
                    .revoke_idle_trusted_computers(bad_duration, t0)
                    .await,
                Err(AuthError::InvalidConfig(_))
            ),
            "duration={bad_duration}"
        );
    }
}

#[tokio::test]
async fn run_in_background_revokes_idle_computers_on_shifted_clock_and_respects_default_off() {
    let t0 = Utc::now().trunc_subsecs(6);
    let world = World::start(t0).await;

    // Insert 505 old never-used computers (> 1 batch of 500) plus 1 computer that will be used today.
    let stale_count: i64 = 505;
    {
        let mut tx = world.store.db().tenant_write(world.org_a).await.unwrap();
        sqlx::query(
            r#"
            INSERT INTO trusted_computer (id, tenant_id, label, token_hash, created_at)
            SELECT uuidv7(), $1, 'Batch Desk ' || n::text, 'batch-idle-hash-' || n::text, $2
            FROM generate_series(1, $3) AS n
            "#,
        )
        .bind(world.org_a)
        .bind(t0)
        .bind(stale_count)
        .execute(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let (fresh_id, fresh_hash) = world.register(world.org_a, "Today Desk", t0).await;

    let clock = ShiftedClock::new(t0 + Duration::days(365));
    // Touch Today Desk at t0 + 365 days, then advance 1 hour past the 365-day boundary.
    assert!(
        world
            .store
            .is_trusted_computer(world.org_a, &fresh_hash, clock.now())
            .await
            .unwrap()
    );
    clock.advance(Duration::hours(1));

    // 1. Default BackgroundConfig (trusted_computer_idle_days = None): run_in_background touches NOTHING!
    {
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let store = world.store.clone().with_background_config(
            BackgroundConfig::default()
                .with_clock(Arc::new(clock.clone()))
                .with_sweep_interval(StdDuration::from_millis(20)),
        );
        let bg = tokio::spawn(async move {
            let stopped = async { drop(stopped.await) };
            store.run_in_background(&EventsNotNeeded, stopped).await;
        });
        tokio::time::sleep(StdDuration::from_millis(120)).await;
        stop.send(()).unwrap();
        bg.await.unwrap();
        let active = world
            .store
            .list_active_computers(world.org_a)
            .await
            .unwrap();
        assert_eq!(active.len(), usize::try_from(stale_count).unwrap() + 1);
        assert!(world.audit_revocations(world.org_a).await.is_empty());
    }

    // 2. Configured for 365 days: run_in_background drains all 505 stale computers
    //    across multiple batches, keeps Today Desk active, and writes 505 audit entries.
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let store = world.store.clone().with_background_config(
        BackgroundConfig::default()
            .with_trusted_computer_idle_days(365)
            .unwrap()
            .with_clock(Arc::new(clock.clone()))
            .with_sweep_interval(StdDuration::from_millis(20)),
    );
    let bg = tokio::spawn(async move {
        let stopped = async { drop(stopped.await) };
        store.run_in_background(&EventsNotNeeded, stopped).await;
    });

    let deadline = tokio::time::Instant::now() + StdDuration::from_secs(20);
    loop {
        let active = world
            .store
            .list_active_computers(world.org_a)
            .await
            .unwrap();
        if active.len() == 1 && active[0].id == fresh_id {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected only Today Desk active, still have {} active computers",
            active.len()
        );
        tokio::time::sleep(StdDuration::from_millis(25)).await;
    }

    stop.send(()).unwrap();
    bg.await.unwrap();

    let audit = world.audit_revocations(world.org_a).await;
    assert_eq!(audit.len(), usize::try_from(stale_count).unwrap());
    assert!(audit.iter().all(|e| {
        e.actor_kind == "system"
            && e.actor_id.is_none()
            && e.result == "done"
            && e.reason.as_deref() == Some("idle_expired")
            && e.details["computer_id"].is_string()
    }));
}

#[tokio::test]
async fn idle_sweep_logs_warning_and_uses_short_backoff_on_error() {
    assert_eq!(
        idle_sweep_sleep_after(true, StdDuration::from_secs(3600)),
        StdDuration::from_secs(3600)
    );
    assert_eq!(
        idle_sweep_sleep_after(false, StdDuration::from_secs(3600)),
        StdDuration::from_secs(60)
    );
    assert_eq!(
        idle_sweep_sleep_after(false, StdDuration::from_secs(15)),
        StdDuration::from_secs(15)
    );

    let t0 = Utc::now().trunc_subsecs(6);
    let world = World::start(t0).await;
    // Close pools so every sweep attempt fails with a database error.
    world.store.close().await;

    let log = LogCapture::default();
    let listening = listen(&log);
    tokio::select! {
        () = world.store.revoke_idle_trusted_computers_periodically(
            Duration::days(365),
            None,
            StdDuration::from_millis(25),
        ) => unreachable!(),
        () = tokio::time::sleep(StdDuration::from_millis(120)) => {}
    }
    drop(listening);

    let matches: Vec<String> = log
        .lines()
        .into_iter()
        .filter(|line| {
            line.contains("WARN")
                && line.contains("error_category=\"database\"")
                && line.contains("failed to revoke idle trusted computers; retrying shortly")
        })
        .collect();
    assert!(
        matches.len() >= 2,
        "expected repeated warning logs during short error backoff, got: {:?}",
        log.lines()
    );
}
