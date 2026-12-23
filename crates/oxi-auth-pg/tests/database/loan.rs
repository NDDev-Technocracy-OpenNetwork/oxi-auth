//! The real module inside a lent `TenantTx` of `oxi-auth-rls` 0.1.1, including `hold_person_here`.

use std::time::{Duration, Instant};

use oxi_auth_core::AuthError;
use oxi_auth_core::people::{NewMembership, PersonNow};
use oxi_auth_rls::{
    LendError, ReadWrite, RlsPools, RlsPoolsConfig, RolePoolConfig, TenantId, TenantTx,
};
use sqlx::{AssertSqlSafe, PgPool};
use tokio::time::sleep;
use uuid::Uuid;

use super::support::{Database, PROJECT_APP, STAFF_APP, Target, code, person, run, tenant};
use crate::db::map_pg_err;
use crate::store::{create_member, create_person, hold_person_here};
use crate::{AuthDb, AuthTx, Identity};

/// Long enough for a concurrent transaction to reach the lock.
const PAUSE: Duration = Duration::from_millis(300);

struct Project {
    pools: RlsPools,
    auth: AuthDb,
    superuser: PgPool,
    own: TenantId,
    other: TenantId,
    _database: Database,
}

async fn start() -> Project {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let superuser = database.superuser().await;
    run(
        &superuser,
        format!(
            "CREATE TABLE public.profile (
                 person_id uuid NOT NULL,
                 tenant_id uuid NOT NULL,
                 name text CHECK (name <> '')
             );
             ALTER TABLE public.profile ENABLE ROW LEVEL SECURITY;
             ALTER TABLE public.profile FORCE ROW LEVEL SECURITY;
             CREATE POLICY p ON public.profile TO {PROJECT_APP}
                 USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
             GRANT SELECT, INSERT ON public.profile TO {PROJECT_APP};"
        ),
    )
    .await;
    let shared = database.pool(PROJECT_APP, 2).await;
    let store = database.connect_shared(&target, &shared).await;
    let own = TenantId::from_uuid(tenant(&store).await).unwrap();
    let other = TenantId::from_uuid(tenant(&store).await).unwrap();
    let pools = RlsPools::connect(RlsPoolsConfig::new(
        RolePoolConfig::tenant(database.dsn(PROJECT_APP))
            .unwrap()
            .with_max_connections(2),
        RolePoolConfig::system(database.dsn(STAFF_APP))
            .unwrap()
            .with_max_connections(1),
    ))
    .await
    .unwrap();
    Project {
        pools,
        auth: store.db().clone(),
        superuser,
        own,
        other,
        _database: database,
    }
}

impl Project {
    async fn counts(&self) -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM auth_reader.person), \
                    (SELECT count(*) FROM public.profile)",
        )
        .fetch_one(&self.superuser)
        .await
        .unwrap()
    }
}

async fn profile(
    tx: &mut TenantTx<'_, ReadWrite>,
    id: Uuid,
    name: &str,
) -> Result<(), oxi_auth_rls::RlsError> {
    let tenant = tx.tenant_id().as_uuid();
    tx.execute(
        sqlx::query("INSERT INTO public.profile VALUES ($1, $2, $3)")
            .bind(id)
            .bind(tenant)
            .bind(name.to_owned()),
    )
    .await
    .map(drop)
}

async fn register(
    pools: RlsPools,
    auth: AuthDb,
    own: TenantId,
    address: &'static str,
    name: &'static str,
) -> Result<Uuid, Box<dyn std::error::Error + Send + Sync>> {
    let tx = pools.begin_tenant_write(own).await?;
    let (mut tx, id) = tx
        .lend_transaction(async |raw, tenant| {
            let membership = NewMembership {
                tenant_id: tenant.as_uuid(),
                requires_second_factor: false,
                role: None,
            };
            auth.in_identity(raw, async |module| {
                create_member(module, person(address), membership, chrono::Utc::now())
                    .await
                    .map(|member| member.person_id)
            })
            .await
        })
        .await?;
    profile(&mut tx, id, name).await?;
    tx.commit().await?;
    Ok(id)
}

async fn change(tx: &mut AuthTx<'_, Identity>, sql: String) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(AssertSqlSafe(sql))
        .execute(tx.conn())
        .await
        .map(|_| ())
}

/// Join `gone` into `kept` the way the module does: both locked by id order, membership moved or
/// ended.
async fn join(
    tx: &mut AuthTx<'_, Identity>,
    kept: Uuid,
    gone: Uuid,
    organization: Uuid,
) -> Result<(), sqlx::Error> {
    let sql = format!(
        "SELECT FROM person WHERE id IN ('{kept}', '{gone}') ORDER BY id FOR NO KEY UPDATE;
         UPDATE person SET status = 'merged', merged_into = '{kept}' WHERE id = '{gone}';
         UPDATE membership SET person_id = '{kept}' WHERE person_id = '{gone}'
             AND NOT EXISTS (SELECT FROM membership own
                             WHERE own.person_id = '{kept}' AND own.tenant_id = '{organization}');
         UPDATE membership SET status = 'ended', ended_at = now()
         WHERE person_id = '{gone}' AND status <> 'ended';"
    );
    change(tx, sql).await
}

#[tokio::test]
async fn a_person_and_a_profile_are_one() {
    let p = start().await;
    tokio::spawn(register(p.pools.clone(), p.auth.clone(), p.own, "a", "A"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(p.counts().await, (1, 1));
    let taken = register(p.pools.clone(), p.auth.clone(), p.own, "a", "B")
        .await
        .unwrap_err();
    assert!(
        matches!(
            taken.downcast_ref::<LendError<AuthError>>(),
            Some(LendError::Borrower(AuthError::ContactTaken))
        ),
        "{taken:?}"
    );
    assert_eq!(p.counts().await, (1, 1));
    register(p.pools.clone(), p.auth.clone(), p.own, "b", "")
        .await
        .unwrap_err();
    assert_eq!(p.counts().await, (1, 1));
}

#[tokio::test]
async fn tenant_mode_and_a_dropped_call() {
    let p = start().await;
    let tx = p.pools.begin_tenant_write(p.own).await.unwrap();
    let (mut tx, seen) = tx
        .lend_transaction(async |raw, tenant| {
            p.auth
                .in_tenant(raw, tenant.as_uuid(), async |module| {
                    module.rely_on_rights().await?;
                    Ok(module.tenant_id())
                })
                .await
        })
        .await
        .unwrap();
    assert_eq!(seen, p.own.as_uuid());
    profile(&mut tx, Uuid::now_v7(), "kept").await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(p.counts().await, (0, 1));

    let mut tx = p.pools.begin_tenant_write(p.own).await.unwrap();
    profile(&mut tx, Uuid::now_v7(), "dropped").await.unwrap();
    let dropped = tokio::time::timeout(
        Duration::from_millis(300),
        tx.lend_transaction(async |raw, _| {
            p.auth
                .in_identity(raw, async |module| {
                    create_person(module, person("c"), chrono::Utc::now()).await?;
                    sqlx::query("SELECT pg_sleep(1)")
                        .execute(module.conn())
                        .await
                        .map_err(map_pg_err)
                        .map(drop)
                })
                .await
        }),
    );
    assert!(dropped.await.is_err());
    let next = TenantId::new_v7();
    let mut tx = p.pools.begin_tenant_write(next).await.unwrap();
    let state: String = tx
        .fetch_scalar(sqlx::query_scalar(
            "SELECT current_user::text || ' ' || current_setting('app.tenant_id')",
        ))
        .await
        .unwrap();
    assert_eq!(state, format!("{PROJECT_APP} {next}"));
    tx.commit().await.unwrap();
    assert_eq!(p.counts().await, (0, 1));
}

/// Real `hold_person_here` inside `oxi_auth_rls::TenantTx::lend_transaction`:
/// merge first, project first, and a stranger from another organization.
#[tokio::test]
async fn a_merge_while_the_module_waits_is_an_answer() {
    let p = start().await;
    let gone = register(p.pools.clone(), p.auth.clone(), p.own, "gone", "G")
        .await
        .unwrap();
    let stays = register(p.pools.clone(), p.auth.clone(), p.own, "stays", "S")
        .await
        .unwrap();

    // Direction 1: merge holds both people first; `hold_person_here` inside `lend_transaction`
    // waits, returns `PersonNow::Merged { into: stays, .. }`, and keeps `stays` held until commit.
    let mut merge = p.auth.identity_write().await.unwrap();
    join(&mut merge, stays, gone, p.own.as_uuid())
        .await
        .unwrap();
    let room = async {
        let tx = p.pools.begin_tenant_write(p.own).await.unwrap();
        let started = Instant::now();
        let (mut tx, now) = tx
            .lend_transaction(async |raw, tenant| {
                p.auth
                    .in_tenant(raw, tenant.as_uuid(), async |module| {
                        hold_person_here(module, gone).await
                    })
                    .await
            })
            .await
            .unwrap();
        assert!(started.elapsed() >= PAUSE, "it did not wait for the merge");
        assert_eq!(
            now,
            PersonNow::Merged {
                into: stays,
                blocked: false
            }
        );
        // `stays` remains locked by the outer TenantTx until it commits.
        let mut rival = p.auth.identity_write().await.unwrap();
        let probe = format!("SELECT FROM person WHERE id = '{stays}' FOR NO KEY UPDATE NOWAIT");
        assert_eq!(code(change(&mut rival, probe).await), "55P03");
        profile(&mut tx, stays, "order").await.unwrap();
        tx.commit().await.unwrap();
    };
    let finish = async {
        sleep(Duration::from_millis(500)).await;
        merge.commit().await.unwrap();
    };
    tokio::join!(room, finish);
    assert_eq!(p.counts().await, (2, 3));

    // Direction 2: project calls `hold_person_here` inside `lend_transaction` first; merge waits
    // until `TenantTx::commit()`.
    let first = register(p.pools.clone(), p.auth.clone(), p.own, "first", "F")
        .await
        .unwrap();
    let second = register(p.pools.clone(), p.auth.clone(), p.own, "second", "S2")
        .await
        .unwrap();
    let tx = p.pools.begin_tenant_write(p.own).await.unwrap();
    let (mut tx, now) = tx
        .lend_transaction(async |raw, tenant| {
            p.auth
                .in_tenant(raw, tenant.as_uuid(), async |module| {
                    hold_person_here(module, first).await
                })
                .await
        })
        .await
        .unwrap();
    assert_eq!(now, PersonNow::Same { blocked: false });
    let mut merge = p.auth.identity_write().await.unwrap();
    let started = Instant::now();
    let (joined, ()) = tokio::join!(join(&mut merge, second, first, p.own.as_uuid()), async {
        sleep(PAUSE).await;
        profile(&mut tx, first, "before-merge").await.unwrap();
        tx.commit().await.unwrap();
    });
    joined.unwrap();
    assert!(started.elapsed() >= PAUSE, "merge did not wait for commit");
    merge.commit().await.unwrap();
    assert_eq!(p.counts().await, (4, 6));

    // Direction 3: a stranger from another organization returns `LendError::Borrower(NotFound)`
    // and rolls back what the project had already written in the transaction.
    let stranger = register(p.pools.clone(), p.auth.clone(), p.other, "other", "O")
        .await
        .unwrap();
    let mut tx = p.pools.begin_tenant_write(p.own).await.unwrap();
    profile(&mut tx, stranger, "tentative").await.unwrap();
    let denied = tx
        .lend_transaction(async |raw, tenant| {
            p.auth
                .in_tenant(raw, tenant.as_uuid(), async |module| {
                    hold_person_here(module, stranger).await
                })
                .await
        })
        .await;
    let err = denied.err();
    assert!(
        matches!(err, Some(LendError::Borrower(AuthError::NotFound(_)))),
        "{err:?}"
    );
    assert_eq!(p.counts().await, (5, 7));
}
