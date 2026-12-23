//! `TenantTx::lend_transaction` with a login module that has a schema and roles of its own.
//!
//! `create_person` does what `oxi-auth-pg` does inside a transaction of a project: a savepoint,
//! its own role, no tenant, its rows, and everything put back. The careless borrowers do not.

mod support;

use std::time::Duration;

use oxi_auth_rls::{
    LendError, ReadWrite, RlsError, RlsPools, RlsPoolsConfig, RolePoolConfig, TenantId, TenantTx,
};
use sqlx::{Acquire as _, AssertSqlSafe, PgConnection, Postgres, Transaction};
use uuid::Uuid;

use support::{EphemeralPg19, TestResult};

const SCHEMA: &str = r#"
    CREATE ROLE app_tenant LOGIN PASSWORD 'tenant_pw' NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE app_system LOGIN PASSWORD 'system_pw' NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE auth_identity NOLOGIN NOSUPERUSER NOBYPASSRLS;
    GRANT auth_identity TO app_tenant WITH INHERIT FALSE, SET TRUE, ADMIN FALSE;

    CREATE SCHEMA auth_reader;
    GRANT USAGE ON SCHEMA auth_reader TO auth_identity;
    CREATE TABLE auth_reader.person (id UUID PRIMARY KEY, address TEXT NOT NULL UNIQUE);
    GRANT SELECT, INSERT ON auth_reader.person TO auth_identity;

    CREATE TABLE public.profile (
        id UUID PRIMARY KEY,
        tenant_id UUID NOT NULL,
        person_id UUID,
        name TEXT NOT NULL CHECK (name <> '')
    );
    ALTER TABLE public.profile ENABLE ROW LEVEL SECURITY;
    ALTER TABLE public.profile FORCE ROW LEVEL SECURITY;
    CREATE POLICY profile_tenant ON public.profile FOR ALL TO app_tenant
        USING (tenant_id = NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid);
    GRANT SELECT, INSERT ON public.profile TO app_tenant;
"#;

struct Project {
    pg: EphemeralPg19,
    pools: RlsPools,
    admin: PgConnection,
}

impl Project {
    async fn start() -> TestResult<Self> {
        let pg = EphemeralPg19::start()?;
        let mut admin = pg.wait_ready().await?;
        sqlx::raw_sql(SCHEMA).execute(&mut admin).await?;
        let pools = connect(&pg).await?;
        Ok(Self { pg, pools, admin })
    }

    /// Persons and profiles that are committed, as somebody outside sees them.
    async fn committed(&mut self) -> TestResult<(i64, i64)> {
        Ok(sqlx::query_as(
            "SELECT (SELECT count(*) FROM auth_reader.person), (SELECT count(*) FROM public.profile)",
        )
        .fetch_one(&mut self.admin)
        .await?)
    }
}

/// One connection for the tenants, so the next transaction gets the one that was lent.
async fn connect(pg: &EphemeralPg19) -> Result<RlsPools, RlsError> {
    let tenant = RolePoolConfig::tenant(pg.dsn("app_tenant", "tenant_pw"))?.with_max_connections(1);
    let system = RolePoolConfig::system(pg.dsn("app_system", "system_pw"))?.with_max_connections(1);
    RlsPools::connect(RlsPoolsConfig::new(tenant, system)).await
}

async fn create_person(
    raw: &mut Transaction<'_, Postgres>,
    address: &str,
) -> Result<Uuid, sqlx::Error> {
    let mut own = raw.begin().await?;
    let (role, tenant): (String, String) = sqlx::query_as(
        "SELECT current_setting('role'), COALESCE(current_setting('app.tenant_id', true), '')",
    )
    .fetch_one(&mut *own)
    .await?;
    become_role(&mut own, "auth_identity", "").await?;
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO auth_reader.person (id, address) VALUES ($1, $2)")
        .bind(id)
        .bind(address)
        .execute(&mut *own)
        .await?;
    become_role(&mut own, &role, &tenant).await?;
    own.commit().await?;
    Ok(id)
}

async fn become_role(conn: &mut PgConnection, role: &str, tenant: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT set_config('role', $1, true), set_config('app.tenant_id', $2, true)")
        .bind(role)
        .bind(tenant)
        .execute(conn)
        .await?;
    Ok(())
}

async fn add_profile(
    tx: &mut TenantTx<'_, ReadWrite>,
    person: Option<Uuid>,
    name: &str,
) -> Result<(), RlsError> {
    let tenant = tx.tenant_id().as_uuid();
    tx.execute(
        sqlx::query(
            "INSERT INTO public.profile (id, tenant_id, person_id, name) VALUES ($1, $2, $3, $4)",
        )
        .bind(Uuid::now_v7())
        .bind(tenant)
        .bind(person)
        .bind(name),
    )
    .await?;
    Ok(())
}

/// The registration of a reader: something of the project, the person, and the profile.
async fn register(
    pools: RlsPools,
    tenant: TenantId,
    address: &'static str,
    name: &'static str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut tx = pools.begin_tenant_write(tenant).await?;
    add_profile(&mut tx, None, "before the person").await?;
    let (mut tx, person) = tx
        .lend_transaction(async |raw, _| create_person(raw, address).await)
        .await?;
    add_profile(&mut tx, Some(person), name).await?;
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
async fn a_registration_is_stored_completely_or_not_at_all() {
    let mut project = Project::start().await.expect("project");
    let tenant = TenantId::new_v7();

    // Spawned: a handler of a web server needs a future that is `Send`.
    let done = tokio::spawn(register(
        project.pools.clone(),
        tenant,
        "a@example.org",
        "A",
    ));
    done.await.expect("join").expect("registration");
    assert_eq!(project.committed().await.expect("count"), (1, 2));

    // The module fails: the address is taken.
    let taken = register(project.pools.clone(), tenant, "a@example.org", "B")
        .await
        .expect_err("the address is taken");
    assert!(
        matches!(
            taken.downcast_ref::<LendError<sqlx::Error>>(),
            Some(LendError::Borrower(sqlx::Error::Database(db))) if db.is_unique_violation()
        ),
        "the error of the module is passed on: {taken:?}"
    );
    assert_eq!(project.committed().await.expect("count"), (1, 2));

    // The project fails after the module has succeeded.
    register(project.pools.clone(), tenant, "b@example.org", "")
        .await
        .expect_err("a profile needs a name");
    assert_eq!(project.committed().await.expect("count"), (1, 2));

    // The call is dropped while the module works, inside its savepoint and as its own role.
    let mut tx = project.pools.begin_tenant_write(tenant).await.expect("tx");
    add_profile(&mut tx, None, "dropped")
        .await
        .expect("profile");
    let dropped = tokio::time::timeout(
        Duration::from_millis(300),
        tx.lend_transaction(async |raw, _| {
            create_person(raw, "c@example.org").await?;
            let mut own = raw.begin().await?;
            become_role(&mut own, "auth_identity", "").await?;
            sqlx::query("SELECT pg_sleep(1)").execute(&mut *own).await
        }),
    );
    assert!(dropped.await.is_err(), "the call has to be dropped");

    // The same connection serves the next tenant, which sees nothing of the first one.
    let mut next = project
        .pools
        .begin_tenant_write(TenantId::new_v7())
        .await
        .expect("next");
    let seen: i64 = next
        .fetch_scalar(sqlx::query_scalar("SELECT count(*) FROM public.profile"))
        .await
        .expect("count");
    assert_eq!(seen, 0);
    next.commit().await.expect("commit");
    assert_eq!(project.committed().await.expect("count"), (1, 2));
}

#[tokio::test]
async fn the_module_gets_the_tenant_and_the_project_gets_its_own_role_back() {
    let project = Project::start().await.expect("project");
    let tenant = TenantId::new_v7();
    let who = "SELECT current_user::text || ' ' || current_setting('app.tenant_id')";

    let mut tx = project.pools.begin_tenant_write(tenant).await.expect("tx");
    let before: String = tx.fetch_scalar(sqlx::query_scalar(who)).await.expect("who");
    let (mut tx, told) = tx
        .lend_transaction(async |raw, told| {
            create_person(raw, "a@example.org").await?;
            Ok::<_, sqlx::Error>(told)
        })
        .await
        .expect("loan");
    let after: String = tx.fetch_scalar(sqlx::query_scalar(who)).await.expect("who");
    assert_eq!(told, tenant);
    assert_eq!(before, format!("app_tenant {tenant}"));
    assert_eq!(after, before);
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn a_borrower_that_leaves_something_behind_loses_everything() {
    let mut project = Project::start().await.expect("project");
    let tenant = TenantId::new_v7();
    let other = TenantId::new_v7();

    let role = "the role is not the login role";
    let setting = "app.tenant_id is not the tenant of the transaction";
    let same = "it is not the same transaction any more";
    let cases = [
        ("SET LOCAL ROLE auth_identity".to_owned(), role),
        ("SET ROLE auth_identity".to_owned(), role),
        ("SET LOCAL app.tenant_id = ''".to_owned(), setting),
        (format!("SET LOCAL app.tenant_id = '{other}'"), setting),
        (format!("SET app.tenant_id = '{other}'"), setting),
        (
            "SET TRANSACTION READ ONLY".to_owned(),
            "the transaction is read-only",
        ),
        ("ROLLBACK".to_owned(), same),
        (
            format!("ROLLBACK; BEGIN; SET LOCAL app.tenant_id = '{tenant}'"),
            same,
        ),
    ];
    for (left_behind, expected) in cases {
        let mut tx = project.pools.begin_tenant_write(tenant).await.expect("tx");
        add_profile(&mut tx, None, "lost").await.expect("profile");
        let sql = left_behind.clone();
        let lent = tx
            .lend_transaction(async |raw, _| {
                create_person(raw, "a@example.org").await?;
                sqlx::raw_sql(AssertSqlSafe(sql)).execute(&mut **raw).await
            })
            .await
            .map(drop);
        match lent {
            Err(LendError::Broken(problem)) => assert_eq!(problem, expected, "{left_behind}"),
            Err(err) => panic!("{left_behind}: {err:?}"),
            Ok(()) => panic!("{left_behind}: the transaction came back"),
        }
        assert_eq!(
            project.committed().await.expect("count"),
            (0, 0),
            "{left_behind}"
        );

        // The same connection is clean for the next one.
        let mut next = project.pools.begin_tenant_write(other).await.expect("next");
        let state: String = next
            .fetch_scalar(sqlx::query_scalar(
                "SELECT current_user::text || ' ' || current_setting('app.tenant_id')",
            ))
            .await
            .expect("state");
        assert_eq!(state, format!("app_tenant {other}"), "{left_behind}");
        next.commit().await.expect("commit");
    }

    // An error of the database the borrower does not mention.
    let mut tx = project.pools.begin_tenant_write(tenant).await.expect("tx");
    add_profile(&mut tx, None, "lost").await.expect("profile");
    let lent = tx
        .lend_transaction(async |raw, _| {
            let _ = sqlx::query("SELECT 1 / 0").execute(&mut **raw).await;
            Ok::<_, sqlx::Error>(())
        })
        .await
        .map(drop);
    assert!(matches!(lent, Err(LendError::Database(_))));

    // A commit of the borrower cannot be undone, but it does not pass as a success.
    let mut tx = project.pools.begin_tenant_write(tenant).await.expect("tx");
    add_profile(&mut tx, None, "committed by the borrower")
        .await
        .expect("profile");
    let lent = tx
        .lend_transaction(async |raw, _| sqlx::raw_sql("COMMIT").execute(&mut **raw).await)
        .await
        .map(drop);
    assert!(matches!(lent, Err(LendError::Broken(problem)) if problem == same));
    assert_eq!(project.committed().await.expect("count"), (0, 1));
}

#[tokio::test]
async fn a_transaction_that_is_not_fit_is_never_lent() {
    let mut project = Project::start().await.expect("project");
    let tenant = TenantId::new_v7();

    for (earlier, expected) in [
        (
            "SELECT set_config('transaction_read_only', 'on', true)",
            "the transaction is read-only",
        ),
        (
            "SELECT set_config('role', 'auth_identity', true)",
            "the role is not the login role",
        ),
        (
            "SELECT set_config('app.tenant_id', '', true)",
            "app.tenant_id is not the tenant of the transaction",
        ),
    ] {
        let mut tx = project.pools.begin_tenant_write(tenant).await.expect("tx");
        tx.execute(sqlx::query(earlier)).await.expect(earlier);
        refused(tx, expected).await;
    }

    // The database makes every transaction of the login read-only or gives it an older snapshot.
    for (setting, expected) in [
        (
            "default_transaction_read_only = on",
            "the transaction is read-only",
        ),
        (
            "default_transaction_isolation = 'repeatable read'",
            "the isolation level is not READ COMMITTED",
        ),
    ] {
        sqlx::raw_sql(AssertSqlSafe(format!(
            "ALTER ROLE app_tenant RESET ALL; ALTER ROLE app_tenant SET {setting}"
        )))
        .execute(&mut project.admin)
        .await
        .expect(setting);
        let pools = connect(&project.pg).await.expect("pools");
        let tx = pools.begin_tenant_write(tenant).await.expect("tx");
        refused(tx, expected).await;
    }
}

async fn refused(tx: TenantTx<'_, ReadWrite>, expected: &str) {
    let mut ran = false;
    let lent = tx
        .lend_transaction(async |_, _| {
            ran = true;
            Ok::<_, sqlx::Error>(())
        })
        .await;
    assert!(
        matches!(lent, Err(LendError::Refused(problem)) if problem == expected),
        "expected: {expected}"
    );
    assert!(!ran, "the borrower must not run: {expected}");
}
