mod support;

use std::time::Duration;

use oxi_auth_rls::{
    RlsError, RlsPools, RlsPoolsConfig, RolePoolConfig, TenantId, validate_postgres_dsn,
};
use sqlx::{Connection as _, PgConnection, Row};
use uuid::Uuid;

use support::{BOOTSTRAP_PASS, BOOTSTRAP_USER, EphemeralPg19, TestResult};

async fn provision_roles_and_schema(pg: &EphemeralPg19) -> TestResult {
    let mut admin = pg.wait_ready().await?;

    // 1. Create distinct DDL owner/migrator, negative-test roles, tenant runtime role, and system role.
    for ddl in [
        "CREATE ROLE app_migrator LOGIN PASSWORD 'migrator_pw' NOSUPERUSER NOBYPASSRLS",
        "CREATE ROLE app_bypass LOGIN PASSWORD 'bypass_pw' NOSUPERUSER BYPASSRLS",
        "CREATE ROLE app_createrole LOGIN PASSWORD 'createrole_pw' NOSUPERUSER NOBYPASSRLS CREATEROLE",
        "CREATE ROLE app_schema_creator LOGIN PASSWORD 'screate_pw' NOSUPERUSER NOBYPASSRLS",
        "CREATE ROLE app_inherited_owner LOGIN PASSWORD 'inh_pw' NOSUPERUSER NOBYPASSRLS NOINHERIT",
        "GRANT app_migrator TO app_inherited_owner",
        "CREATE ROLE app_tenant LOGIN PASSWORD 'tenant_pw' NOSUPERUSER NOBYPASSRLS",
        "CREATE ROLE app_system LOGIN PASSWORD 'system_pw' NOSUPERUSER NOBYPASSRLS",
        "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
        "GRANT USAGE, CREATE ON SCHEMA public TO app_migrator, app_schema_creator",
        "GRANT USAGE ON SCHEMA public TO app_tenant, app_system, app_bypass, app_createrole, app_inherited_owner",
    ] {
        sqlx::query(ddl).execute(&mut admin).await?;
    }
    drop(admin);

    // 2. Connect as DDL owner (`app_migrator`) to own tables & apply forced RLS policies.
    let mut migrator = PgConnection::connect(&pg.dsn("app_migrator", "migrator_pw")).await?;

    for ddl in [
        r#"
        CREATE TABLE public.orders (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL,
            amount_minor BIGINT NOT NULL CHECK (amount_minor >= 0),
            note TEXT NOT NULL
        )
        "#,
        "ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY",
        "ALTER TABLE public.orders FORCE ROW LEVEL SECURITY",
        r#"
        CREATE POLICY orders_tenant_isolation ON public.orders
            FOR ALL
            TO app_tenant
            USING (tenant_id = NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid)
        "#,
        "GRANT SELECT, INSERT, UPDATE, DELETE ON public.orders TO app_tenant",
        // SECURITY INVOKER view over forced-RLS `orders` table.
        r#"
        CREATE VIEW public.orders_summary WITH (security_invoker = true) AS
            SELECT id, tenant_id, amount_minor FROM public.orders
        "#,
        "GRANT SELECT ON public.orders_summary TO app_tenant",
        // Partitioned tenant table with ENABLE + FORCE RLS on BOTH parent and direct child partitions.
        r#"
        CREATE TABLE public.tenant_events (
            id UUID NOT NULL,
            tenant_id UUID NOT NULL,
            region TEXT NOT NULL,
            kind TEXT NOT NULL,
            PRIMARY KEY (id, region)
        ) PARTITION BY LIST (region)
        "#,
        "CREATE TABLE public.tenant_events_kz PARTITION OF public.tenant_events FOR VALUES IN ('kz')",
        "CREATE TABLE public.tenant_events_rf PARTITION OF public.tenant_events FOR VALUES IN ('rf')",
        "ALTER TABLE public.tenant_events ENABLE ROW LEVEL SECURITY",
        "ALTER TABLE public.tenant_events FORCE ROW LEVEL SECURITY",
        "ALTER TABLE public.tenant_events_kz ENABLE ROW LEVEL SECURITY",
        "ALTER TABLE public.tenant_events_kz FORCE ROW LEVEL SECURITY",
        "ALTER TABLE public.tenant_events_rf ENABLE ROW LEVEL SECURITY",
        "ALTER TABLE public.tenant_events_rf FORCE ROW LEVEL SECURITY",
        r#"
        CREATE POLICY tenant_events_isolation ON public.tenant_events
            FOR ALL TO app_tenant
            USING (tenant_id = NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid)
        "#,
        r#"
        CREATE POLICY tenant_events_kz_isolation ON public.tenant_events_kz
            FOR ALL TO app_tenant
            USING (tenant_id = NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid)
        "#,
        r#"
        CREATE POLICY tenant_events_rf_isolation ON public.tenant_events_rf
            FOR ALL TO app_tenant
            USING (tenant_id = NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(pg_catalog.current_setting('app.tenant_id', true), '')::uuid)
        "#,
        "GRANT SELECT, INSERT, UPDATE, DELETE ON public.tenant_events, public.tenant_events_kz, public.tenant_events_rf TO app_tenant",
        // Unprotected table for negative catalog probe test (`assert_table_rls_enforced`).
        r#"
        CREATE TABLE public.unforced_table (
            id UUID PRIMARY KEY,
            tenant_id UUID NOT NULL
        )
        "#,
        "ALTER TABLE public.unforced_table ENABLE ROW LEVEL SECURITY",
        // Narrowly scoped system table granted ONLY to `app_system` (never to `app_tenant`).
        r#"
        CREATE TABLE public.system_audit (
            id UUID PRIMARY KEY,
            event_kind TEXT NOT NULL
        )
        "#,
        "GRANT SELECT, INSERT ON public.system_audit TO app_system",
    ] {
        sqlx::query(ddl).execute(&mut migrator).await?;
    }
    Ok(())
}

#[test]
fn dsn_and_tenant_id_validation_fail_closed() {
    // Loopback hosts allowed without sslmode; remote hosts MUST specify verify-full or verify-ca.
    assert!(validate_postgres_dsn("postgres://app_tenant:pw@127.0.0.1:5432/db").is_ok());
    assert!(validate_postgres_dsn("postgres://app_tenant:pw@localhost:5432/db").is_ok());
    assert!(validate_postgres_dsn("postgres://app_tenant:pw@[::1]:5432/db").is_ok());
    assert!(
        validate_postgres_dsn("postgres://app_tenant:pw@pg.example:5432/db?sslmode=verify-full")
            .is_ok()
    );
    assert!(
        validate_postgres_dsn("postgresql://app_tenant:pw@pg.example:5432/db?sslmode=verify-ca")
            .is_ok()
    );
    assert!(
        validate_postgres_dsn("postgres://app_tenant:pw@pg.example:5432/db?ssl-mode=verify-full")
            .is_ok()
    );
    assert!(
        validate_postgres_dsn("postgres://app_tenant:pw@pg.example:5432/db?ssl-mode=verify-ca")
            .is_ok()
    );
    assert!(validate_postgres_dsn("postgres://app_tenant:pw@pg.example:5432/db").is_err());
    assert!(
        validate_postgres_dsn("postgres://app_tenant:pw@pg.example:5432/db?sslmode=require")
            .is_err()
    );
    assert!(
        validate_postgres_dsn("postgres://app_tenant:pw@pg.example:5432/db?sslmode=disable")
            .is_err()
    );
    assert!(
        validate_postgres_dsn("postgres://app_tenant:pw@pg.example:5432/db?ssl-mode=disable")
            .is_err()
    );
    assert!(
        validate_postgres_dsn(
            "postgres://app_tenant:pw@pg.example:5432/db?sslmode=verify-full&sslmode=disable"
        )
        .is_err()
    );
    assert!(
        validate_postgres_dsn(
            "postgres://app_tenant:pw@pg.example:5432/db?sslmode=disable&sslmode=verify-full"
        )
        .is_err()
    );
    assert!(
        validate_postgres_dsn(
            "postgres://app_tenant:pw@pg.example:5432/db?sslmode=verify-full&ssl-mode=require"
        )
        .is_err()
    );
    assert!(validate_postgres_dsn("mysql://root:pw@127.0.0.1:3306/db").is_err());
    assert!(TenantId::from_uuid(Uuid::nil()).is_err());
    assert!(TenantId::parse_str("not-a-uuid").is_err());
    let valid = TenantId::new_v7();
    assert_eq!(
        TenantId::parse_str(&valid.to_string()).expect("roundtrip"),
        valid
    );
}

#[tokio::test]
async fn protected_schemas_include_project_table_owners_and_their_members() -> TestResult {
    let pg = EphemeralPg19::start()?;
    provision_roles_and_schema(&pg).await?;
    let mut admin = pg.wait_ready().await?;
    for ddl in [
        "CREATE SCHEMA shop",
        "CREATE TABLE shop.items (id uuid PRIMARY KEY)",
        "CREATE ROLE shop_owner NOLOGIN",
        "ALTER TABLE shop.items OWNER TO shop_owner",
    ] {
        sqlx::query(ddl).execute(&mut admin).await?;
    }

    // Recheck the existing connection. A new one would fail in after_connect
    // before verify_runtime_role could report the offending table.
    let tenant = RolePoolConfig::tenant(pg.dsn("app_tenant", "tenant_pw"))?.with_max_connections(1);
    let system = RolePoolConfig::system(pg.dsn("app_system", "system_pw"))?;
    let protected = tenant
        .clone()
        .with_protected_schemas(vec!["public".to_owned(), "shop".to_owned()]);
    let pools = RlsPools::connect(RlsPoolsConfig::new(protected, system.clone())).await?;

    // Change ownership after startup so re-verification reports the exact refusal.
    // Neither role has CREATE on shop, which would fail a different check first.
    for ddl in [
        "GRANT shop_owner TO app_tenant WITH INHERIT FALSE, SET TRUE",
        "ALTER TABLE shop.items OWNER TO app_tenant",
    ] {
        sqlx::query(ddl).execute(&mut admin).await?;
        let result = pools.verify_runtime_role().await;
        assert!(
            matches!(
                &result,
                Err(RlsError::RoleVerificationFailed { role, reason })
                    if role == "app_tenant" && reason.contains("shop.items")
            ),
            "verification after {ddl} returned {result:?}"
        );
    }
    pools.close().await;

    // The default policy covers public alone.
    let defaults = RlsPools::connect(RlsPoolsConfig::new(tenant, system)).await?;
    defaults.close().await;
    Ok(())
}

#[tokio::test]
async fn pg19_real_rls_role_verification_isolation_and_same_backend_hygiene() {
    let pg = EphemeralPg19::start().expect("start ephemeral postgres:19-alpine");
    provision_roles_and_schema(&pg)
        .await
        .expect("provision roles and schema");

    let system_cfg = RolePoolConfig::system(pg.dsn("app_system", "system_pw"))
        .expect("system cfg")
        .with_max_connections(1)
        .with_min_connections(1)
        .with_expected_role("app_system");

    // 1. Role verification MUST REJECT superuser (`pg_bootstrap`).
    let super_cfg = RolePoolConfig::tenant(pg.dsn(BOOTSTRAP_USER, BOOTSTRAP_PASS))
        .expect("super cfg")
        .with_max_connections(1);
    assert!(
        RlsPools::connect(RlsPoolsConfig::new(super_cfg, system_cfg.clone()))
            .await
            .is_err(),
        "superuser role MUST be rejected"
    );

    // 2. Role verification MUST REJECT BYPASSRLS role (`app_bypass`).
    let bypass_cfg = RolePoolConfig::tenant(pg.dsn("app_bypass", "bypass_pw"))
        .expect("bypass cfg")
        .with_max_connections(1);
    assert!(
        RlsPools::connect(RlsPoolsConfig::new(bypass_cfg, system_cfg.clone()))
            .await
            .is_err(),
        "BYPASSRLS role MUST be rejected"
    );

    // 3. Role verification MUST REJECT table owner (`app_migrator`).
    let owner_cfg = RolePoolConfig::tenant(pg.dsn("app_migrator", "migrator_pw"))
        .expect("owner cfg")
        .with_max_connections(1);
    assert!(
        RlsPools::connect(RlsPoolsConfig::new(owner_cfg, system_cfg.clone()))
            .await
            .is_err(),
        "table owner role MUST be rejected"
    );

    // 4. Role verification MUST REJECT NOINHERIT member of table owner (`app_inherited_owner` via SET ROLE path).
    let inherited_cfg = RolePoolConfig::tenant(pg.dsn("app_inherited_owner", "inh_pw"))
        .expect("inherited cfg")
        .with_max_connections(1);
    assert!(
        RlsPools::connect(RlsPoolsConfig::new(inherited_cfg, system_cfg.clone()))
            .await
            .is_err(),
        "role with membership in table owner MUST be rejected"
    );

    // 4b. Role verification MUST REJECT CREATEROLE (`app_createrole`) and schema CREATE (`app_schema_creator`).
    let createrole_cfg = RolePoolConfig::tenant(pg.dsn("app_createrole", "createrole_pw"))
        .expect("createrole cfg")
        .with_max_connections(1);
    assert!(
        RlsPools::connect(RlsPoolsConfig::new(createrole_cfg, system_cfg.clone()))
            .await
            .is_err(),
        "CREATEROLE role MUST be rejected"
    );

    let schema_create_cfg = RolePoolConfig::tenant(pg.dsn("app_schema_creator", "screate_pw"))
        .expect("schema creator cfg")
        .with_max_connections(1);
    assert!(
        RlsPools::connect(RlsPoolsConfig::new(schema_create_cfg, system_cfg.clone()))
            .await
            .is_err(),
        "role with CREATE privilege on protected schema MUST be rejected"
    );

    // 5. Identical tenant & system login role MUST be rejected when `require_distinct_roles = true`.
    let tenant_cfg_1 = RolePoolConfig::tenant(pg.dsn("app_tenant", "tenant_pw"))
        .expect("tenant cfg")
        .with_max_connections(1)
        .with_min_connections(1)
        .with_expected_role("app_tenant")
        .with_forbidden_roles(vec!["app_migrator".to_owned()]);
    let dup_system = RolePoolConfig::system(pg.dsn("app_tenant", "tenant_pw"))
        .expect("dup cfg")
        .with_max_connections(1);
    assert!(
        matches!(
            RlsPools::connect(RlsPoolsConfig::new(tenant_cfg_1.clone(), dup_system)).await,
            Err(RlsError::Configuration(_))
        ),
        "identical tenant and system roles MUST be rejected"
    );

    // 6. Connect valid least-privilege pools (`max_connections = 1` for same-backend reuse proof!).
    let pools = RlsPools::connect(RlsPoolsConfig::new(tenant_cfg_1, system_cfg))
        .await
        .expect("least-privilege app_tenant + app_system must connect cleanly");
    let role_report = pools
        .verify_runtime_role()
        .await
        .expect("verify_runtime_role");
    assert_eq!(role_report.tenant_role.session_user, "app_tenant");
    assert!(!role_report.tenant_role.is_superuser);
    assert!(!role_report.tenant_role.can_bypass_rls);
    assert_eq!(role_report.system_role.session_user, "app_system");
    pools.health_check().await.expect("health_check");

    // 7. Catalog probes (`testing` feature): orders passes, unforced_table fails!
    #[cfg(feature = "testing")]
    {
        let mut migrator_conn = PgConnection::connect(&pg.dsn("app_migrator", "migrator_pw"))
            .await
            .expect("migrator conn");
        let orders_report = oxi_auth_rls::testing::assert_table_rls_enforced(
            &mut migrator_conn,
            "public",
            "orders",
        )
        .await
        .expect("public.orders must satisfy forced RLS");
        assert!(orders_report.row_security_enabled && orders_report.row_security_forced);
        assert_eq!(orders_report.policy_names, vec!["orders_tenant_isolation"]);

        let bad_table = oxi_auth_rls::testing::assert_table_rls_enforced(
            &mut migrator_conn,
            "public",
            "unforced_table",
        )
        .await;
        assert!(matches!(bad_table, Err(RlsError::RlsNotEnforced { .. })));

        // Partitioned parent AND direct child partitions must all pass catalog RLS enforcement!
        oxi_auth_rls::testing::assert_table_rls_enforced(
            &mut migrator_conn,
            "public",
            "tenant_events",
        )
        .await
        .expect("partitioned parent tenant_events must enforce forced RLS");
        oxi_auth_rls::testing::assert_table_rls_enforced(
            &mut migrator_conn,
            "public",
            "tenant_events_kz",
        )
        .await
        .expect("child partition tenant_events_kz must enforce forced RLS");
        oxi_auth_rls::testing::assert_table_rls_enforced(
            &mut migrator_conn,
            "public",
            "tenant_events_rf",
        )
        .await
        .expect("child partition tenant_events_rf must enforce forced RLS");
    }

    let tenant_a = TenantId::new_v7();
    let tenant_b = TenantId::new_v7();
    let order_a = Uuid::now_v7();
    let order_b = Uuid::now_v7();

    // 8. Seed Tenant A and Tenant B rows on the SAME backend PID (`max_connections = 1`).
    let mut tx_a = pools.begin_tenant_write(tenant_a).await.expect("begin A");
    let backend_pid = tx_a.backend_pid().await.expect("pid A");
    tx_a.execute(
        sqlx::query(
            "INSERT INTO public.orders (id, tenant_id, amount_minor, note) VALUES ($1, $2, $3, $4)",
        )
        .bind(order_a)
        .bind(tenant_a.as_uuid())
        .bind(1000_i64)
        .bind("tenant-a-initial"),
    )
    .await
    .expect("insert tenant A");
    tx_a.commit().await.expect("commit A");

    let mut tx_b = pools.begin_tenant_write(tenant_b).await.expect("begin B");
    assert_eq!(
        tx_b.backend_pid().await.expect("pid B"),
        backend_pid,
        "pool_size=1 must reuse the exact same PG backend PID"
    );
    tx_b.execute(
        sqlx::query(
            "INSERT INTO public.orders (id, tenant_id, amount_minor, note) VALUES ($1, $2, $3, $4)",
        )
        .bind(order_b)
        .bind(tenant_b.as_uuid())
        .bind(2000_i64)
        .bind("tenant-b-initial"),
    )
    .await
    .expect("insert tenant B");
    tx_b.commit().await.expect("commit B");

    // Leave both statements unfiltered so only the row policy can scope them.
    let mut writer = pools.begin_tenant_write(tenant_a).await.expect("write A");
    let updated: Vec<Uuid> = writer
        .fetch_all_scalar(sqlx::query_scalar(
            "UPDATE public.orders SET amount_minor = amount_minor + 1 RETURNING id",
        ))
        .await
        .expect("tenant A can update its own order");
    assert_eq!(updated, [order_a]);
    writer.commit().await.expect("commit update A");

    for (tenant, expected) in [(tenant_a, 1001), (tenant_b, 2000)] {
        let mut reader = pools.begin_tenant_read(tenant).await.expect("read orders");
        let amounts: Vec<i64> = reader
            .fetch_all_scalar(sqlx::query_scalar("SELECT amount_minor FROM public.orders"))
            .await
            .expect("read committed amounts");
        assert_eq!(amounts, [expected]);
        reader.commit().await.expect("commit read");
    }

    // 9. Testing probes: cross-tenant unfiltered SELECT + missing context + same-backend pool hygiene!
    #[cfg(feature = "testing")]
    {
        let iso = oxi_auth_rls::testing::assert_cross_tenant_isolation(
            &pools, "public", "orders", tenant_a, tenant_b,
        )
        .await
        .expect("cross-tenant isolation must hold");
        assert_eq!(iso.tenant_a_visible_rows, 1);
        assert_eq!(iso.tenant_b_visible_rows, 1);
        assert_eq!(iso.missing_context_visible_rows, 0);

        let hygiene =
            oxi_auth_rls::testing::assert_pool_hygiene_same_backend(&pools, tenant_a, tenant_b)
                .await
                .expect("same-backend pool hygiene must hold");
        assert!(hygiene.reused_same_backend);
        assert!(hygiene.cleared_after_uncommitted_drop);
        assert_eq!(hygiene.backend_pid, backend_pid);
    }

    // 10. Database-enforced READ ONLY check on `TenantTx<ReadOnly>` (even raw DML in fetch_optional_row fails with 25006!).
    let mut ro_a = pools.begin_tenant_read(tenant_a).await.expect("begin RO A");
    assert_eq!(ro_a.backend_pid().await.expect("pid RO"), backend_pid);
    let ro_dml_err = ro_a
        .fetch_optional_row(
            sqlx::query("DELETE FROM public.orders WHERE id = $1 RETURNING id").bind(order_a),
        )
        .await
        .expect_err("SET TRANSACTION READ ONLY must reject DML at PG level");
    assert!(
        matches!(
            ro_dml_err,
            RlsError::Database(sqlx::Error::Database(ref db)) if db.code().as_deref() == Some("25006")
        ),
        "expected SQLSTATE 25006 read_only_sql_transaction, got: {ro_dml_err:?}"
    );
    ro_a.rollback().await.expect("rollback RO A");

    // 11. Cross-tenant INSERT, UPDATE, ownership transfer, UPSERT, DELETE/RETURNING MUST fail closed!
    // 11a. Cross-tenant INSERT -> SQLSTATE 42501.
    let mut tx_a = pools
        .begin_tenant_write(tenant_a)
        .await
        .expect("begin A insert");
    let cross_insert = tx_a
        .execute(
            sqlx::query("INSERT INTO public.orders (id, tenant_id, amount_minor, note) VALUES ($1, $2, $3, $4)")
                .bind(Uuid::now_v7())
                .bind(tenant_b.as_uuid())
                .bind(500_i64)
                .bind("forged-for-b"),
        )
        .await
        .expect_err("cross-tenant INSERT must fail WITH CHECK");
    assert!(
        matches!(
            cross_insert,
            RlsError::Database(sqlx::Error::Database(ref db)) if db.code().as_deref() == Some("42501")
        ),
        "expected 42501, got {cross_insert:?}"
    );
    tx_a.rollback().await.expect("rollback after cross insert");

    // 11b. Cross-tenant UPDATE/RETURNING & DELETE/RETURNING -> 0 rows affected; ownership transfer -> 42501.
    let mut tx_a = pools
        .begin_tenant_write(tenant_a)
        .await
        .expect("begin A update");
    assert_eq!(tx_a.backend_pid().await.expect("pid"), backend_pid);
    let cross_upd = tx_a
        .fetch_optional_row(
            sqlx::query("UPDATE public.orders SET amount_minor = 9999 WHERE id = $1 RETURNING id")
                .bind(order_b),
        )
        .await
        .expect("cross-tenant UPDATE returns 0 rows");
    assert!(
        cross_upd.is_none(),
        "Tenant A must not update Tenant B's row"
    );

    let cross_del = tx_a
        .fetch_optional_row(
            sqlx::query("DELETE FROM public.orders WHERE id = $1 RETURNING id").bind(order_b),
        )
        .await
        .expect("cross-tenant DELETE returns 0 rows");
    assert!(
        cross_del.is_none(),
        "Tenant A must not delete Tenant B's row"
    );

    // Ownership transfer of own row to tenant_b -> 42501 WITH CHECK violation.
    let transfer_err = tx_a
        .execute(
            sqlx::query("UPDATE public.orders SET tenant_id = $1 WHERE id = $2")
                .bind(tenant_b.as_uuid())
                .bind(order_a),
        )
        .await
        .expect_err("ownership transfer must violate WITH CHECK");
    assert!(matches!(
        transfer_err,
        RlsError::Database(sqlx::Error::Database(ref db)) if db.code().as_deref() == Some("42501")
    ));
    tx_a.rollback().await.expect("rollback after transfer");

    // 11c. Cross-tenant UPSERT (`ON CONFLICT (id) DO UPDATE`) targeting Tenant B's PK -> fails closed!
    let mut tx_a = pools
        .begin_tenant_write(tenant_a)
        .await
        .expect("begin A upsert");
    let upsert_err = tx_a
        .execute(
            sqlx::query(
                r#"
                INSERT INTO public.orders (id, tenant_id, amount_minor, note)
                VALUES ($1, $2, 7777, 'upsert-hijack')
                ON CONFLICT (id) DO UPDATE SET amount_minor = EXCLUDED.amount_minor
                "#,
            )
            .bind(order_b)
            .bind(tenant_a.as_uuid()),
        )
        .await;
    assert!(
        upsert_err.is_err(),
        "cross-tenant UPSERT targeting Tenant B PK must fail closed"
    );
    tx_a.rollback().await.expect("rollback upsert");

    // 12. Savepoint rollback: `app.tenant_id` stays bound on outer tx AFTER savepoint rollback!
    let mut tx_a = pools
        .begin_tenant_write(tenant_a)
        .await
        .expect("begin A sp");
    assert_eq!(tx_a.backend_pid().await.expect("pid sp"), backend_pid);
    {
        let mut sp = tx_a.savepoint().await.expect("open savepoint");
        sp.execute(
            sqlx::query("INSERT INTO public.orders (id, tenant_id, amount_minor, note) VALUES ($1, $2, $3, $4)")
                .bind(Uuid::now_v7())
                .bind(tenant_a.as_uuid())
                .bind(333_i64)
                .bind("rolled-back-savepoint"),
        )
        .await
        .expect("insert in savepoint");
        sp.rollback().await.expect("rollback savepoint");
    }
    assert_eq!(
        tx_a.current_bound_tenant_setting()
            .await
            .expect("guc after sp")
            .as_deref(),
        Some(tenant_a.as_guc_value().as_str()),
        "savepoint rollback MUST NOT unbind outer app.tenant_id"
    );
    let count_a: i64 = tx_a
        .fetch_scalar(sqlx::query_scalar("SELECT COUNT(*) FROM public.orders"))
        .await
        .expect("count A after sp rollback");
    assert_eq!(count_a, 1);
    tx_a.commit().await.expect("commit A after sp");

    // 13. Aborted statement + dropped uncommitted tx -> next Tenant B checkout on SAME backend is spotless!
    {
        let mut tx_a_abort = pools
            .begin_tenant_write(tenant_a)
            .await
            .expect("begin abort");
        let _ = tx_a_abort
            .execute(
                sqlx::query("INSERT INTO public.orders (id, tenant_id, amount_minor, note) VALUES ($1, $2, -5, 'bad')")
                    .bind(Uuid::now_v7())
                    .bind(tenant_a.as_uuid()),
            )
            .await
            .expect_err("CHECK constraint violation aborts tx");
        // Drop aborted tx without explicit rollback!
    }

    // 14. Task cancellation mid-flight -> clean recovery & zero cross-tenant leak!
    let pools_clone = pools.clone();
    let handle = tokio::spawn(async move {
        let mut tx = pools_clone
            .begin_tenant_write(tenant_a)
            .await
            .expect("begin cancel tx");
        let _: Result<Option<()>, _> = tx
            .fetch_optional_scalar(sqlx::query_scalar("SELECT pg_sleep(1)"))
            .await;
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    handle.abort();
    let _ = handle.await;

    // Immediately run Tenant B read after aborted tx + cancelled task!
    let mut tx_b_after = pools
        .begin_tenant_read(tenant_b)
        .await
        .expect("begin B after cancel");
    let b_rows = tx_b_after
        .fetch_all_rows(sqlx::query(
            "SELECT id, tenant_id, amount_minor, note FROM public.orders",
        ))
        .await
        .expect("select B after cancel");
    assert_eq!(b_rows.len(), 1);
    assert_eq!(b_rows[0].try_get::<Uuid, _>("id").expect("id"), order_b);
    assert_eq!(
        b_rows[0].try_get::<i64, _>("amount_minor").expect("amt"),
        2000
    );
    assert_eq!(
        b_rows[0].try_get::<String, _>("note").expect("note"),
        "tenant-b-initial"
    );
    tx_b_after.commit().await.expect("commit B after cancel");

    // 15. Narrowly scoped `SystemTx` writes to `system_audit`, while `app_tenant` cannot read it
    //     and `app_system` cannot read `public.orders`.
    let mut sys_tx = pools
        .begin_system_write()
        .await
        .expect("begin system write");
    sys_tx
        .execute(
            sqlx::query("INSERT INTO public.system_audit (id, event_kind) VALUES ($1, $2)")
                .bind(Uuid::now_v7())
                .bind("rls-verification"),
        )
        .await
        .expect("system insert audit");
    // System role has zero privilege on tenant table `orders`!
    assert!(
        sys_tx
            .fetch_all_rows(sqlx::query("SELECT id FROM public.orders"))
            .await
            .is_err(),
        "narrowly scoped system role must not read tenant orders table"
    );
    sys_tx
        .rollback()
        .await
        .expect("rollback system tx after denied query");

    let mut sys_tx2 = pools
        .begin_system_write()
        .await
        .expect("begin system write 2");
    sys_tx2
        .execute(
            sqlx::query("INSERT INTO public.system_audit (id, event_kind) VALUES ($1, $2)")
                .bind(Uuid::now_v7())
                .bind("rls-verification-committed"),
        )
        .await
        .expect("system insert committed");
    sys_tx2.commit().await.expect("commit system tx");

    let mut tx_a_denied_sys = pools
        .begin_tenant_read(tenant_a)
        .await
        .expect("begin A sys check");
    assert!(
        tx_a_denied_sys
            .fetch_all_rows(sqlx::query("SELECT id FROM public.system_audit"))
            .await
            .is_err(),
        "tenant role must not access system_audit"
    );
    tx_a_denied_sys.rollback().await.expect("rollback");

    // 16. Verify `FORCE ROW LEVEL SECURITY` blocks even the table owner (`app_migrator`) when
    //     no tenant policy matches, while the independent bootstrap observer sees all 2 rows!
    let mut migrator_observer = PgConnection::connect(&pg.dsn("app_migrator", "migrator_pw"))
        .await
        .expect("migrator observer connect");
    let owner_visible_orders: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM public.orders")
        .fetch_one(&mut migrator_observer)
        .await
        .expect("owner count");
    assert_eq!(
        owner_visible_orders, 0,
        "FORCE ROW LEVEL SECURITY must even deny table owner without matching policy"
    );

    let mut super_observer = PgConnection::connect(&pg.dsn(BOOTSTRAP_USER, BOOTSTRAP_PASS))
        .await
        .expect("bootstrap observer connect");
    let total_orders: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM public.orders")
        .fetch_one(&mut super_observer)
        .await
        .expect("observer count");
    assert_eq!(total_orders, 2);

    let total_audit: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM public.system_audit")
        .fetch_one(&mut super_observer)
        .await
        .expect("observer audit count");
    assert_eq!(total_audit, 1);

    // 17. SECURITY INVOKER view (`public.orders_summary`) enforces caller RLS isolation.
    let mut view_a = pools.begin_tenant_read(tenant_a).await.expect("view A");
    let view_a_ids: Vec<Uuid> = view_a
        .fetch_all_scalar(sqlx::query_scalar(
            "SELECT tenant_id FROM public.orders_summary",
        ))
        .await
        .expect("select view A");
    assert_eq!(view_a_ids, vec![tenant_a.as_uuid()]);
    view_a.commit().await.expect("commit view A");

    let mut view_b = pools.begin_tenant_read(tenant_b).await.expect("view B");
    let view_b_ids: Vec<Uuid> = view_b
        .fetch_all_scalar(sqlx::query_scalar(
            "SELECT tenant_id FROM public.orders_summary",
        ))
        .await
        .expect("select view B");
    assert_eq!(view_b_ids, vec![tenant_b.as_uuid()]);
    view_b.commit().await.expect("commit view B");

    // 18. Partitioned table (`public.tenant_events`) AND direct child partition (`public.tenant_events_kz`)
    //     enforce strict cross-tenant isolation.
    let mut ev_a = pools.begin_tenant_write(tenant_a).await.expect("ev A");
    ev_a.execute(
        sqlx::query(
            "INSERT INTO public.tenant_events (id, tenant_id, region, kind) VALUES ($1, $2, 'kz', 'a-kz')",
        )
        .bind(Uuid::now_v7())
        .bind(tenant_a.as_uuid()),
    )
    .await
    .expect("insert event A kz");
    ev_a.commit().await.expect("commit ev A");

    let mut ev_b = pools.begin_tenant_write(tenant_b).await.expect("ev B");
    ev_b.execute(
        sqlx::query(
            "INSERT INTO public.tenant_events (id, tenant_id, region, kind) VALUES ($1, $2, 'kz', 'b-kz')",
        )
        .bind(Uuid::now_v7())
        .bind(tenant_b.as_uuid()),
    )
    .await
    .expect("insert event B kz");
    ev_b.commit().await.expect("commit ev B");

    #[cfg(feature = "testing")]
    {
        let parent_iso = oxi_auth_rls::testing::assert_cross_tenant_isolation(
            &pools,
            "public",
            "tenant_events",
            tenant_a,
            tenant_b,
        )
        .await
        .expect("parent partitioned table isolation must hold");
        assert_eq!(parent_iso.tenant_a_visible_rows, 1);
        assert_eq!(parent_iso.tenant_b_visible_rows, 1);
        assert_eq!(parent_iso.missing_context_visible_rows, 0);

        let direct_part_iso = oxi_auth_rls::testing::assert_cross_tenant_isolation(
            &pools,
            "public",
            "tenant_events_kz",
            tenant_a,
            tenant_b,
        )
        .await
        .expect("direct child partition access must also enforce RLS isolation");
        assert_eq!(direct_part_iso.tenant_a_visible_rows, 1);
        assert_eq!(direct_part_iso.tenant_b_visible_rows, 1);
        assert_eq!(direct_part_iso.missing_context_visible_rows, 0);
    }

    pools.close().await;
}
