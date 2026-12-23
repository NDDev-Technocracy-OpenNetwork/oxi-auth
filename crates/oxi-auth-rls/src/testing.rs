//! Feature-gated (`testing`) real PostgreSQL RLS verification probes.
//!
//! These probes operate strictly against real PostgreSQL catalogs and connections — zero mocks.

use sqlx::{PgConnection, Row};

use crate::error::RlsError;
use crate::pool::RlsPools;
use crate::types::{TENANT_ID_GUC, TenantId};

/// Row security flags and policy names found in the PostgreSQL catalogs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableRlsReport {
    pub schema: String,
    pub table: String,
    pub row_security_enabled: bool,
    pub row_security_forced: bool,
    pub policy_names: Vec<String>,
}

/// Cross-tenant visibility probe report on an unfiltered `SELECT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossTenantIsolationReport {
    pub table: String,
    pub tenant_a_visible_rows: i64,
    pub tenant_b_visible_rows: i64,
    pub missing_context_visible_rows: i64,
}

/// Same-backend pool reuse proof report (`max_connections = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolHygieneReport {
    pub backend_pid: i32,
    pub reused_same_backend: bool,
    pub cleared_after_uncommitted_drop: bool,
}

fn validate_sql_identifier(ident: &str) -> Result<&str, RlsError> {
    let trimmed = ident.trim();
    if trimmed.is_empty() || trimmed.len() > 63 {
        return Err(RlsError::Configuration(format!(
            "invalid SQL identifier '{ident}'"
        )));
    }
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err(RlsError::Configuration("empty SQL identifier".to_owned()));
    };
    if !first.is_ascii_alphabetic() && first != '_' {
        return Err(RlsError::Configuration(format!(
            "SQL identifier '{ident}' must start with a letter or underscore"
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(RlsError::Configuration(format!(
            "SQL identifier '{ident}' contains forbidden characters"
        )));
    }
    Ok(trimmed)
}

/// Checks for enabled and forced RLS, a read policy with `USING` and a write policy
/// with `WITH CHECK`. Each `ALL` policy must specify both clauses.
///
/// This catalog check does not evaluate predicates, target roles or how policies
/// combine. Exercise reads and writes under the project's runtime role as well.
pub async fn assert_table_rls_enforced(
    conn: &mut PgConnection,
    schema: &str,
    table: &str,
) -> Result<TableRlsReport, RlsError> {
    let schema = validate_sql_identifier(schema)?;
    let table = validate_sql_identifier(table)?;

    let row = sqlx::query(
        r#"
        SELECT
            c.relrowsecurity AS rls_enabled,
            c.relforcerowsecurity AS rls_forced
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1
          AND c.relname = $2
          AND c.relkind IN ('r', 'p')
        "#,
    )
    .bind(schema)
    .bind(table)
    .fetch_optional(&mut *conn)
    .await?
    .ok_or_else(|| RlsError::RlsNotEnforced {
        schema: schema.to_owned(),
        table: table.to_owned(),
        reason: "table not found in pg_class".to_owned(),
    })?;

    let rls_enabled: bool = row.try_get("rls_enabled")?;
    let rls_forced: bool = row.try_get("rls_forced")?;

    if !rls_enabled {
        return Err(RlsError::RlsNotEnforced {
            schema: schema.to_owned(),
            table: table.to_owned(),
            reason: "ENABLE ROW LEVEL SECURITY is not set".to_owned(),
        });
    }
    if !rls_forced {
        return Err(RlsError::RlsNotEnforced {
            schema: schema.to_owned(),
            table: table.to_owned(),
            reason: "FORCE ROW LEVEL SECURITY is not set".to_owned(),
        });
    }

    let policy_rows = sqlx::query(
        r#"
        SELECT
            policyname::text AS policy_name,
            cmd::text AS cmd,
            qual IS NOT NULL AS has_using,
            with_check IS NOT NULL AS has_with_check
        FROM pg_catalog.pg_policies
        WHERE schemaname = $1
          AND tablename = $2
        ORDER BY policyname
        "#,
    )
    .bind(schema)
    .bind(table)
    .fetch_all(&mut *conn)
    .await?;

    if policy_rows.is_empty() {
        return Err(RlsError::RlsNotEnforced {
            schema: schema.to_owned(),
            table: table.to_owned(),
            reason: "no RLS policies defined in pg_policies".to_owned(),
        });
    }

    let mut policy_names = Vec::with_capacity(policy_rows.len());
    let mut has_read_guard = false;
    let mut has_write_guard = false;

    for p in policy_rows {
        let name: String = p.try_get("policy_name")?;
        let cmd: String = p.try_get("cmd")?;
        let has_using: bool = p.try_get("has_using")?;
        let has_with_check: bool = p.try_get("has_with_check")?;

        if cmd == "ALL" && (!has_using || !has_with_check) {
            return Err(RlsError::RlsNotEnforced {
                schema: schema.to_owned(),
                table: table.to_owned(),
                reason: format!(
                    "policy '{name}' for ALL commands must specify both USING and WITH CHECK"
                ),
            });
        }
        if matches!(cmd.as_str(), "ALL" | "SELECT") && has_using {
            has_read_guard = true;
        }
        if matches!(cmd.as_str(), "ALL" | "INSERT" | "UPDATE") && has_with_check {
            has_write_guard = true;
        }
        policy_names.push(name);
    }

    if !has_read_guard || !has_write_guard {
        return Err(RlsError::RlsNotEnforced {
            schema: schema.to_owned(),
            table: table.to_owned(),
            reason: "table policies must guard both read (USING) and write (WITH CHECK) paths"
                .to_owned(),
        });
    }

    Ok(TableRlsReport {
        schema: schema.to_owned(),
        table: table.to_owned(),
        row_security_enabled: rls_enabled,
        row_security_forced: rls_forced,
        policy_names,
    })
}

/// Probes unfiltered `SELECT` isolation on `schema.table` (which must have a `tenant_id` column):
/// 1. Asserts every row visible to `tenant_a` has `tenant_id == tenant_a`,
/// 2. Asserts every row visible to `tenant_b` has `tenant_id == tenant_b`,
/// 3. Asserts a connection with NO `app.tenant_id` context sees zero rows!
///
/// A policy that hides every row also passes. Seed rows for both tenants and
/// compare the returned counts with the expected counts. Test writes separately.
pub async fn assert_cross_tenant_isolation(
    pools: &RlsPools,
    schema: &str,
    table: &str,
    tenant_a: TenantId,
    tenant_b: TenantId,
) -> Result<CrossTenantIsolationReport, RlsError> {
    let schema = validate_sql_identifier(schema)?;
    let table = validate_sql_identifier(table)?;
    let qualified = format!("\"{schema}\".\"{table}\"");

    // Both `schema` and `table` were strictly validated against `[A-Za-z_][A-Za-z0-9_]{0,62}`.
    let select_tenants_sql = format!("SELECT tenant_id FROM {qualified}");
    let count_sql = format!("SELECT COUNT(*) FROM {qualified}");

    // Check Tenant A unfiltered SELECT.
    let mut tx_a = pools.begin_tenant_read(tenant_a).await?;
    let a_ids: Vec<uuid::Uuid> = tx_a
        .fetch_all_scalar(sqlx::query_scalar(sqlx::AssertSqlSafe(
            select_tenants_sql.clone(),
        )))
        .await?;
    tx_a.commit().await?;
    if a_ids.iter().any(|id| *id != tenant_a.as_uuid()) {
        return Err(RlsError::IsolationViolation {
            table: format!("{schema}.{table}"),
            reason: "tenant_a unfiltered SELECT observed rows belonging to another tenant"
                .to_owned(),
        });
    }

    // Check Tenant B unfiltered SELECT.
    let mut tx_b = pools.begin_tenant_read(tenant_b).await?;
    let b_ids: Vec<uuid::Uuid> = tx_b
        .fetch_all_scalar(sqlx::query_scalar(sqlx::AssertSqlSafe(select_tenants_sql)))
        .await?;
    tx_b.commit().await?;
    if b_ids.iter().any(|id| *id != tenant_b.as_uuid()) {
        return Err(RlsError::IsolationViolation {
            table: format!("{schema}.{table}"),
            reason: "tenant_b unfiltered SELECT observed rows belonging to another tenant"
                .to_owned(),
        });
    }

    // Check missing context (fresh pool checkout with no app.tenant_id set) sees ZERO rows.
    let mut raw_conn = pools.acquire_tenant_without_context_for_test().await?;
    let missing_count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count_sql))
        .fetch_one(&mut *raw_conn)
        .await?;
    drop(raw_conn);

    if missing_count != 0 {
        return Err(RlsError::IsolationViolation {
            table: format!("{schema}.{table}"),
            reason: format!(
                "missing tenant context returned {missing_count} row(s) instead of failing closed to 0"
            ),
        });
    }

    Ok(CrossTenantIsolationReport {
        table: format!("{schema}.{table}"),
        tenant_a_visible_rows: a_ids.len() as i64,
        tenant_b_visible_rows: b_ids.len() as i64,
        missing_context_visible_rows: missing_count,
    })
}

/// Proves connection reuse on the SAME PostgreSQL backend PID (`max_connections = 1`) carries
/// zero stale `app.tenant_id` across sequential tenants and dropped uncommitted transactions.
pub async fn assert_pool_hygiene_same_backend(
    pools: &RlsPools,
    tenant_a: TenantId,
    tenant_b: TenantId,
) -> Result<PoolHygieneReport, RlsError> {
    // 1. Tenant A read -> record backend PID & bound GUC.
    let mut tx_a = pools.begin_tenant_read(tenant_a).await?;
    let pid_a = tx_a.backend_pid().await?;
    let guc_a = tx_a.current_bound_tenant_setting().await?;
    tx_a.commit().await?;
    if guc_a.as_deref() != Some(tenant_a.as_guc_value().as_str()) {
        return Err(RlsError::PoolHygieneViolation(format!(
            "expected app.tenant_id='{}' inside tenant_a tx, observed {:?}",
            tenant_a, guc_a
        )));
    }

    // 2. Drop an uncommitted Tenant A write tx on purpose.
    {
        let mut dropped_tx = pools.begin_tenant_write(tenant_a).await?;
        let pid_dropped = dropped_tx.backend_pid().await?;
        if pid_dropped != pid_a {
            return Err(RlsError::PoolHygieneViolation(format!(
                "expected same backend PID {pid_a} for max_connections=1 hygiene test, observed {pid_dropped}"
            )));
        }
        // Intentionally drop without calling commit/rollback!
    }

    // 3. Acquire connection without tenant context: app.tenant_id MUST be empty/unset!
    let mut bare_conn = pools.acquire_tenant_without_context_for_test().await?;
    let bare_pid: i32 = sqlx::query_scalar("SELECT pg_catalog.pg_backend_pid()")
        .fetch_one(&mut *bare_conn)
        .await?;
    let bare_guc: Option<String> =
        sqlx::query_scalar("SELECT NULLIF(pg_catalog.current_setting($1, true), '')")
            .bind(TENANT_ID_GUC)
            .fetch_one(&mut *bare_conn)
            .await?;
    drop(bare_conn);

    if bare_guc.is_some() {
        return Err(RlsError::PoolHygieneViolation(format!(
            "stale app.tenant_id={bare_guc:?} survived uncommitted drop on backend PID {bare_pid}"
        )));
    }

    // 4. Tenant B read on the same backend PID -> must see ONLY Tenant B.
    let mut tx_b = pools.begin_tenant_read(tenant_b).await?;
    let pid_b = tx_b.backend_pid().await?;
    let guc_b = tx_b.current_bound_tenant_setting().await?;
    tx_b.commit().await?;

    if guc_b.as_deref() != Some(tenant_b.as_guc_value().as_str()) {
        return Err(RlsError::PoolHygieneViolation(format!(
            "expected app.tenant_id='{}' inside tenant_b tx, observed {:?}",
            tenant_b, guc_b
        )));
    }

    let reused_same_backend = pid_a == bare_pid && pid_a == pid_b;
    if !reused_same_backend {
        return Err(RlsError::PoolHygieneViolation(format!(
            "expected same backend PID reuse across checkouts (pid_a={pid_a}, bare={bare_pid}, pid_b={pid_b})"
        )));
    }

    Ok(PoolHygieneReport {
        backend_pid: pid_a,
        reused_same_backend,
        cleared_after_uncommitted_drop: bare_guc.is_none(),
    })
}
