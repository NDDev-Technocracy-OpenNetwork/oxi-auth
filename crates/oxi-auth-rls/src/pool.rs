use std::sync::Arc;

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::error::RlsError;
use crate::tx::{SystemTx, TenantTx};
use crate::types::{ReadOnly, ReadWrite, RlsPoolsConfig, RolePoolConfig, TenantId};
use crate::verify::{
    RoleVerificationPolicy, RuntimeRoleReport, sanitize_connection_boundary,
    verify_runtime_role_on_conn,
};

/// Dual-pool PostgreSQL 19 RLS handle keeping `tenant_pool` and `system_pool` strictly private.
///
/// - Never exposes `&PgPool`, `Deref`, or `DerefMut`.
/// - Verifies `NOSUPERUSER NOBYPASSRLS` and non-owner role invariants at startup AND inside
///   `after_connect` for every new physical connection.
/// - Resets `app.tenant_id` cleanly on pool checkout and release without calling `DISCARD ALL`.
///
/// ```compile_fail
/// use oxi_auth_rls::RlsPools;
///
/// fn cannot_access_raw_pool(pools: &RlsPools) {
///     let _raw: &sqlx::PgPool = &pools.tenant_pool;
/// }
/// ```
#[derive(Debug, Clone)]
pub struct RlsPools {
    tenant_pool: PgPool,
    system_pool: PgPool,
    tenant_policy: Arc<RoleVerificationPolicy>,
    system_policy: Arc<RoleVerificationPolicy>,
}

/// Startup attestation report covering both runtime pools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolsRoleReport {
    pub tenant_role: RuntimeRoleReport,
    pub system_role: RuntimeRoleReport,
}

fn policy_from_config(cfg: &RolePoolConfig) -> Arc<RoleVerificationPolicy> {
    Arc::new(RoleVerificationPolicy {
        expected_role: cfg.expected_role.clone(),
        protected_schemas: cfg.protected_schemas.clone(),
        forbidden_roles: cfg.forbidden_roles.clone(),
        forbid_table_ownership: cfg.forbid_table_ownership,
    })
}

async fn connect_verified_pool(
    cfg: &RolePoolConfig,
    policy: Arc<RoleVerificationPolicy>,
) -> Result<PgPool, RlsError> {
    let connect_policy = Arc::clone(&policy);
    let mut opts = PgPoolOptions::new()
        .max_connections(cfg.max_connections)
        .min_connections(cfg.min_connections)
        .acquire_timeout(cfg.acquire_timeout)
        .after_connect(move |conn, _meta| {
            let pol = Arc::clone(&connect_policy);
            Box::pin(async move {
                verify_runtime_role_on_conn(conn, &pol)
                    .await
                    .map_err(|err| sqlx::Error::Configuration(Box::new(err)))?;
                let clean = sanitize_connection_boundary(conn)
                    .await
                    .map_err(|err| sqlx::Error::Configuration(Box::new(err)))?;
                if !clean {
                    return Err(sqlx::Error::Configuration(Box::new(
                        RlsError::PoolHygieneViolation(
                            "fresh connection failed initial session hygiene check".to_owned(),
                        ),
                    )));
                }
                Ok(())
            })
        })
        .before_acquire(|conn, _meta| {
            Box::pin(async move {
                match sanitize_connection_boundary(conn).await {
                    Ok(clean) => Ok(clean),
                    // Discard dirty or broken connections rather than reusing stale state.
                    Err(_) => Ok(false),
                }
            })
        })
        .after_release(|conn, _meta| {
            Box::pin(async move {
                match sanitize_connection_boundary(conn).await {
                    Ok(clean) => Ok(clean),
                    Err(_) => Ok(false),
                }
            })
        });

    if let Some(idle) = cfg.idle_timeout {
        opts = opts.idle_timeout(idle);
    }
    if let Some(life) = cfg.max_lifetime {
        opts = opts.max_lifetime(life);
    }

    let pool = opts.connect(cfg.database_url()).await?;
    Ok(pool)
}

impl RlsPools {
    /// Connects both `tenant_pool` and `system_pool` and runs startup [`Self::verify_runtime_role`]
    /// checks before returning the handle.
    pub async fn connect(config: RlsPoolsConfig) -> Result<Self, RlsError> {
        let tenant_policy = policy_from_config(&config.tenant);
        let system_policy = policy_from_config(&config.system);

        let tenant_pool = connect_verified_pool(&config.tenant, Arc::clone(&tenant_policy)).await?;
        let system_pool = connect_verified_pool(&config.system, Arc::clone(&system_policy)).await?;

        let pools = Self {
            tenant_pool,
            system_pool,
            tenant_policy,
            system_policy,
        };

        let report = pools.verify_runtime_role().await?;
        if config.require_distinct_roles
            && report.tenant_role.session_user == report.system_role.session_user
        {
            pools.close().await;
            return Err(RlsError::Configuration(format!(
                "tenant_pool and system_pool authenticated as the same PostgreSQL role '{}'; configure distinct least-privilege roles",
                report.tenant_role.session_user
            )));
        }

        Ok(pools)
    }

    /// Re-verifies runtime role least-privilege invariants on active connections from both pools.
    pub async fn verify_runtime_role(&self) -> Result<PoolsRoleReport, RlsError> {
        let mut tenant_conn = self.tenant_pool.acquire().await?;
        let tenant_role =
            verify_runtime_role_on_conn(&mut tenant_conn, &self.tenant_policy).await?;
        drop(tenant_conn);

        let mut system_conn = self.system_pool.acquire().await?;
        let system_role =
            verify_runtime_role_on_conn(&mut system_conn, &self.system_policy).await?;
        drop(system_conn);

        Ok(PoolsRoleReport {
            tenant_role,
            system_role,
        })
    }

    /// Opens a read-only (`SET TRANSACTION READ ONLY`) transaction pinned to `tenant_id`.
    pub async fn begin_tenant_read(
        &self,
        tenant_id: TenantId,
    ) -> Result<TenantTx<'_, ReadOnly>, RlsError> {
        TenantTx::<ReadOnly>::begin(&self.tenant_pool, tenant_id).await
    }

    /// Opens a read-write transaction pinned to `tenant_id`.
    pub async fn begin_tenant_write(
        &self,
        tenant_id: TenantId,
    ) -> Result<TenantTx<'_, ReadWrite>, RlsError> {
        TenantTx::<ReadWrite>::begin(&self.tenant_pool, tenant_id).await
    }

    /// Opens a read-only (`SET TRANSACTION READ ONLY`) transaction on the narrowly scoped `system_pool`.
    pub async fn begin_system_read(&self) -> Result<SystemTx<'_, ReadOnly>, RlsError> {
        SystemTx::<ReadOnly>::begin(&self.system_pool).await
    }

    /// Opens a read-write transaction on the narrowly scoped `system_pool`.
    pub async fn begin_system_write(&self) -> Result<SystemTx<'_, ReadWrite>, RlsError> {
        SystemTx::<ReadWrite>::begin(&self.system_pool).await
    }

    /// Runs a lightweight `SELECT 1` liveness probe on both pools without exposing raw pools.
    pub async fn health_check(&self) -> Result<(), RlsError> {
        let _: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&self.tenant_pool)
            .await?;
        let _: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&self.system_pool)
            .await?;
        Ok(())
    }

    /// Gracefully closes both underlying connection pools.
    pub async fn close(&self) {
        self.tenant_pool.close().await;
        self.system_pool.close().await;
    }

    #[cfg(feature = "testing")]
    pub(crate) async fn acquire_tenant_without_context_for_test(
        &self,
    ) -> Result<sqlx::pool::PoolConnection<sqlx::Postgres>, RlsError> {
        Ok(self.tenant_pool.acquire().await?)
    }
}
