#![forbid(unsafe_code)]

//! Layer-0 database-enforced PostgreSQL 19 multi-tenant Row-Level Security (RLS) guards.
//!
//! `oxi-auth-rls` is an independent leaf crate with zero dependency on external telemetry wrappers,
//! OpenTelemetry, Sentry, or Axum. It wraps `sqlx 0.9.1` (`postgres` + `runtime-tokio` +
//! `tls-rustls-aws-lc-rs`, zero OpenSSL, zero `mysql`/`rsa`) behind a private typestate API:
//!
//! - [`RlsPools`] owns separate `tenant_pool` and `system_pool` handles without exposing raw `&PgPool`.
//! - [`TenantTx<ReadOnly>`] and [`TenantTx<ReadWrite>`] enforce `SET TRANSACTION READ ONLY` in
//!   read-only mode and bind `SELECT set_config('app.tenant_id', $1, true)` from a verified
//!   [`TenantId`] before any query or savepoint.
//! - [`TenantTx::lend_transaction`] lends the raw transaction to a module that brings its own SQL,
//!   such as `oxi-auth-pg`, and takes it back only when role, tenant, and transaction are the same.
//! - [`SystemTx<ReadOnly>`] and [`SystemTx<ReadWrite>`] operate strictly on the narrowly scoped
//!   non-superuser, non-`BYPASSRLS` system pool.
//! - [`RlsPools::verify_runtime_role`] runs both at startup and inside `after_connect` on every
//!   new physical connection, rejecting superuser, `BYPASSRLS`, table-owner, and inherited roles.

pub mod error;
pub mod pool;
pub mod tx;
pub mod types;
pub mod verify;

#[cfg(feature = "testing")]
pub mod testing;

pub use error::{LendError, RlsError};
pub use pool::{PoolsRoleReport, RlsPools};
pub use tx::{SystemTx, TenantSavepoint, TenantTx};
pub use types::{
    ReadOnly, ReadWrite, RlsPoolsConfig, RolePoolConfig, TENANT_ID_GUC, TenantId, TxMode,
    validate_postgres_dsn,
};
pub use verify::{
    RoleVerificationPolicy, RuntimeRoleReport, sanitize_connection_boundary,
    verify_runtime_role_on_conn,
};
