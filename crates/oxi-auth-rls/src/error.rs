use thiserror::Error;

/// Errors returned by `oxi-auth-rls` pool construction, role verification, transactions, and probes.
#[derive(Debug, Error)]
pub enum RlsError {
    /// PostgreSQL DSN is malformed or uses an unsupported scheme.
    #[error("invalid PostgreSQL DSN: {0}")]
    InvalidDsn(String),

    /// Tenant identifier is nil or malformed.
    #[error("invalid tenant_id: {0}")]
    InvalidTenantId(String),

    /// Runtime database role failed least-privilege / RLS enforcement verification.
    #[error("runtime role '{role}' failed RLS verification: {reason}")]
    RoleVerificationFailed { role: String, reason: String },

    /// Pool configuration is invalid or violates tenant/system role separation.
    #[error("invalid RLS pool configuration: {0}")]
    Configuration(String),

    /// Session state hygiene check failed on pool boundary.
    #[error("connection pool hygiene violation: {0}")]
    PoolHygieneViolation(String),

    /// Table-level RLS catalog probe failed.
    #[error("table '{schema}.{table}' failed RLS enforcement check: {reason}")]
    RlsNotEnforced {
        schema: String,
        table: String,
        reason: String,
    },

    /// Cross-tenant isolation probe detected a leak or unexpected visibility.
    #[error("cross-tenant isolation violation on '{table}': {reason}")]
    IsolationViolation { table: String, reason: String },

    /// Underlying SQLx database/driver error.
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Why [`crate::TenantTx::lend_transaction`] gave no transaction back. In every case the whole
/// transaction is rolled back.
#[derive(Debug, Error)]
pub enum LendError<E> {
    /// The borrower failed. Its error is passed on unchanged.
    #[error(transparent)]
    Borrower(E),

    /// The transaction was not fit to be lent, and the borrower never ran.
    #[error("the transaction cannot be lent: {0}")]
    Refused(&'static str),

    /// The borrower reported success but left the transaction in another state than it got it.
    #[error("the borrower broke the transaction: {0}")]
    Broken(&'static str),

    /// The state of the transaction could not be read, for example because the borrower hid an
    /// error of the database and the transaction is aborted.
    #[error("database error around a lent transaction: {0}")]
    Database(#[from] sqlx::Error),
}
