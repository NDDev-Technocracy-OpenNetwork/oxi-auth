use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::error::RlsError;

/// PostgreSQL transaction-local GUC bound by [`crate::TenantTx`] before any query or savepoint.
pub const TENANT_ID_GUC: &str = "app.tenant_id";

/// Verified, non-nil canonical tenant identifier bound into PostgreSQL transaction-local RLS context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "Uuid", into = "Uuid")]
pub struct TenantId(Uuid);

impl TenantId {
    /// Generates a new UUIDv7 tenant identifier.
    #[must_use]
    pub fn new_v7() -> Self {
        Self(Uuid::now_v7())
    }

    /// Constructs a [`TenantId`] from a non-nil [`Uuid`].
    pub fn from_uuid(id: Uuid) -> Result<Self, RlsError> {
        if id.is_nil() {
            return Err(RlsError::InvalidTenantId(
                "nil UUID is forbidden as a tenant_id".to_owned(),
            ));
        }
        Ok(Self(id))
    }

    /// Parses a canonical UUID string into a non-nil [`TenantId`].
    pub fn parse_str(raw: &str) -> Result<Self, RlsError> {
        let parsed = Uuid::parse_str(raw.trim())
            .map_err(|err| RlsError::InvalidTenantId(format!("malformed UUID: {err}")))?;
        Self::from_uuid(parsed)
    }

    /// Returns the underlying [`Uuid`].
    #[must_use]
    pub const fn as_uuid(self) -> Uuid {
        self.0
    }

    /// Returns the canonical lowercase hyphenated UUID string passed to `set_config('app.tenant_id', $1, true)`.
    #[must_use]
    pub fn as_guc_value(self) -> String {
        self.0.hyphenated().to_string()
    }
}

impl TryFrom<Uuid> for TenantId {
    type Error = RlsError;

    fn try_from(value: Uuid) -> Result<Self, Self::Error> {
        Self::from_uuid(value)
    }
}

impl From<TenantId> for Uuid {
    fn from(value: TenantId) -> Self {
        value.0
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.hyphenated())
    }
}

impl FromStr for TenantId {
    type Err = RlsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Sealed typestate marker trait distinguishing read-only and read-write transactions.
pub trait TxMode: sealed::Sealed + Copy + fmt::Debug + Send + Sync + 'static {
    /// When `true`, `SET TRANSACTION READ ONLY` is executed before any query on the transaction.
    const IS_READ_ONLY: bool;
}

/// Marker type for database-enforced `SET TRANSACTION READ ONLY` transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadOnly;

/// Marker type for read-write transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadWrite;

impl sealed::Sealed for ReadOnly {}
impl sealed::Sealed for ReadWrite {}

impl TxMode for ReadOnly {
    const IS_READ_ONLY: bool = true;
}

impl TxMode for ReadWrite {
    const IS_READ_ONLY: bool = false;
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.eq_ignore_ascii_case("localhost") || trimmed.ends_with(".localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Validates that a DSN uses `postgres://` or `postgresql://` with a non-empty host,
/// and requires verified TLS (`sslmode=verify-full` or `sslmode=verify-ca`) for all
/// non-loopback PostgreSQL hosts.
pub fn validate_postgres_dsn(dsn: &str) -> Result<(), RlsError> {
    let parsed = Url::parse(dsn.trim())
        .map_err(|_| RlsError::InvalidDsn("DSN could not be parsed as a valid URL".to_owned()))?;
    if !matches!(parsed.scheme(), "postgres" | "postgresql") {
        return Err(RlsError::InvalidDsn(format!(
            "unsupported scheme '{}'; expected postgres:// or postgresql://",
            parsed.scheme()
        )));
    }
    let host = parsed.host_str().filter(|h| !h.is_empty()).ok_or_else(|| {
        RlsError::InvalidDsn("PostgreSQL DSN must include a non-empty host".to_owned())
    })?;

    if !is_loopback_host(host) {
        let ssl_modes: Vec<String> = parsed
            .query_pairs()
            .filter(|(k, _)| {
                k.eq_ignore_ascii_case("sslmode") || k.eq_ignore_ascii_case("ssl-mode")
            })
            .map(|(_, v)| v.to_ascii_lowercase())
            .collect();
        if ssl_modes.is_empty() {
            return Err(RlsError::InvalidDsn(
                "non-loopback PostgreSQL DSN must specify sslmode=verify-full or sslmode=verify-ca"
                    .to_owned(),
            ));
        }
        for mode in &ssl_modes {
            if !matches!(mode.as_str(), "verify-full" | "verify-ca") {
                return Err(RlsError::InvalidDsn(format!(
                    "non-loopback PostgreSQL DSN requires sslmode=verify-full or sslmode=verify-ca, got '{mode}'"
                )));
            }
        }
    }

    Ok(())
}

/// Configuration for a single PostgreSQL pool (`tenant` or `system`) inside [`crate::RlsPools`].
#[derive(Clone)]
pub struct RolePoolConfig {
    database_url: String,
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout: Duration,
    pub idle_timeout: Option<Duration>,
    pub max_lifetime: Option<Duration>,
    /// Optional exact expected PostgreSQL login role name.
    pub expected_role: Option<String>,
    /// Schemas whose table owners must never be owned or inherited by this role.
    pub protected_schemas: Vec<String>,
    /// Additional DDL/owner role names that this runtime role must never be a member of.
    pub forbidden_roles: Vec<String>,
    /// Whether to fail verification if this role owns (or inherits membership in the owner of)
    /// any ordinary or partitioned table in `protected_schemas`.
    pub forbid_table_ownership: bool,
}

impl fmt::Debug for RolePoolConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print raw database_url credentials in Debug output.
        f.debug_struct("RolePoolConfig")
            .field("database_url", &"[REDACTED_DSN]")
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("acquire_timeout", &self.acquire_timeout)
            .field("expected_role", &self.expected_role)
            .field("protected_schemas", &self.protected_schemas)
            .field("forbidden_roles", &self.forbidden_roles)
            .field("forbid_table_ownership", &self.forbid_table_ownership)
            .finish()
    }
}

impl RolePoolConfig {
    /// Creates a validated pool configuration for a restricted tenant runtime role.
    pub fn tenant(database_url: impl Into<String>) -> Result<Self, RlsError> {
        let url = database_url.into();
        validate_postgres_dsn(&url)?;
        Ok(Self {
            database_url: url,
            max_connections: 16,
            min_connections: 1,
            acquire_timeout: Duration::from_secs(5),
            idle_timeout: Some(Duration::from_secs(300)),
            max_lifetime: Some(Duration::from_secs(1800)),
            expected_role: None,
            protected_schemas: vec!["public".to_owned()],
            forbidden_roles: Vec::new(),
            forbid_table_ownership: true,
        })
    }

    /// Creates a validated pool configuration for a narrowly scoped system runtime role.
    ///
    /// System roles still MUST have `rolsuper = false` and `rolbypassrls = false`.
    pub fn system(database_url: impl Into<String>) -> Result<Self, RlsError> {
        let url = database_url.into();
        validate_postgres_dsn(&url)?;
        Ok(Self {
            database_url: url,
            max_connections: 8,
            min_connections: 1,
            acquire_timeout: Duration::from_secs(5),
            idle_timeout: Some(Duration::from_secs(300)),
            max_lifetime: Some(Duration::from_secs(1800)),
            expected_role: None,
            protected_schemas: vec!["public".to_owned()],
            forbidden_roles: Vec::new(),
            forbid_table_ownership: true,
        })
    }

    /// Sets maximum connection count (must be >= 1).
    #[must_use]
    pub fn with_max_connections(mut self, max: u32) -> Self {
        self.max_connections = max.max(1);
        if self.min_connections > self.max_connections {
            self.min_connections = self.max_connections;
        }
        self
    }

    /// Sets minimum idle connection count.
    #[must_use]
    pub fn with_min_connections(mut self, min: u32) -> Self {
        self.min_connections = min.min(self.max_connections);
        self
    }

    /// Sets connection acquisition timeout.
    #[must_use]
    pub const fn with_acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    /// Pins the exact PostgreSQL login role name expected for this pool.
    #[must_use]
    pub fn with_expected_role(mut self, role: impl Into<String>) -> Self {
        self.expected_role = Some(role.into());
        self
    }

    /// Configures protected schemas whose table owners this runtime role must not own or inherit.
    #[must_use]
    pub fn with_protected_schemas(mut self, schemas: Vec<String>) -> Self {
        self.protected_schemas = schemas;
        self
    }

    /// Configures additional role names (e.g. migrator/owner roles) that must not be inherited.
    #[must_use]
    pub fn with_forbidden_roles(mut self, roles: Vec<String>) -> Self {
        self.forbidden_roles = roles;
        self
    }

    pub(crate) fn database_url(&self) -> &str {
        &self.database_url
    }
}

/// Combined configuration for [`crate::RlsPools`] separating tenant and system runtime roles.
#[derive(Debug, Clone)]
pub struct RlsPoolsConfig {
    /// Pool for tenant-scoped queries (`NOSUPERUSER NOBYPASSRLS`, non-owner).
    pub tenant: RolePoolConfig,
    /// Pool for narrowly scoped system operations (`NOSUPERUSER NOBYPASSRLS`, distinct role).
    pub system: RolePoolConfig,
    /// Require `tenant` and `system` pools to authenticate as distinct PostgreSQL roles (default: `true`).
    pub require_distinct_roles: bool,
}

impl RlsPoolsConfig {
    /// Creates a new configuration enforcing distinct tenant and system runtime roles.
    #[must_use]
    pub const fn new(tenant: RolePoolConfig, system: RolePoolConfig) -> Self {
        Self {
            tenant,
            system,
            require_distinct_roles: true,
        }
    }
}
