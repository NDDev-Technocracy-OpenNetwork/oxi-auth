//! Connections of the module, and whether the database has room for them.

use std::time::Duration;

use oxi_auth_core::AuthResult;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgConnection, PgPool};

use crate::db::map_pg_err;

/// Longest wait for a free connection, see [`AuthPools::with_acquire_timeout`].
const DEFAULT_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

/// Connections the module opens its own transactions on. Work inside a transaction of the project
/// uses the connection of the project and none of these.
///
/// A project names its logins and never hands over a pool. Some work always runs in a transaction
/// of its own, for example counting an attempt. If the project held a connection while it waited
/// for such work, and both came from one pool, a few requests at once would take all connections
/// and wait for each other.
#[derive(Debug, Clone)]
pub enum AuthPools {
    /// The identity mode has its own login. SQL injected into a tenant transaction cannot switch to
    /// the identity role, because the login has no right to. Made by [`AuthPools::separate`].
    Separate { tenant: OwnPool, identity: OwnPool },
    /// One login reaches both roles. Two roles then protect from a mistake but not from injected
    /// SQL. Needed only to create a person and its profile in one transaction of the project.
    /// Made by [`AuthPools::shared_login`].
    SharedLogin(OwnPool),
}

/// A pool nobody outside the module takes connections from.
#[derive(Debug, Clone)]
pub struct OwnPool(pub(crate) PgPool);

impl OwnPool {
    /// Connections are opened when they are needed.
    fn open(login: &PgConnectOptions, max_connections: u32) -> Self {
        Self(
            PgPoolOptions::new()
                .max_connections(max_connections.max(1))
                .acquire_timeout(DEFAULT_ACQUIRE_TIMEOUT)
                .connect_lazy_with(login.clone()),
        )
    }

    fn with_acquire_timeout(self, limit: Duration) -> Self {
        let options = self.0.options().clone().acquire_timeout(limit);
        Self(options.connect_lazy_with((*self.0.connect_options()).clone()))
    }
}

impl AuthPools {
    /// [`AuthPools::Separate`]: a login for each mode, each with at most so many connections of its
    /// own. A project with a pool passes `&pool.connect_options()`.
    ///
    /// [`AuthDb::in_tenant`](crate::AuthDb::in_tenant) works in a transaction of the project, so the login of the project has
    /// to be allowed to switch to the tenant role as well. It may be the same login as `tenant`.
    #[must_use]
    pub fn separate(
        tenant: &PgConnectOptions,
        tenant_connections: u32,
        identity: &PgConnectOptions,
        identity_connections: u32,
    ) -> Self {
        Self::Separate {
            tenant: OwnPool::open(tenant, tenant_connections),
            identity: OwnPool::open(identity, identity_connections),
        }
    }

    /// [`AuthPools::SharedLogin`] with at most `max_connections` of its own. A project with a pool
    /// passes `&pool.connect_options()`.
    #[must_use]
    pub fn shared_login(login: &PgConnectOptions, max_connections: u32) -> Self {
        Self::SharedLogin(OwnPool::open(login, max_connections))
    }

    /// Longest wait for a free connection, five seconds by default. After it the module answers
    /// that the store is unavailable.
    #[must_use]
    pub fn with_acquire_timeout(self, limit: Duration) -> Self {
        match self {
            Self::Separate { tenant, identity } => Self::Separate {
                tenant: tenant.with_acquire_timeout(limit),
                identity: identity.with_acquire_timeout(limit),
            },
            Self::SharedLogin(pool) => Self::SharedLogin(pool.with_acquire_timeout(limit)),
        }
    }

    /// The most connections one copy of the server may open.
    pub(crate) fn max_connections(&self) -> u32 {
        match self {
            Self::Separate { tenant, identity } => tenant
                .0
                .options()
                .get_max_connections()
                .saturating_add(identity.0.options().get_max_connections()),
            Self::SharedLogin(OwnPool(pool)) => pool.options().get_max_connections(),
        }
    }

    pub(crate) const fn tenant(&self) -> &PgPool {
        match self {
            Self::Separate { tenant, .. } => &tenant.0,
            Self::SharedLogin(OwnPool(pool)) => pool,
        }
    }

    pub(crate) const fn identity(&self) -> &PgPool {
        match self {
            Self::Separate { identity, .. } => &identity.0,
            Self::SharedLogin(OwnPool(pool)) => pool,
        }
    }
}

/// Dedicated lazy single-connection pool for short, self-committing side-channel identity
/// transactions (attempt counts, OTP try/spend, Operator key liveness) so an outer `AuthTx` holding
/// the last connection of the main pool can never pool-deadlock against them.
pub(crate) fn side_pool(pool: &PgPool) -> PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(pool.options().get_acquire_timeout())
        .connect_lazy_with(pool.connect_options().as_ref().clone())
}

/// How many connections the login of `conn` may have at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnectionRoom {
    pub limit: u32,
}

impl ConnectionRoom {
    /// During a deployment the old copy and the new one are connected at the same time.
    pub const fn fits_two_copies(self, connections: u32) -> bool {
        connections.saturating_mul(2) <= self.limit
    }
}

/// The smallest of the limits that apply: the server without its reserve, the database, the login.
pub(crate) async fn connection_room(conn: &mut PgConnection) -> AuthResult<ConnectionRoom> {
    let limit: i32 = sqlx::query_scalar(
        r#"
        SELECT LEAST(
            current_setting('max_connections')::int
                - current_setting('superuser_reserved_connections')::int
                - current_setting('reserved_connections')::int,
            NULLIF(d.datconnlimit, -1),
            NULLIF(l.rolconnlimit, -1)
        )
        FROM pg_catalog.pg_database d
        CROSS JOIN pg_catalog.pg_roles l
        WHERE d.datname = current_database() AND l.rolname = session_user
        "#,
    )
    .fetch_one(conn)
    .await
    .map_err(map_pg_err)?;
    Ok(ConnectionRoom {
        limit: u32::try_from(limit).unwrap_or(0),
    })
}
