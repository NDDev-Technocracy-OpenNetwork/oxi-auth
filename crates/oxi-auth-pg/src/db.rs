//! Transactions of the module: its own, and nested ones inside a transaction of the project.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::AuditEntry;
use oxi_auth_core::one_time::{CodeChannel, CodePurpose, OneTimeCode};
use oxi_auth_core::rights::{PermissionCatalog, ReleasedPermission};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::postgres::{PgRow, PgTransactionManager};
use sqlx::{AssertSqlSafe, PgConnection, PgPool, Postgres, Row, Transaction};
use sqlx_core::transaction::TransactionManager;
use uuid::Uuid;

use crate::catalog::inspect_catalog;
use crate::migrate::Release;
use crate::organization::Queue;
use crate::pools::{AuthPools, OwnPool, connection_room, side_pool};
use crate::refusals::{Noted, Refusals, own_pool};
use crate::rls::{IsolationRule, SchemaName};
use crate::verify::{inspect_access, read_journal, refuse, verify_login, verify_roles};

/// A query that takes longer is stopped by the server. It also bounds how long a project waits
/// after it has dropped a module call: `sqlx` does not cancel the query that is still running.
const DEFAULT_STATEMENT_TIMEOUT: Duration = Duration::from_secs(5);

/// A stricter level reads everything as it was at the first query. The module would wait in the queue
/// of an organization and then decide by the rights from before the wait. A project may have changed
/// the level for its whole database, so it is named every time.
const READ: &str = "BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY";
const WRITE: &str = "BEGIN ISOLATION LEVEL READ COMMITTED";

/// Longest wait for a row or an organization somebody else is changing. After it the caller is told
/// to repeat ([`AuthError::Busy`]) instead of hanging.
const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(2);

/// Direct identity-mode query for whether one Operator key is live at `$2`.
const OPERATOR_KEY_IS_LIVE: &str = r#"
    SELECT EXISTS (
        SELECT 1
        FROM operator_key k
        WHERE k.id = $1
          AND (k.expires_at IS NULL OR k.expires_at > $2)
          AND NOT EXISTS (
              SELECT 1
              FROM operator_key_end e
              WHERE e.key_id = k.id
                AND (e.reason = 'revoked' OR e.works_until <= $2)
          )
    )
"#;

/// Fewer connections than this may stall concurrent sign-ins and rights checks under load.
const MIN_RECOMMENDED_POOL_CONNECTIONS: u32 = 10;

/// Marks a transaction that sees the rows of one organization.
#[derive(Debug)]
pub struct Tenant {
    pub(crate) id: Uuid,
}

/// Marks a transaction for sign-in, recovery, merging, and erasure: rows of all organizations.
#[derive(Debug)]
pub struct Identity;

/// One schema of the module in one database.
#[derive(Debug, Clone)]
pub struct AuthDb {
    schema: SchemaName,
    rule: IsolationRule,
    pub(crate) pools: AuthPools,
    catalog: Arc<PermissionCatalog>,
    statement_timeout: Duration,
    lock_timeout: Duration,
    /// Not set for the writer of the line itself.
    refusals: Option<Refusals>,
    /// Dedicated lazy single-connection pool for short, independent identity transactions
    /// (attempt counts, OTP try/spend, Operator key liveness) so an outer `AuthTx` holding the last
    /// slot of `pools` can never pool-deadlock against them.
    side_identity: Option<PgPool>,
}

impl AuthDb {
    /// Check roles, logins, migrations, rights, row rules, and permissions, and refuse to work when
    /// any of them is not what this release says.
    ///
    /// Refusals get one more connection of their own to the same database, see
    /// [`AuthTx::note_refusal`].
    pub async fn connect(
        schema: SchemaName,
        rule: IsolationRule,
        pools: AuthPools,
        catalog: Arc<PermissionCatalog>,
    ) -> AuthResult<Self> {
        let mut db = Self {
            schema,
            rule,
            pools,
            catalog,
            statement_timeout: DEFAULT_STATEMENT_TIMEOUT,
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            refusals: None,
            side_identity: None,
        };
        let released = db.verify_release(Release::current()).await?;
        db.catalog = Arc::new(db.catalog.with_released(&released));
        db.warn_about_few_connections().await?;
        let own = own_pool(db.pools.tenant());
        let side = side_pool(db.pools.identity());
        db.refusals = Some(Refusals::start(Self {
            pools: AuthPools::SharedLogin(OwnPool(own)),
            side_identity: None,
            ..db.clone()
        }));
        db.side_identity = Some(side);
        Ok(db)
    }

    /// Time limit of a single query, at least one millisecond. A shorter limit already set by the
    /// project stays in force inside its transaction.
    #[must_use]
    pub fn with_statement_timeout(mut self, limit: Duration) -> Self {
        self.statement_timeout = limit.max(Duration::from_millis(1));
        self
    }

    /// Time limit for waiting on a row or organization lock, at least one millisecond.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_lock_timeout(mut self, limit: Duration) -> Self {
        self.lock_timeout = limit.max(Duration::from_millis(1));
        self
    }

    /// A database that runs out of connections refuses everybody, the project included, and only
    /// under load. So say it at the start, when the copy that is being replaced still runs as well.
    async fn warn_about_few_connections(&self) -> AuthResult<()> {
        let pool_max = self.pools.max_connections();
        if pool_max < MIN_RECOMMENDED_POOL_CONNECTIONS {
            tracing::warn!(
                name: "database_pool_small",
                target: "oxi_auth.lifecycle",
                error_category = "config",
                "database pool has at most {} connections (recommended at least {}); \
                 concurrent load may wait for a connection",
                pool_max,
                MIN_RECOMMENDED_POOL_CONNECTIONS
            );
        }
        let mut conn = self.pools.identity().acquire().await.map_err(map_pg_err)?;
        let room = connection_room(&mut conn).await?;
        // One more writes the refusals, and one serves independent identity checks and attempts.
        let own = pool_max.saturating_add(2);
        if room.fits_two_copies(own) {
            return Ok(());
        }
        tracing::warn!(
            name: "database_connections_short",
            target: "oxi_auth.lifecycle",
            error_category = "config",
            "two copies of this server may open {} connections, the database allows {}; \
             see Connections in the README",
            own.saturating_mul(2),
            room.limit
        );
        Ok(())
    }

    #[must_use]
    pub const fn schema(&self) -> &SchemaName {
        &self.schema
    }

    /// The permissions of the project and of the module.
    #[must_use]
    pub fn catalog(&self) -> Arc<PermissionCatalog> {
        Arc::clone(&self.catalog)
    }

    /// The same check as at startup, for a readiness probe.
    pub async fn verify(&self) -> AuthResult<()> {
        crate::store::verify_erasure_coverage()?;
        self.verify_release(Release::current()).await.map(|_| ())
    }

    pub(crate) async fn verify_release(
        &self,
        release: Release<'_>,
    ) -> AuthResult<Vec<ReleasedPermission>> {
        let (tenant_role, identity_role) = (self.rule.tenant_role(), self.rule.identity_role());
        let mut conn = self.pools.tenant().acquire().await.map_err(map_pg_err)?;
        verify_roles(&mut conn, &self.schema, &self.rule).await?;
        match &self.pools {
            AuthPools::SharedLogin(_) => {
                verify_login(&mut conn, &self.schema, &[tenant_role, identity_role], None).await?;
                drop(conn);
            }
            AuthPools::Separate { identity, .. } => {
                verify_login(&mut conn, &self.schema, &[tenant_role], Some(identity_role)).await?;
                drop(conn);
                let mut conn = identity.0.acquire().await.map_err(map_pg_err)?;
                verify_login(&mut conn, &self.schema, &[identity_role], None).await?;
            }
        }

        let mut tx = self.identity_read().await?;
        let journal = read_journal(tx.conn(), &self.schema, release).await?;
        refuse(&self.schema, &journal.findings)?;
        let findings = inspect_access(
            tx.conn(),
            &self.schema,
            &self.rule,
            release,
            journal.database_is_newer,
        )
        .await?;
        refuse(&self.schema, &findings)?;
        let (findings, released) = inspect_catalog(tx.conn(), &self.schema, &self.catalog).await?;
        refuse(&self.schema, &findings)?;
        tx.commit().await?;
        Ok(released)
    }

    /// Read-only transaction of one organization.
    pub async fn tenant_read(&self, tenant_id: Uuid) -> AuthResult<AuthTx<'static, Tenant>> {
        self.begin(self.pools.tenant(), READ, self.tenant_mode(tenant_id)?)
            .await
    }

    /// Writing transaction of one organization.
    pub async fn tenant_write(&self, tenant_id: Uuid) -> AuthResult<AuthTx<'static, Tenant>> {
        self.begin(self.pools.tenant(), WRITE, self.tenant_mode(tenant_id)?)
            .await
    }

    /// Read-only transaction of the identity mode.
    pub async fn identity_read(&self) -> AuthResult<AuthTx<'static, Identity>> {
        self.begin(self.pools.identity(), READ, self.identity_mode())
            .await
    }

    /// Writing transaction of the identity mode.
    pub async fn identity_write(&self) -> AuthResult<AuthTx<'static, Identity>> {
        self.begin(self.pools.identity(), WRITE, self.identity_mode())
            .await
    }

    /// Read-only transaction on the dedicated side-channel identity pool.
    pub(crate) async fn side_identity_read(&self) -> AuthResult<AuthTx<'static, Identity>> {
        self.begin(self.side_identity_pool(), READ, self.identity_mode())
            .await
    }

    /// Writing transaction on the dedicated side-channel identity pool.
    pub(crate) async fn side_identity_write(&self) -> AuthResult<AuthTx<'static, Identity>> {
        self.begin(self.side_identity_pool(), WRITE, self.identity_mode())
            .await
    }

    fn side_identity_pool(&self) -> &PgPool {
        self.side_identity
            .as_ref()
            .unwrap_or_else(|| self.pools.identity())
    }

    /// Whether one Operator key is live at `now`.
    ///
    /// Reads `operator_key` and `operator_key_end` directly in identity mode on the dedicated
    /// side-channel identity pool without exposing any `SECURITY DEFINER` oracle to the tenant
    /// role, so holding the last connection of the main identity pool can never stall liveness
    /// checks.
    pub async fn operator_key_is_live(&self, key: Uuid, now: DateTime<Utc>) -> AuthResult<bool> {
        let mut tx = self.side_identity_read().await?;
        let live: bool = sqlx::query_scalar(OPERATOR_KEY_IS_LIVE)
            .bind(key)
            .bind(now)
            .fetch_one(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(live)
    }

    /// Work for one organization inside a transaction of the project: committed when `work`
    /// succeeds, undone when it fails.
    ///
    /// The transaction has to be `READ COMMITTED`, the default of PostgreSQL. In a stricter one the
    /// module would decide by rights that have changed meanwhile, so it refuses to work.
    ///
    /// The project gets its role, organization, search path, and time limits back in both cases, and
    /// also when the call is dropped half-way. Nothing of a failed or dropped call stays.
    ///
    /// After a dropped call a project should roll back its own transaction. If it goes on:
    /// - its next statement may report the error of a query that was still running, once;
    /// - `sqlx` leaves the savepoint of the dropped call in place. When a second call is dropped as
    ///   well, exactly while its last statement is on the way, the rollback goes back to the first
    ///   one and undoes what the project wrote in between.
    pub async fn in_tenant<T>(
        &self,
        project: &mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
        work: impl AsyncFnOnce(&mut AuthTx<'_, Tenant>) -> AuthResult<T>,
    ) -> AuthResult<T> {
        let mut tx = self.tenant_in(project, tenant_id).await?;
        let result = work(&mut tx).await;
        tx.finish(result).await
    }

    /// Identity work inside a transaction of the project. Requires [`AuthPools::SharedLogin`].
    /// Everything said about [`Self::in_tenant`] holds here too.
    pub async fn in_identity<T>(
        &self,
        project: &mut Transaction<'_, Postgres>,
        work: impl AsyncFnOnce(&mut AuthTx<'_, Identity>) -> AuthResult<T>,
    ) -> AuthResult<T> {
        let mut tx = self.identity_in(project).await?;
        let result = work(&mut tx).await;
        tx.finish(result).await
    }

    /// [`Self::in_tenant`] without a closure, for a caller that has to end the call itself with
    /// [`AuthTx::finish`]. Dropping the value counts as a dropped call.
    pub async fn tenant_in<'t>(
        &self,
        project: &'t mut Transaction<'_, Postgres>,
        tenant_id: Uuid,
    ) -> AuthResult<AuthTx<'t, Tenant>> {
        self.nest(project, self.tenant_mode(tenant_id)?).await
    }

    /// [`Self::in_identity`] without a closure, see [`Self::tenant_in`].
    pub async fn identity_in<'t>(
        &self,
        project: &'t mut Transaction<'_, Postgres>,
    ) -> AuthResult<AuthTx<'t, Identity>> {
        if !matches!(self.pools, AuthPools::SharedLogin(_)) {
            return Err(AuthError::InvalidConfig(
                "identity work inside a project transaction needs AuthPools::SharedLogin"
                    .to_owned(),
            ));
        }
        self.nest(project, self.identity_mode()).await
    }

    fn tenant_mode(&self, tenant_id: Uuid) -> AuthResult<Mode<'_, Tenant>> {
        if tenant_id.is_nil() {
            return Err(AuthError::InvalidConfig("tenant_id is nil".to_owned()));
        }
        Ok(Mode {
            role: self.rule.tenant_role(),
            tenant: tenant_id.to_string(),
            of: Tenant { id: tenant_id },
        })
    }

    fn identity_mode(&self) -> Mode<'_, Identity> {
        Mode {
            role: self.rule.identity_role(),
            tenant: String::new(),
            of: Identity,
        }
    }

    fn noted(&self) -> Noted {
        Noted {
            line: self.refusals.clone(),
            entries: Vec::new(),
        }
    }

    pub(crate) fn refusals(&self) -> Option<&Refusals> {
        self.refusals.as_ref()
    }

    fn queue(&self) -> Queue {
        Queue {
            schema: self.schema.as_str().to_owned(),
        }
    }

    fn identity_check(&self) -> IdentityCheck {
        IdentityCheck {
            pool: self.side_identity_pool().clone(),
            role: self.rule.identity_role().to_owned(),
            setting: self.rule.setting().to_owned(),
            search_path: self.schema.search_path().to_owned(),
            timeout: self.timeout_setting(),
            lock_timeout: self.lock_timeout_setting(),
        }
    }

    fn timeout_setting(&self) -> String {
        format!("{}ms", self.statement_timeout.as_millis())
    }

    fn lock_timeout_setting(&self) -> String {
        format!("{}ms", self.lock_timeout.as_millis())
    }

    async fn begin<M>(
        &self,
        pool: &PgPool,
        statement: &'static str,
        mode: Mode<'_, M>,
    ) -> AuthResult<AuthTx<'static, M>> {
        let mut tx = pool.begin_with(statement).await.map_err(map_pg_err)?;
        // A project may switch `synchronous_commit` off for its whole database. After a crash a used
        // code or a revoked session would then be valid again.
        sqlx::query(
            r#"
            SELECT pg_catalog.set_config('role', $1, true),
                   pg_catalog.set_config($2, $3, true),
                   pg_catalog.set_config('search_path', $4, true),
                   pg_catalog.set_config('statement_timeout', $5, true),
                   pg_catalog.set_config('lock_timeout', $6, true),
                   pg_catalog.set_config(
                       'synchronous_commit',
                       COALESCE(
                           NULLIF(pg_catalog.current_setting('synchronous_commit'), 'off'), 'on'
                       ),
                       true
                   )
            "#,
        )
        .bind(mode.role)
        .bind(self.rule.setting())
        .bind(&mode.tenant)
        .bind(self.schema.search_path())
        .bind(self.timeout_setting())
        .bind(self.lock_timeout_setting())
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        Ok(AuthTx {
            tx: Inner::Own(tx),
            outer: None,
            queue: self.queue(),
            catalog: Arc::clone(&self.catalog),
            noted: self.noted(),
            identity: self.identity_check(),
            mode: mode.of,
        })
    }

    async fn nest<'t, M>(
        &self,
        project: &'t mut Transaction<'_, Postgres>,
        mode: Mode<'_, M>,
    ) -> AuthResult<AuthTx<'t, M>> {
        let tx = Nested::begin(project).await.map_err(map_pg_err)?;
        // The outer values are read before the new ones are set: a target list is only computed
        // once its source row exists.
        let row = sqlx::query(
            r#"
            WITH outer_state AS MATERIALIZED (
                SELECT pg_catalog.current_setting('role') AS role,
                       pg_catalog.current_setting($2, true) AS tenant,
                       pg_catalog.current_setting('search_path') AS search_path,
                       pg_catalog.current_setting('statement_timeout') AS statement_timeout,
                       pg_catalog.current_setting('lock_timeout') AS lock_timeout
            )
            SELECT o.role, o.tenant, o.search_path, o.statement_timeout, o.lock_timeout,
                   pg_catalog.set_config('role', $1, true),
                   pg_catalog.set_config($2, $3, true),
                   pg_catalog.set_config('search_path', $4, true),
                   pg_catalog.set_config(
                       'statement_timeout',
                       CASE WHEN o.statement_timeout <> '0'
                             AND o.statement_timeout::pg_catalog.interval
                                 < $5::pg_catalog.text::pg_catalog.interval
                            THEN o.statement_timeout ELSE $5 END,
                       true
                   ),
                   pg_catalog.set_config(
                       'lock_timeout',
                       CASE WHEN o.lock_timeout <> '0'
                             AND o.lock_timeout::pg_catalog.interval
                                < $6::pg_catalog.text::pg_catalog.interval
                            THEN o.lock_timeout ELSE $6 END,
                       true
                   )
            FROM outer_state o
            WHERE pg_catalog.current_setting('transaction_isolation')
                  IN ('read committed', 'read uncommitted')
            "#,
        )
        .bind(mode.role)
        .bind(self.rule.setting())
        .bind(&mode.tenant)
        .bind(self.schema.search_path())
        .bind(self.timeout_setting())
        .bind(self.lock_timeout_setting())
        .fetch_optional(&mut *tx.conn)
        .await;
        let row = match row {
            Ok(row) => row,
            Err(err) => {
                // Roll back and release the savepoint so the outer transaction keeps no stale
                // savepoint if switching roles or settings failed.
                let _ = tx.rollback().await;
                return Err(map_pg_err(err));
            }
        };
        let Some(row) = row else {
            tx.rollback().await.map_err(map_pg_err)?;
            return Err(AuthError::InvalidConfig(
                "the module works only inside a READ COMMITTED transaction: a stricter one would \
                 still see the rights from before a change it has waited for"
                    .to_owned(),
            ));
        };
        let outer = OuterState::decode(&row, self.rule.setting()).map_err(map_pg_err)?;
        Ok(AuthTx {
            tx: Inner::Nested(tx),
            outer: Some(outer),
            queue: self.queue(),
            catalog: Arc::clone(&self.catalog),
            noted: self.noted(),
            identity: self.identity_check(),
            mode: mode.of,
        })
    }

    /// Write the refusals that still wait, then close the pools of the module.
    /// Takes a few seconds at most.
    pub async fn close(&self) {
        if let Some(refusals) = &self.refusals {
            refusals.finish().await;
        }
        self.close_pools().await;
    }

    pub(crate) async fn close_pools(&self) {
        self.pools.tenant().close().await;
        self.pools.identity().close().await;
        if let Some(side) = &self.side_identity {
            side.close().await;
        }
    }
}

/// Role and organization of a transaction.
struct Mode<'a, M> {
    role: &'a str,
    /// Empty in the identity mode, which no row rule reads as an organization.
    tenant: String,
    of: M,
}

/// What the project had set before the module was called.
#[derive(Debug)]
struct OuterState {
    setting: String,
    role: String,
    /// A setting the project never touched comes back as an empty string: PostgreSQL cannot unset
    /// it inside a transaction.
    tenant: Option<String>,
    search_path: String,
    statement_timeout: String,
    lock_timeout: String,
}

impl OuterState {
    fn decode(row: &PgRow, setting: &str) -> Result<Self, sqlx::Error> {
        Ok(Self {
            setting: setting.to_owned(),
            role: row.try_get("role")?,
            tenant: row.try_get("tenant")?,
            search_path: row.try_get("search_path")?,
            statement_timeout: row.try_get("statement_timeout")?,
            lock_timeout: row.try_get("lock_timeout")?,
        })
    }
}

/// Nested transaction of `sqlx`, with its own guard: a workaround for
/// [sqlx#4445](https://github.com/transact-rs/sqlx/issues/4445).
///
/// `Transaction::begin` rolls back twice when it is dropped half-way, once in the transaction
/// manager and once in `Transaction`. Inside another transaction the second rollback ends the outer
/// one, and the project goes on without a transaction and without noticing. This guard only exists
/// once the savepoint does. A dropped `commit` is a separate bug,
/// [sqlx#4530](https://github.com/transact-rs/sqlx/issues/4530); [`AuthDb::in_tenant`] says when it
/// matters.
///
/// The test `sqlx_still_rolls_back_twice` fails as soon as `sqlx` is fixed. Then use
/// `Transaction::begin` here and drop the dependency on `sqlx-core`. Affected versions and our fix:
/// `docs/notes/sqlx-nested-begin.md`.
#[derive(Debug)]
struct Nested<'t> {
    conn: &'t mut PgConnection,
    open: bool,
}

impl<'t> Nested<'t> {
    async fn begin(conn: &'t mut PgConnection) -> Result<Self, sqlx::Error> {
        PgTransactionManager::begin(conn, None).await?;
        Ok(Self { conn, open: true })
    }

    async fn commit(mut self) -> Result<(), sqlx::Error> {
        PgTransactionManager::commit(self.conn).await?;
        self.open = false;
        Ok(())
    }

    /// Roll back and remove the savepoint. `sqlx` leaves it in place, and the next nested
    /// transaction gets the same name.
    async fn rollback(self) -> Result<(), sqlx::Error> {
        let level = PgTransactionManager::get_transaction_depth(self.conn).saturating_sub(1);
        let undo = format!("ROLLBACK TO SAVEPOINT _sqlx_savepoint_{level}");
        // The first answer can belong to a query that was dropped while it was running.
        if sqlx::raw_sql(AssertSqlSafe(undo.clone()))
            .execute(&mut *self.conn)
            .await
            .is_err()
        {
            sqlx::raw_sql(AssertSqlSafe(undo))
                .execute(&mut *self.conn)
                .await?;
        }
        self.commit().await
    }
}

impl Drop for Nested<'_> {
    fn drop(&mut self) {
        if self.open {
            // Sent before the next statement on this connection.
            PgTransactionManager::start_rollback(self.conn);
        }
    }
}

#[derive(Debug)]
enum Inner<'c> {
    Own(Transaction<'static, Postgres>),
    Nested(Nested<'c>),
}

/// Lightweight handle to the identity pool so tenant-mode guards (`Desk::open`) can verify
/// Operator key liveness in identity mode without exposing a `SECURITY DEFINER` oracle to `tenant`.
#[derive(Debug, Clone)]
struct IdentityCheck {
    pool: PgPool,
    role: String,
    setting: String,
    search_path: String,
    timeout: String,
    lock_timeout: String,
}

impl IdentityCheck {
    async fn operator_key_is_live(&self, key: Uuid, now: DateTime<Utc>) -> AuthResult<bool> {
        let mut tx = self.pool.begin_with(READ).await.map_err(map_pg_err)?;
        sqlx::query(
            r#"
            SELECT pg_catalog.set_config('role', $1, true),
                   pg_catalog.set_config($2, '', true),
                   pg_catalog.set_config('search_path', $3, true),
                   pg_catalog.set_config('statement_timeout', $4, true),
                   pg_catalog.set_config('lock_timeout', $5, true)
            "#,
        )
        .bind(&self.role)
        .bind(&self.setting)
        .bind(&self.search_path)
        .bind(&self.timeout)
        .bind(&self.lock_timeout)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        let live: bool = sqlx::query_scalar(OPERATOR_KEY_IS_LIVE)
            .bind(key)
            .bind(now)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(live)
    }

    async fn begin_identity_write(&self) -> AuthResult<Transaction<'static, Postgres>> {
        let mut tx = self.pool.begin_with(WRITE).await.map_err(map_pg_err)?;
        sqlx::query(
            r#"
            SELECT pg_catalog.set_config('role', $1, true),
                   pg_catalog.set_config($2, '', true),
                   pg_catalog.set_config('search_path', $3, true),
                   pg_catalog.set_config('statement_timeout', $4, true),
                   pg_catalog.set_config('lock_timeout', $5, true),
                   pg_catalog.set_config(
                       'synchronous_commit',
                       COALESCE(
                           NULLIF(pg_catalog.current_setting('synchronous_commit'), 'off'), 'on'
                       ),
                       true
                   )
            "#,
        )
        .bind(&self.role)
        .bind(&self.setting)
        .bind(&self.search_path)
        .bind(&self.timeout)
        .bind(&self.lock_timeout)
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        Ok(tx)
    }

    /// Consume one OTP verification attempt in an independent committed identity transaction on
    /// the dedicated side-channel pool so rolling back an enclosing project transaction can never
    /// restore spent guess attempts and an outer `AuthTx` can never pool-deadlock.
    async fn try_code_own_tx(
        &self,
        id_hash: &str,
        channel: CodeChannel,
        purpose: CodePurpose,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<OneTimeCode>> {
        let mut tx = self.begin_identity_write().await?;
        let code = crate::store::try_code_in_conn(&mut tx, id_hash, channel, purpose, now).await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(code)
    }

    /// Permanently delete a matched OTP code in an independent committed identity transaction on
    /// the dedicated side-channel pool so rolling back an enclosing project transaction can never
    /// resurrect a consumed OTP and the outer transaction never holds a row lock on `one_time_codes`.
    async fn spend_code_own_tx(
        &self,
        id_hash: &str,
        channel: CodeChannel,
        purpose: CodePurpose,
        tenant_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        let mut tx = self.begin_identity_write().await?;
        let spent =
            crate::store::spend_code_in_conn(&mut tx, id_hash, channel, purpose, tenant_id, now)
                .await?;
        tx.commit().await.map_err(map_pg_err)?;
        Ok(spent)
    }
}

/// A transaction in mode `M`, [`Tenant`] or [`Identity`]. Without [`Self::commit`] everything it
/// did is rolled back.
#[derive(Debug)]
#[must_use = "a transaction that is not committed is rolled back"]
pub struct AuthTx<'c, M> {
    tx: Inner<'c>,
    outer: Option<OuterState>,
    pub(crate) queue: Queue,
    catalog: Arc<PermissionCatalog>,
    noted: Noted,
    identity: IdentityCheck,
    pub(crate) mode: M,
}

impl AuthTx<'_, Tenant> {
    /// The organization of this transaction. An operation takes it from here, so nobody can name
    /// another one by mistake.
    #[must_use]
    pub const fn tenant_id(&self) -> Uuid {
        self.mode.id
    }

    /// Re-check one Operator key on the identity pool without granting the tenant role any access
    /// to `operator_key` or `operator_key_end`.
    pub(crate) async fn operator_key_is_live(
        &self,
        key: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        self.identity.operator_key_is_live(key, now).await
    }
}

impl AuthTx<'_, Identity> {
    /// Spend one OTP guess attempt in an independent identity transaction that survives rollback
    /// of this transaction.
    pub(crate) async fn try_code_own_tx(
        &self,
        id_hash: &str,
        channel: CodeChannel,
        purpose: CodePurpose,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<OneTimeCode>> {
        self.identity
            .try_code_own_tx(id_hash, channel, purpose, now)
            .await
    }

    /// Consume a matched OTP code in an independent identity transaction that survives rollback
    /// of this transaction without holding any lock on `one_time_codes` in `self`.
    pub(crate) async fn spend_code_own_tx(
        &self,
        id_hash: &str,
        channel: CodeChannel,
        purpose: CodePurpose,
        tenant_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<bool> {
        self.identity
            .spend_code_own_tx(id_hash, channel, purpose, tenant_id, now)
            .await
    }
}

impl<M> AuthTx<'_, M> {
    /// The permissions of the project and of the module.
    #[must_use]
    pub fn catalog(&self) -> Arc<PermissionCatalog> {
        Arc::clone(&self.catalog)
    }

    /// Remember a refusal for the audit log. It is written by a connection of its own when this
    /// transaction ends, also when it is undone, and nobody waits for it.
    pub fn note_refusal(&mut self, entry: AuditEntry) {
        self.noted.entries.push(entry);
    }

    /// The connection stays inside the crate, so nobody else can switch its role.
    pub(crate) fn conn(&mut self) -> &mut PgConnection {
        match &mut self.tx {
            Inner::Own(tx) => tx,
            Inner::Nested(tx) => tx.conn,
        }
    }

    /// Keep the changes. Inside a project transaction they become final when the project commits.
    pub async fn commit(mut self) -> AuthResult<()> {
        if let Some(outer) = self.outer.take() {
            // Releasing a savepoint keeps the settings made after it, only a rollback undoes them.
            let restored = sqlx::query(
                r#"
                SELECT pg_catalog.set_config('role', $1, true),
                       pg_catalog.set_config($2, $3, true),
                       pg_catalog.set_config('search_path', $4, true),
                       pg_catalog.set_config('statement_timeout', $5, true),
                       pg_catalog.set_config('lock_timeout', $6, true)
                "#,
            )
            .bind(outer.role)
            .bind(outer.setting)
            .bind(outer.tenant.unwrap_or_default())
            .bind(outer.search_path)
            .bind(outer.statement_timeout)
            .bind(outer.lock_timeout)
            .execute(self.conn())
            .await;
            if let Err(err) = restored {
                // If an inner SQL error left the savepoint aborted, rolling back and releasing it
                // restores the outer transaction cleanly instead of leaving a dangling savepoint.
                let _ = self.rollback().await;
                return Err(map_pg_err(err));
            }
        }
        match self.tx {
            Inner::Own(tx) => tx.commit().await,
            Inner::Nested(tx) => tx.commit().await,
        }
        .map_err(map_pg_err)
    }

    /// Commit when `result` is a success and undo the changes when it is a failure.
    pub async fn finish<T>(self, result: AuthResult<T>) -> AuthResult<T> {
        match result {
            Ok(value) => self.commit().await.map(|()| value),
            Err(err) => {
                // The caller learns the first error. A rollback that fails is repeated on drop.
                let _ = self.rollback().await;
                Err(err)
            }
        }
    }

    /// Undo the changes now instead of when the value is dropped.
    pub async fn rollback(self) -> AuthResult<()> {
        match self.tx {
            Inner::Own(tx) => tx.rollback().await,
            Inner::Nested(tx) => tx.rollback().await,
        }
        .map_err(map_pg_err)
    }
}

pub(crate) fn map_pg_err(err: sqlx::Error) -> AuthError {
    if let sqlx::Error::Database(ref db_err) = err
        && let Some(code) = db_err.code()
    {
        match code.as_ref() {
            "23505" => return AuthError::Conflict("unique constraint violation".to_owned()),
            "23503" => return AuthError::NotFound("referenced record not found".to_owned()),
            "42501" => return AuthError::TenantIsolationViolation,
            // Also 40001: a project under a stricter level of isolation met a change of somebody else.
            "55P03" | "40P01" | "40001" => return AuthError::Busy,
            _ => {}
        }
    }
    AuthError::StoreUnavailable(format!("postgres error: {err}"))
}
