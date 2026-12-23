use std::marker::PhantomData;

use chrono::{DateTime, Utc};
use sqlx::postgres::{PgArguments, PgQueryResult, PgRow};
use sqlx::{FromRow, Postgres, Row, Transaction};

use crate::error::{LendError, RlsError};
use crate::types::{ReadOnly, ReadWrite, TENANT_ID_GUC, TenantId, TxMode};

/// Database-enforced tenant-scoped transaction wrapper with compile-time `ReadOnly`/`ReadWrite` typestate.
///
/// - Private constructor: can only be opened through [`crate::RlsPools::begin_tenant_read`] or
///   [`crate::RlsPools::begin_tenant_write`].
/// - Executes `SET TRANSACTION READ ONLY` before the first query in [`ReadOnly`] mode.
/// - Binds `SELECT set_config('app.tenant_id', $1, true)` from a verified [`TenantId`] BEFORE
///   any savepoint or application query.
/// - Exposes no `&PgPool`, no `DerefMut`, and no raw session `SET` escape hatch. The raw transaction
///   is only reachable inside the closure of [`TenantTx::lend_transaction`].
///
/// ```compile_fail
/// use oxi_auth_rls::{ReadOnly, TenantTx};
///
/// fn cannot_construct_directly(tx: sqlx::Transaction<'_, sqlx::Postgres>, tenant_id: oxi_auth_rls::TenantId) {
///     let _ = TenantTx::<ReadOnly> { tx, tenant_id, _mode: std::marker::PhantomData };
/// }
/// ```
///
/// ```compile_fail
/// use oxi_auth_rls::{ReadOnly, TenantTx};
///
/// async fn cannot_write_in_read_only(tx: &mut TenantTx<'_, ReadOnly>) {
///     let _ = tx.execute(sqlx::query("DELETE FROM orders")).await;
/// }
/// ```
#[must_use = "TenantTx must be explicitly committed or rolled back"]
pub struct TenantTx<'a, M: TxMode> {
    tx: Transaction<'a, Postgres>,
    tenant_id: TenantId,
    _mode: PhantomData<M>,
}

impl<'a, M: TxMode> TenantTx<'a, M> {
    pub(crate) async fn begin(
        pool: &'a sqlx::PgPool,
        tenant_id: TenantId,
    ) -> Result<Self, RlsError> {
        let mut tx = pool.begin().await?;
        if M::IS_READ_ONLY {
            sqlx::query("SET TRANSACTION READ ONLY")
                .execute(&mut *tx)
                .await?;
        }
        // Bind tenant context on the outer transaction before any savepoint or user query.
        sqlx::query("SELECT pg_catalog.set_config($1, $2, true)")
            .bind(TENANT_ID_GUC)
            .bind(tenant_id.as_guc_value())
            .execute(&mut *tx)
            .await?;

        Ok(Self {
            tx,
            tenant_id,
            _mode: PhantomData,
        })
    }

    /// Returns the verified [`TenantId`] bound to this transaction.
    #[must_use]
    pub const fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }

    /// Returns the PostgreSQL backend PID servicing this transaction.
    pub async fn backend_pid(&mut self) -> Result<i32, RlsError> {
        let pid: i32 = sqlx::query_scalar("SELECT pg_catalog.pg_backend_pid()")
            .fetch_one(&mut *self.tx)
            .await?;
        Ok(pid)
    }

    /// Returns the current transaction-local `app.tenant_id` GUC observed by PostgreSQL.
    pub async fn current_bound_tenant_setting(&mut self) -> Result<Option<String>, RlsError> {
        let val: Option<String> =
            sqlx::query_scalar("SELECT NULLIF(pg_catalog.current_setting($1, true), '')")
                .bind(TENANT_ID_GUC)
                .fetch_one(&mut *self.tx)
                .await?;
        Ok(val)
    }

    /// Fetches all raw rows for a read query within the tenant-scoped transaction.
    pub async fn fetch_all_rows<'q>(
        &mut self,
        query: sqlx::query::Query<'q, Postgres, PgArguments>,
    ) -> Result<Vec<PgRow>, RlsError> {
        Ok(query.fetch_all(&mut *self.tx).await?)
    }

    /// Fetches exactly one raw row for a read query within the tenant-scoped transaction.
    pub async fn fetch_one_row<'q>(
        &mut self,
        query: sqlx::query::Query<'q, Postgres, PgArguments>,
    ) -> Result<PgRow, RlsError> {
        Ok(query.fetch_one(&mut *self.tx).await?)
    }

    /// Fetches an optional raw row for a read query within the tenant-scoped transaction.
    pub async fn fetch_optional_row<'q>(
        &mut self,
        query: sqlx::query::Query<'q, Postgres, PgArguments>,
    ) -> Result<Option<PgRow>, RlsError> {
        Ok(query.fetch_optional(&mut *self.tx).await?)
    }

    /// Fetches all typed rows (`FromRow`) within the tenant-scoped transaction.
    pub async fn fetch_all<'q, O>(
        &mut self,
        query: sqlx::query::QueryAs<'q, Postgres, O, PgArguments>,
    ) -> Result<Vec<O>, RlsError>
    where
        O: Send + Unpin + for<'r> FromRow<'r, PgRow>,
    {
        Ok(query.fetch_all(&mut *self.tx).await?)
    }

    /// Fetches exactly one typed row (`FromRow`) within the tenant-scoped transaction.
    pub async fn fetch_one<'q, O>(
        &mut self,
        query: sqlx::query::QueryAs<'q, Postgres, O, PgArguments>,
    ) -> Result<O, RlsError>
    where
        O: Send + Unpin + for<'r> FromRow<'r, PgRow>,
    {
        Ok(query.fetch_one(&mut *self.tx).await?)
    }

    /// Fetches an optional typed row (`FromRow`) within the tenant-scoped transaction.
    pub async fn fetch_optional<'q, O>(
        &mut self,
        query: sqlx::query::QueryAs<'q, Postgres, O, PgArguments>,
    ) -> Result<Option<O>, RlsError>
    where
        O: Send + Unpin + for<'r> FromRow<'r, PgRow>,
    {
        Ok(query.fetch_optional(&mut *self.tx).await?)
    }

    /// Fetches a single scalar value within the tenant-scoped transaction.
    pub async fn fetch_scalar<'q, O>(
        &mut self,
        query: sqlx::query::QueryScalar<'q, Postgres, O, PgArguments>,
    ) -> Result<O, RlsError>
    where
        O: Send + Unpin,
        (O,): for<'r> FromRow<'r, PgRow>,
    {
        Ok(query.fetch_one(&mut *self.tx).await?)
    }

    /// Fetches an optional scalar value within the tenant-scoped transaction.
    pub async fn fetch_optional_scalar<'q, O>(
        &mut self,
        query: sqlx::query::QueryScalar<'q, Postgres, O, PgArguments>,
    ) -> Result<Option<O>, RlsError>
    where
        O: Send + Unpin,
        (O,): for<'r> FromRow<'r, PgRow>,
    {
        Ok(query.fetch_optional(&mut *self.tx).await?)
    }

    /// Fetches all scalar values within the tenant-scoped transaction.
    pub async fn fetch_all_scalar<'q, O>(
        &mut self,
        query: sqlx::query::QueryScalar<'q, Postgres, O, PgArguments>,
    ) -> Result<Vec<O>, RlsError>
    where
        O: Send + Unpin,
        (O,): for<'r> FromRow<'r, PgRow>,
    {
        Ok(query.fetch_all(&mut *self.tx).await?)
    }

    /// Fetches all mapped rows (compatible with `sqlx::query!` / `sqlx::query_as!` macros).
    pub async fn fetch_all_map<'q, F, O>(
        &mut self,
        query: sqlx::query::Map<'q, Postgres, F, PgArguments>,
    ) -> Result<Vec<O>, RlsError>
    where
        F: FnMut(PgRow) -> Result<O, sqlx::Error> + Send,
        O: Send + Unpin,
    {
        Ok(query.fetch_all(&mut *self.tx).await?)
    }

    /// Fetches one mapped row (compatible with `sqlx::query!` / `sqlx::query_as!` macros).
    pub async fn fetch_one_map<'q, F, O>(
        &mut self,
        query: sqlx::query::Map<'q, Postgres, F, PgArguments>,
    ) -> Result<O, RlsError>
    where
        F: FnMut(PgRow) -> Result<O, sqlx::Error> + Send,
        O: Send + Unpin,
    {
        Ok(query.fetch_one(&mut *self.tx).await?)
    }

    /// Fetches an optional mapped row (compatible with `sqlx::query!` / `sqlx::query_as!` macros).
    pub async fn fetch_optional_map<'q, F, O>(
        &mut self,
        query: sqlx::query::Map<'q, Postgres, F, PgArguments>,
    ) -> Result<Option<O>, RlsError>
    where
        F: FnMut(PgRow) -> Result<O, sqlx::Error> + Send,
        O: Send + Unpin,
    {
        Ok(query.fetch_optional(&mut *self.tx).await?)
    }

    /// Explicitly commits the transaction, consuming the wrapper.
    pub async fn commit(self) -> Result<(), RlsError> {
        self.tx.commit().await?;
        Ok(())
    }

    /// Explicitly rolls back the transaction, consuming the wrapper.
    pub async fn rollback(self) -> Result<(), RlsError> {
        self.tx.rollback().await?;
        Ok(())
    }
}

impl TenantTx<'_, ReadWrite> {
    /// Executes a write/DML statement (`INSERT`, `UPDATE`, `DELETE`) within the read-write tenant transaction.
    pub async fn execute<'q>(
        &mut self,
        query: sqlx::query::Query<'q, Postgres, PgArguments>,
    ) -> Result<PgQueryResult, RlsError> {
        Ok(query.execute(&mut *self.tx).await?)
    }

    /// Starts a nested PostgreSQL `SAVEPOINT` **after** `app.tenant_id` was bound on the outer
    /// transaction, so rolling back this savepoint never unbinds the tenant context.
    pub async fn savepoint(&mut self) -> Result<TenantSavepoint<'_>, RlsError> {
        let inner = sqlx::Acquire::begin(&mut self.tx).await?;
        Ok(TenantSavepoint {
            tx: inner,
            tenant_id: self.tenant_id,
        })
    }

    /// Lends the raw transaction to a module that works inside the transaction of a project and
    /// asks for `&mut sqlx::Transaction`, such as `oxi-auth-pg`. What the project and the module
    /// write is committed together or not at all.
    ///
    /// The closure also gets the tenant of this transaction. Pass that one on: a module that is
    /// told another tenant writes there and puts the setting back, which no check here can see.
    ///
    /// The transaction comes back only after a success. After an error, or when the call is dropped
    /// half-way, everything since the begin is rolled back and nothing is left to commit.
    ///
    /// The database is asked before and after the loan, and any "no" is an error:
    /// - before: the role is the login role, `app.tenant_id` is the tenant of this transaction, it
    ///   may write, and it is `READ COMMITTED`. A module that waits for a lock and then reads would
    ///   decide on old rows with an older snapshot;
    /// - after: the same, and it is still the same transaction. Nothing is repaired silently. What a
    ///   borrower committed itself stays committed; the error is all that can be done about it.
    ///
    /// Other settings, such as `search_path`, are not checked. A loan costs two short queries, that
    /// is two round trips, on top of what the module does.
    ///
    /// ```no_run
    /// use oxi_auth_rls::{LendError, ReadWrite, TenantTx};
    ///
    /// async fn register(tx: TenantTx<'_, ReadWrite>) -> Result<(), LendError<sqlx::Error>> {
    ///     // With oxi-auth: `async |raw, tenant| auth.in_tenant(raw, tenant.as_uuid(), work).await`
    ///     let (tx, _person) = tx
    ///         .lend_transaction(async |raw, _tenant| {
    ///             sqlx::query("SELECT 1").execute(&mut **raw).await
    ///         })
    ///         .await?;
    ///     // The profile and the event of the project follow here, in the same transaction.
    ///     let _ = tx.commit().await;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// A read-only transaction cannot be lent:
    ///
    /// ```compile_fail,E0599
    /// use oxi_auth_rls::{LendError, ReadOnly, TenantTx};
    ///
    /// async fn register(tx: TenantTx<'_, ReadOnly>) -> Result<(), LendError<sqlx::Error>> {
    ///     let (tx, _person) = tx
    ///         .lend_transaction(async |raw, _tenant| {
    ///             sqlx::query("SELECT 1").execute(&mut **raw).await
    ///         })
    ///         .await?;
    ///     let _ = tx.commit().await;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// The raw transaction cannot leave the closure:
    ///
    /// ```compile_fail
    /// use oxi_auth_rls::{LendError, ReadWrite, TenantTx};
    ///
    /// async fn keep(tx: TenantTx<'_, ReadWrite>) -> Result<(), LendError<sqlx::Error>> {
    ///     let (_tx, raw) = tx.lend_transaction(async |raw, _tenant| Ok(raw)).await?;
    ///     sqlx::query("SELECT 1").execute(&mut **raw).await?;
    ///     Ok(())
    /// }
    /// ```
    ///
    /// After an error there is nothing left to commit:
    ///
    /// ```compile_fail,E0382
    /// use oxi_auth_rls::{ReadWrite, TenantTx};
    ///
    /// async fn commit_anyway(tx: TenantTx<'_, ReadWrite>) {
    ///     let lent = tx
    ///         .lend_transaction(async |raw, _tenant| {
    ///             sqlx::query("SELECT 1").execute(&mut **raw).await
    ///         })
    ///         .await;
    ///     if lent.is_err() {
    ///         let _ = tx.commit().await;
    ///     }
    /// }
    /// ```
    pub async fn lend_transaction<T, E>(
        mut self,
        borrower: impl AsyncFnOnce(&mut Transaction<'_, Postgres>, TenantId) -> Result<T, E>,
    ) -> Result<(Self, T), LendError<E>> {
        match self.lend(borrower).await {
            Ok(value) => Ok((self, value)),
            Err(err) => {
                // Rolled back before the caller hears of it, so its locks are gone by then. The
                // caller learns the first error; a connection that cannot roll back is broken.
                let _ = self.tx.rollback().await;
                Err(err)
            }
        }
    }

    async fn lend<T, E>(
        &mut self,
        borrower: impl AsyncFnOnce(&mut Transaction<'_, Postgres>, TenantId) -> Result<T, E>,
    ) -> Result<T, LendError<E>> {
        let before = TxState::read(&mut self.tx).await?;
        if let Some(problem) = before.problem(self.tenant_id) {
            return Err(LendError::Refused(problem));
        }
        let value = borrower(&mut self.tx, self.tenant_id)
            .await
            .map_err(LendError::Borrower)?;
        let after = TxState::read(&mut self.tx).await?;
        if (after.backend, after.started) != (before.backend, before.started) {
            return Err(LendError::Broken("it is not the same transaction any more"));
        }
        match after.problem(self.tenant_id) {
            Some(problem) => Err(LendError::Broken(problem)),
            None => Ok(value),
        }
    }
}

/// What has to be the same before and after a loan, read in one query.
struct TxState {
    login: String,
    role: String,
    tenant: String,
    read_only: String,
    isolation: String,
    backend: i32,
    /// Start of the transaction: a borrower that commits and begins again gets another one.
    started: DateTime<Utc>,
}

impl TxState {
    async fn read(tx: &mut Transaction<'_, Postgres>) -> Result<Self, sqlx::Error> {
        let row = sqlx::query(
            r#"
            SELECT session_user::pg_catalog.text AS login,
                   current_user::pg_catalog.text AS role,
                   COALESCE(pg_catalog.current_setting($1, true), '') AS tenant,
                   pg_catalog.current_setting('transaction_read_only') AS read_only,
                   pg_catalog.current_setting('transaction_isolation') AS isolation,
                   pg_catalog.pg_backend_pid() AS backend,
                   pg_catalog.transaction_timestamp() AS started
            "#,
        )
        .bind(TENANT_ID_GUC)
        .fetch_one(&mut **tx)
        .await?;
        Ok(Self {
            login: row.try_get("login")?,
            role: row.try_get("role")?,
            tenant: row.try_get("tenant")?,
            read_only: row.try_get("read_only")?,
            isolation: row.try_get("isolation")?,
            backend: row.try_get("backend")?,
            started: row.try_get("started")?,
        })
    }

    /// The first thing that is not as a [`TenantTx<ReadWrite>`] of `tenant_id` has to be.
    fn problem(&self, tenant_id: TenantId) -> Option<&'static str> {
        if self.role != self.login {
            Some("the role is not the login role")
        } else if self.tenant != tenant_id.as_guc_value() {
            Some("app.tenant_id is not the tenant of the transaction")
        } else if self.read_only != "off" {
            Some("the transaction is read-only")
        } else if self.isolation != "read committed" {
            Some("the isolation level is not READ COMMITTED")
        } else {
            None
        }
    }
}

/// Nested savepoint inside a [`TenantTx<ReadWrite>`], created strictly after `app.tenant_id` binding.
#[must_use = "TenantSavepoint must be explicitly released (commit) or rolled back"]
pub struct TenantSavepoint<'a> {
    tx: Transaction<'a, Postgres>,
    tenant_id: TenantId,
}

impl TenantSavepoint<'_> {
    /// Returns the outer transaction's verified [`TenantId`].
    #[must_use]
    pub const fn tenant_id(&self) -> TenantId {
        self.tenant_id
    }

    /// Executes a DML statement inside the savepoint.
    pub async fn execute<'q>(
        &mut self,
        query: sqlx::query::Query<'q, Postgres, PgArguments>,
    ) -> Result<PgQueryResult, RlsError> {
        Ok(query.execute(&mut *self.tx).await?)
    }

    /// Fetches a scalar inside the savepoint.
    pub async fn fetch_scalar<'q, O>(
        &mut self,
        query: sqlx::query::QueryScalar<'q, Postgres, O, PgArguments>,
    ) -> Result<O, RlsError>
    where
        O: Send + Unpin,
        (O,): for<'r> FromRow<'r, PgRow>,
    {
        Ok(query.fetch_one(&mut *self.tx).await?)
    }

    /// Fetches all rows inside the savepoint.
    pub async fn fetch_all_rows<'q>(
        &mut self,
        query: sqlx::query::Query<'q, Postgres, PgArguments>,
    ) -> Result<Vec<PgRow>, RlsError> {
        Ok(query.fetch_all(&mut *self.tx).await?)
    }

    /// Releases (commits) the savepoint back to the outer tenant transaction.
    pub async fn commit(self) -> Result<(), RlsError> {
        self.tx.commit().await?;
        Ok(())
    }

    /// Rolls back the savepoint without affecting the outer transaction's `app.tenant_id` binding.
    pub async fn rollback(self) -> Result<(), RlsError> {
        self.tx.rollback().await?;
        Ok(())
    }
}

/// Narrowly scoped system-role transaction wrapper backed by `system_pool` (never superuser / bypassrls).
///
/// ```compile_fail
/// use oxi_auth_rls::{ReadOnly, SystemTx};
///
/// async fn cannot_write_in_system_read_only(tx: &mut SystemTx<'_, ReadOnly>) {
///     let _ = tx.execute(sqlx::query("DELETE FROM system_jobs")).await;
/// }
/// ```
#[must_use = "SystemTx must be explicitly committed or rolled back"]
pub struct SystemTx<'a, M: TxMode> {
    tx: Transaction<'a, Postgres>,
    _mode: PhantomData<M>,
}

impl<'a, M: TxMode> SystemTx<'a, M> {
    pub(crate) async fn begin(pool: &'a sqlx::PgPool) -> Result<Self, RlsError> {
        let mut tx = pool.begin().await?;
        if M::IS_READ_ONLY {
            sqlx::query("SET TRANSACTION READ ONLY")
                .execute(&mut *tx)
                .await?;
        }
        Ok(Self {
            tx,
            _mode: PhantomData,
        })
    }

    /// Returns the PostgreSQL backend PID servicing this system transaction.
    pub async fn backend_pid(&mut self) -> Result<i32, RlsError> {
        let pid: i32 = sqlx::query_scalar("SELECT pg_catalog.pg_backend_pid()")
            .fetch_one(&mut *self.tx)
            .await?;
        Ok(pid)
    }

    /// Fetches all raw rows within the system transaction.
    pub async fn fetch_all_rows<'q>(
        &mut self,
        query: sqlx::query::Query<'q, Postgres, PgArguments>,
    ) -> Result<Vec<PgRow>, RlsError> {
        Ok(query.fetch_all(&mut *self.tx).await?)
    }

    /// Fetches one raw row within the system transaction.
    pub async fn fetch_one_row<'q>(
        &mut self,
        query: sqlx::query::Query<'q, Postgres, PgArguments>,
    ) -> Result<PgRow, RlsError> {
        Ok(query.fetch_one(&mut *self.tx).await?)
    }

    /// Fetches an optional raw row within the system transaction.
    pub async fn fetch_optional_row<'q>(
        &mut self,
        query: sqlx::query::Query<'q, Postgres, PgArguments>,
    ) -> Result<Option<PgRow>, RlsError> {
        Ok(query.fetch_optional(&mut *self.tx).await?)
    }

    /// Fetches all typed rows (`FromRow`) within the system transaction.
    pub async fn fetch_all<'q, O>(
        &mut self,
        query: sqlx::query::QueryAs<'q, Postgres, O, PgArguments>,
    ) -> Result<Vec<O>, RlsError>
    where
        O: Send + Unpin + for<'r> FromRow<'r, PgRow>,
    {
        Ok(query.fetch_all(&mut *self.tx).await?)
    }

    /// Fetches one typed row (`FromRow`) within the system transaction.
    pub async fn fetch_one<'q, O>(
        &mut self,
        query: sqlx::query::QueryAs<'q, Postgres, O, PgArguments>,
    ) -> Result<O, RlsError>
    where
        O: Send + Unpin + for<'r> FromRow<'r, PgRow>,
    {
        Ok(query.fetch_one(&mut *self.tx).await?)
    }

    /// Fetches an optional typed row (`FromRow`) within the system transaction.
    pub async fn fetch_optional<'q, O>(
        &mut self,
        query: sqlx::query::QueryAs<'q, Postgres, O, PgArguments>,
    ) -> Result<Option<O>, RlsError>
    where
        O: Send + Unpin + for<'r> FromRow<'r, PgRow>,
    {
        Ok(query.fetch_optional(&mut *self.tx).await?)
    }

    /// Fetches a single scalar value within the system transaction.
    pub async fn fetch_scalar<'q, O>(
        &mut self,
        query: sqlx::query::QueryScalar<'q, Postgres, O, PgArguments>,
    ) -> Result<O, RlsError>
    where
        O: Send + Unpin,
        (O,): for<'r> FromRow<'r, PgRow>,
    {
        Ok(query.fetch_one(&mut *self.tx).await?)
    }

    /// Fetches an optional scalar value within the system transaction.
    pub async fn fetch_optional_scalar<'q, O>(
        &mut self,
        query: sqlx::query::QueryScalar<'q, Postgres, O, PgArguments>,
    ) -> Result<Option<O>, RlsError>
    where
        O: Send + Unpin,
        (O,): for<'r> FromRow<'r, PgRow>,
    {
        Ok(query.fetch_optional(&mut *self.tx).await?)
    }

    /// Explicitly commits the system transaction, consuming the wrapper.
    pub async fn commit(self) -> Result<(), RlsError> {
        self.tx.commit().await?;
        Ok(())
    }

    /// Explicitly rolls back the system transaction, consuming the wrapper.
    pub async fn rollback(self) -> Result<(), RlsError> {
        self.tx.rollback().await?;
        Ok(())
    }
}

impl SystemTx<'_, ReadWrite> {
    /// Executes a write/DML statement within the read-write system transaction.
    pub async fn execute<'q>(
        &mut self,
        query: sqlx::query::Query<'q, Postgres, PgArguments>,
    ) -> Result<PgQueryResult, RlsError> {
        Ok(query.execute(&mut *self.tx).await?)
    }
}

// Keep `ReadOnly` referenced in module scope even for doc-free builds.
const _: bool = ReadOnly::IS_READ_ONLY;
