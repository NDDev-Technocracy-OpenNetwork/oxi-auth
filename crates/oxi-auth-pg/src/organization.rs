//! The queue of an organization: changes of its rights go one by one, and whoever relies on the
//! rights while writing goes together with others of the kind.
//!
//! It is an advisory lock and not a lock of a row. Twenty connections that relied on a row without
//! a pause kept a change of rights waiting for four minutes, and `lock_timeout` did not end it:
//! PostgreSQL waits for the holders one after another and counts each wait anew. Here everybody
//! stands in one line, so a change waits only for those who came before it.
//!
//! The order in the whole module: organizations, people, membership, place, session, subjects,
//! each kind by its number. The queue therefore comes first in a transaction. It is left when the
//! transaction ends: inside a transaction of a project that is the end of the project's.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use crate::db::{AuthTx, Identity, Tenant, map_pg_err};

/// Names the queues of one transaction.
#[derive(Debug)]
pub(crate) struct Queue {
    pub schema: String,
}

impl Queue {
    /// Every release and every copy of the server must build the same name, so it never changes.
    fn name(&self, organization: Uuid) -> String {
        format!("oxi-auth.organization.{}.{organization}", self.schema)
    }

    fn operator_keys(&self) -> String {
        format!("oxi-auth.operator-keys.{}", self.schema)
    }

    /// The line of the imports. It comes before every organization, and it never changes either.
    pub(crate) fn of_imports(&self) -> String {
        format!("oxi-auth.import.{}", self.schema)
    }
}

impl AuthTx<'_, Tenant> {
    /// Wait for everybody else and be alone: roles, denies, places, memberships, agents.
    ///
    /// Read the rights of the actor after this. What was read before may be outdated.
    ///
    /// Answers [`AuthError::Busy`] when the wait is longer than two seconds, or when a transaction
    /// that already relies on the rights wants to change them and meets another one like it.
    pub async fn change_rights(&mut self) -> AuthResult<()> {
        let names = vec![self.queue.name(self.tenant_id())];
        enter(self, "pg_advisory_xact_lock", names).await
    }

    /// Rights that are read after this stay true until the end of the transaction. Others may do
    /// the same at once: delegations, accepted results, an important change of the project.
    ///
    /// A change of rights waits until the transaction ends, so keep it short.
    pub async fn rely_on_rights(&mut self) -> AuthResult<()> {
        let names = vec![self.queue.name(self.tenant_id())];
        enter(self, "pg_advisory_xact_lock_shared", names).await
    }

    /// Enter after the organization queue and before locking any rows.
    pub(crate) async fn rely_on_operator_keys(&mut self) -> AuthResult<()> {
        let names = vec![self.queue.operator_keys()];
        enter(self, "pg_advisory_xact_lock_shared", names).await
    }
}

impl<M> AuthTx<'_, M> {
    /// The time by the clock of the database, the same for every copy of the server. Taken after a
    /// queue it is later than anything written before it was entered.
    pub(crate) async fn clock(&mut self) -> AuthResult<DateTime<Utc>> {
        sqlx::query_scalar("SELECT pg_catalog.clock_timestamp()")
            .fetch_one(self.conn())
            .await
            .map_err(map_pg_err)
    }
}

impl AuthTx<'_, Identity> {
    /// [`AuthTx::change_rights`] of several organizations at once: a person is blocked or merged
    /// in all of theirs. The queues are entered in the order of the numbers.
    pub async fn change_rights_of(&mut self, organizations: &BTreeSet<Uuid>) -> AuthResult<()> {
        let names = organizations
            .iter()
            .map(|organization| self.queue.name(*organization))
            .collect();
        enter(self, "pg_advisory_xact_lock", names).await
    }
}

impl AuthTx<'_, Identity> {
    /// Be alone among those who change keys of Operator. They belong to no organization.
    pub(crate) async fn change_operator_keys(&mut self) -> AuthResult<()> {
        let names = vec![self.queue.operator_keys()];
        enter(self, "pg_advisory_xact_lock", names).await
    }
}

/// `lock` is one of the two functions above, never text from outside.
async fn enter<M>(tx: &mut AuthTx<'_, M>, lock: &str, names: Vec<String>) -> AuthResult<()> {
    if names.is_empty() {
        return Ok(());
    }
    // `unnest` gives the names in their order, and each lock is taken as its row is made.
    let sql = format!(
        "SELECT pg_catalog.{lock}(pg_catalog.hashtextextended(name, 0))
         FROM pg_catalog.unnest($1::text[]) AS queue (name)"
    );
    let entered = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(names)
        .execute(tx.conn())
        .await;
    match entered {
        Ok(_) => Ok(()),
        // Several queues, each shorter than the limit of a wait, together longer than a query may be.
        Err(sqlx::Error::Database(err)) if err.code().as_deref() == Some("57014") => {
            Err(AuthError::Busy)
        }
        Err(err) => Err(map_pg_err(err)),
    }
}
