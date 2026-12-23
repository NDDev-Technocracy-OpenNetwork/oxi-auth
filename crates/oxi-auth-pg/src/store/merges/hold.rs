//! The locks of a merge, in the order of the whole module.

use std::collections::BTreeSet;

use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use uuid::Uuid;

use crate::db::{AuthTx, Identity, map_pg_err};

/// A person joins another organization while the queues are entered. It happens once in a blue moon,
/// three times in a row means that something else is going on.
const ATTEMPTS: usize = 3;

/// Be alone with both records and in every organization of either.
///
/// The organizations are read before the first lock, because their queues come before the people.
/// If the people have a new one once they are locked, its queue may belong before the ones held.
/// Everything is let go then, and the start is made anew.
pub(super) async fn hold_records(
    tx: &mut AuthTx<'_, Identity>,
    people: [Uuid; 2],
) -> AuthResult<()> {
    let mut organizations = organizations_of(tx, people).await?;
    for _ in 0..ATTEMPTS {
        // A lock taken after a savepoint is given back with it.
        statement(tx, "SAVEPOINT oxi_auth_records").await?;
        tx.change_rights_of(&organizations).await?;
        lock_people(tx, people).await?;
        let now = organizations_of(tx, people).await?;
        if now.is_subset(&organizations) {
            return statement(tx, "RELEASE SAVEPOINT oxi_auth_records").await;
        }
        statement(tx, "ROLLBACK TO SAVEPOINT oxi_auth_records").await?;
        statement(tx, "RELEASE SAVEPOINT oxi_auth_records").await?;
        organizations = now;
    }
    Err(AuthError::Busy)
}

pub(crate) const ORGANIZATIONS_OF: &str =
    "SELECT DISTINCT tenant_id FROM membership WHERE person_id = ANY ($1)";

async fn organizations_of(
    tx: &mut AuthTx<'_, Identity>,
    people: [Uuid; 2],
) -> AuthResult<BTreeSet<Uuid>> {
    let organizations: Vec<Uuid> = sqlx::query_scalar(ORGANIZATIONS_OF)
        .bind(people.as_slice())
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(organizations.into_iter().collect())
}

/// The one with the smaller number first. `FOR NO KEY UPDATE` waits for everybody who holds the
/// person to add something to them, and lets rows that only point at them be written.
async fn lock_people(tx: &mut AuthTx<'_, Identity>, people: [Uuid; 2]) -> AuthResult<()> {
    let rows = sqlx::query(
        r#"
        SELECT id, pg_catalog.current_setting('transaction_isolation') AS isolation
        FROM person WHERE id = ANY ($1) ORDER BY id FOR NO KEY UPDATE
        "#,
    )
    .bind(people.as_slice())
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    // Under a stricter level the rows are those of the first statement, however long the wait for
    // the locks was: an organization that let the person in meanwhile would not be seen.
    let isolation: Option<String> = match rows.first() {
        Some(row) => Some(row.try_get("isolation").map_err(map_pg_err)?),
        None => None,
    };
    if isolation.is_some_and(|level| level != "read committed") {
        return Err(AuthError::InvalidConfig(
            "records are joined and separated under READ COMMITTED".to_owned(),
        ));
    }
    if rows.len() != people.len() {
        return Err(AuthError::NotFound("person not found".to_owned()));
    }
    Ok(())
}

async fn statement(tx: &mut AuthTx<'_, Identity>, sql: &'static str) -> AuthResult<()> {
    sqlx::query(sql)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(())
}
