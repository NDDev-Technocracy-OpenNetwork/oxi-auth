//! A lock on people for a project that writes its own rows about them.

use std::collections::BTreeMap;

use oxi_auth_core::people::PersonNow;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use uuid::Uuid;

use crate::db::{AuthTx, Tenant, map_pg_err};

/// Who this person is now, and it stays true until the end of the transaction.
///
/// A project calls it inside [`in_tenant`](crate::AuthDb::in_tenant) before it writes a row about a
/// person: an order, a card, a loan. Without it the person could be joined into another record or
/// erased in the same second, and the row would land on a closed one. One of the two waits for the
/// other: the merge for this transaction, or this call for the merge, at most two seconds and then
/// it answers [`AuthError::Busy`].
///
/// - **First the person, then the rows of the project.** The other way round two transactions could
///   wait for each other. For several people use [`hold_people_here`], not several calls.
/// - **Keep the transaction short.** Signing the person out everywhere waits for it as well.
/// - Somebody who never took part in this organization is not found, whoever they are elsewhere.
///
/// ```no_run
/// # use oxi_auth_core::{AuthError, AuthResult, people::PersonNow};
/// # use oxi_auth_pg::{AuthDb, store::hold_person_here};
/// # use uuid::Uuid;
/// # async fn order(auth: &AuthDb, pool: &sqlx::PgPool, shop: Uuid, customer: Uuid)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// let mut tx = pool.begin().await?;
/// let now = auth
///     .in_tenant(&mut tx, shop, async |module| hold_person_here(module, customer).await)
///     .await?;
/// let customer = match now {
///     PersonNow::Same { .. } => customer,
///     PersonNow::Merged { into, .. } => into,
///     PersonNow::Leaving { .. } | PersonNow::Erased => return Err("no such customer".into()),
/// };
/// sqlx::query("INSERT INTO orders (customer_id) VALUES ($1)")
///     .bind(customer)
///     .execute(&mut *tx)
///     .await?;
/// tx.commit().await?;
/// # Ok(())
/// # }
/// ```
pub async fn hold_person_here(
    tx: &mut AuthTx<'_, Tenant>,
    person_id: Uuid,
) -> AuthResult<PersonNow> {
    hold_people_here(tx, &[person_id])
        .await?
        .remove(&person_id)
        .ok_or_else(|| AuthError::NotFound("person not found".to_owned()))
}

/// [`hold_person_here`] for several people at once, in the order that cannot end in a deadlock.
/// Those this organization does not know are missing in the answer.
pub async fn hold_people_here(
    tx: &mut AuthTx<'_, Tenant>,
    people: &[Uuid],
) -> AuthResult<BTreeMap<Uuid, PersonNow>> {
    // The function answers for the organization of the transaction. The row rules have their say
    // too, because a project may have narrowed them with a condition of its own.
    let tenant_id = tx.tenant_id();
    let held = sqlx::query(
        r#"
        SELECT h.asked_id, h.person_id, h.status, h.leaves_at FROM hold_people($1) h
        WHERE EXISTS (
            SELECT FROM membership m WHERE m.tenant_id = $2 AND m.person_id = h.person_id
        )
        "#,
    )
    .bind(people)
    .bind(tenant_id)
    .fetch_all(tx.conn())
    .await;
    let rows = match held {
        Ok(rows) => rows,
        // Each lock waits for two seconds, several together longer than a query may.
        Err(sqlx::Error::Database(err)) if err.code().as_deref() == Some("57014") => {
            return Err(AuthError::Busy);
        }
        Err(err) => return Err(map_pg_err(err)),
    };
    rows.iter()
        .map(|row| {
            let asked: Uuid = row.try_get("asked_id").map_err(map_pg_err)?;
            let person: Uuid = row.try_get("person_id").map_err(map_pg_err)?;
            let status: String = row.try_get("status").map_err(map_pg_err)?;
            let until = row.try_get("leaves_at").map_err(map_pg_err)?;
            let now = PersonNow::of(asked, person, status.as_str().into(), until)?;
            Ok((asked, now))
        })
        .collect()
}
