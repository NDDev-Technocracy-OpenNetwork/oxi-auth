//! How a record is entered: its external accounts, and the ways in that really work.

use std::collections::BTreeMap;

use oxi_auth_core::AuthResult;
use oxi_auth_core::merge::{EntranceKind, EntranceRow, SignIn};
use oxi_auth_core::people::EntranceUse;
use sqlx::Row;
use uuid::Uuid;

use super::write::Entrances;
use crate::db::{AuthTx, Identity, map_pg_err};
use crate::store::delegations::all_written;

/// Every proved address signs in with a code from a letter, so it is a way in even without a
/// password. A password and a passkey are asked for only after an address. A second step is asked
/// after every way but a passkey.
///
/// Whether an organization demands a second step says nothing here: the others let the same person in
/// without it. The demand itself goes over with the membership, see [`Limits`].
///
/// [`Limits`]: oxi_auth_core::merge::Limits
pub(crate) const WAYS_IN: &str = "
    SELECT p.id,
           EXISTS (SELECT FROM contact c
                   WHERE c.person_id = p.id AND c.verified_at IS NOT NULL
                     AND c.use = 'sign_in') AS address,
           EXISTS (SELECT FROM external_identity e
                   WHERE e.person_id = p.id AND e.use = 'sign_in') AS account,
           EXISTS (SELECT FROM totp_active t WHERE t.person_id = p.id) AS second_step,
           EXISTS (SELECT FROM passkey k
                   WHERE k.person_id = p.id AND k.revoked_at IS NULL) AS passkey
    FROM person p WHERE p.id = ANY ($1)";

pub(crate) async fn ways_in(
    tx: &mut AuthTx<'_, Identity>,
    people: [Uuid; 2],
) -> AuthResult<BTreeMap<Uuid, SignIn>> {
    let rows = sqlx::query(WAYS_IN)
        .bind(people.as_slice())
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
    rows.iter()
        .map(|row| {
            let is = |column: &str| row.try_get::<bool, _>(column).map_err(map_pg_err);
            let first_step = is("address")? || is("account")?;
            let sign_in = SignIn {
                one_step: first_step && !is("second_step")?,
                two_steps: first_step && is("second_step")?,
                passkey: is("address")? && is("passkey")?,
            };
            Ok((row.try_get("id").map_err(map_pg_err)?, sign_in))
        })
        .collect()
}

/// Accounts at Google, Apple, and the like. They are always proved, and none of them is the main
/// one.
pub(super) async fn external_accounts(
    tx: &mut AuthTx<'_, Identity>,
    people: [Uuid; 2],
) -> AuthResult<Vec<(Uuid, EntranceRow)>> {
    let rows =
        sqlx::query("SELECT id, person_id, use FROM external_identity WHERE person_id = ANY ($1)")
            .bind(people.as_slice())
            .fetch_all(tx.conn())
            .await
            .map_err(map_pg_err)?;
    rows.iter()
        .map(|row| {
            let used_for: String = row.try_get("use").map_err(map_pg_err)?;
            let account = EntranceRow {
                id: row.try_get("id").map_err(map_pg_err)?,
                kind: EntranceKind::External,
                verified: true,
                primary: false,
                former: EntranceUse::from(used_for.as_str()) != EntranceUse::SignIn,
            };
            Ok((row.try_get("person_id").map_err(map_pg_err)?, account))
        })
        .collect()
}

pub(super) async fn write_accounts(
    tx: &mut AuthTx<'_, Identity>,
    rows: Entrances,
) -> AuthResult<()> {
    if rows.ids.is_empty() {
        return Ok(());
    }
    let expected = rows.ids.len();
    let written = sqlx::query(
        r#"
        UPDATE external_identity e
        SET person_id = n.after_person,
            use = CASE WHEN n.after_former THEN 'former' ELSE 'sign_in' END,
            leaves_at = CASE WHEN n.after_former THEN NULL ELSE e.leaves_at END
        FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::bool[], $5::bool[])
             AS n (id, before_person, after_person, before_former, after_former)
        WHERE e.id = n.id AND e.person_id = n.before_person
          AND (e.use <> 'sign_in') = n.before_former
        "#,
    )
    .bind(rows.ids)
    .bind(rows.from)
    .bind(rows.to)
    .bind(rows.was_former)
    .bind(rows.is_former)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    all_written(written.rows_affected(), expected)
}
