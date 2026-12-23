//! Two records and their history as the calculation wants them.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use oxi_auth_core::merge::{
    EntranceKind, EntranceRow, Limits, MembershipRow, MergeLink, PersonRecord,
};
use oxi_auth_core::people::EntranceUse;
use oxi_auth_core::ports::StoredMerge;
use oxi_auth_core::rights::{Holder, MemberRows, PersonStatus};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::sign_in::{external_accounts, ways_in};
use crate::db::{AuthTx, Identity, map_pg_err};
use crate::store::counter;
use crate::store::roles::{AssignmentJson, PersonalJson, list};

/// Rights of every membership of the people `$1`: what works at the moment `$2`, and of the rest
/// only the rows `$3`. A role and a place are looked up one by one, as in the other questions about
/// rights: joined, they would be read whole.
macro_rules! rows_on {
    ($table:literal, $columns:literal, $fields:literal) => {
        concat!(
            "(SELECT jsonb_agg(jsonb_build_object('id', a.id, 'expires_at', a.expires_at,
                'revoked_at', a.revoked_at,
                'path', (SELECT here.path FROM place here
                         WHERE here.tenant_id = m.tenant_id AND here.id = a.place_id), ",
            $fields,
            "))
              FROM (
                SELECT ",
            $columns,
            " FROM ",
            $table,
            " live
                WHERE live.tenant_id = m.tenant_id AND live.membership_id = m.id
                  AND live.revoked_at IS NULL
                  AND (live.expires_at IS NULL OR live.expires_at > $2)
                UNION ALL
                SELECT ",
            $columns,
            " FROM ",
            $table,
            " closed
                WHERE closed.id = ANY ($3) AND closed.tenant_id = m.tenant_id
                  AND closed.membership_id = m.id
                  AND (closed.revoked_at IS NOT NULL OR closed.expires_at <= $2)
              ) AS a)"
        )
    };
}

pub(crate) const MEMBERSHIPS_WITH_RIGHTS: &str = concat!(
    "SELECT m.id, m.tenant_id, m.person_id, m.status, m.status_changed_at,
            m.requires_second_factor, m.only_from_trusted, m.recovery_pending_since, ",
    rows_on!(
        "role_assignment",
        "id, place_id, expires_at, revoked_at, role_id, is_owner",
        "'role', a.role_id, 'is_owner', a.is_owner,
         'permissions', (SELECT r.permissions FROM role r
                         WHERE r.tenant_id = m.tenant_id AND r.id = a.role_id)"
    ),
    " AS assignments, ",
    rows_on!(
        "personal_permission",
        "id, place_id, expires_at, revoked_at, permission, effect",
        "'permission', a.permission, 'effect', a.effect"
    ),
    " AS personal
     FROM membership m WHERE m.person_id = ANY ($1)"
);

/// Every merge that is connected with the people `$1`, through whatever number of others. Nobody can
/// say beforehand how many they are, and the planner guesses thousands and reads the whole table.
/// `OFFSET 0` keeps it to one lookup for each person.
pub(crate) const HISTORY: &str = "
    WITH RECURSIVE near (id) AS (
        SELECT start.id FROM unnest($1::uuid[]) AS start (id)
        UNION
        SELECT other.id FROM near CROSS JOIN LATERAL (
            (SELECT gone_id FROM person_merge WHERE kept_id = near.id OFFSET 0)
            UNION ALL
            (SELECT kept_id FROM person_merge WHERE gone_id = near.id OFFSET 0)
        ) AS other (id)
    )
    SELECT m.id, m.number, m.kept_id, m.gone_id, m.merged_at, m.undo_until, m.undone_at
    FROM near CROSS JOIN LATERAL (
        SELECT id, number, kept_id, gone_id, merged_at, undo_until, undone_at
        FROM person_merge WHERE kept_id = near.id OFFSET 0
    ) AS m";

/// The records in the order they are named. `known` are rows of rights to read even when closed.
pub(super) async fn read_records(
    tx: &mut AuthTx<'_, Identity>,
    people: [Uuid; 2],
    known: &[Uuid],
    now: DateTime<Utc>,
) -> AuthResult<[PersonRecord; 2]> {
    let mut entrances = contacts_of(tx, people).await?;
    for (person, account) in external_accounts(tx, people).await? {
        entrances.entry(person).or_default().push(account);
    }
    let sign_ins = ways_in(tx, people).await?;
    let rows = sqlx::query(
        "SELECT id, status, status_changed_at, created_at FROM person WHERE id = ANY ($1)",
    )
    .bind(people.as_slice())
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let mut records = BTreeMap::new();
    for row in &rows {
        let id: Uuid = row.try_get("id").map_err(map_pg_err)?;
        let status: String = row.try_get("status").map_err(map_pg_err)?;
        records.insert(
            id,
            PersonRecord {
                id,
                status: status.as_str().into(),
                status_changed_at: row.try_get("status_changed_at").map_err(map_pg_err)?,
                created_at: row.try_get("created_at").map_err(map_pg_err)?,
                sign_in: sign_ins.get(&id).copied().unwrap_or_default(),
                entrances: entrances.remove(&id).unwrap_or_default(),
                memberships: Vec::new(),
            },
        );
    }
    let rows = sqlx::query(MEMBERSHIPS_WITH_RIGHTS)
        .bind(people.as_slice())
        .bind(now)
        .bind(known)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
    for row in &rows {
        let person: Uuid = row.try_get("person_id").map_err(map_pg_err)?;
        if let Some(record) = records.get_mut(&person) {
            let membership = decode_membership(row, record.id, record.status)?;
            record.memberships.push(membership);
        }
    }
    let [one, other] = people.map(|person| records.remove(&person));
    one.zip(other)
        .map(|(one, other)| [one, other])
        .ok_or_else(|| AuthError::NotFound("person not found".to_owned()))
}

fn decode_membership(
    row: &PgRow,
    person_id: Uuid,
    person: PersonStatus,
) -> AuthResult<MembershipRow> {
    let status: String = row.try_get("status").map_err(map_pg_err)?;
    Ok(MembershipRow {
        id: row.try_get("id").map_err(map_pg_err)?,
        status_changed_at: row.try_get("status_changed_at").map_err(map_pg_err)?,
        limits: Limits {
            second_factor: row.try_get("requires_second_factor").map_err(map_pg_err)?,
            only_from_trusted: row.try_get("only_from_trusted").map_err(map_pg_err)?,
            recovery_pending_since: row.try_get("recovery_pending_since").map_err(map_pg_err)?,
        },
        rows: MemberRows {
            person_id,
            holder: Holder::Person,
            root: row.try_get("tenant_id").map_err(map_pg_err)?,
            person,
            membership: status.as_str().into(),
            assignments: list(row, "assignments", AssignmentJson::into_row)?,
            personal: list(row, "personal", PersonalJson::into_row)?,
        },
    })
}

async fn contacts_of(
    tx: &mut AuthTx<'_, Identity>,
    people: [Uuid; 2],
) -> AuthResult<BTreeMap<Uuid, Vec<EntranceRow>>> {
    let rows = sqlx::query(
        r#"
        SELECT id, person_id, kind, verified_at IS NOT NULL AS verified, is_primary, use
        FROM contact WHERE person_id = ANY ($1)
        "#,
    )
    .bind(people.as_slice())
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let mut contacts: BTreeMap<Uuid, Vec<EntranceRow>> = BTreeMap::new();
    for row in &rows {
        let kind: String = row.try_get("kind").map_err(map_pg_err)?;
        let kind = match kind.as_str() {
            "email" => EntranceKind::Email,
            "phone" => EntranceKind::Phone,
            // Leaving it behind would close an entrance without a word.
            _ => {
                return Err(AuthError::Serialization(
                    "a contact of a kind only a newer version knows".to_owned(),
                ));
            }
        };
        let used_for: String = row.try_get("use").map_err(map_pg_err)?;
        let person = row.try_get("person_id").map_err(map_pg_err)?;
        contacts.entry(person).or_default().push(EntranceRow {
            id: row.try_get("id").map_err(map_pg_err)?,
            kind,
            verified: row.try_get("verified").map_err(map_pg_err)?,
            primary: row.try_get("is_primary").map_err(map_pg_err)?,
            former: EntranceUse::from(used_for.as_str()) != EntranceUse::SignIn,
        });
    }
    Ok(contacts)
}

pub(super) async fn history_of(
    tx: &mut AuthTx<'_, Identity>,
    people: &[Uuid],
) -> AuthResult<Vec<StoredMerge>> {
    let rows = sqlx::query(HISTORY)
        .bind(people)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
    rows.iter()
        .map(|row| {
            Ok(StoredMerge {
                id: row.try_get("id").map_err(map_pg_err)?,
                number: counter(row, "number")?,
                kept: row.try_get("kept_id").map_err(map_pg_err)?,
                gone: row.try_get("gone_id").map_err(map_pg_err)?,
                merged_at: row.try_get("merged_at").map_err(map_pg_err)?,
                undo_until: row.try_get("undo_until").map_err(map_pg_err)?,
                undone_at: row.try_get("undone_at").map_err(map_pg_err)?,
            })
        })
        .collect()
}

pub(crate) const fn link(merge: &StoredMerge) -> MergeLink {
    MergeLink {
        merge: merge.id,
        number: merge.number,
        kept: merge.kept,
        gone: merge.gone,
        undone: merge.undone_at.is_some(),
    }
}
