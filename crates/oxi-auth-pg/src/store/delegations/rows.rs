//! Rows of subjects, delegations, and receipts. Each `write_*` takes a whole decision apart, so a
//! new part of it cannot be forgotten here.

use chrono::{DateTime, Utc};
use oxi_auth_core::delegation::{
    AcceptedResult, AcceptedState, Actor, Cause, CommandKey, Delegation, EndReason, Ended, Ending,
    Event, Issued, Receipt, StateKey, SubjectKey, SubjectName, SubjectRow,
};
use oxi_auth_core::rights::PlacePath;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use crate::db::{AuthTx, Tenant, map_pg_err};

/// Columns of [`decode_subject`] and [`decode_delegation`]: from `delegation_subject s`, its
/// `place p`, `delegation d` with the `membership m` behind it, and `delegation_end e`.
macro_rules! select_subject {
    ($($rest:literal),+) => {
        concat!(
            "SELECT clock_timestamp() AS now, s.id AS subject_id, p.path, s.kind, s.key, \
             s.last_generation, s.accepted_number, s.accepted_state, s.active_membership_id, \
             d.id AS delegation_id, d.generation, m.person_id AS delegator, d.agent_id, \
             d.permissions, d.issued_at, d.expires_at, d.starts_number, d.starts_state, \
             e.ended_at, e.reason, e.replaced_by ",
            $($rest),+
        )
    };
}

/// Subjects with their active delegations.
macro_rules! select_working {
    ($rest:literal) => {
        select_subject!(
            "FROM delegation_subject s
             JOIN place p ON p.tenant_id = s.tenant_id AND p.id = s.place_id
             LEFT JOIN delegation d ON d.tenant_id = s.tenant_id AND d.id = s.active_delegation_id
             LEFT JOIN membership m
                    ON m.tenant_id = d.tenant_id AND m.id = d.delegator_membership_id
             LEFT JOIN delegation_end e ON e.delegation_id = d.id ",
            $rest
        )
    };
}

/// A subject as it was at `now`.
#[derive(Debug)]
pub(in crate::store) struct Found {
    /// Nil when nobody has worked on it yet and nobody is about to.
    pub id: Uuid,
    pub row: SubjectRow,
    /// The membership behind the active delegation.
    pub membership_id: Option<Uuid>,
    /// By the clock of the database, the only one that all copies of the server share.
    pub now: DateTime<Utc>,
}

/// Lock the subject, and create its row before the first work on it. Two first commands meet here:
/// the second one waits for the row of the first. The row is never deleted, its generations would
/// start again.
pub(super) async fn lock_subject(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    name: &SubjectName,
) -> AuthResult<Found> {
    // Validate before binding into PostgreSQL so NUL bytes or oversized keys never fail with 5xx.
    name.validate()
        .map_err(|err| AuthError::InvalidConfig(err.to_string()))?;
    if !lock_row(tx, tenant_id, name).await? {
        // The name is checked before it is written, and the place has to exist.
        new_subject(tx, tenant_id, name).await?;
        sqlx::query(
            r#"
            INSERT INTO delegation_subject (id, tenant_id, place_id, kind, key)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (tenant_id, place_id, kind, key) DO NOTHING
            "#,
        )
        .bind(Uuid::now_v7())
        .bind(tenant_id)
        .bind(name.place)
        .bind(&name.kind)
        .bind(&name.id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        lock_row(tx, tenant_id, name).await?;
    }
    // A query of its own: the one that waited for the lock still sees what was there before.
    let found = stored_subject(tx, tenant_id, name).await?;
    found.ok_or_else(|| AuthError::NotFound("subject not found".to_owned()))
}

async fn lock_row(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    name: &SubjectName,
) -> AuthResult<bool> {
    let locked = sqlx::query(
        r#"
        SELECT id FROM delegation_subject
        WHERE tenant_id = $1 AND place_id = $2 AND kind = $3 AND key = $4
        FOR UPDATE
        "#,
    )
    .bind(tenant_id)
    .bind(name.place)
    .bind(&name.kind)
    .bind(&name.id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(locked.is_some())
}

/// The subject for a question: without a lock, and without a row when there is none.
pub(super) async fn find_subject(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    name: &SubjectName,
) -> AuthResult<Found> {
    name.validate()
        .map_err(|err| AuthError::InvalidConfig(err.to_string()))?;
    match stored_subject(tx, tenant_id, name).await? {
        Some(found) => Ok(found),
        None => new_subject(tx, tenant_id, name).await,
    }
}

async fn new_subject(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    name: &SubjectName,
) -> AuthResult<Found> {
    let row = sqlx::query(
        "SELECT clock_timestamp() AS now, path FROM place WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(name.place)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| AuthError::NotFound("place not found".to_owned()))?;
    let subject = SubjectRow::new(path_of(&row)?, name.kind.clone(), name.id.clone())
        .map_err(|err| AuthError::InvalidConfig(err.to_string()))?;
    Ok(Found {
        id: Uuid::nil(),
        row: subject,
        membership_id: None,
        now: row.try_get("now").map_err(map_pg_err)?,
    })
}

async fn stored_subject(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    name: &SubjectName,
) -> AuthResult<Option<Found>> {
    let row = sqlx::query(select_working!(
        "WHERE s.tenant_id = $1 AND s.place_id = $2 AND s.kind = $3 AND s.key = $4"
    ))
    .bind(tenant_id)
    .bind(name.place)
    .bind(&name.kind)
    .bind(&name.id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    row.as_ref().map(decode_subject).transpose()
}

/// Subjects with an active delegation the cause may concern. The decision looks at each once more.
pub(in crate::store) async fn subjects_under<M>(
    tx: &mut AuthTx<'_, M>,
    organizations: &[Uuid],
    cause: Cause,
) -> AuthResult<Vec<Found>> {
    let (query, about) = match cause {
        Cause::AgentDisabled { agent } => (
            select_working!(
                "WHERE s.tenant_id = ANY ($1) AND s.active_delegation_id IS NOT NULL
                   AND s.active_agent_id = $2
                 ORDER BY s.id"
            ),
            agent,
        ),
        Cause::PlaceSuspended { place } => (
            select_working!(
                "WHERE s.tenant_id = ANY ($1) AND s.active_delegation_id IS NOT NULL
                   AND $2 = ANY (p.path)
                 ORDER BY s.id"
            ),
            place,
        ),
        Cause::MembershipSuspended { person, .. }
        | Cause::MembershipEnded { person, .. }
        | Cause::PersonBlocked { person }
        | Cause::PersonMerged { person, .. }
        | Cause::PersonsSeparated { person, .. } => {
            return subjects_of_people(tx, organizations, &[person]).await;
        }
    };
    let rows = sqlx::query(query)
        .bind(organizations)
        .bind(about)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
    rows.iter().map(decode_subject).collect()
}

pub(super) async fn subjects_of_people<M>(
    tx: &mut AuthTx<'_, M>,
    organizations: &[Uuid],
    people: &[Uuid],
) -> AuthResult<Vec<Found>> {
    let rows = sqlx::query(select_working!(
        "WHERE s.tenant_id = ANY ($1) AND s.active_delegation_id IS NOT NULL
           AND s.active_membership_id IN (
               SELECT own.id FROM membership own
               WHERE own.tenant_id = ANY ($1) AND own.person_id = ANY ($2))
         ORDER BY s.id"
    ))
    .bind(organizations)
    .bind(people)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    rows.iter().map(decode_subject).collect()
}

/// The delegation with this id, whatever subject it is about.
pub(in crate::store) async fn find_delegation(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    id: Uuid,
) -> AuthResult<Option<Delegation>> {
    let row = sqlx::query(select_subject!(
        "FROM delegation d
         JOIN delegation_subject s ON s.tenant_id = d.tenant_id AND s.id = d.subject_id
         JOIN place p ON p.tenant_id = s.tenant_id AND p.id = s.place_id
         JOIN membership m ON m.tenant_id = d.tenant_id AND m.id = d.delegator_membership_id
         LEFT JOIN delegation_end e ON e.delegation_id = d.id
         WHERE d.tenant_id = $1 AND d.id = $2"
    ))
    .bind(tenant_id)
    .bind(id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    match row {
        Some(row) => decode_delegation(&row),
        None => Ok(None),
    }
}

/// Columns of [`decode_receipt`].
macro_rules! select_receipt {
    ($rest:literal) => {
        concat!(
            "SELECT r.number, r.command, r.parent_number, r.parent_state, r.result, r.actor_kind, \
             r.actor_id, r.delegation_id, r.on_behalf_of, r.accepted_at, d.generation
             FROM subject_receipt r
             LEFT JOIN delegation d ON d.tenant_id = r.tenant_id AND d.id = r.delegation_id
             WHERE r.tenant_id = $1 AND r.subject_id = $2 ",
            $rest
        )
    };
}

pub(super) async fn find_receipt(
    tx: &mut AuthTx<'_, Tenant>,
    found: &Found,
    command: CommandKey,
) -> AuthResult<Option<Receipt>> {
    let row = sqlx::query(select_receipt!("AND r.command = $3"))
        .bind(found.row.key().organization())
        .bind(found.id)
        .bind(command.as_bytes().as_slice())
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
    row.map(|row| decode_receipt(&row, found.row.key()))
        .transpose()
}

/// At most `limit` receipts after `applied` and up to the last one the subject knew.
pub(super) async fn receipts_between(
    tx: &mut AuthTx<'_, Tenant>,
    found: &Found,
    applied: Option<AcceptedState>,
    limit: u16,
) -> AuthResult<Vec<Receipt>> {
    let number = |state: Option<AcceptedState>| state.map_or(0, |state| state.number);
    let rows = sqlx::query(select_receipt!(
        "AND r.number > $3 AND r.number <= $4 ORDER BY r.number LIMIT $5"
    ))
    .bind(found.row.key().organization())
    .bind(found.id)
    .bind(number(applied))
    .bind(number(found.row.accepted()))
    .bind(i64::from(limit))
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    rows.iter()
        .map(|row| decode_receipt(row, found.row.key()))
        .collect()
}

/// `membership_id` is the membership of the person who delegates.
pub(super) async fn write_issued(
    tx: &mut AuthTx<'_, Tenant>,
    subject_id: Uuid,
    membership_id: Option<Uuid>,
    issued: Issued,
) -> AuthResult<()> {
    let Issued {
        subject,
        delegation,
        replaced,
        events,
    } = issued;
    let (number, state) = split(delegation.starts_from);
    let permissions: Vec<&str> = delegation.permissions.iter().map(String::as_str).collect();
    sqlx::query(
        r#"
        INSERT INTO delegation (id, tenant_id, subject_id, generation, delegator_membership_id,
                                agent_id, permissions, issued_at, expires_at, starts_number,
                                starts_state)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        "#,
    )
    .bind(delegation.id)
    .bind(subject.key().organization())
    .bind(subject_id)
    .bind(delegation.generation)
    .bind(membership_id)
    .bind(delegation.agent)
    .bind(permissions)
    .bind(delegation.issued_at)
    .bind(delegation.expires_at)
    .bind(number)
    .bind(state)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    write_ends(tx, replaced.as_slice()).await?;
    let changed = sqlx::query(
        r#"
        UPDATE delegation_subject
        SET last_generation = $3, active_delegation_id = $4, active_membership_id = $5,
            active_agent_id = $6
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(subject.key().organization())
    .bind(subject_id)
    .bind(subject.last_generation())
    .bind(delegation.id)
    .bind(membership_id)
    .bind(delegation.agent)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    all_written(changed.rows_affected(), 1)?;
    write_events(tx, &events).await
}

/// Ended delegations with the ids of their subjects.
pub(in crate::store) async fn write_ended<M>(
    tx: &mut AuthTx<'_, M>,
    ended: Vec<(Uuid, Ended)>,
) -> AuthResult<()> {
    if ended.is_empty() {
        return Ok(());
    }
    let (mut subjects, mut delegations, mut events) = (vec![], vec![], vec![]);
    for (subject_id, one) in ended {
        // Of the subject only the active delegation has changed: now there is none.
        let Ended {
            subject: _,
            delegation,
            event,
        } = one;
        subjects.push(subject_id);
        delegations.push(delegation);
        events.push(event);
    }
    write_ends(tx, &delegations).await?;
    let ids: Vec<Uuid> = delegations.iter().map(|delegation| delegation.id).collect();
    let changed = sqlx::query(
        r#"
        UPDATE delegation_subject
        SET active_delegation_id = NULL, active_membership_id = NULL, active_agent_id = NULL
        WHERE id = ANY ($1) AND active_delegation_id = ANY ($2)
        "#,
    )
    .bind(&subjects)
    .bind(&ids)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    all_written(changed.rows_affected(), subjects.len())?;
    write_events(tx, &events).await
}

async fn write_ends<M>(tx: &mut AuthTx<'_, M>, ended: &[Delegation]) -> AuthResult<()> {
    let (mut ids, mut tenants, mut moments, mut reasons, mut successors) =
        (vec![], vec![], vec![], vec![], vec![]);
    for delegation in ended {
        let Some(Ending { at, reason }) = delegation.ended else {
            return Err(AuthError::Serialization(
                "a delegation without its end".to_owned(),
            ));
        };
        ids.push(delegation.id);
        tenants.push(delegation.subject.organization());
        moments.push(at);
        reasons.push(reason.code());
        successors.push(match reason {
            EndReason::Replaced { by } => Some(by),
            _ => None,
        });
    }
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        r#"
        INSERT INTO delegation_end (delegation_id, tenant_id, ended_at, reason, replaced_by)
        SELECT e.delegation_id, e.tenant_id, e.ended_at, e.reason, e.replaced_by
        FROM unnest($1::uuid[], $2::uuid[], $3::timestamptz[], $4::text[], $5::uuid[])
             AS e (delegation_id, tenant_id, ended_at, reason, replaced_by)
        "#,
    )
    .bind(ids)
    .bind(tenants)
    .bind(moments)
    .bind(reasons)
    .bind(successors)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

pub(super) async fn write_accepted(
    tx: &mut AuthTx<'_, Tenant>,
    subject_id: Uuid,
    accepted: AcceptedResult,
) -> AuthResult<()> {
    let AcceptedResult { subject, receipt } = accepted;
    let (kind, actor_id, delegation_id, on_behalf_of) = match receipt.actor {
        Actor::Person { person } => ("person", Some(person), None, None),
        Actor::Service { service } => ("service", Some(service), None, None),
        Actor::Agent {
            agent,
            delegator,
            delegation,
            generation: _,
        } => ("agent", Some(agent), Some(delegation), Some(delegator)),
        Actor::Operator { key } => ("operator", Some(key), None, None),
        Actor::System => ("system", None, None, None),
    };
    let (parent_number, parent_state) = split(receipt.parent);
    sqlx::query(
        r#"
        INSERT INTO subject_receipt (subject_id, number, tenant_id, command, parent_number,
                                     parent_state, result, actor_kind, actor_id, delegation_id,
                                     on_behalf_of, accepted_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
        "#,
    )
    .bind(subject_id)
    .bind(receipt.number)
    .bind(subject.key().organization())
    .bind(receipt.command.as_bytes().as_slice())
    .bind(parent_number)
    .bind(parent_state)
    .bind(receipt.result.as_bytes().as_slice())
    .bind(kind)
    .bind(actor_id)
    .bind(delegation_id)
    .bind(on_behalf_of)
    .bind(receipt.accepted_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let (number, state) = split(subject.accepted());
    let changed = sqlx::query(
        r#"
        UPDATE delegation_subject SET accepted_number = $3, accepted_state = $4
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(subject.key().organization())
    .bind(subject_id)
    .bind(number)
    .bind(state)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    all_written(changed.rows_affected(), 1)
}

/// Events in the order they happened.
pub(in crate::store) async fn write_events<M>(
    tx: &mut AuthTx<'_, M>,
    events: &[Event],
) -> AuthResult<()> {
    let (mut ids, mut tenants, mut codes, mut bodies, mut moments) =
        (vec![], vec![], vec![], vec![], vec![]);
    for event in events {
        ids.push(event.id);
        tenants.push(event.what.organization());
        codes.push(event.what.code());
        bodies.push(
            serde_json::to_value(event).map_err(|err| AuthError::Serialization(err.to_string()))?,
        );
        moments.push(event.at);
    }
    sqlx::query(
        r#"
        INSERT INTO event_outbox (id, tenant_id, event, body, at)
        SELECT e.id, e.tenant_id, e.event, e.body, e.at
        FROM unnest($1::uuid[], $2::uuid[], $3::text[], $4::jsonb[], $5::timestamptz[])
             WITH ORDINALITY AS e (id, tenant_id, event, body, at, turn)
        ORDER BY e.turn
        "#,
    )
    .bind(ids)
    .bind(tenants)
    .bind(codes)
    .bind(bodies)
    .bind(moments)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

/// A row that did not change means that somebody went past the lock.
pub(in crate::store) fn all_written(changed: u64, expected: usize) -> AuthResult<()> {
    if usize::try_from(changed).is_ok_and(|changed| changed == expected) {
        return Ok(());
    }
    Err(AuthError::Conflict(
        "the rows have changed meanwhile".to_owned(),
    ))
}

fn decode_subject(row: &PgRow) -> AuthResult<Found> {
    let text = |column| row.try_get::<String, _>(column).map_err(map_pg_err);
    let subject = SubjectRow::restore(
        path_of(row)?,
        text("kind")?,
        text("key")?,
        row.try_get("last_generation").map_err(map_pg_err)?,
        decode_delegation(row)?,
        state_of(row, "accepted_number", "accepted_state")?,
    )
    .map_err(|err| AuthError::Serialization(err.to_string()))?;
    Ok(Found {
        id: row.try_get("subject_id").map_err(map_pg_err)?,
        row: subject,
        membership_id: row.try_get("active_membership_id").map_err(map_pg_err)?,
        now: row.try_get("now").map_err(map_pg_err)?,
    })
}

fn decode_delegation(row: &PgRow) -> AuthResult<Option<Delegation>> {
    let Some(id) = row.try_get("delegation_id").map_err(map_pg_err)? else {
        return Ok(None);
    };
    let kind: String = row.try_get("kind").map_err(map_pg_err)?;
    let key: String = row.try_get("key").map_err(map_pg_err)?;
    let permissions: Vec<String> = row.try_get("permissions").map_err(map_pg_err)?;
    let ended_at: Option<DateTime<Utc>> = row.try_get("ended_at").map_err(map_pg_err)?;
    let reason: Option<String> = row.try_get("reason").map_err(map_pg_err)?;
    let replaced_by: Option<Uuid> = row.try_get("replaced_by").map_err(map_pg_err)?;
    Ok(Some(Delegation {
        id,
        subject: SubjectKey::new(&path_of(row)?, kind, key)
            .map_err(|err| AuthError::Serialization(err.to_string()))?,
        generation: row.try_get("generation").map_err(map_pg_err)?,
        delegator: row.try_get("delegator").map_err(map_pg_err)?,
        agent: row.try_get("agent_id").map_err(map_pg_err)?,
        permissions: permissions.into_iter().collect(),
        issued_at: row.try_get("issued_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        starts_from: state_of(row, "starts_number", "starts_state")?,
        ended: ended_at.zip(reason).map(|(at, reason)| Ending {
            at,
            reason: EndReason::from_stored(&reason, replaced_by),
        }),
    }))
}

fn decode_receipt(row: &PgRow, subject: &SubjectKey) -> AuthResult<Receipt> {
    let id = |column| row.try_get::<Uuid, _>(column).map_err(map_pg_err);
    let kind: String = row.try_get("actor_kind").map_err(map_pg_err)?;
    let actor = match kind.as_str() {
        "person" => Actor::Person {
            person: id("actor_id")?,
        },
        "service" => Actor::Service {
            service: id("actor_id")?,
        },
        "agent" => Actor::Agent {
            agent: id("actor_id")?,
            delegator: id("on_behalf_of")?,
            delegation: id("delegation_id")?,
            generation: row.try_get("generation").map_err(map_pg_err)?,
        },
        "operator" => Actor::Operator {
            key: id("actor_id")?,
        },
        "system" => Actor::System,
        other => {
            return Err(AuthError::Serialization(format!(
                "unknown actor {other:?} of a receipt"
            )));
        }
    };
    Ok(Receipt {
        subject: subject.clone(),
        number: row.try_get("number").map_err(map_pg_err)?,
        command: CommandKey::from(digest(row, "command")?),
        parent: state_of(row, "parent_number", "parent_state")?,
        result: StateKey::from(digest(row, "result")?),
        actor,
        accepted_at: row.try_get("accepted_at").map_err(map_pg_err)?,
    })
}

fn path_of(row: &PgRow) -> AuthResult<PlacePath> {
    let ids: Vec<Uuid> = row.try_get("path").map_err(map_pg_err)?;
    PlacePath::try_from(ids).map_err(|err| AuthError::Serialization(err.to_string()))
}

fn split(state: Option<AcceptedState>) -> (Option<i64>, Option<Vec<u8>>) {
    state
        .map(|state| (state.number, state.state.as_bytes().to_vec()))
        .unzip()
}

fn state_of(row: &PgRow, number: &str, state: &str) -> AuthResult<Option<AcceptedState>> {
    let Some(number) = row.try_get(number).map_err(map_pg_err)? else {
        return Ok(None);
    };
    Ok(Some(AcceptedState {
        number,
        state: StateKey::from(digest(row, state)?),
    }))
}

fn digest(row: &PgRow, column: &str) -> AuthResult<[u8; 32]> {
    let bytes: Vec<u8> = row.try_get(column).map_err(map_pg_err)?;
    bytes
        .try_into()
        .map_err(|_| AuthError::Serialization(format!("{column} is not 32 bytes")))
}
