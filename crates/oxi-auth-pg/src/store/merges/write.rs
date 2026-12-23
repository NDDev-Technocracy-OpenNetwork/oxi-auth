//! Writing what was decided. Every value is written only over the one the decision saw there: a row
//! that differs means that somebody went past the locks, and then nothing is written at all.

use chrono::{DateTime, Utc};
use oxi_auth_core::delegation::Cause;
use oxi_auth_core::merge::{
    Binding, Change, Closing, DenyCopy, EntranceKind, Limit, MembershipState, Moved, PersonState,
};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use super::sign_in::write_accounts;
use crate::db::{AuthTx, Identity, map_pg_err};
use crate::store::delegations::{all_written, end_work};

/// Which of the two is written: the reason why work of agents ends.
#[derive(Debug, Clone, Copy)]
pub(super) enum Written {
    Merge,
    Separation,
}

/// What is found by the person who still has the rows: work of agents and stored sessions.
pub(super) async fn close_before(
    tx: &mut AuthTx<'_, Identity>,
    closes: &[Closing],
    written: Written,
) -> AuthResult<()> {
    for closing in closes {
        match *closing {
            Closing::Delegations {
                person,
                organization,
            } => {
                let organizations = match organization {
                    Some(organization) => vec![organization],
                    None => organizations_of(tx, person).await?,
                };
                let cause = match written {
                    Written::Merge => Cause::PersonMerged {
                        person,
                        organization,
                    },
                    Written::Separation => Cause::PersonsSeparated {
                        person,
                        organization,
                    },
                };
                end_work(tx, &organizations, cause).await?;
            }
            Closing::Sessions { .. } | Closing::Codes { .. } => {}
        }
    }
    Ok(())
}

/// What is closed for good at the person, whatever became of their rows.
pub(super) async fn close_after(
    tx: &mut AuthTx<'_, Identity>,
    closes: &[Closing],
    now: DateTime<Utc>,
) -> AuthResult<()> {
    for closing in closes {
        match *closing {
            Closing::Sessions { person } => {
                sqlx::query(
                    "UPDATE person SET security_epoch = security_epoch + 1, updated_at = $2
                     WHERE id = $1",
                )
                .bind(person)
                .bind(now)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
            }
            Closing::Codes { person } => {
                for forget in [
                    "DELETE FROM one_time_values WHERE person_id = $1",
                    "DELETE FROM one_time_codes WHERE person_id = $1",
                    "DELETE FROM totp_pending WHERE person_id = $1",
                ] {
                    sqlx::query(forget)
                        .bind(person)
                        .execute(tx.conn())
                        .await
                        .map_err(map_pg_err)?;
                }
            }
            Closing::Delegations { .. } => {}
        }
    }
    Ok(())
}

async fn organizations_of(tx: &mut AuthTx<'_, Identity>, person: Uuid) -> AuthResult<Vec<Uuid>> {
    sqlx::query_scalar("SELECT tenant_id FROM membership WHERE person_id = $1")
        .bind(person)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)
}

/// Changes of one kind go together: a large merge has thousands of rows and a handful of queries.
#[derive(Default)]
struct Sorted {
    contacts: Entrances,
    accounts: Entrances,
    owners: Pairs,
    states: States,
    assignments: Pairs,
    personal: Pairs,
    /// `(organization, membership)` whose rights change.
    touched: Vec<(Uuid, Uuid)>,
}

#[derive(Default)]
pub(super) struct Entrances {
    pub(super) ids: Vec<Uuid>,
    pub(super) from: Vec<Uuid>,
    pub(super) to: Vec<Uuid>,
    pub(super) was_former: Vec<bool>,
    pub(super) is_former: Vec<bool>,
    was_primary: Vec<bool>,
    is_primary: Vec<bool>,
}

/// A row and what it hangs on before and after, inside an organization.
#[derive(Default)]
struct Pairs {
    ids: Vec<Uuid>,
    organizations: Vec<Uuid>,
    from: Vec<Uuid>,
    to: Vec<Uuid>,
}

#[derive(Default)]
struct States {
    ids: Vec<Uuid>,
    organizations: Vec<Uuid>,
    before: Vec<&'static str>,
    after: Vec<&'static str>,
    changed_before: Vec<DateTime<Utc>>,
    changed_after: Vec<DateTime<Utc>>,
}

impl Pairs {
    fn push(&mut self, id: Uuid, organization: Uuid, moved: Moved<Uuid>) {
        self.ids.push(id);
        self.organizations.push(organization);
        self.from.push(moved.before);
        self.to.push(moved.after);
    }
}

pub(super) async fn write_changes(
    tx: &mut AuthTx<'_, Identity>,
    changes: &[Change],
    now: DateTime<Utc>,
) -> AuthResult<Vec<(Uuid, Uuid)>> {
    let joined_into = changes.iter().find_map(|change| match change {
        Change::PersonStatus { person, status, .. } if status.after != PersonState::Merged => {
            Some(*person)
        }
        _ => None,
    });
    let mut sorted = Sorted::default();
    for change in changes {
        match change {
            Change::PersonStatus {
                person,
                status,
                changed_at,
            } => write_person(tx, *person, *status, *changed_at, joined_into, now).await?,
            Change::Entrance {
                id,
                kind,
                person,
                former,
                primary,
            } => {
                let rows = match kind {
                    EntranceKind::Email | EntranceKind::Phone => &mut sorted.contacts,
                    EntranceKind::External => &mut sorted.accounts,
                };
                rows.ids.push(*id);
                rows.from.push(person.before);
                rows.to.push(person.after);
                rows.was_former.push(former.before);
                rows.is_former.push(former.after);
                rows.was_primary.push(primary.before);
                rows.is_primary.push(primary.after);
            }
            Change::MembershipOwner {
                id,
                organization,
                person,
            } => {
                sorted.owners.push(*id, *organization, *person);
                sorted.touched.push((*organization, *id));
            }
            Change::MembershipStatus {
                id,
                organization,
                status,
                changed_at,
            } => {
                if status.is_changed() {
                    let states = &mut sorted.states;
                    states.ids.push(*id);
                    states.organizations.push(*organization);
                    states.before.push(state_code(status.before));
                    states.after.push(state_code(status.after));
                    states.changed_before.push(changed_at.before);
                    states.changed_after.push(changed_at.after);
                }
                sorted.touched.push((*organization, *id));
            }
            Change::MembershipLimit {
                id,
                organization,
                limit,
            } => {
                if limit.is_changed() {
                    write_limit(tx, *organization, *id, limit).await?;
                    sorted.touched.push((*organization, *id));
                }
            }
            Change::AssignmentOwner {
                id,
                organization,
                membership,
            } => {
                sorted.assignments.push(*id, *organization, *membership);
                sorted.touched.push((*organization, membership.before));
                sorted.touched.push((*organization, membership.after));
            }
            Change::PersonalOwner {
                id,
                organization,
                membership,
            } => {
                sorted.personal.push(*id, *organization, *membership);
                sorted.touched.push((*organization, membership.before));
                sorted.touched.push((*organization, membership.after));
            }
            // Such a record is refused before anything is written.
            Change::Unrecognized(_) => {
                return Err(AuthError::Serialization(
                    "a change only a newer version knows".to_owned(),
                ));
            }
        }
    }
    write_contacts(tx, sorted.contacts).await?;
    write_accounts(tx, sorted.accounts).await?;
    write_owners(tx, sorted.owners).await?;
    write_states(tx, sorted.states).await?;
    write_rights(tx, "role_assignment", sorted.assignments).await?;
    write_rights(tx, "personal_permission", sorted.personal).await?;
    Ok(sorted.touched)
}

async fn write_person(
    tx: &mut AuthTx<'_, Identity>,
    person: Uuid,
    status: Moved<PersonState>,
    changed_at: Moved<DateTime<Utc>>,
    joined_into: Option<Uuid>,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    if !status.is_changed() {
        return Ok(());
    }
    let written = sqlx::query(
        r#"
        UPDATE person
        SET status = $4, status_changed_at = $5, updated_at = $6,
            merged_into = CASE WHEN $4 = 'merged' THEN $7::uuid END
        WHERE id = $1 AND status = $2 AND status_changed_at = $3
        "#,
    )
    .bind(person)
    .bind(person_code(status.before))
    .bind(changed_at.before)
    .bind(person_code(status.after))
    .bind(changed_at.after)
    .bind(now)
    .bind(joined_into)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    all_written(written.rows_affected(), 1)
}

/// There are as many of these as organizations both records take part in, and few change.
async fn write_limit(
    tx: &mut AuthTx<'_, Identity>,
    organization: Uuid,
    membership: Uuid,
    limit: &Limit,
) -> AuthResult<()> {
    let written = match limit {
        Limit::SecondFactor { required } => {
            sqlx::query(
                "UPDATE membership SET requires_second_factor = $4
                 WHERE tenant_id = $1 AND id = $2 AND requires_second_factor = $3",
            )
            .bind(organization)
            .bind(membership)
            .bind(required.before)
            .bind(required.after)
            .execute(tx.conn())
            .await
        }
        Limit::OnlyFromTrusted { required } => {
            sqlx::query(
                "UPDATE membership SET only_from_trusted = $4
                 WHERE tenant_id = $1 AND id = $2 AND only_from_trusted = $3",
            )
            .bind(organization)
            .bind(membership)
            .bind(required.before)
            .bind(required.after)
            .execute(tx.conn())
            .await
        }
        Limit::RecoveryPending { since } => {
            sqlx::query(
                "UPDATE membership SET recovery_pending_since = $4
                 WHERE tenant_id = $1 AND id = $2
                   AND recovery_pending_since IS NOT DISTINCT FROM $3",
            )
            .bind(organization)
            .bind(membership)
            .bind(since.before)
            .bind(since.after)
            .execute(tx.conn())
            .await
        }
    }
    .map_err(map_pg_err)?;
    all_written(written.rows_affected(), 1)
}

async fn write_contacts(tx: &mut AuthTx<'_, Identity>, rows: Entrances) -> AuthResult<()> {
    if rows.ids.is_empty() {
        return Ok(());
    }
    let expected = rows.ids.len();
    let written = sqlx::query(
        r#"
        UPDATE contact c
        SET person_id = n.after_person, is_primary = n.after_primary,
            use = CASE WHEN n.after_former THEN 'former' ELSE 'sign_in' END,
            leaves_at = CASE WHEN n.after_former THEN NULL ELSE c.leaves_at END
        FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::bool[], $5::bool[], $6::bool[],
                    $7::bool[])
             AS n (id, before_person, after_person, before_former, after_former, before_primary,
                   after_primary)
        WHERE c.id = n.id AND c.person_id = n.before_person
          AND c.is_primary = n.before_primary AND (c.use <> 'sign_in') = n.before_former
        "#,
    )
    .bind(rows.ids)
    .bind(rows.from)
    .bind(rows.to)
    .bind(rows.was_former)
    .bind(rows.is_former)
    .bind(rows.was_primary)
    .bind(rows.is_primary)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    all_written(written.rows_affected(), expected)
}

async fn write_owners(tx: &mut AuthTx<'_, Identity>, rows: Pairs) -> AuthResult<()> {
    if rows.ids.is_empty() {
        return Ok(());
    }
    let expected = rows.ids.len();
    let written = sqlx::query(
        r#"
        UPDATE membership m
        SET person_id = n.after, session_epoch = m.session_epoch + 1
        FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::uuid[]) AS n (id, tenant, before, after)
        WHERE m.tenant_id = n.tenant AND m.id = n.id AND m.person_id = n.before
        "#,
    )
    .bind(rows.ids)
    .bind(rows.organizations)
    .bind(rows.from)
    .bind(rows.to)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    all_written(written.rows_affected(), expected)
}

async fn write_states(tx: &mut AuthTx<'_, Identity>, rows: States) -> AuthResult<()> {
    if rows.ids.is_empty() {
        return Ok(());
    }
    let expected = rows.ids.len();
    let written = sqlx::query(
        r#"
        UPDATE membership m
        SET status = n.after, status_changed_at = n.changed_after,
            ended_at = CASE WHEN n.after = 'ended' THEN n.changed_after END,
            session_epoch = m.session_epoch + 1
        FROM unnest($1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::timestamptz[],
                    $6::timestamptz[])
             AS n (id, tenant, before, after, changed_before, changed_after)
        WHERE m.tenant_id = n.tenant AND m.id = n.id
          AND m.status = n.before AND m.status_changed_at = n.changed_before
        "#,
    )
    .bind(rows.ids)
    .bind(rows.organizations)
    .bind(rows.before)
    .bind(rows.after)
    .bind(rows.changed_before)
    .bind(rows.changed_after)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    all_written(written.rows_affected(), expected)
}

/// `table` is one of the two tables of rights, never text from outside.
async fn write_rights(
    tx: &mut AuthTx<'_, Identity>,
    table: &'static str,
    rows: Pairs,
) -> AuthResult<()> {
    if rows.ids.is_empty() {
        return Ok(());
    }
    let expected = rows.ids.len();
    let sql = format!(
        "UPDATE {table} a SET membership_id = n.after
         FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::uuid[]) AS n (id, tenant, before, after)
         WHERE a.id = n.id AND a.tenant_id = n.tenant AND a.membership_id = n.before"
    );
    let written = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(rows.ids)
        .bind(rows.organizations)
        .bind(rows.from)
        .bind(rows.to)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    all_written(written.rows_affected(), expected)
}

/// Whoever remembers the rights of a membership by its version asks again.
pub(super) async fn rights_changed(
    tx: &mut AuthTx<'_, Identity>,
    touched: Vec<(Uuid, Uuid)>,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let (organizations, ids): (Vec<Uuid>, Vec<Uuid>) = touched.into_iter().unzip();
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        r#"
        UPDATE membership m SET version = m.version + 1, updated_at = $3
        FROM (SELECT DISTINCT tenant, id FROM unnest($1::uuid[], $2::uuid[]) AS n (tenant, id)) AS n
        WHERE m.tenant_id = n.tenant AND m.id = n.id
        "#,
    )
    .bind(organizations)
    .bind(ids)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

/// The same deny for the other record. Whoever wrote it and why stays with it.
pub(super) async fn copy_denies(
    tx: &mut AuthTx<'_, Identity>,
    copies: &[DenyCopy],
    now: DateTime<Utc>,
) -> AuthResult<Vec<(Uuid, Uuid)>> {
    if copies.is_empty() {
        return Ok(Vec::new());
    }
    let of = |field: fn(&DenyCopy) -> Uuid| copies.iter().map(field).collect::<Vec<_>>();
    let new: Vec<Uuid> = copies.iter().map(|_| Uuid::now_v7()).collect();
    let written = sqlx::query(
        r#"
        INSERT INTO personal_permission (id, tenant_id, membership_id, permission, effect, place_id,
                                         reason, granted_by, created_at, expires_at)
        SELECT n.id, x.tenant_id, n.membership, x.permission, x.effect, x.place_id,
               x.reason, x.granted_by, $5, x.expires_at
        FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::uuid[])
             AS n (id, original, tenant, membership)
        JOIN personal_permission x ON x.id = n.original AND x.tenant_id = n.tenant
             AND x.effect = 'deny' AND x.revoked_at IS NULL
        "#,
    )
    .bind(new)
    .bind(of(|copy| copy.row))
    .bind(of(|copy| copy.organization))
    .bind(of(|copy| copy.to_membership))
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    all_written(written.rows_affected(), copies.len())?;
    Ok(copies
        .iter()
        .map(|copy| (copy.organization, copy.to_membership))
        .collect())
}

/// Rows given after the merge on a membership that is ended again.
pub(super) async fn revoke_rows(
    tx: &mut AuthTx<'_, Identity>,
    rows: &[Binding],
    now: DateTime<Utc>,
) -> AuthResult<Vec<(Uuid, Uuid)>> {
    let (mut assignments, mut personal) = (vec![], vec![]);
    for row in rows {
        match row {
            Binding::Assignment { id, .. } => assignments.push(*id),
            Binding::Personal { id, .. } => personal.push(*id),
            Binding::Entrance { .. } | Binding::Membership { .. } => {}
        }
    }
    let mut touched = Vec::new();
    for (revoke, ids) in [
        (
            "UPDATE role_assignment SET revoked_at = $2
             WHERE id = ANY ($1) AND revoked_at IS NULL
             RETURNING tenant_id, membership_id",
            assignments,
        ),
        (
            "UPDATE personal_permission SET revoked_at = $2
             WHERE id = ANY ($1) AND revoked_at IS NULL
             RETURNING tenant_id, membership_id",
            personal,
        ),
    ] {
        if ids.is_empty() {
            continue;
        }
        let expected = ids.len();
        let revoked: Vec<(Uuid, Uuid)> = sqlx::query_as(revoke)
            .bind(ids)
            .bind(now)
            .fetch_all(tx.conn())
            .await
            .map_err(map_pg_err)?;
        all_written(u64::try_from(revoked.len()).unwrap_or(u64::MAX), expected)?;
        touched.extend(revoked);
    }
    Ok(touched)
}

const fn person_code(state: PersonState) -> &'static str {
    match state {
        PersonState::Active => "active",
        PersonState::Blocked => "blocked",
        PersonState::Merged => "merged",
    }
}

const fn state_code(state: MembershipState) -> &'static str {
    match state {
        MembershipState::Active => "active",
        MembershipState::Suspended => "suspended",
        MembershipState::Ended => "ended",
    }
}
