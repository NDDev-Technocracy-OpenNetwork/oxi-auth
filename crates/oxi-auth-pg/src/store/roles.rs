//! Roles, who holds them, and the rights they give (`RoleStore`).

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use oxi_auth_core::access_key::Warning;
use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditEntry, AuditResult, AuthAuditAction, Detail,
};
use oxi_auth_core::ports::{
    NewAssignment, NewPersonal, RoleActor, RoleChange, RoleStore, StoredRole,
};
use oxi_auth_core::rights::{
    AssignmentRow, Confirmation, HeldRights, Holder, MemberRows, MembershipStatus,
    PermissionCatalog, PersonStatus, PersonalEffect, PersonalRow, PlacePath, PlaceRow, PlaceStatus,
    PlaceTree, Question, RoleRow, Source, Term, check_operator,
};
use oxi_auth_core::{AuthError, AuthResult};
use serde::Deserialize;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use sqlx::{Postgres, Row};
use uuid::Uuid;

use super::PgAuthStore;
use super::audit::record_audit_entry;
use crate::db::{AuthTx, Identity, Tenant, map_pg_err};

mod grant;
mod manage;

pub use grant::{
    assign_role, create_role, edit_role, lift_personal, retire_role, revoke_assignment,
    set_personal,
};

pub(super) use manage::{Promise, broken_promise, keep_promise};
pub use manage::{
    end_member_by, invite_by, move_place_by, resume_member_by, resume_place_by, suspend_member_by,
    suspend_place_by,
};

/// Live assignments of `$holder`. `$1` is the organization, `$4` the moment.
///
/// The role and the place of a row are looked up one by one, by their keys. Joined, they made the
/// planner read every place of the organization: 6 390 pages instead of 81 at 3 100 places.
macro_rules! assignments_of {
    ($holder:literal) => {
        concat!(
            "(SELECT jsonb_agg(jsonb_build_object(
                'id', a.id, 'role', a.role_id, 'is_owner', a.is_owner, 'expires_at', a.expires_at,
                'permissions', (SELECT r.permissions FROM role r
                                WHERE r.tenant_id = $1 AND r.id = a.role_id),
                'path', (SELECT here.path FROM place here
                         WHERE here.tenant_id = $1 AND here.id = a.place_id)))
              FROM role_assignment a
              WHERE a.tenant_id = $1 AND a.",
            $holder,
            " AND a.revoked_at IS NULL AND (a.expires_at IS NULL OR a.expires_at > $4)
             ) AS assignments"
        )
    };
}

/// The places `$3` and everything above them.
///
/// Each lookup uses a `LATERAL (... LIMIT 1)` against the unique `(tenant_id, id)` index so
/// PostgreSQL does not scan every place of a large organization when most organizations are small.
macro_rules! places_asked {
    () => {
        "(SELECT jsonb_agg(jsonb_build_object('path', up.path, 'status', up.status))
          FROM (
              SELECT DISTINCT step.id
              FROM unnest($3::uuid[]) AS asked (id)
              CROSS JOIN LATERAL (
                  SELECT here.path FROM place here
                  WHERE here.tenant_id = $1 AND here.id = asked.id
                  LIMIT 1
              ) AS found
              CROSS JOIN LATERAL unnest(found.path) AS step (id)
          ) AS steps
          CROSS JOIN LATERAL (
              SELECT p.path, p.status FROM place p
              WHERE p.tenant_id = $1 AND p.id = steps.id
              LIMIT 1
          ) AS up
         ) AS places"
    };
}

/// The tenant mode loses sight of somebody whose membership has ended, so the person may be missing
/// next to the membership.
macro_rules! rights_of_member {
    ($which:literal) => {
        concat!(
            "SELECT m.id AS membership_id, m.person_id, m.status, p.status AS person_status, ",
            assignments_of!("membership_id = m.id"),
            ", (SELECT jsonb_agg(jsonb_build_object(
            'id', x.id, 'permission', x.permission, 'effect', x.effect,
            'expires_at', x.expires_at,
            'path', (SELECT here.path FROM place here
                     WHERE here.tenant_id = $1 AND here.id = x.place_id)))
        FROM personal_permission x
        WHERE x.tenant_id = $1 AND x.membership_id = m.id AND x.revoked_at IS NULL
          AND (x.expires_at IS NULL OR x.expires_at > $4)
       ) AS personal, ",
            places_asked!(),
            " FROM (SELECT) AS one
              LEFT JOIN membership m ON m.tenant_id = $1 AND ",
            $which,
            " LEFT JOIN person p ON p.id = m.person_id"
        )
    };
}

pub(crate) const RIGHTS_OF_PERSON: &str = rights_of_member!("m.person_id = $2");
const RIGHTS_OF_MEMBERSHIP: &str = rights_of_member!("m.id = $2");
const RIGHTS_OF_MEMBERS: &str = rights_of_member!("m.id = ANY ($2)");

macro_rules! rights_of_service {
    ($which:literal) => {
        concat!(
            "SELECT s.id, s.status, ",
            assignments_of!("service_client_id = s.id"),
            ", ",
            places_asked!(),
            " FROM (SELECT) AS one
              LEFT JOIN service_client s ON s.tenant_id = $1 AND ",
            $which
        )
    };
}

/// By the `client_id`: the token of a service says nothing else.
const RIGHTS_OF_SERVICE: &str = rights_of_service!("s.client_id = $2");
const RIGHTS_OF_SERVICES: &str = rights_of_service!("s.id = ANY ($2)");

impl RoleStore for PgAuthStore {
    fn catalog(&self) -> Arc<PermissionCatalog> {
        self.db.catalog()
    }

    async fn rights_of(
        &self,
        tenant_id: Uuid,
        person_id: Uuid,
        places: Vec<Uuid>,
        now: DateTime<Utc>,
    ) -> AuthResult<HeldRights> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let held = rights_of(&mut tx, tenant_id, person_id, &places, now).await?;
        tx.commit().await?;
        Ok(held)
    }

    async fn rights_of_service(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        places: Vec<Uuid>,
        now: DateTime<Utc>,
    ) -> AuthResult<HeldRights> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let held = rights_of_service(&mut tx, tenant_id, client_id, &places, now).await?;
        tx.commit().await?;
        Ok(held)
    }

    async fn roles_of(&self, tenant_id: Uuid) -> AuthResult<Vec<StoredRole>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let rows: Vec<(Uuid, String, bool, Vec<String>)> = sqlx::query_as(
            "SELECT id, name, is_owner, permissions FROM role
             WHERE tenant_id = $1 AND retired_at IS NULL ORDER BY lower(name)",
        )
        .bind(tenant_id)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        let role = |(id, name, is_owner, permissions)| StoredRole {
            id,
            name,
            is_owner,
            permissions,
        };
        Ok(rows.into_iter().map(role).collect())
    }

    async fn create_role(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        name: String,
        permissions: Vec<String>,
    ) -> AuthResult<Uuid> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = create_role(&mut tx, actor, &name, &permissions).await;
        tx.finish(result).await
    }

    async fn edit_role(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        role_id: Uuid,
        change: RoleChange,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = edit_role(&mut tx, actor, role_id, &change).await;
        tx.finish(result).await
    }

    async fn retire_role(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        role_id: Uuid,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = retire_role(&mut tx, actor, role_id).await;
        tx.finish(result).await
    }

    async fn assign_role(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        assignment: NewAssignment,
    ) -> AuthResult<Uuid> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = assign_role(&mut tx, actor, &assignment).await;
        tx.finish(result).await
    }

    async fn revoke_assignment(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        assignment_id: Uuid,
    ) -> AuthResult<Option<Warning>> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = revoke_assignment(&mut tx, actor, assignment_id).await;
        tx.finish(result).await
    }

    async fn set_personal(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        personal: NewPersonal,
    ) -> AuthResult<Uuid> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = set_personal(&mut tx, actor, &personal).await;
        tx.finish(result).await
    }

    async fn lift_personal(
        &self,
        tenant_id: Uuid,
        actor: RoleActor,
        personal_id: Uuid,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = lift_personal(&mut tx, actor, personal_id).await;
        tx.finish(result).await
    }
}

/// The person may do this here, and it stays true until the end of the transaction. Otherwise
/// [`AuthError::Denied`], which also goes to the audit log, even though the transaction is undone.
///
/// For a change of the project that depends on the right, inside
/// [`in_tenant`](crate::AuthDb::in_tenant). It enters the queue of the organization itself and
/// takes the time after it. A change of rights waits until the transaction ends, so keep it short.
///
/// ```no_run
/// # use oxi_auth_core::{AuthResult, rights::Confirmation};
/// # use oxi_auth_pg::{AuthDb, store::require};
/// # use uuid::Uuid;
/// # async fn hand_out(auth: &AuthDb, tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
/// #     organization: Uuid, person: Uuid, branch: Uuid) -> AuthResult<()> {
/// // Computed by `oxi_auth_axum::confirmation_of` when the permission needs it.
/// let confirmation = Confirmation::Absent;
/// auth.in_tenant(tx, organization, async |tx| {
///     require(tx, person, "bikes.hand_out", branch, confirmation).await
/// })
/// .await?;
/// // The project writes its own rows in the same transaction.
/// # Ok(())
/// # }
/// ```
pub async fn require(
    tx: &mut AuthTx<'_, Tenant>,
    person_id: Uuid,
    permission: &str,
    place: Uuid,
    confirmation: Confirmation,
) -> AuthResult<Source> {
    let organization = tx.tenant_id();
    tx.rely_on_rights().await?;
    let now = tx.clock().await?;
    let held = rights_of(tx, organization, person_id, &[place], now).await?;
    let question = Question {
        permission,
        place,
        confirmation,
    };
    let answer = held.check(&tx.catalog(), question).granted();
    if let Err(AuthError::Denied(denial)) = &answer {
        let actor = AuditActor::Person { person: person_id };
        let now = held.at;
        let entry = AuditEntry::right_refused(organization, actor, permission, place, denial, now);
        tx.note_refusal(entry);
    }
    answer
}

/// Check that the Operator key is live and `place` belongs to this organization.
///
/// Call before locking rows. A change of rights or Operator keys waits until the project's
/// transaction ends. Expiry is checked at the time of the call.
///
/// Suspended places and confirmations do not stop Operator, and nothing goes to the client's audit
/// log. Returns [`Source::Operator`], which `record_audit_entry` refuses to persist.
pub async fn require_operator(
    tx: &mut AuthTx<'_, Tenant>,
    key_id: Uuid,
    place: Uuid,
) -> AuthResult<Source> {
    let organization = tx.tenant_id();
    tx.rely_on_rights().await?;
    tx.rely_on_operator_keys().await?;
    let now = tx.clock().await?;
    if !tx.operator_key_is_live(key_id, now).await? {
        return Err(AuthError::KeyRefused);
    }
    let ids: Option<Vec<Uuid>> =
        sqlx::query_scalar("SELECT path FROM place WHERE tenant_id = $1 AND id = $2")
            .bind(organization)
            .bind(place)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
    let tree = place_tree_from_path(ids)?;
    check_operator(&tree, place, key_id).granted()
}

pub(super) fn place_tree_from_path(ids: Option<Vec<Uuid>>) -> AuthResult<PlaceTree> {
    let Some(ids) = ids else {
        return Ok(PlaceTree::default());
    };
    let mut rows = Vec::with_capacity(ids.len());
    for len in 1..=ids.len() {
        rows.push(PlaceRow {
            path: path(ids[..len].to_vec())?,
            status: PlaceStatus::Active,
        });
    }
    PlaceTree::new(rows).map_err(|err| AuthError::Serialization(err.to_string()))
}

/// What is needed to say what the person may do at these places.
///
/// Whoever writes on the strength of the answer calls [`AuthTx::rely_on_rights`] first and takes
/// `now` after it: otherwise a role may be taken away between the answer and the write.
pub async fn rights_of<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    person_id: Uuid,
    places: &[Uuid],
    now: DateTime<Utc>,
) -> AuthResult<HeldRights> {
    let row = read(tx, RIGHTS_OF_PERSON, tenant_id, person_id, places, now).await?;
    held_by_member(&row, tenant_id, person_id, now)
}

/// [`rights_of`] by the membership: a delegation names its author this way.
pub async fn rights_of_membership<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    membership_id: Uuid,
    places: &[Uuid],
    now: DateTime<Utc>,
) -> AuthResult<HeldRights> {
    let row = read(
        tx,
        RIGHTS_OF_MEMBERSHIP,
        tenant_id,
        membership_id,
        places,
        now,
    )
    .await?;
    let person_id: Option<Uuid> = row.try_get("person_id").map_err(map_pg_err)?;
    let person_id =
        person_id.ok_or_else(|| AuthError::NotFound("membership not found".to_owned()))?;
    held_by_member(&row, tenant_id, person_id, now)
}

fn held_by_member(
    row: &PgRow,
    tenant_id: Uuid,
    person_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<HeldRights> {
    let status: Option<String> = row.try_get("status").map_err(map_pg_err)?;
    let person: Option<String> = row.try_get("person_status").map_err(map_pg_err)?;
    let rows = MemberRows {
        person_id,
        holder: Holder::Person,
        root: tenant_id,
        person: person.map_or(PersonStatus::Unrecognized, |code| code.as_str().into()),
        membership: status.map_or(MembershipStatus::Absent, |code| code.as_str().into()),
        assignments: list(row, "assignments", AssignmentJson::into_row)?,
        personal: list(row, "personal", PersonalJson::into_row)?,
    };
    Ok(HeldRights {
        rows,
        membership_id: row.try_get("membership_id").map_err(map_pg_err)?,
        places: places_of(row)?,
        at: now,
    })
}

/// [`rights_of`] for a service. It takes part in one organization only, so being switched on is
/// its membership.
pub async fn rights_of_service<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    client_id: &str,
    places: &[Uuid],
    now: DateTime<Utc>,
) -> AuthResult<HeldRights> {
    let row = read(tx, RIGHTS_OF_SERVICE, tenant_id, client_id, places, now).await?;
    held_by_service(&row, tenant_id, now)
}

fn held_by_service(row: &PgRow, tenant_id: Uuid, now: DateTime<Utc>) -> AuthResult<HeldRights> {
    let service_id: Option<Uuid> = row.try_get("id").map_err(map_pg_err)?;
    let service_id =
        service_id.ok_or_else(|| AuthError::NotFound("service not found".to_owned()))?;
    let status: String = row.try_get("status").map_err(map_pg_err)?;
    let rows = MemberRows {
        person_id: service_id,
        holder: Holder::Service,
        root: tenant_id,
        person: PersonStatus::Active,
        membership: if status == "active" {
            MembershipStatus::Active
        } else {
            MembershipStatus::Suspended
        },
        assignments: list(row, "assignments", AssignmentJson::into_row)?,
        personal: Vec::new(),
    };
    Ok(HeldRights {
        rows,
        membership_id: None,
        places: places_of(row)?,
        at: now,
    })
}

/// Members who are owners of the organization now, found by the index of owners.
pub(crate) const OWNERS: &str = "
    SELECT DISTINCT a.membership_id FROM role_assignment a
    WHERE a.tenant_id = $1 AND a.is_owner AND a.revoked_at IS NULL
      AND (a.expires_at IS NULL OR a.expires_at > $2)";

/// Rows of all owners, for the rule that the last one stays.
pub(super) async fn owners_of<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Vec<MemberRows>> {
    let ids = sqlx::query_scalar(OWNERS)
        .bind(tenant_id)
        .bind(now)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
    rows_of_members(tx, tenant_id, ids, now).await
}

async fn rows_of_members<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    memberships: Vec<Uuid>,
    now: DateTime<Utc>,
) -> AuthResult<Vec<MemberRows>> {
    if memberships.is_empty() {
        return Ok(Vec::new());
    }
    let rows = read_all(tx, RIGHTS_OF_MEMBERS, tenant_id, memberships, now).await?;
    rows.iter()
        .map(|row| {
            let person_id = row.try_get("person_id").map_err(map_pg_err)?;
            Ok(held_by_member(row, tenant_id, person_id, now)?.rows)
        })
        .collect()
}

async fn rows_of_services<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    services: Vec<Uuid>,
    now: DateTime<Utc>,
) -> AuthResult<Vec<MemberRows>> {
    if services.is_empty() {
        return Ok(Vec::new());
    }
    let rows = read_all(tx, RIGHTS_OF_SERVICES, tenant_id, services, now).await?;
    rows.iter()
        .map(|row| Ok(held_by_service(row, tenant_id, now)?.rows))
        .collect()
}

async fn read_all<M>(
    tx: &mut AuthTx<'_, M>,
    query: &'static str,
    tenant_id: Uuid,
    holders: Vec<Uuid>,
    now: DateTime<Utc>,
) -> AuthResult<Vec<PgRow>> {
    sqlx::query(query)
        .bind(tenant_id)
        .bind(holders)
        .bind(Vec::<Uuid>::new())
        .bind(now)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)
}

/// Ownership granted by the server itself (e.g. `oxi-auth-server owner give`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GivenOwnership {
    pub tenant_id: Uuid,
    pub person_id: Uuid,
    pub membership_id: Uuid,
    pub assignment_id: Uuid,
}

impl PgAuthStore {
    /// Grant the owner role to an active member via a server command, bypassing the handout rule.
    ///
    /// Refuses with [`AuthError::Conflict`] when the organization already has a working permanent
    /// owner unless `force` is set. Any personal denies on the target membership are lifted in the
    /// same transaction, and an `auth.ownership_given` audit entry is recorded by `system`.
    pub async fn give_ownership_by_server(
        &self,
        tenant_id: Uuid,
        person_id: Uuid,
        force: bool,
    ) -> AuthResult<GivenOwnership> {
        let mut tx = self.db.identity_write().await?;
        let result = give_ownership_by_server(&mut tx, tenant_id, person_id, force).await;
        tx.finish(result).await
    }
}

/// Grant the owner role to an active member from the server command line, inside an identity
/// transaction.
pub async fn give_ownership_by_server(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    person_id: Uuid,
    force: bool,
) -> AuthResult<GivenOwnership> {
    tx.change_rights_of(&BTreeSet::from([tenant_id])).await?;
    let now = tx.clock().await?;
    if !force {
        let has_working_owner: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS (
                SELECT FROM role_assignment a
                JOIN membership m ON m.tenant_id = a.tenant_id AND m.id = a.membership_id
                JOIN person p ON p.id = m.person_id
                WHERE a.tenant_id = $1 AND a.is_owner AND a.revoked_at IS NULL
                  AND a.expires_at IS NULL
                  AND m.status = 'active' AND p.status = 'active'
            )
            "#,
        )
        .bind(tenant_id)
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)?;
        if has_working_owner {
            return Err(AuthError::Conflict(
                "the organization already has an active permanent owner".to_owned(),
            ));
        }
    }
    let found: Option<(Uuid, String, String)> = sqlx::query_as(
        r#"
        SELECT m.id, m.status, p.status
        FROM membership m
        JOIN person p ON p.id = m.person_id
        WHERE m.tenant_id = $1 AND m.person_id = $2
        "#,
    )
    .bind(tenant_id)
    .bind(person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let (membership_id, membership_status, person_status) = found
        .filter(|(_, status, _)| status != "ended")
        .ok_or_else(|| {
            AuthError::NotFound("membership not found in this organization".to_owned())
        })?;
    if membership_status != "active" || person_status != "active" {
        return Err(AuthError::InvalidConfig(
            "the person and membership must be active to receive ownership".to_owned(),
        ));
    }
    let already_owner: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS (
            SELECT FROM role_assignment
            WHERE tenant_id = $1 AND membership_id = $2 AND is_owner
              AND revoked_at IS NULL AND expires_at IS NULL
        )
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .fetch_one(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if already_owner {
        return Err(AuthError::Conflict(
            "the person is a permanent owner already".to_owned(),
        ));
    }
    // An owner never carries personal denies.
    sqlx::query(
        r#"
        UPDATE personal_permission SET revoked_at = $3
        WHERE tenant_id = $1 AND membership_id = $2 AND effect = 'deny' AND revoked_at IS NULL
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let assignment_id = give_ownership(tx, tenant_id, person_id, now).await?;
    sqlx::query(
        r#"
        UPDATE membership SET version = version + 1, updated_at = $3
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let entry = AuditEntry::new(
        tenant_id,
        ActionCode::from(AuthAuditAction::OwnershipGiven),
        AuditResult::Done,
        AuditActor::System,
        now,
    )
    .at_place(tenant_id)
    .done_to(person_id);
    let entry = grant::with_detail(entry, "assignment_id", Detail::Id(assignment_id));
    let entry = grant::with_detail(entry, "membership_id", Detail::Id(membership_id));
    record_audit_entry(tx, &entry).await?;
    Ok(GivenOwnership {
        tenant_id,
        person_id,
        membership_id,
        assignment_id,
    })
}

/// Make a member an owner by a command of the server.
pub(super) async fn give_ownership(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    person_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Uuid> {
    let assignment_id = Uuid::now_v7();
    let result = sqlx::query(
        r#"
        INSERT INTO role_assignment
            (id, tenant_id, membership_id, role_id, is_owner, place_id, created_at)
        SELECT $1, $2, m.id, r.id, TRUE, $2, $4
        FROM membership m JOIN role r ON r.tenant_id = $2 AND r.is_owner
        WHERE m.tenant_id = $2 AND m.person_id = $3
        "#,
    )
    .bind(assignment_id)
    .bind(tenant_id)
    .bind(person_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if result.rows_affected() == 0 {
        return Err(AuthError::NotFound("role not found".to_owned()));
    }
    Ok(assignment_id)
}

/// Revoke every row of a member. The caller stands in the queue of the organization.
pub(super) async fn take_everything<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    for revoke in [
        "UPDATE role_assignment SET revoked_at = $3
         WHERE tenant_id = $1 AND membership_id = $2 AND revoked_at IS NULL",
        "UPDATE personal_permission SET revoked_at = $3
         WHERE tenant_id = $1 AND membership_id = $2 AND revoked_at IS NULL",
    ] {
        sqlx::query(revoke)
            .bind(tenant_id)
            .bind(membership_id)
            .bind(now)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
    }
    Ok(())
}

async fn read<'q, M, H>(
    tx: &mut AuthTx<'_, M>,
    query: &'static str,
    tenant_id: Uuid,
    holder: H,
    places: &'q [Uuid],
    now: DateTime<Utc>,
) -> AuthResult<PgRow>
where
    H: sqlx::Encode<'q, Postgres> + sqlx::Type<Postgres>,
{
    sqlx::query(query)
        .bind(tenant_id)
        .bind(holder)
        .bind(places)
        .bind(now)
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)
}

#[derive(Deserialize)]
pub(super) struct AssignmentJson {
    id: Uuid,
    role: Uuid,
    is_owner: bool,
    permissions: Vec<String>,
    path: Vec<Uuid>,
    expires_at: Option<DateTime<Utc>>,
    /// Only a merge reads closed rows.
    #[serde(default)]
    revoked_at: Option<DateTime<Utc>>,
}

impl AssignmentJson {
    pub(super) fn into_row(self) -> AuthResult<AssignmentRow> {
        Ok(AssignmentRow {
            id: self.id,
            role: RoleRow {
                id: self.role,
                is_owner: self.is_owner,
                permissions: self.permissions,
            },
            place: path(self.path)?,
            term: Term {
                expires_at: self.expires_at,
                revoked_at: self.revoked_at,
            },
        })
    }
}

#[derive(Deserialize)]
pub(super) struct PersonalJson {
    id: Uuid,
    permission: String,
    effect: String,
    path: Vec<Uuid>,
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    revoked_at: Option<DateTime<Utc>>,
}

impl PersonalJson {
    pub(super) fn into_row(self) -> AuthResult<PersonalRow> {
        let effect = match self.effect.as_str() {
            "add" => PersonalEffect::Add,
            "deny" => PersonalEffect::Deny,
            // Skipping it could skip a deny.
            other => {
                return Err(AuthError::Serialization(format!(
                    "unknown effect {other:?} of a personal permission"
                )));
            }
        };
        Ok(PersonalRow {
            id: self.id,
            permission: self.permission,
            effect,
            place: path(self.path)?,
            term: Term {
                expires_at: self.expires_at,
                revoked_at: self.revoked_at,
            },
        })
    }
}

#[derive(Deserialize)]
struct PlaceJson {
    path: Vec<Uuid>,
    status: String,
}

fn places_of(row: &PgRow) -> AuthResult<PlaceTree> {
    let rows = list(row, "places", |place: PlaceJson| {
        Ok(PlaceRow {
            path: path(place.path)?,
            status: place.status.as_str().into(),
        })
    })?;
    PlaceTree::new(rows).map_err(|err| AuthError::Serialization(err.to_string()))
}

/// `NULL` when there is nothing to list.
pub(super) fn list<J, T>(
    row: &PgRow,
    column: &str,
    each: impl Fn(J) -> AuthResult<T>,
) -> AuthResult<Vec<T>>
where
    J: for<'de> Deserialize<'de>,
{
    let items: Option<Json<Vec<J>>> = row.try_get(column).map_err(map_pg_err)?;
    let items = items.map_or_else(Vec::new, |Json(items)| items);
    items.into_iter().map(each).collect()
}

fn path(ids: Vec<Uuid>) -> AuthResult<PlacePath> {
    PlacePath::try_from(ids).map_err(|err| AuthError::Serialization(err.to_string()))
}
