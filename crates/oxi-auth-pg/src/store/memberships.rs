//! People at organizations (`MembershipStore`).
//!
//! The organization always stands in the condition of the query, whatever the row rules say. What
//! takes rights away or gives them back first enters the queue of the organization.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{
    AuditActor, AuditCode, AuditEntry, AuditResult, AuthAuditAction, Detail,
};
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::delegation::Cause;
use oxi_auth_core::invitation::{CounterDraft, RegistrationDraft};
use oxi_auth_core::one_time::OneTimeRecord;
use oxi_auth_core::people::{Member, Membership, NewMembership, StartingRole};
use oxi_auth_core::ports::{
    Actor, ByServer, MemberFilter, MemberRoleInfo, MemberSummary, MembershipStore,
};
use oxi_auth_core::rights::{
    HeldRights, MemberRows, MembershipStatus, PersonStatus, Question, Refusal, Source, auth,
};
use oxi_auth_core::{AuthError, AuthResult};
use serde::Deserialize;
use sqlx::Row;
use sqlx::postgres::PgRow;
use sqlx::types::Json;
use uuid::Uuid;

use super::audit::record_audit_entry;
use super::delegations::end_work;
use super::roles::{give_ownership, owners_of, rights_of, rights_of_membership, take_everything};
use super::{PgAuthStore, counter, hold_person};
use crate::db::{AuthTx, Identity, Tenant, map_pg_err};

/// Maximum members returned by one [`MembershipStore::members_page`] call.
const MAX_MEMBERS_PAGE: u16 = 500;

/// Columns of [`decode_member`], from `membership m` and `person p`.
macro_rules! select_member {
    ($rest:literal) => {
        concat!(
            "SELECT m.tenant_id, m.id AS membership_id, m.person_id, m.status, m.version, \
             m.session_epoch, m.requires_second_factor, m.only_from_trusted, \
             m.recovery_pending_since, \
             p.status AS person_status, p.display_name, p.locale, p.security_epoch ",
            $rest
        )
    };
}
pub(super) use select_member;

/// Columns of [`decode_summary`], using `LEFT JOIN person` so ended memberships remain readable
/// (with personal fields hidden by RLS) and fetching live role assignments in one query.
macro_rules! select_member_summary {
    ($now:literal, $rest:literal) => {
        concat!(
            "SELECT m.tenant_id, m.id AS membership_id, m.person_id, m.status, m.version, \
             m.session_epoch, m.requires_second_factor, m.only_from_trusted, \
             m.recovery_pending_since, \
             p.status AS person_status, \
             p.display_name, p.locale, p.security_epoch, \
             (SELECT jsonb_agg(jsonb_build_object( \
                 'assignment_id', a.id, \
                 'role_id', a.role_id, \
                 'role_name', (SELECT r.name FROM role r WHERE r.tenant_id = $1 AND r.id = a.role_id), \
                 'is_owner', a.is_owner, \
                 'place_id', a.place_id, \
                 'expires_at', a.expires_at \
             ) ORDER BY a.created_at, a.id) \
              FROM role_assignment a \
              WHERE a.tenant_id = m.tenant_id AND a.membership_id = m.id \
                AND a.revoked_at IS NULL AND (a.expires_at IS NULL OR a.expires_at > ",
            $now,
            ")) AS assignments ",
            $rest
        )
    };
}

impl MembershipStore for PgAuthStore {
    async fn find_member(&self, tenant_id: Uuid, person_id: Uuid) -> AuthResult<Option<Member>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let member = member_of(&mut tx, tenant_id, person_id).await?;
        tx.commit().await?;
        Ok(member)
    }

    async fn find_member_by_id(
        &self,
        tenant_id: Uuid,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<MemberSummary>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let row = sqlx::query(select_member_summary!(
            "$3",
            "FROM membership m
             LEFT JOIN person p ON p.id = m.person_id
             WHERE m.tenant_id = $1 AND m.id = $2"
        ))
        .bind(tenant_id)
        .bind(membership_id)
        .bind(now)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        row.as_ref().map(decode_summary).transpose()
    }

    async fn list_members(
        &self,
        tenant_id: Uuid,
        filter: MemberFilter,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<MemberSummary>> {
        let status_filter: Option<&'static str> = match filter.status {
            None => None,
            Some(MembershipStatus::Active) => Some("active"),
            Some(MembershipStatus::Suspended) => Some("suspended"),
            Some(MembershipStatus::Ended) => Some("ended"),
            Some(MembershipStatus::Absent | MembershipStatus::Unrecognized) => {
                return Ok(Vec::new());
            }
        };
        if let Some(places) = &filter.places
            && places.is_empty()
        {
            return Ok(Vec::new());
        }
        let limit = i64::from(filter.limit.clamp(1, 201));
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let rows = sqlx::query(select_member_summary!(
            "$4",
            "FROM membership m
             LEFT JOIN person p ON p.id = m.person_id
             WHERE m.tenant_id = $1
               AND m.id > $2
               AND (($5::text IS NULL AND m.status IN ('active', 'suspended'))
                    OR m.status = $5)
               AND ($6::uuid[] IS NULL
                    OR EXISTS (
                        SELECT FROM role_assignment a
                        WHERE a.tenant_id = m.tenant_id AND a.membership_id = m.id
                          AND a.revoked_at IS NULL
                          AND (a.expires_at IS NULL OR a.expires_at > $4)
                          AND a.place_id = ANY ($6)
                    )
                    OR EXISTS (
                        SELECT FROM personal_permission x
                        WHERE x.tenant_id = m.tenant_id AND x.membership_id = m.id
                          AND x.revoked_at IS NULL
                          AND (x.expires_at IS NULL OR x.expires_at > $4)
                          AND x.place_id = ANY ($6)
                    ))
             ORDER BY m.tenant_id, m.id
             LIMIT $3"
        ))
        .bind(tenant_id)
        .bind(filter.after.unwrap_or(Uuid::nil()))
        .bind(limit)
        .bind(now)
        .bind(status_filter)
        .bind(filter.places)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.iter().map(decode_summary).collect()
    }

    async fn find_member_by_contact(
        &self,
        tenant_id: Uuid,
        contact: &Contact,
    ) -> AuthResult<Option<Member>> {
        let mut tx = self.db.identity_read().await?;
        let row = sqlx::query(select_member!(
            "FROM contact c
             JOIN person p ON p.id = c.person_id
             JOIN membership m ON m.person_id = p.id AND m.tenant_id = $1
             WHERE c.kind = $2 AND c.value_key = $3 AND c.verified_at IS NOT NULL
               AND c.use = 'sign_in'"
        ))
        .bind(tenant_id)
        .bind(contact.kind().as_str())
        .bind(contact.key())
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        row.as_ref().map(decode_member).transpose()
    }

    async fn add_member(
        &self,
        person_id: Uuid,
        membership: NewMembership,
        now: DateTime<Utc>,
    ) -> AuthResult<Member> {
        let mut tx = self.db.identity_write().await?;
        let member = add_member(&mut tx, person_id, membership, now).await;
        tx.finish(member).await
    }

    async fn suspend_member(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = suspend_member(&mut tx, by, membership_id, now).await;
        tx.finish(result).await
    }

    async fn suspend_member_as(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = suspend_member_as(&mut tx, actor, membership_id, now).await;
        tx.finish(result).await
    }

    async fn resume_member(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = resume_member(&mut tx, by, membership_id, now).await;
        tx.finish(result).await
    }

    async fn resume_member_as(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = resume_member_as(&mut tx, actor, membership_id, now).await;
        tx.finish(result).await
    }

    async fn end_member(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = end_member(&mut tx, by, membership_id, now).await;
        tx.finish(result).await
    }

    async fn end_member_as(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = end_member_as(&mut tx, tenant_id, actor, membership_id, now).await;
        tx.finish(result).await
    }

    async fn sign_out_here(
        &self,
        tenant_id: Uuid,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = sign_out_here(&mut tx, tenant_id, membership_id, now).await;
        tx.finish(result).await
    }

    async fn sign_out_member_as(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = sign_out_member_as(&mut tx, actor, membership_id, now).await;
        tx.finish(result).await
    }

    async fn members_page(
        &self,
        tenant_id: Uuid,
        after: Option<Uuid>,
        limit: u16,
    ) -> AuthResult<Vec<Member>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let rows = sqlx::query(select_member!(
            "FROM membership m
             JOIN person p ON p.id = m.person_id
             WHERE m.tenant_id = $1 AND m.id > $2
             ORDER BY m.tenant_id, m.id
             LIMIT $3"
        ))
        .bind(tenant_id)
        .bind(after.unwrap_or(Uuid::nil()))
        .bind(i64::from(limit.clamp(1, MAX_MEMBERS_PAGE)))
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.iter().map(decode_member).collect()
    }

    async fn memberships_of(&self, person_id: Uuid) -> AuthResult<Vec<Membership>> {
        let mut tx = self.db.identity_read().await?;
        let rows = sqlx::query(
            "SELECT tenant_id, id, status FROM membership WHERE person_id = $1 ORDER BY tenant_id, id",
        )
            .bind(person_id)
            .fetch_all(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.iter()
            .map(|row| {
                let status: String = row.try_get("status").map_err(map_pg_err)?;
                Ok(Membership {
                    tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
                    membership_id: row.try_get("id").map_err(map_pg_err)?,
                    status: status.as_str().into(),
                })
            })
            .collect()
    }
}

/// The member, active or suspended. The tenant mode loses sight of a person whose membership has
/// ended, the identity mode does not.
pub(crate) async fn member_of<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    person_id: Uuid,
) -> AuthResult<Option<Member>> {
    let row = sqlx::query(select_member!(
        "FROM membership m
         JOIN person p ON p.id = m.person_id
         WHERE m.tenant_id = $1 AND m.person_id = $2"
    ))
    .bind(tenant_id)
    .bind(person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    row.as_ref().map(decode_member).transpose()
}

/// Let an existing person in. Only the identity mode can do it: an organization must not write a
/// stranger into its own people.
///
/// It does not wait in the queue of the organization: nobody can rely on the rights of somebody
/// who is not a member yet, and people who sign up at once would stand in line.
pub async fn add_member(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    membership: NewMembership,
    now: DateTime<Utc>,
) -> AuthResult<Member> {
    hold_person(tx, person_id).await?;
    let tenant_id = membership.tenant_id;
    // Somebody who left comes back: the same row, a new start.
    let result = sqlx::query(
        r#"
        INSERT INTO membership (id, tenant_id, person_id, requires_second_factor,
                                status_changed_at, created_at, updated_at)
        VALUES ($1, $2, $3, $4, $5, $5, $5)
        ON CONFLICT (tenant_id, person_id) DO UPDATE
        SET status = 'active', status_changed_at = EXCLUDED.status_changed_at, ended_at = NULL,
            version = membership.version + 1, session_epoch = membership.session_epoch + 1,
            requires_second_factor = EXCLUDED.requires_second_factor,
            recovery_pending_since = NULL, updated_at = EXCLUDED.updated_at
        WHERE membership.status = 'ended'
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(person_id)
    .bind(membership.requires_second_factor)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if result.rows_affected() == 0 {
        return Err(AuthError::Conflict(
            "the person is a member already".to_owned(),
        ));
    }
    if membership.role == Some(StartingRole::OwnerByServer) {
        let _ = give_ownership(tx, tenant_id, person_id, now).await?;
    }
    member_of(tx, tenant_id, person_id)
        .await?
        .ok_or_else(|| AuthError::NotFound("membership not found".to_owned()))
}

/// Stop the person here for a while, end their sessions here and the work of their agents.
pub async fn suspend_member(
    tx: &mut AuthTx<'_, Tenant>,
    _: ByServer,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    keep_an_owner(tx, tenant_id, membership_id).await?;
    let person: Option<Uuid> = sqlx::query_scalar(
        r#"
        UPDATE membership
        SET status = 'suspended', status_changed_at = $3, version = version + 1,
            session_epoch = session_epoch + 1, updated_at = $3
        WHERE tenant_id = $1 AND id = $2 AND status IN ('active', 'suspended')
        RETURNING person_id
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let cause = Cause::MembershipSuspended {
        person: person.ok_or_else(missing)?,
        organization: tenant_id,
    };
    end_work(tx, &[tenant_id], cause).await
}

/// Bring a suspended member back.
pub async fn resume_member(
    tx: &mut AuthTx<'_, Tenant>,
    _: ByServer,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    tx.change_rights().await?;
    let result = sqlx::query(
        r#"
        UPDATE membership
        SET status = 'active', status_changed_at = $3, version = version + 1, updated_at = $3
        WHERE tenant_id = $1 AND id = $2 AND status IN ('active', 'suspended')
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    found(result.rows_affected())
}

/// End the membership and take away its roles, additions, and denies, also the temporary ones: a
/// new invitation does not bring them back.
pub async fn end_member(
    tx: &mut AuthTx<'_, Tenant>,
    _: ByServer,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    keep_an_owner(tx, tenant_id, membership_id).await?;
    let person: Option<Uuid> = sqlx::query_scalar(
        r#"
        UPDATE membership
        SET status = 'ended', status_changed_at = $3, ended_at = COALESCE(ended_at, $3),
            version = version + 1, session_epoch = session_epoch + 1, updated_at = $3
        WHERE tenant_id = $1 AND id = $2
        RETURNING person_id
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let cause = Cause::MembershipEnded {
        person: person.ok_or_else(missing)?,
        organization: tenant_id,
    };
    end_work(tx, &[tenant_id], cause).await?;
    take_everything(tx, tenant_id, membership_id, now).await
}

/// End the sessions of the person at this organization only.
pub async fn sign_out_here<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let result = sqlx::query(
        r#"
        UPDATE membership SET session_epoch = session_epoch + 1, updated_at = $3
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    found(result.rows_affected())
}

struct ManageContext {
    tenant_id: Uuid,
    actor_person_id: Uuid,
    session_id: Option<Uuid>,
    membership_id: Uuid,
    now: DateTime<Utc>,
    actor_held: HeldRights,
    target_held: HeldRights,
    owners: Vec<MemberRows>,
    source: Source,
}

async fn open_manage<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    actor: Actor,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<ManageContext> {
    let actor_held = rights_of(tx, tenant_id, actor.person_id, &[tenant_id], now).await?;
    let catalog = tx.catalog();
    let question = Question {
        permission: auth::MEMBERS_MANAGE,
        place: tenant_id,
        confirmation: actor.confirmation,
    };
    let source = match actor_held.check(&catalog, question).granted() {
        Ok(source) => source,
        Err(AuthError::Denied(denial)) => {
            let entry = AuditEntry::right_refused(
                tenant_id,
                AuditActor::Person {
                    person: actor.person_id,
                },
                auth::MEMBERS_MANAGE,
                tenant_id,
                &denial,
                now,
            )
            .in_session(actor.session);
            tx.note_refusal(entry);
            return Err(AuthError::Denied(denial));
        }
        Err(err) => return Err(err),
    };
    let target_held = rights_of_membership(tx, tenant_id, membership_id, &[], now).await?;
    if target_held.rows.membership == MembershipStatus::Ended {
        return Err(missing());
    }
    let owners = owners_of(tx, tenant_id, now).await?;
    Ok(ManageContext {
        tenant_id,
        actor_person_id: actor.person_id,
        session_id: actor.session,
        membership_id,
        now,
        actor_held,
        target_held,
        owners,
        source,
    })
}

async fn suspend_member_as(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    tx.change_rights().await?;
    let ctx = open_manage(tx, tenant_id, actor, membership_id, now).await?;
    let mut after = ctx.target_held.rows.clone();
    after.membership = MembershipStatus::Suspended;
    judge_member_change(tx, &ctx, &after)?;
    check_keep_an_owner(tx, tenant_id, membership_id)
        .await
        .inspect_err(|err| {
            note_manage_refusal(tx, &ctx, err.code());
        })?;
    let person: Option<Uuid> = sqlx::query_scalar(
        r#"
        UPDATE membership
        SET status = 'suspended', status_changed_at = $3, version = version + 1,
            session_epoch = session_epoch + 1, updated_at = $3
        WHERE tenant_id = $1 AND id = $2 AND status IN ('active', 'suspended')
        RETURNING person_id
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let person = person.ok_or_else(missing)?;
    close_member_sessions(tx, tenant_id, membership_id, "membership_suspended", now).await?;
    let cause = Cause::MembershipSuspended {
        person,
        organization: tenant_id,
    };
    end_work(tx, &[tenant_id], cause).await?;
    record_manage_audit(tx, &ctx, AuthAuditAction::MemberSuspended, person).await
}

async fn resume_member_as(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    tx.change_rights().await?;
    let ctx = open_manage(tx, tenant_id, actor, membership_id, now).await?;
    let mut after = ctx.target_held.rows.clone();
    after.membership = MembershipStatus::Active;
    judge_member_change(tx, &ctx, &after)?;
    let result = sqlx::query(
        r#"
        UPDATE membership
        SET status = 'active', status_changed_at = $3, version = version + 1, updated_at = $3
        WHERE tenant_id = $1 AND id = $2 AND status IN ('active', 'suspended')
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    found(result.rows_affected())?;
    record_manage_audit(
        tx,
        &ctx,
        AuthAuditAction::MemberResumed,
        ctx.target_held.rows.person_id,
    )
    .await
}

async fn end_member_as(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    actor: Actor,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    tx.change_rights_of(&BTreeSet::from([tenant_id])).await?;
    let ctx = open_manage(tx, tenant_id, actor, membership_id, now).await?;
    let mut after = ctx.target_held.rows.clone();
    after.membership = MembershipStatus::Ended;
    after.assignments.clear();
    after.personal.clear();
    judge_member_change(tx, &ctx, &after)?;
    check_keep_an_owner(tx, tenant_id, membership_id)
        .await
        .inspect_err(|err| {
            note_manage_refusal(tx, &ctx, err.code());
        })?;
    let person: Option<Uuid> = sqlx::query_scalar(
        r#"
        UPDATE membership
        SET status = 'ended', status_changed_at = $3, ended_at = COALESCE(ended_at, $3),
            version = version + 1, session_epoch = session_epoch + 1, updated_at = $3
        WHERE tenant_id = $1 AND id = $2 AND status <> 'ended'
        RETURNING person_id
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let person = person.ok_or_else(missing)?;
    close_member_sessions(tx, tenant_id, membership_id, "membership_ended", now).await?;
    let cause = Cause::MembershipEnded {
        person,
        organization: tenant_id,
    };
    end_work(tx, &[tenant_id], cause).await?;
    take_everything(tx, tenant_id, membership_id, now).await?;
    revoke_open_invitations_for_person(tx, tenant_id, person, now).await?;
    record_manage_audit(tx, &ctx, AuthAuditAction::MemberEnded, person).await
}

/// Revoke every open invitation and roleless counter onboarding draft of `tenant_id` addressed to
/// any verified email contact of `person`, and remove their unfinished registration drafts in the
/// same transaction so an old link cannot resurrect an ended membership.
async fn revoke_open_invitations_for_person(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    person_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT value_key FROM contact
         WHERE person_id = $1 AND kind = 'email' AND verified_at IS NOT NULL",
    )
    .bind(person_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if keys.is_empty() {
        return Ok(());
    }
    let contact_keys: BTreeSet<String> = keys.into_iter().collect();
    let open: Vec<(Uuid, String)> = sqlx::query_as(
        r#"
        SELECT id, email FROM invitation
        WHERE tenant_id = $1 AND accepted_at IS NULL AND revoked_at IS NULL AND email IS NOT NULL
        "#,
    )
    .bind(tenant_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let matching: Vec<Uuid> = open
        .into_iter()
        .filter_map(|(id, raw)| {
            Email::parse(&raw)
                .ok()
                .filter(|parsed| contact_keys.contains(parsed.key()))
                .map(|_| id)
        })
        .collect();
    if !matching.is_empty() {
        sqlx::query(
            r#"
            UPDATE invitation SET revoked_at = $3, email = NULL, locale = NULL
            WHERE tenant_id = $1 AND id = ANY ($2) AND accepted_at IS NULL AND revoked_at IS NULL
            "#,
        )
        .bind(tenant_id)
        .bind(&matching)
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        let draft_hashes: Vec<String> = matching
            .iter()
            .map(|id| RegistrationDraft::id_hash(*id))
            .collect();
        sqlx::query("DELETE FROM one_time_values WHERE kind = $1 AND id_hash = ANY ($2)")
            .bind(RegistrationDraft::KIND)
            .bind(draft_hashes)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
    }

    let open_counters: Vec<(String, Option<String>)> = sqlx::query_as(
        r#"
        SELECT id_hash, payload ->> 'email'
        FROM one_time_values
        WHERE kind = $1 AND tenant_id = $2
        "#,
    )
    .bind(CounterDraft::KIND)
    .bind(tenant_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let matching_counters: Vec<String> = open_counters
        .into_iter()
        .filter_map(|(id_hash, raw)| {
            raw.and_then(|email| Email::parse(&email).ok())
                .filter(|parsed| contact_keys.contains(parsed.key()))
                .map(|_| id_hash)
        })
        .collect();
    if !matching_counters.is_empty() {
        sqlx::query(
            "DELETE FROM one_time_values WHERE kind = $1 AND tenant_id = $2 AND id_hash = ANY ($3)",
        )
        .bind(CounterDraft::KIND)
        .bind(tenant_id)
        .bind(matching_counters)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    }
    Ok(())
}

async fn sign_out_member_as(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    tx.change_rights().await?;
    let ctx = open_manage(tx, tenant_id, actor, membership_id, now).await?;
    let target_person = ctx.target_held.rows.person_id;
    if target_person == actor.person_id {
        note_manage_refusal(tx, &ctx, Refusal::OwnRights.code());
        return Err(Refusal::OwnRights.into());
    }
    let is_owner = |rows: &MemberRows| {
        rows.assignments
            .iter()
            .any(|row| row.role.is_owner && row.term.is_live(now) && row.place.is_root())
    };
    if is_owner(&ctx.target_held.rows) && !is_owner(&ctx.actor_held.rows) {
        note_manage_refusal(tx, &ctx, Refusal::OnlyOwner.code());
        return Err(Refusal::OnlyOwner.into());
    }
    let result = sqlx::query(
        r#"
        UPDATE membership SET session_epoch = session_epoch + 1, updated_at = $3
        WHERE tenant_id = $1 AND id = $2 AND status <> 'ended'
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    found(result.rows_affected())?;
    close_member_sessions(tx, tenant_id, membership_id, "member_signed_out", now).await?;
    record_manage_audit(tx, &ctx, AuthAuditAction::MemberSignedOut, target_person).await
}

/// Lock Order 5 (after membership 3, before delegation subject 6): mark live sessions of this
/// membership closed in this organization only.
async fn close_member_sessions<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    membership_id: Uuid,
    reason: &str,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    sqlx::query(
        r#"
        UPDATE session SET revoked_at = $3, revoke_reason = $4
        WHERE tenant_id = $1 AND membership_id = $2 AND revoked_at IS NULL
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .bind(now)
    .bind(reason)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

fn judge_member_change<M>(
    tx: &mut AuthTx<'_, M>,
    ctx: &ManageContext,
    after: &MemberRows,
) -> AuthResult<()> {
    let catalog = tx.catalog();
    if let Err(refusal) =
        ctx.actor_held
            .rights(&catalog)
            .may_change_member(&ctx.target_held.rows, after, &ctx.owners)
    {
        note_manage_refusal(tx, ctx, refusal.code());
        return Err(refusal.into());
    }
    Ok(())
}

/// Whether `$2` owns the organization for good, whether they work, and whether somebody else does
/// each of the two. Found by the index of owners, not among all members.
pub(crate) const PERMANENT_OWNERS: &str = r#"
SELECT COALESCE(bool_or(a.membership_id = $2), FALSE),
       COALESCE(bool_or(a.membership_id = $2 AND p.status = 'active'), FALSE),
       COALESCE(bool_or(a.membership_id <> $2), FALSE),
       COALESCE(bool_or(a.membership_id <> $2 AND p.status = 'active'), FALSE)
FROM role_assignment a
JOIN membership m ON m.tenant_id = a.tenant_id AND m.id = a.membership_id
JOIN person p ON p.id = m.person_id
WHERE a.tenant_id = $1 AND a.is_owner AND a.revoked_at IS NULL AND a.expires_at IS NULL
  AND m.status = 'active' AND p.status IN ('active', 'blocked', 'leaving')
"#;

/// Refuse a change after which nobody owns the organization for good. Changes of one organization go
/// one by one: two owners who send each other away at the same moment must not both succeed.
///
/// An owner who works may go only if another one works too. An owner who is blocked, or is about to
/// be erased and may still come back, does not count for them. But the last of those stays as well:
/// otherwise nobody would be left once the block is lifted.
async fn keep_an_owner(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    membership_id: Uuid,
) -> AuthResult<()> {
    tx.change_rights().await?;
    check_keep_an_owner(tx, tenant_id, membership_id).await
}

async fn check_keep_an_owner<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    membership_id: Uuid,
) -> AuthResult<()> {
    let (is_owner, works, is_another, another_works): (bool, bool, bool, bool) =
        sqlx::query_as(PERMANENT_OWNERS)
            .bind(tenant_id)
            .bind(membership_id)
            .fetch_one(tx.conn())
            .await
            .map_err(map_pg_err)?;
    let stays = if works { another_works } else { is_another };
    if is_owner && !stays {
        return Err(AuthError::LastOwnerGuard);
    }
    Ok(())
}

fn found(rows: u64) -> AuthResult<()> {
    if rows == 0 {
        return Err(missing());
    }
    Ok(())
}

fn missing() -> AuthError {
    AuthError::NotFound("membership not found".to_owned())
}

fn audit_code(code: &str) -> AuditCode {
    AuditCode::try_from(code).unwrap_or_else(|_| AuditCode::unreadable())
}

fn note_manage_refusal<M>(tx: &mut AuthTx<'_, M>, ctx: &ManageContext, reason: &str) {
    let entry = AuditEntry::new(
        ctx.tenant_id,
        AuthAuditAction::RightsChangeRefused.into(),
        AuditResult::Refused,
        AuditActor::Person {
            person: ctx.actor_person_id,
        },
        ctx.now,
    )
    .in_session(ctx.session_id)
    .on_ground(audit_code(auth::MEMBERS_MANAGE), ctx.source)
    .because(audit_code(reason))
    .at_place(ctx.tenant_id)
    .done_to(ctx.target_held.rows.person_id);
    let entry = entry
        .clone()
        .with_detail(audit_code("membership_id"), Detail::Id(ctx.membership_id))
        .unwrap_or(entry);
    tx.note_refusal(entry);
}

async fn record_manage_audit<M>(
    tx: &mut AuthTx<'_, M>,
    ctx: &ManageContext,
    action: AuthAuditAction,
    target_person: Uuid,
) -> AuthResult<()> {
    let entry = AuditEntry::new(
        ctx.tenant_id,
        action.into(),
        AuditResult::Done,
        AuditActor::Person {
            person: ctx.actor_person_id,
        },
        ctx.now,
    )
    .in_session(ctx.session_id)
    .on_ground(audit_code(auth::MEMBERS_MANAGE), ctx.source)
    .at_place(ctx.tenant_id)
    .done_to(target_person);
    let entry = entry
        .clone()
        .with_detail(audit_code("membership_id"), Detail::Id(ctx.membership_id))
        .unwrap_or(entry);
    record_audit_entry(tx, &entry).await
}

#[derive(Deserialize)]
struct MemberRoleJson {
    assignment_id: Uuid,
    role_id: Uuid,
    role_name: String,
    is_owner: bool,
    place_id: Uuid,
    expires_at: Option<DateTime<Utc>>,
}

fn decode_summary(row: &PgRow) -> AuthResult<MemberSummary> {
    let status: String = row.try_get("status").map_err(map_pg_err)?;
    let person_status: Option<String> = row.try_get("person_status").map_err(map_pg_err)?;
    let security_epoch: Option<i64> = row.try_get("security_epoch").map_err(map_pg_err)?;
    let person_epoch = match security_epoch {
        Some(value) => u64::try_from(value)
            .map_err(|_| AuthError::Serialization("negative security_epoch".to_owned()))?,
        None => 0,
    };
    let member = Member {
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        membership_id: row.try_get("membership_id").map_err(map_pg_err)?,
        person_id: row.try_get("person_id").map_err(map_pg_err)?,
        status: status.as_str().into(),
        person_status: person_status
            .map_or(PersonStatus::Unrecognized, |code| code.as_str().into()),
        display_name: row.try_get("display_name").map_err(map_pg_err)?,
        locale: row.try_get("locale").map_err(map_pg_err)?,
        version: counter(row, "version")?,
        session_epoch: counter(row, "session_epoch")?,
        person_epoch,
        requires_second_factor: row.try_get("requires_second_factor").map_err(map_pg_err)?,
        only_from_trusted: row.try_get("only_from_trusted").map_err(map_pg_err)?,
        recovery_pending_since: row.try_get("recovery_pending_since").map_err(map_pg_err)?,
    };
    let assignments: Option<Json<Vec<MemberRoleJson>>> =
        row.try_get("assignments").map_err(map_pg_err)?;
    let assignments = assignments
        .map_or_else(Vec::new, |Json(items)| items)
        .into_iter()
        .map(|item| MemberRoleInfo {
            assignment_id: item.assignment_id,
            role_id: item.role_id,
            role_name: item.role_name,
            is_owner: item.is_owner,
            place_id: item.place_id,
            expires_at: item.expires_at,
        })
        .collect();
    Ok(MemberSummary {
        member,
        assignments,
    })
}

pub(super) fn decode_member(row: &PgRow) -> AuthResult<Member> {
    let status: String = row.try_get("status").map_err(map_pg_err)?;
    let person_status: String = row.try_get("person_status").map_err(map_pg_err)?;
    Ok(Member {
        tenant_id: row.try_get("tenant_id").map_err(map_pg_err)?,
        membership_id: row.try_get("membership_id").map_err(map_pg_err)?,
        person_id: row.try_get("person_id").map_err(map_pg_err)?,
        status: status.as_str().into(),
        person_status: person_status.as_str().into(),
        display_name: row.try_get("display_name").map_err(map_pg_err)?,
        locale: row.try_get("locale").map_err(map_pg_err)?,
        version: counter(row, "version")?,
        session_epoch: counter(row, "session_epoch")?,
        person_epoch: counter(row, "security_epoch")?,
        requires_second_factor: row.try_get("requires_second_factor").map_err(map_pg_err)?,
        only_from_trusted: row.try_get("only_from_trusted").map_err(map_pg_err)?,
        recovery_pending_since: row.try_get("recovery_pending_since").map_err(map_pg_err)?,
    })
}
