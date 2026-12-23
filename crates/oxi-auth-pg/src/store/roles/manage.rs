//! Members, invitations, and places changed by somebody, under the rule of handing out.
//!
//! The operations of the same names in `memberships` and `places` ask nobody. They are for the
//! server itself: a merge, an erasure, a project that describes its own places.

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{AuthAuditAction, Detail};
use oxi_auth_core::invitation::NewInvitation;
use oxi_auth_core::ports::{Actor, ByServer, ManagementStore, RoleHolder};
use oxi_auth_core::rights::{Confirmation, MemberRows, MembershipStatus, Question, Refusal, auth};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use super::grant::{Desk, MOST_WEARERS, holder_of, invited, newcomer, role_of, with_detail};
use super::{owners_of, rights_of_membership, rows_of_members, rows_of_services};
use crate::db::{AuthTx, Identity, Tenant, map_pg_err};
use crate::store::{
    PgAuthStore, end_member, invite, move_place, resume_member, resume_place, suspend_member,
    suspend_place,
};

impl ManagementStore for PgAuthStore {
    async fn suspend_member_by(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = suspend_member_by(&mut tx, actor, membership_id).await;
        tx.finish(result).await
    }

    async fn resume_member_by(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = resume_member_by(&mut tx, actor, membership_id).await;
        tx.finish(result).await
    }

    async fn end_member_by(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = end_member_by(&mut tx, actor, membership_id).await;
        tx.finish(result).await
    }

    async fn invite_by(&self, actor: Actor, invitation: NewInvitation) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(invitation.tenant_id).await?;
        let result = invite_by(&mut tx, actor, &invitation).await;
        tx.finish(result).await
    }

    async fn move_place_by(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        place_id: Uuid,
        under: Uuid,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = move_place_by(&mut tx, actor, place_id, under).await;
        tx.finish(result).await
    }

    async fn suspend_place_by(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        place_id: Uuid,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = suspend_place_by(&mut tx, actor, place_id).await;
        tx.finish(result).await
    }

    async fn resume_place_by(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        place_id: Uuid,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = resume_place_by(&mut tx, actor, place_id).await;
        tx.finish(result).await
    }
}

/// Stop a member for a while. Their roles stay with them.
pub async fn suspend_member_by(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    membership_id: Uuid,
) -> AuthResult<()> {
    let organization = tx.tenant_id();
    let desk = Desk::open(tx, actor.into(), auth::MEMBERS_MANAGE, organization).await?;
    let before = holder_of(tx, &desk, &RoleHolder::Member(membership_id)).await?;
    let mut after = before.rows.clone();
    after.membership = MembershipStatus::Suspended;
    desk.judge(tx, &before.rows, &after).await?;
    suspend_member(tx, ByServer, membership_id, desk.now).await?;
    let entry = desk
        .entry(
            AuthAuditAction::MemberSuspended,
            organization,
            Some(before.rows.person_id),
        )
        .map(|entry| with_detail(entry, "membership_id", Detail::Id(membership_id)));
    desk.record(tx, entry).await
}

/// Bring a suspended member back with the roles they had. The rule sees it as giving all of them
/// again.
pub async fn resume_member_by(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    membership_id: Uuid,
) -> AuthResult<()> {
    let organization = tx.tenant_id();
    let desk = Desk::open(tx, actor.into(), auth::MEMBERS_MANAGE, organization).await?;
    let before = holder_of(tx, &desk, &RoleHolder::Member(membership_id)).await?;
    let mut after = before.rows.clone();
    after.membership = MembershipStatus::Active;
    desk.judge(tx, &before.rows, &after).await?;
    resume_member(tx, ByServer, membership_id, desk.now).await?;
    let entry = desk
        .entry(
            AuthAuditAction::MemberResumed,
            organization,
            Some(before.rows.person_id),
        )
        .map(|entry| with_detail(entry, "membership_id", Detail::Id(membership_id)));
    desk.record(tx, entry).await
}

/// End a membership together with everything it gave.
pub async fn end_member_by(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    membership_id: Uuid,
) -> AuthResult<()> {
    let organization = tx.tenant_id();
    let desk = Desk::open(tx, actor.into(), auth::MEMBERS_MANAGE, organization).await?;
    let before = holder_of(tx, &desk, &RoleHolder::Member(membership_id)).await?;
    let mut after = before.rows.clone();
    after.membership = MembershipStatus::Ended;
    after.assignments.clear();
    after.personal.clear();
    desk.judge(tx, &before.rows, &after).await?;
    end_member(tx, ByServer, membership_id, desk.now).await?;
    let entry = desk
        .entry(
            AuthAuditAction::MemberEnded,
            organization,
            Some(before.rows.person_id),
        )
        .map(|entry| with_detail(entry, "membership_id", Detail::Id(membership_id)));
    desk.record(tx, entry).await
}

/// Invite somebody to a place with a role the actor could give there right now.
pub async fn invite_by(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    invitation: &NewInvitation,
) -> AuthResult<()> {
    let place = invitation.place_id;
    let desk = Desk::open(tx, actor.into(), auth::MEMBERS_INVITE, place).await?;
    if desk.membership_id() != Some(invitation.invited_by) {
        return Err(AuthError::InvalidConfig(
            "an invitation names the one who sends it".to_owned(),
        ));
    }
    let role = role_of(tx, desk.organization, invitation.role_id).await?;
    if role.is_owner {
        return Err(AuthError::InvalidConfig(
            "nobody is invited as an owner: a member is made one".to_owned(),
        ));
    }
    let (before, after) = newcomer(desk.organization, invitation.id, role, desk.path_of(place)?);
    desk.judge_for(tx, &before, &after, None).await?;
    invite(tx, ByServer, invitation, desk.now).await?;
    let entry = desk
        .entry(AuthAuditAction::InvitationCreated, place, None)
        .map(|entry| {
            let entry = with_detail(entry, "invitation_id", Detail::Id(invitation.id));
            with_detail(entry, "role_id", Detail::Id(invitation.role_id))
        });
    desk.record(tx, entry).await
}

/// Put a place under another one. Nobody may gain by it what the actor does not have, and the
/// actor manages both ends of the way.
pub async fn move_place_by(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    place_id: Uuid,
    under: Uuid,
) -> AuthResult<()> {
    let desk = Desk::open(tx, actor.into(), auth::PLACES_MANAGE, place_id).await?;
    let target = Desk::open(tx, actor.into(), auth::PLACES_MANAGE, under).await?;
    let (place, parent) = (desk.path_of(place_id)?, target.path_of(under)?);
    let catalog = tx.catalog();
    if let Some(held) = desk.person_held() {
        let rights = held.rights(&catalog);
        // Whether the move makes sense at all, and all there is to ask when an owner moves it.
        if let Err(refusal) = rights.may_move_place(&place, &parent, &[]) {
            desk.note_handout_refusal(tx, &refusal, None);
            return Err(refusal.into());
        }
        if !desk.is_owner() {
            // Only rows on the part of the way that changes can give or take anything.
            let above = place.ids().split_last().map_or(&[][..], |(_, above)| above);
            let shared = |id: &&Uuid| above.contains(id) && parent.ids().contains(id);
            let changed: Vec<Uuid> = above
                .iter()
                .chain(parent.ids())
                .filter(|id| !shared(id))
                .copied()
                .collect();
            let affected = match holders_at(tx, &desk, &changed).await {
                Ok(affected) => affected,
                Err(AuthError::Refused(refusal)) => {
                    desk.note_handout_refusal(tx, &refusal, None);
                    return Err(refusal.into());
                }
                Err(err) => return Err(err),
            };
            if let Err(refusal) = rights.may_move_place(&place, &parent, &affected) {
                desk.note_handout_refusal(tx, &refusal, None);
                return Err(refusal.into());
            }
        }
    }
    move_place(tx, ByServer, place_id, under, desk.now).await?;
    let entry = desk
        .entry(AuthAuditAction::PlaceMoved, place_id, None)
        .map(|entry| {
            let entry = with_detail(entry, "place_id", Detail::Id(place_id));
            with_detail(entry, "parent_id", Detail::Id(under))
        });
    desk.record(tx, entry).await
}

pub async fn suspend_place_by(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    place_id: Uuid,
) -> AuthResult<()> {
    let desk = Desk::open(tx, actor.into(), auth::PLACES_MANAGE, place_id).await?;
    suspend_place(tx, ByServer, place_id, desk.now).await?;
    let entry = desk
        .entry(AuthAuditAction::PlaceSuspended, place_id, None)
        .map(|entry| with_detail(entry, "place_id", Detail::Id(place_id)));
    desk.record(tx, entry).await
}

/// Open a suspended place again. At a closed place everything is refused, so the right is asked for
/// at the place above. The root is opened by the server.
pub async fn resume_place_by(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    place_id: Uuid,
) -> AuthResult<()> {
    tx.change_rights().await?;
    let parent: Option<Uuid> =
        sqlx::query_scalar("SELECT parent_id FROM place WHERE tenant_id = $1 AND id = $2")
            .bind(tx.tenant_id())
            .bind(place_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?
            .flatten();
    let parent = parent.ok_or(Refusal::PlaceNotFound { place: place_id })?;
    let desk = Desk::open(tx, actor.into(), auth::PLACES_MANAGE, parent).await?;
    resume_place(tx, ByServer, place_id, desk.now).await?;
    let entry = desk
        .entry(AuthAuditAction::PlaceResumed, place_id, None)
        .map(|entry| {
            let entry = with_detail(entry, "place_id", Detail::Id(place_id));
            with_detail(entry, "parent_id", Detail::Id(parent))
        });
    desk.record(tx, entry).await
}

/// Holders of anything at these places, and those invited there.
async fn holders_at(
    tx: &mut AuthTx<'_, Tenant>,
    desk: &Desk,
    places: &[Uuid],
) -> AuthResult<Vec<MemberRows>> {
    let holders: Vec<(Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
        "SELECT membership_id, service_client_id FROM role_assignment
         WHERE tenant_id = $1 AND place_id = ANY ($2) AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > $3)
         UNION
         SELECT membership_id, NULL FROM personal_permission
         WHERE tenant_id = $1 AND place_id = ANY ($2) AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > $3)
         LIMIT $4",
    )
    .bind(desk.organization)
    .bind(places)
    .bind(desk.now)
    .bind(i64::try_from(MOST_WEARERS + 1).unwrap_or(i64::MAX))
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let invited = invited(tx, desk, None, Some(places)).await?;
    if holders.len() + invited.len() > MOST_WEARERS {
        return Err(Refusal::TooManyWearers {
            limit: MOST_WEARERS,
        }
        .into());
    }
    let members = holders.iter().filter_map(|(member, _)| *member).collect();
    let services = holders.iter().filter_map(|(_, service)| *service);
    let services = services.collect();
    let mut everybody = rows_of_members(tx, desk.organization, members, desk.now).await?;
    everybody.extend(rows_of_services(tx, desk.organization, services, desk.now).await?);
    everybody.extend(invited);
    Ok(everybody)
}

/// An accepted invitation: whose it is, and what it promises.
pub(in crate::store) struct Promise {
    pub invitation_id: Uuid,
    pub invited_by: Uuid,
    pub role_id: Uuid,
    pub place_id: Uuid,
}

/// Why the promised role is no longer given, `None` when it is. The author has to be able to give it
/// now, not only when the letter was sent: they may have left or lost the right meanwhile.
///
/// They confirmed who they are when they sent it, and are not asked again.
pub(in crate::store) async fn broken_promise(
    tx: &mut AuthTx<'_, Identity>,
    organization: Uuid,
    promise: &Promise,
    now: DateTime<Utc>,
) -> AuthResult<Option<&'static str>> {
    let place = promise.place_id;
    let role = match role_of(tx, organization, promise.role_id).await {
        Ok(role) if role.is_owner => return Ok(Some(Refusal::OnlyOwner.code())),
        Ok(role) => role,
        Err(AuthError::NotFound(_)) => return Ok(Some("role_closed")),
        Err(err) => return Err(err),
    };
    let author = rights_of_membership(tx, organization, promise.invited_by, &[place], now).await?;
    let catalog = tx.catalog();
    let question = Question {
        permission: auth::MEMBERS_INVITE,
        place,
        confirmation: Confirmation::Fresh,
    };
    let answer = author.check(&catalog, question).granted();
    if let Err(AuthError::Denied(denial)) = answer {
        return Ok(Some(denial.cause_code()));
    }
    let Some(path) = author.places.path_of(place).cloned() else {
        return Ok(Some("unknown_place"));
    };
    let (before, after) = newcomer(organization, promise.invitation_id, role, path);
    let owners = owners_of(tx, organization, now).await?;
    let rights = author.rights(&catalog);
    Ok(rights
        .may_change_member(&before, &after, &owners)
        .err()
        .map(|refusal| refusal.code()))
}

/// Give the role of an accepted invitation, after [`broken_promise`] had nothing against it.
pub(in crate::store) async fn keep_promise(
    tx: &mut AuthTx<'_, Identity>,
    organization: Uuid,
    promise: &Promise,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    sqlx::query(
        r#"
        INSERT INTO role_assignment
            (id, tenant_id, membership_id, role_id, place_id, granted_by, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(organization)
    .bind(membership_id)
    .bind(promise.role_id)
    .bind(promise.place_id)
    .bind(promise.invited_by)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}
