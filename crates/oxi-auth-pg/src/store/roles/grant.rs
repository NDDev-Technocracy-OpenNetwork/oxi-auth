//! Handing out rights: roles and their lists, assignments, and personal permissions.
//!
//! Every operation goes the same way. It enters the queue of the organization alone, takes the time
//! after that, reads the actor, asks whether they may manage this at all, asks the rule of
//! handing out how much they may give, and writes exactly what it asked about.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use oxi_auth_core::access_key::{Warning, warning_about_owners};
use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditCode, AuditEntry, AuditResult, AuthAuditAction, Detail,
};
use oxi_auth_core::ports::{
    NewAssignment, NewPersonal, RoleActor, RoleChange, RoleHolder, validate_role_name,
};
use oxi_auth_core::rights::{
    AssignmentRow, HeldRights, Holder, MAX_PERMISSIONS, MemberRows, MembershipStatus, PersonStatus,
    PersonalEffect, PersonalRow, PlacePath, Question, Refusal, RoleEdit, RoleRow, Source, Term,
    auth, check_operator,
};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use uuid::Uuid;

use super::{
    owners_of, place_tree_from_path, rights_of, rights_of_membership, rights_of_service,
    rows_of_members, rows_of_services,
};
use crate::db::{AuthTx, Tenant, map_pg_err};
use crate::store::audit::record_audit_entry;

/// How many people are compared one by one when a role changes.
pub(super) const MOST_WEARERS: usize = 1_000;

enum DeskActor {
    Person {
        held: HeldRights,
        ground: Source,
        session: Option<Uuid>,
    },
    Operator {
        path: PlacePath,
    },
}

/// The actor, let in to manage `permission` at `place`.
pub(super) struct Desk {
    pub(super) organization: Uuid,
    pub(super) now: DateTime<Utc>,
    actor: DeskActor,
    pub(super) permission: &'static str,
    pub(super) place: Uuid,
}

impl Desk {
    pub(super) async fn open(
        tx: &mut AuthTx<'_, Tenant>,
        actor: RoleActor,
        permission: &'static str,
        place: Uuid,
    ) -> AuthResult<Self> {
        tx.change_rights().await?;
        let now = tx.clock().await?;
        Self::open_at(tx, actor, permission, place, now).await
    }

    async fn open_at(
        tx: &mut AuthTx<'_, Tenant>,
        actor: RoleActor,
        permission: &'static str,
        place: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Self> {
        let organization = tx.tenant_id();
        let actor = match actor {
            RoleActor::Person(person) => {
                let held = rights_of(tx, organization, person.person_id, &[place], now).await?;
                let question = Question {
                    permission,
                    place,
                    confirmation: person.confirmation,
                };
                let ground = match held.check(&tx.catalog(), question).granted() {
                    Ok(source) => source,
                    Err(AuthError::Denied(denial)) => {
                        let who = AuditActor::Person {
                            person: person.person_id,
                        };
                        let entry = AuditEntry::right_refused(
                            organization,
                            who,
                            permission,
                            place,
                            &denial,
                            now,
                        )
                        .in_session(person.session);
                        tx.note_refusal(entry);
                        return Err(AuthError::Denied(denial));
                    }
                    Err(err) => return Err(err),
                };
                DeskActor::Person {
                    held,
                    ground,
                    session: person.session,
                }
            }
            RoleActor::Operator { key } => {
                if !tx.operator_key_is_live(key, now).await? {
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
                check_operator(&tree, place, key).granted()?;
                let path = tree
                    .path_of(place)
                    .cloned()
                    .ok_or(Refusal::PlaceNotFound { place })?;
                DeskActor::Operator { path }
            }
        };
        Ok(Self {
            organization,
            now,
            actor,
            permission,
            place,
        })
    }

    /// The place the actor was let in at.
    pub(super) fn path_of(&self, place: Uuid) -> AuthResult<PlacePath> {
        match &self.actor {
            DeskActor::Person { held, .. } => held
                .places
                .path_of(place)
                .cloned()
                .ok_or_else(|| Refusal::PlaceNotFound { place }.into()),
            DeskActor::Operator { path } if path.place() == place => Ok(path.clone()),
            DeskActor::Operator { .. } => Err(Refusal::PlaceNotFound { place }.into()),
        }
    }

    pub(super) const fn membership_id(&self) -> Option<Uuid> {
        match &self.actor {
            DeskActor::Person { held, .. } => held.membership_id,
            DeskActor::Operator { .. } => None,
        }
    }

    pub(super) const fn person_held(&self) -> Option<&HeldRights> {
        match &self.actor {
            DeskActor::Person { held, .. } => Some(held),
            DeskActor::Operator { .. } => None,
        }
    }

    /// Replace the rows of one holder: the rule compares them before and after.
    pub(super) async fn judge(
        &self,
        tx: &mut AuthTx<'_, Tenant>,
        before: &MemberRows,
        after: &MemberRows,
    ) -> AuthResult<()> {
        let target = (before.holder == Holder::Person).then_some(before.person_id);
        self.judge_for(tx, before, after, target).await
    }

    /// Same as [`Self::judge`], with an explicit person target for the audit log (`None` for a
    /// service or an invitation that has no person yet).
    pub(super) async fn judge_for(
        &self,
        tx: &mut AuthTx<'_, Tenant>,
        before: &MemberRows,
        after: &MemberRows,
        target: Option<Uuid>,
    ) -> AuthResult<()> {
        let DeskActor::Person { held, .. } = &self.actor else {
            return Ok(());
        };
        let owners = owners_of(tx, self.organization, self.now).await?;
        let catalog = tx.catalog();
        if let Err(refusal) = held
            .rights(&catalog)
            .may_change_member(before, after, &owners)
        {
            self.note_handout_refusal(tx, &refusal, target);
            return Err(refusal.into());
        }
        Ok(())
    }

    /// Record a handout-rule refusal on the separate refusal line so it survives rollback.
    /// Does nothing for Operator, whose work does not go to the client's audit log.
    pub(super) fn note_handout_refusal(
        &self,
        tx: &mut AuthTx<'_, Tenant>,
        refusal: &Refusal,
        target: Option<Uuid>,
    ) {
        let DeskActor::Person {
            held,
            ground,
            session,
        } = &self.actor
        else {
            return;
        };
        let who = AuditActor::Person {
            person: held.rows.person_id,
        };
        let mut entry = AuditEntry::new(
            self.organization,
            ActionCode::from(AuthAuditAction::RightsChangeRefused),
            AuditResult::Refused,
            who,
            self.now,
        )
        .in_session(*session)
        .on_ground(audit_code(self.permission), *ground)
        .because(audit_code(refusal.code()))
        .at_place(self.place);
        if let Some(person) = target {
            entry = entry.done_to(person);
        }
        tx.note_refusal(entry);
    }

    /// Build a completed audit entry grounded in the permission that let this actor in.
    /// Returns `None` for Operator so its work never enters the client's audit log.
    pub(super) fn entry(
        &self,
        action: AuthAuditAction,
        place: Uuid,
        target: Option<Uuid>,
    ) -> Option<AuditEntry> {
        let DeskActor::Person {
            held,
            ground,
            session,
        } = &self.actor
        else {
            return None;
        };
        let who = AuditActor::Person {
            person: held.rows.person_id,
        };
        let mut entry = AuditEntry::new(
            self.organization,
            ActionCode::from(action),
            AuditResult::Done,
            who,
            self.now,
        )
        .in_session(*session)
        .on_ground(audit_code(self.permission), *ground)
        .at_place(place);
        if let Some(person) = target {
            entry = entry.done_to(person);
        }
        Some(entry)
    }

    /// Persist a completed audit entry when this actor's work belongs in the client's audit log.
    pub(super) async fn record(
        &self,
        tx: &mut AuthTx<'_, Tenant>,
        entry: Option<AuditEntry>,
    ) -> AuthResult<()> {
        match entry {
            Some(entry) => record_audit_entry(tx, &entry).await,
            None => Ok(()),
        }
    }

    /// Nobody gains more than an owner has.
    pub(super) fn is_owner(&self) -> bool {
        match &self.actor {
            DeskActor::Person { held, .. } => held
                .rows
                .assignments
                .iter()
                .any(|row| row.role.is_owner && row.place.is_root()),
            DeskActor::Operator { .. } => true,
        }
    }

    fn future(&self, expires_at: Option<DateTime<Utc>>) -> AuthResult<Term> {
        if expires_at.is_some_and(|end| end <= self.now) {
            return Err(AuthError::InvalidConfig(
                "the end must be in the future".to_owned(),
            ));
        }
        Ok(Term {
            expires_at,
            revoked_at: None,
        })
    }
}

pub async fn create_role(
    tx: &mut AuthTx<'_, Tenant>,
    actor: RoleActor,
    name: &str,
    permissions: &[String],
) -> AuthResult<Uuid> {
    if permissions.len() > MAX_PERMISSIONS {
        return Err(AuthError::InvalidConfig(format!(
            "a role may list at most {MAX_PERMISSIONS} permissions"
        )));
    }
    let organization = tx.tenant_id();
    let desk = Desk::open(tx, actor, auth::ROLES_EDIT, organization).await?;
    let role = RoleRow {
        id: Uuid::now_v7(),
        is_owner: false,
        permissions: Vec::new(),
    };
    let catalog = tx.catalog();
    if let Some(held) = desk.person_held() {
        // Nobody wears it, so nobody gains anything. What the actor does not have stays out of
        // reach when the role is assigned.
        if let Err(refusal) = held
            .rights(&catalog)
            .may_edit_role_unread(&role, permissions)
        {
            desk.note_handout_refusal(tx, &refusal, None);
            return Err(refusal.into());
        }
    } else {
        let unknown = catalog.unknown(permissions);
        if !unknown.is_empty() {
            return Err(Refusal::UnknownPermissions {
                permissions: unknown,
            }
            .into());
        }
    }
    let stored = changed(&[], permissions, &[]);
    if stored.len() > MAX_PERMISSIONS {
        return Err(AuthError::InvalidConfig(format!(
            "a role may list at most {MAX_PERMISSIONS} permissions"
        )));
    }
    sqlx::query(
        r#"
        INSERT INTO role (id, tenant_id, name, permissions, created_at, updated_at)
        VALUES ($1, $2, $3, $4, $5, $5)
        "#,
    )
    .bind(role.id)
    .bind(organization)
    .bind(checked_name(name)?)
    .bind(&stored)
    .bind(desk.now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let entry = desk
        .entry(AuthAuditAction::RoleCreated, organization, None)
        .map(|entry| {
            let entry = with_detail(entry, "role_id", Detail::Id(role.id));
            with_codes(entry, "permissions", &stored)
        });
    desk.record(tx, entry).await?;
    Ok(role.id)
}

pub async fn edit_role(
    tx: &mut AuthTx<'_, Tenant>,
    actor: RoleActor,
    role_id: Uuid,
    change: &RoleChange,
) -> AuthResult<()> {
    if change.add.len() > MAX_PERMISSIONS || change.remove.len() > MAX_PERMISSIONS {
        return Err(AuthError::InvalidConfig(format!(
            "a role change may list at most {MAX_PERMISSIONS} permissions"
        )));
    }
    let organization = tx.tenant_id();
    let desk = Desk::open(tx, actor, auth::ROLES_EDIT, organization).await?;
    let role = role_of(tx, organization, role_id).await?;
    let touches_list = !change.add.is_empty() || !change.remove.is_empty();
    let catalog = tx.catalog();
    if let Some(held) = desk.person_held() {
        let rights = held.rights(&catalog);
        let mode = match rights.may_edit_role_unread(&role, &change.add) {
            Ok(mode) => mode,
            Err(refusal) => {
                desk.note_handout_refusal(tx, &refusal, None);
                return Err(refusal.into());
            }
        };
        if mode == RoleEdit::CompareWearers {
            let wearers = match wearers_of(tx, &desk, &role).await {
                Ok(wearers) => wearers,
                Err(AuthError::Refused(refusal)) => {
                    desk.note_handout_refusal(tx, &refusal, None);
                    return Err(refusal.into());
                }
                Err(err) => return Err(err),
            };
            if let Err(refusal) = rights.may_edit_role(&role, &change.add, &change.remove, &wearers)
            {
                desk.note_handout_refusal(tx, &refusal, None);
                return Err(refusal.into());
            }
        }
    } else {
        if role.is_owner {
            return Err(Refusal::OwnerRoleHasNoList.into());
        }
        let unknown = catalog.unknown(&change.add);
        if !unknown.is_empty() {
            return Err(Refusal::UnknownPermissions {
                permissions: unknown,
            }
            .into());
        }
    }
    let name = change.name.as_deref().map(checked_name).transpose()?;
    if name.is_none() && !touches_list {
        return Ok(());
    }
    let next_permissions = changed(&role.permissions, &change.add, &change.remove);
    if next_permissions.len() > MAX_PERMISSIONS {
        return Err(AuthError::InvalidConfig(format!(
            "a role may list at most {MAX_PERMISSIONS} permissions"
        )));
    }
    sqlx::query(
        r#"
        UPDATE role
        SET name = COALESCE($3, name), permissions = $4, updated_at = $5,
            customized_at = CASE WHEN code IS NULL THEN customized_at ELSE $5 END
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(organization)
    .bind(role_id)
    .bind(name)
    .bind(next_permissions)
    .bind(desk.now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if touches_list {
        organization_changed(tx, organization).await?;
    }
    let entry = desk
        .entry(AuthAuditAction::RoleEdited, organization, None)
        .map(|entry| {
            let entry = with_detail(entry, "role_id", Detail::Id(role_id));
            let entry = with_detail(entry, "renamed", Detail::Flag(name.is_some()));
            let entry = if change.add.is_empty() {
                entry
            } else {
                with_codes(entry, "added", &change.add)
            };
            if change.remove.is_empty() {
                entry
            } else {
                with_codes(entry, "removed", &change.remove)
            }
        });
    desk.record(tx, entry).await
}

/// Close a role nobody has and nobody is invited with.
pub async fn retire_role(
    tx: &mut AuthTx<'_, Tenant>,
    actor: RoleActor,
    role_id: Uuid,
) -> AuthResult<()> {
    let organization = tx.tenant_id();
    let desk = Desk::open(tx, actor, auth::ROLES_EDIT, organization).await?;
    let role = role_of(tx, organization, role_id).await?;
    if role.is_owner {
        let refusal = Refusal::OwnerRoleHasNoList;
        desk.note_handout_refusal(tx, &refusal, None);
        return Err(refusal.into());
    }
    let in_use: bool = sqlx::query_scalar(
        r#"
        SELECT EXISTS (SELECT FROM role_assignment
                       WHERE tenant_id = $1 AND role_id = $2 AND revoked_at IS NULL
                         AND (expires_at IS NULL OR expires_at > $3))
            OR EXISTS (SELECT FROM invitation
                       WHERE tenant_id = $1 AND role_id = $2 AND email IS NOT NULL
                         AND expires_at > $3)
        "#,
    )
    .bind(organization)
    .bind(role_id)
    .bind(desk.now)
    .fetch_one(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if in_use {
        return Err(AuthError::Conflict("the role is in use".to_owned()));
    }
    sqlx::query(
        "UPDATE role SET retired_at = $3, updated_at = $3 WHERE tenant_id = $1 AND id = $2",
    )
    .bind(organization)
    .bind(role_id)
    .bind(desk.now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let entry = desk
        .entry(AuthAuditAction::RoleRetired, organization, None)
        .map(|entry| with_detail(entry, "role_id", Detail::Id(role_id)));
    desk.record(tx, entry).await
}

pub async fn assign_role(
    tx: &mut AuthTx<'_, Tenant>,
    actor: RoleActor,
    assignment: &NewAssignment,
) -> AuthResult<Uuid> {
    let place = assignment.place_id;
    let desk = Desk::open(tx, actor, auth::ROLES_ASSIGN, place).await?;
    let role = role_of(tx, desk.organization, assignment.role_id).await?;
    let before = holder_of(tx, &desk, &assignment.holder).await?;
    let same = |row: &AssignmentRow| row.role.id == role.id && row.place.place() == place;
    if before.rows.assignments.iter().any(same) {
        return Err(AuthError::Conflict(
            "the role is given at this place already".to_owned(),
        ));
    }
    if role.is_owner && before.rows.holder == Holder::Service {
        return Err(AuthError::InvalidConfig("an owner is a person".to_owned()));
    }
    let row = AssignmentRow {
        id: Uuid::now_v7(),
        role,
        place: desk.path_of(place)?,
        term: desk.future(assignment.expires_at)?,
    };
    if desk.person_held().is_some() {
        let mut after = before.rows.clone();
        after.assignments.push(row.clone());
        desk.judge(tx, &before.rows, &after).await?;
    } else if row.role.is_owner {
        if !row.place.is_root() {
            return Err(Refusal::OwnerOnlyAtRoot.into());
        }
        if let Some(deny) = before
            .rows
            .personal
            .iter()
            .find(|row| row.effect == PersonalEffect::Deny && row.term.is_live(desk.now))
        {
            return Err(Refusal::OwnerHasDeny { row: deny.id }.into());
        }
    }
    let service_id = before
        .membership_id
        .is_none()
        .then_some(before.rows.person_id);
    sqlx::query(
        r#"
        INSERT INTO role_assignment (id, tenant_id, membership_id, service_client_id, role_id,
                                     is_owner, place_id, granted_by, created_at, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        "#,
    )
    .bind(row.id)
    .bind(desk.organization)
    .bind(before.membership_id)
    .bind(service_id)
    .bind(row.role.id)
    .bind(row.role.is_owner)
    .bind(place)
    .bind(desk.membership_id())
    .bind(desk.now)
    .bind(row.term.expires_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    member_changed(tx, &desk, before.membership_id).await?;
    let target = (before.rows.holder == Holder::Person).then_some(before.rows.person_id);
    let entry = desk
        .entry(AuthAuditAction::RoleAssigned, place, target)
        .map(|entry| {
            let entry = with_detail(entry, "assignment_id", Detail::Id(row.id));
            let entry = with_detail(entry, "role_id", Detail::Id(row.role.id));
            let entry = with_detail(entry, "is_owner", Detail::Flag(row.role.is_owner));
            let entry = with_detail(
                entry,
                "temporary",
                Detail::Flag(row.term.expires_at.is_some()),
            );
            match (before.membership_id, service_id) {
                (Some(id), _) => with_detail(entry, "membership_id", Detail::Id(id)),
                (None, Some(id)) => with_detail(entry, "service_id", Detail::Id(id)),
                (None, None) => entry,
            }
        });
    desk.record(tx, entry).await?;
    Ok(row.id)
}

pub async fn revoke_assignment(
    tx: &mut AuthTx<'_, Tenant>,
    actor: RoleActor,
    assignment_id: Uuid,
) -> AuthResult<Option<Warning>> {
    let find = "SELECT a.place_id, a.membership_id, s.client_id
                FROM role_assignment a
                LEFT JOIN service_client s ON s.tenant_id = a.tenant_id AND s.id = a.service_client_id
                WHERE a.tenant_id = $1 AND a.id = $2 AND a.revoked_at IS NULL
                  AND (a.expires_at IS NULL OR a.expires_at > $3)";
    let (desk, before) = take_back(tx, actor, find, assignment_id).await?;
    let revoked_role = before
        .rows
        .assignments
        .iter()
        .find(|row| row.id == assignment_id)
        .map(|row| {
            (
                row.role.id,
                row.role.is_owner,
                row.term.expires_at.is_none(),
            )
        });
    let warning = if desk.person_held().is_some() {
        let mut after = before.rows.clone();
        after.assignments.retain(|row| row.id != assignment_id);
        desk.judge(tx, &before.rows, &after).await?;
        None
    } else if revoked_role.is_some_and(|(_, is_owner, permanent)| is_owner && permanent) {
        let owners = owners_of(tx, desk.organization, desk.now).await?;
        warning_about_owners(&before.rows, &owners, desk.now)
    } else {
        None
    };
    revoke(tx, &desk, "role_assignment", assignment_id).await?;
    member_changed(tx, &desk, before.membership_id).await?;
    let target = (before.rows.holder == Holder::Person).then_some(before.rows.person_id);
    let entry = desk
        .entry(AuthAuditAction::RoleRevoked, desk.place, target)
        .map(|entry| {
            let entry = with_detail(entry, "assignment_id", Detail::Id(assignment_id));
            let entry = match revoked_role {
                Some((role_id, is_owner, _)) => {
                    let entry = with_detail(entry, "role_id", Detail::Id(role_id));
                    with_detail(entry, "is_owner", Detail::Flag(is_owner))
                }
                None => entry,
            };
            match before.membership_id {
                Some(id) => with_detail(entry, "membership_id", Detail::Id(id)),
                None => with_detail(entry, "service_id", Detail::Id(before.rows.person_id)),
            }
        });
    desk.record(tx, entry).await?;
    Ok(warning)
}

/// Add one permission to a member or deny it to them, on top of their roles.
///
/// Never copies `personal.reason` into the audit log: free text belongs only to the screen of
/// whoever assigns roles at the place.
pub async fn set_personal(
    tx: &mut AuthTx<'_, Tenant>,
    actor: RoleActor,
    personal: &NewPersonal,
) -> AuthResult<Uuid> {
    let place = personal.place_id;
    let desk = Desk::open(tx, actor, auth::ROLES_ASSIGN, place).await?;
    let holder = RoleHolder::Member(personal.membership_id);
    let before = holder_of(tx, &desk, &holder).await?;
    let same = |row: &PersonalRow| {
        row.permission == personal.permission
            && row.effect == personal.effect
            && row.place.place() == place
    };
    if before.rows.personal.iter().any(same) {
        return Err(AuthError::Conflict(
            "the same is written at this place already".to_owned(),
        ));
    }
    let reason = personal.validate_reason()?;
    let row = PersonalRow {
        id: Uuid::now_v7(),
        permission: personal.permission.clone(),
        effect: personal.effect,
        place: desk.path_of(place)?,
        term: desk.future(personal.expires_at)?,
    };
    if desk.person_held().is_some() {
        let mut after = before.rows.clone();
        after.personal.push(row.clone());
        desk.judge(tx, &before.rows, &after).await?;
    } else {
        let catalog = tx.catalog();
        let unknown = catalog.unknown(std::slice::from_ref(&row.permission));
        if !unknown.is_empty() {
            return Err(Refusal::UnknownPermissions {
                permissions: unknown,
            }
            .into());
        }
        if row.effect == PersonalEffect::Deny {
            if catalog.is_organization_wide(&row.permission) && !row.place.is_root() {
                return Err(Refusal::DenyOnlyAtRoot {
                    permission: row.permission,
                }
                .into());
            }
            if before.rows.owner_rows(desk.now).next().is_some() {
                return Err(Refusal::OwnerHasDeny { row: row.id }.into());
            }
        }
    }
    let effect_str = match row.effect {
        PersonalEffect::Add => "add",
        PersonalEffect::Deny => "deny",
    };
    sqlx::query(
        r#"
        INSERT INTO personal_permission (id, tenant_id, membership_id, permission, effect, place_id,
                                         reason, granted_by, created_at, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        "#,
    )
    .bind(row.id)
    .bind(desk.organization)
    .bind(personal.membership_id)
    .bind(&row.permission)
    .bind(effect_str)
    .bind(place)
    .bind(reason)
    .bind(desk.membership_id())
    .bind(desk.now)
    .bind(row.term.expires_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    member_changed(tx, &desk, before.membership_id).await?;
    let entry = desk
        .entry(
            AuthAuditAction::PersonalPermissionSet,
            place,
            Some(before.rows.person_id),
        )
        .map(|entry| {
            let entry = with_detail(entry, "personal_id", Detail::Id(row.id));
            let entry = with_detail(entry, "membership_id", Detail::Id(personal.membership_id));
            let entry = with_detail(
                entry,
                "granted_permission",
                Detail::Code(audit_code(&row.permission)),
            );
            let entry = with_detail(entry, "effect", Detail::Code(audit_code(effect_str)));
            with_detail(
                entry,
                "temporary",
                Detail::Flag(row.term.expires_at.is_some()),
            )
        });
    desk.record(tx, entry).await?;
    Ok(row.id)
}

/// Take back an addition or a deny. Lifting a deny gives, so the rule asks the same as for giving.
pub async fn lift_personal(
    tx: &mut AuthTx<'_, Tenant>,
    actor: RoleActor,
    personal_id: Uuid,
) -> AuthResult<()> {
    let find = "SELECT place_id, membership_id, NULL::text AS client_id FROM personal_permission
                WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL
                  AND (expires_at IS NULL OR expires_at > $3)";
    let (desk, before) = take_back(tx, actor, find, personal_id).await?;
    let lifted = before
        .rows
        .personal
        .iter()
        .find(|row| row.id == personal_id)
        .map(|row| (row.permission.clone(), row.effect));
    let mut after = before.rows.clone();
    after.personal.retain(|row| row.id != personal_id);
    desk.judge(tx, &before.rows, &after).await?;
    revoke(tx, &desk, "personal_permission", personal_id).await?;
    member_changed(tx, &desk, before.membership_id).await?;
    let entry = desk
        .entry(
            AuthAuditAction::PersonalPermissionLifted,
            desk.place,
            Some(before.rows.person_id),
        )
        .map(|entry| {
            let entry = with_detail(entry, "personal_id", Detail::Id(personal_id));
            let entry = match before.membership_id {
                Some(id) => with_detail(entry, "membership_id", Detail::Id(id)),
                None => entry,
            };
            match lifted {
                Some((permission, effect)) => {
                    let effect_str = match effect {
                        PersonalEffect::Add => "add",
                        PersonalEffect::Deny => "deny",
                    };
                    let entry = with_detail(
                        entry,
                        "granted_permission",
                        Detail::Code(audit_code(&permission)),
                    );
                    with_detail(entry, "effect", Detail::Code(audit_code(effect_str)))
                }
                None => entry,
            }
        });
    desk.record(tx, entry).await
}

/// Enter the queue of the organization, find a row, let the actor in at its place, and read whose
/// it is. Taking the queue first ensures a concurrent merge cannot move `membership_id` between
/// reading the row and judging the holder.
async fn take_back(
    tx: &mut AuthTx<'_, Tenant>,
    actor: RoleActor,
    find: &'static str,
    id: Uuid,
) -> AuthResult<(Desk, HeldRights)> {
    let organization = tx.tenant_id();
    tx.change_rights().await?;
    let now = tx.clock().await?;
    let row = sqlx::query(find)
        .bind(organization)
        .bind(id)
        .bind(now)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?
        .ok_or_else(row_missing)?;
    let place: Uuid = row.try_get("place_id").map_err(map_pg_err)?;
    let member: Option<Uuid> = row.try_get("membership_id").map_err(map_pg_err)?;
    let service: Option<String> = row.try_get("client_id").map_err(map_pg_err)?;
    let holder = match (member, service) {
        (Some(id), _) => RoleHolder::Member(id),
        (None, Some(client_id)) => RoleHolder::Service(client_id),
        (None, None) => return Err(row_missing()),
    };
    let desk = Desk::open_at(tx, actor, auth::ROLES_ASSIGN, place, now).await?;
    let held = holder_of(tx, &desk, &holder).await?;
    Ok((desk, held))
}

/// `table` is one of the two tables above, never text from outside.
async fn revoke(
    tx: &mut AuthTx<'_, Tenant>,
    desk: &Desk,
    table: &'static str,
    id: Uuid,
) -> AuthResult<()> {
    let sql = format!(
        "UPDATE {table} SET revoked_at = $3
         WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > $3)"
    );
    let done = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(desk.organization)
        .bind(id)
        .bind(desk.now)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    if done.rows_affected() == 0 {
        return Err(row_missing());
    }
    Ok(())
}

/// Somebody who has left gets nothing: the row would wake up with the next invitation.
pub(super) async fn holder_of(
    tx: &mut AuthTx<'_, Tenant>,
    desk: &Desk,
    holder: &RoleHolder,
) -> AuthResult<HeldRights> {
    let held = match holder {
        RoleHolder::Member(id) => {
            rights_of_membership(tx, desk.organization, *id, &[], desk.now).await?
        }
        RoleHolder::Service(id) => {
            rights_of_service(tx, desk.organization, id, &[], desk.now).await?
        }
    };
    if held.rows.membership == MembershipStatus::Ended {
        return Err(AuthError::NotFound("membership not found".to_owned()));
    }
    Ok(held)
}

/// Everybody who has the role: members, suspended ones too, services, and open invitations.
async fn wearers_of(
    tx: &mut AuthTx<'_, Tenant>,
    desk: &Desk,
    role: &RoleRow,
) -> AuthResult<Vec<MemberRows>> {
    let limit = i64::try_from(MOST_WEARERS + 1).unwrap_or(i64::MAX);
    let holders: Vec<(Option<Uuid>, Option<Uuid>)> = sqlx::query_as(
        "SELECT DISTINCT membership_id, service_client_id FROM role_assignment
         WHERE tenant_id = $1 AND role_id = $2 AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > $3)
         LIMIT $4",
    )
    .bind(desk.organization)
    .bind(role.id)
    .bind(desk.now)
    .bind(limit)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let invited = invited(tx, desk, Some(role.id), None).await?;
    if holders.len() + invited.len() > MOST_WEARERS {
        return Err(Refusal::TooManyWearers {
            limit: MOST_WEARERS,
        }
        .into());
    }
    let members = holders.iter().filter_map(|(member, _)| *member).collect();
    let services = holders.iter().filter_map(|(_, service)| *service);
    let services = services.collect();
    let mut wearers = rows_of_members(tx, desk.organization, members, desk.now).await?;
    wearers.extend(rows_of_services(tx, desk.organization, services, desk.now).await?);
    wearers.extend(invited);
    Ok(wearers)
}

/// The invitation, its role with the owner mark and the list, and the way to its place.
type InvitedRow = (Uuid, Uuid, bool, Vec<String>, Vec<Uuid>);

/// Open invitations as if they had been accepted: the role is as good as given.
pub(super) async fn invited(
    tx: &mut AuthTx<'_, Tenant>,
    desk: &Desk,
    role: Option<Uuid>,
    places: Option<&[Uuid]>,
) -> AuthResult<Vec<MemberRows>> {
    let rows: Vec<InvitedRow> = sqlx::query_as(
        "SELECT i.id, r.id, r.is_owner, r.permissions, p.path
         FROM invitation i
         JOIN role r ON r.tenant_id = i.tenant_id AND r.id = i.role_id
         JOIN place p ON p.tenant_id = i.tenant_id AND p.id = i.place_id
         WHERE i.tenant_id = $1 AND i.email IS NOT NULL AND i.expires_at > $2
           AND ($3::uuid IS NULL OR i.role_id = $3)
           AND ($4::uuid[] IS NULL OR i.place_id = ANY ($4))
         LIMIT $5",
    )
    .bind(desk.organization)
    .bind(desk.now)
    .bind(role)
    .bind(places)
    .bind(i64::try_from(MOST_WEARERS + 1).unwrap_or(i64::MAX))
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    rows.into_iter()
        .map(|(id, role, is_owner, permissions, path)| {
            let role = RoleRow {
                id: role,
                is_owner,
                permissions,
            };
            Ok(newcomer(desk.organization, id, role, super::path(path)?).1)
        })
        .collect()
}

/// Somebody who is not here yet, without the role and with it.
pub(super) fn newcomer(
    organization: Uuid,
    id: Uuid,
    role: RoleRow,
    place: PlacePath,
) -> (MemberRows, MemberRows) {
    let before = MemberRows {
        person_id: id,
        holder: Holder::Person,
        root: organization,
        person: PersonStatus::Active,
        membership: MembershipStatus::Active,
        assignments: Vec::new(),
        personal: Vec::new(),
    };
    let mut after = before.clone();
    after.assignments.push(AssignmentRow {
        id,
        role,
        place,
        term: Term::default(),
    });
    (before, after)
}

pub(super) async fn role_of<M>(
    tx: &mut AuthTx<'_, M>,
    organization: Uuid,
    role_id: Uuid,
) -> AuthResult<RoleRow> {
    let (is_owner, permissions): (bool, Vec<String>) = sqlx::query_as(
        "SELECT is_owner, permissions FROM role
         WHERE tenant_id = $1 AND id = $2 AND retired_at IS NULL",
    )
    .bind(organization)
    .bind(role_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| AuthError::NotFound("role not found".to_owned()))?;
    Ok(RoleRow {
        id: role_id,
        is_owner,
        permissions,
    })
}

/// The list after the change, each code once.
fn changed(list: &[String], add: &[String], remove: &[String]) -> Vec<String> {
    let removed: BTreeSet<&str> = remove.iter().map(String::as_str).collect();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut after: Vec<String> = Vec::with_capacity(list.len().saturating_add(add.len()));
    let kept = list.iter().filter(|code| !removed.contains(code.as_str()));
    for code in kept.chain(add) {
        if seen.insert(code.as_str()) {
            after.push(code.clone());
        }
    }
    after
}

fn checked_name(name: &str) -> AuthResult<&str> {
    validate_role_name(name)
}

async fn member_changed(
    tx: &mut AuthTx<'_, Tenant>,
    desk: &Desk,
    membership_id: Option<Uuid>,
) -> AuthResult<()> {
    sqlx::query(
        "UPDATE membership SET version = version + 1, updated_at = $3
         WHERE tenant_id = $1 AND id = $2",
    )
    .bind(desk.organization)
    .bind(membership_id)
    .bind(desk.now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn organization_changed(tx: &mut AuthTx<'_, Tenant>, organization: Uuid) -> AuthResult<()> {
    sqlx::query("UPDATE tenant_access SET version = version + 1 WHERE tenant_id = $1")
        .bind(organization)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(())
}

fn row_missing() -> AuthError {
    AuthError::NotFound("no such right is given".to_owned())
}

pub(super) fn audit_code(text: &str) -> AuditCode {
    AuditCode::try_from(text).unwrap_or_else(|_| AuditCode::unreadable())
}

pub(super) fn with_detail(entry: AuditEntry, key: &str, value: Detail) -> AuditEntry {
    entry
        .clone()
        .with_detail(audit_code(key), value)
        .unwrap_or(entry)
}

fn with_codes(entry: AuditEntry, key: &str, codes: &[String]) -> AuditEntry {
    let parsed: Vec<AuditCode> = codes.iter().map(|code| audit_code(code)).collect();
    match entry
        .clone()
        .with_detail(audit_code(key), Detail::Codes(parsed))
    {
        Ok(updated) => updated,
        Err(_) => with_detail(
            entry,
            "permission_count",
            Detail::Number(i64::try_from(codes.len()).unwrap_or(i64::MAX)),
        ),
    }
}
