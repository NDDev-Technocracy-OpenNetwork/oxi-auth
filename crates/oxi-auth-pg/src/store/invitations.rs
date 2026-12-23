//! Invitations to a place of an organization (`InvitationStore`).
//!
//! An invitation gives rights, so every change of one first enters the queue of the organization.
//! Whoever edits a role there sees all open invitations with it.

use std::collections::BTreeSet;
use std::time::Duration;

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditCode, AuditEntry, AuditResult, AuthAuditAction, Detail,
};
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::invitation::{
    AcceptedInvitation, CheckedInvitation, CounterDraft, InvitedAddress, NewInvitation,
    OpenInvitation, RegistrationDraft,
};
use oxi_auth_core::one_time::{OneTimeRecord, OneTimeValue};
use oxi_auth_core::people::{Member, NewContact, NewMembership, NewPerson};
use oxi_auth_core::ports::{
    Actor, ByServer, CounterOnboarding, InvitationRenewal, InvitationStore, SavedRegistration,
};
use oxi_auth_core::rights::{
    Access, AssignmentRow, HeldRights, Holder, MemberRows, MembershipStatus, PersonStatus,
    Question, Refusal, RoleRow, Source, Term, auth,
};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::audit::record_audit_entry;
use super::one_time::upsert_value_in_tx;
use super::roles::{Promise, broken_promise, keep_promise, rights_of};
use super::{PgAuthStore, add_member, create_person};
use crate::db::{AuthTx, Identity, Tenant, map_pg_err};

/// How many addresses are erased in one go.
const FORGET_AT_ONCE: u32 = 500;

impl PgAuthStore {
    /// Erase addresses from expired invitations now and once every `every`. Several copies may run
    /// this at once (`FOR UPDATE SKIP LOCKED`), and a backlog drains in batches of
    /// [`FORGET_AT_ONCE`].
    pub(crate) async fn forget_expired_invitations_periodically(&self, every: Duration) {
        let batch = u64::from(FORGET_AT_ONCE);
        loop {
            loop {
                match self.forget_expired_invitations(Utc::now()).await {
                    Ok(forgotten) if forgotten >= batch => continue,
                    Ok(_) | Err(_) => break,
                }
            }
            tokio::time::sleep(every).await;
        }
    }
}

impl InvitationStore for PgAuthStore {
    async fn invite(
        &self,
        by: ByServer,
        invitation: NewInvitation,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(invitation.tenant_id).await?;
        let result = invite(&mut tx, by, &invitation, now).await;
        tx.finish(result).await
    }

    async fn invite_by_actor(
        &self,
        actor: Actor,
        invitation: NewInvitation,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(invitation.tenant_id).await?;
        let result = invite_by_actor(&mut tx, actor, &invitation, now).await;
        tx.finish(result).await
    }

    async fn renew_invitation(
        &self,
        tenant_id: Uuid,
        invitation_id: Uuid,
        token_hash: String,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = renew_invitation(&mut tx, invitation_id, &token_hash, expires_at, now).await;
        tx.finish(result).await
    }

    async fn renew_invitation_by_actor(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        renewal: InvitationRenewal,
        now: DateTime<Utc>,
    ) -> AuthResult<OpenInvitation> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = renew_invitation_by_actor(&mut tx, actor, &renewal, now).await;
        tx.finish(result).await
    }

    async fn revoke_invitation(
        &self,
        tenant_id: Uuid,
        invitation_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = revoke_invitation(&mut tx, invitation_id, now).await;
        tx.finish(result).await
    }

    async fn revoke_invitation_by_actor(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        invitation_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result =
            revoke_invitation_by_actor(&mut tx, tenant_id, actor, invitation_id, now).await;
        tx.finish(result).await
    }

    async fn open_invitations(
        &self,
        tenant_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<OpenInvitation>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT id, place_id, email, locale, role_id, requires_second_factor, invited_by,
                   created_at, expires_at
            FROM invitation
            WHERE tenant_id = $1 AND email IS NOT NULL AND expires_at > $2
            ORDER BY created_at DESC, id DESC
            "#,
        )
        .bind(tenant_id)
        .bind(now)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.iter().map(decode_open).collect()
    }

    async fn open_counter_drafts(
        &self,
        tenant_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<CounterDraft>> {
        let mut tx = self.db.identity_read().await?;
        let rows: Vec<serde_json::Value> = sqlx::query_scalar(
            r#"
            SELECT payload
            FROM one_time_values
            WHERE kind = $1 AND tenant_id = $2 AND expires_at > $3
            ORDER BY expires_at DESC, id_hash DESC
            "#,
        )
        .bind(CounterDraft::KIND)
        .bind(tenant_id)
        .bind(now)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        let mut drafts: Vec<CounterDraft> = rows
            .into_iter()
            .map(|payload| {
                serde_json::from_value::<CounterDraft>(payload)
                    .map_err(|e| AuthError::Serialization(e.to_string()))
            })
            .collect::<AuthResult<_>>()?;
        drafts.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });
        Ok(drafts)
    }

    async fn inspect_invitation(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<CheckedInvitation> {
        let mut tx = self.db.identity_read().await?;
        let row = sqlx::query(
            r#"
            SELECT id, role_id, place_id, invited_by, email, locale, requires_second_factor,
                   expires_at
            FROM invitation
            WHERE tenant_id = $1 AND token_hash = $2
              AND accepted_at IS NULL AND revoked_at IS NULL
              AND email IS NOT NULL AND expires_at > $3
            "#,
        )
        .bind(tenant_id)
        .bind(token_hash)
        .bind(now)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        let row =
            row.ok_or_else(|| AuthError::AccessDenied("invalid or expired invitation".to_owned()))?;
        let raw_email: String = row.try_get("email").map_err(map_pg_err)?;
        let email =
            Email::parse(&raw_email).map_err(|e| AuthError::Serialization(e.to_string()))?;
        Ok(CheckedInvitation {
            id: row.try_get("id").map_err(map_pg_err)?,
            place_id: row.try_get("place_id").map_err(map_pg_err)?,
            role_id: row.try_get("role_id").map_err(map_pg_err)?,
            requires_second_factor: row.try_get("requires_second_factor").map_err(map_pg_err)?,
            email,
            locale: row.try_get("locale").map_err(map_pg_err)?,
            invited_by: row.try_get("invited_by").map_err(map_pg_err)?,
            expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        })
    }

    async fn onboard_by_actor(
        &self,
        actor: Actor,
        onboarding: CounterOnboarding,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = onboard_by_actor(&mut tx, actor, &onboarding, now).await;
        tx.finish(result).await
    }

    async fn save_registration_draft(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        display_name: Option<String>,
        locale: Option<String>,
        now: DateTime<Utc>,
    ) -> AuthResult<SavedRegistration> {
        let mut tx = self.db.identity_write().await?;
        let result =
            save_registration_draft(&mut tx, tenant_id, token_hash, display_name, locale, now)
                .await;
        tx.finish(result).await
    }

    async fn accept_invitation(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Member> {
        let mut tx = self.db.identity_write().await?;
        let member = accept_invitation(&mut tx, tenant_id, token_hash, person_id, now).await;
        tx.finish(member).await
    }

    async fn register_with_invitation(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        person: NewPerson,
        now: DateTime<Utc>,
    ) -> AuthResult<AcceptedInvitation> {
        let mut tx = self.db.identity_write().await?;
        let result = register_with_invitation(&mut tx, tenant_id, token_hash, person, now).await;
        tx.finish(result).await
    }

    async fn accept_invitation_for_member(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<AcceptedInvitation> {
        let mut tx = self.db.identity_write().await?;
        let result =
            accept_invitation_with_status(&mut tx, tenant_id, token_hash, person_id, now).await;
        tx.finish(result).await
    }

    async fn register_with_counter_draft(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        mut person: NewPerson,
        now: DateTime<Utc>,
    ) -> AuthResult<Member> {
        let mut tx = self.db.identity_write().await?;
        let result = async {
            enter_with_invitation(&mut tx, tenant_id).await?;
            let draft = take_counter_draft(&mut tx, tenant_id, token_hash, now).await?;
            let email =
                Email::parse(&draft.email).map_err(|e| AuthError::Serialization(e.to_string()))?;
            let contact = Contact::from(email);
            let proved = draft
                .address()?
                .proves(&contact, now)
                .ok_or(AuthError::AddressNotProved)?;
            person.contacts.push(NewContact::proved(proved));
            let created = create_person(&mut tx, person, now).await?;
            finish_counter_draft(&mut tx, &draft, created.id, now).await
        }
        .await;
        tx.finish(result).await
    }

    async fn accept_counter_draft_for_member(
        &self,
        tenant_id: Uuid,
        token_hash: &str,
        person_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Member> {
        let mut tx = self.db.identity_write().await?;
        let result = async {
            enter_with_invitation(&mut tx, tenant_id).await?;
            let draft = take_counter_draft(&mut tx, tenant_id, token_hash, now).await?;
            finish_counter_draft(&mut tx, &draft, person_id, now).await
        }
        .await;
        tx.finish(result).await
    }

    async fn forget_expired_invitations(&self, now: DateTime<Utc>) -> AuthResult<u64> {
        let mut tx = self.db.identity_write().await?;
        // Somebody accepts one of them at this very moment: that erases the address too.
        let forgotten = sqlx::query(
            r#"
            UPDATE invitation SET email = NULL, locale = NULL
            WHERE ctid = ANY (ARRAY(
                SELECT old.ctid FROM invitation old
                WHERE old.email IS NOT NULL AND old.expires_at <= $1
                ORDER BY old.expires_at LIMIT $2
                FOR UPDATE SKIP LOCKED
            ))
            "#,
        )
        .bind(now)
        .bind(i64::from(FORGET_AT_ONCE))
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?
        .rows_affected();
        tx.commit().await?;
        Ok(forgotten)
    }
}

/// Invite somebody to a place. The database refuses a place or an author of another organization.
pub async fn invite(
    tx: &mut AuthTx<'_, Tenant>,
    _: ByServer,
    invitation: &NewInvitation,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    if invitation.expires_at <= now {
        return Err(AuthError::InvalidConfig(
            "an invitation ends later than now".to_owned(),
        ));
    }
    tx.change_rights().await?;
    insert_invitation(tx, invitation, invitation.invited_by, now).await
}

/// Invite somebody to a place after checking `actor`'s rights under the organization queue lock:
/// - `auth.members.invite` at `invitation.place_id`;
/// - never the owner role (a person joins first, then receives the owner role);
/// - handing-out rule: the actor must hold every permission of `invitation.role_id` at `place_id`.
pub async fn invite_by_actor(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    invitation: &NewInvitation,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    if invitation.expires_at <= now {
        return Err(AuthError::InvalidConfig(
            "an invitation ends later than now".to_owned(),
        ));
    }
    let tenant_id = tx.tenant_id();
    tx.change_rights().await?;
    let actor_held = rights_of(tx, tenant_id, actor.person_id, &[invitation.place_id], now).await?;
    let catalog = tx.catalog();
    let question = Question {
        permission: auth::MEMBERS_INVITE,
        place: invitation.place_id,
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
                auth::MEMBERS_INVITE,
                invitation.place_id,
                &denial,
                now,
            )
            .in_session(actor.session);
            tx.note_refusal(entry);
            return Err(AuthError::Denied(denial));
        }
        Err(err) => return Err(err),
    };

    check_handout_role(
        tx,
        HandoutCheck {
            tenant_id,
            actor,
            actor_held: &actor_held,
            permission: auth::MEMBERS_INVITE,
            source,
            place_id: invitation.place_id,
            role_id: invitation.role_id,
            assignment_id: invitation.id,
            now,
        },
    )
    .await?;

    let invited_by = actor_held
        .membership_id
        .ok_or_else(|| AuthError::NotFound("membership not found".to_owned()))?;
    insert_invitation(tx, invitation, invited_by, now).await?;

    let entry = AuditEntry::new(
        tenant_id,
        AuthAuditAction::InvitationCreated.into(),
        AuditResult::Done,
        AuditActor::Person {
            person: actor.person_id,
        },
        now,
    )
    .in_session(actor.session)
    .on_ground(audit_code(auth::MEMBERS_INVITE), source)
    .at_place(invitation.place_id);
    let entry = with_id_detail(entry, "invitation_id", invitation.id);
    let entry = with_id_detail(entry, "role_id", invitation.role_id);
    record_audit_entry(tx, &entry).await
}

struct HandoutCheck<'a> {
    tenant_id: Uuid,
    actor: Actor,
    actor_held: &'a HeldRights,
    permission: &'static str,
    source: Source,
    place_id: Uuid,
    role_id: Uuid,
    assignment_id: Uuid,
    now: DateTime<Utc>,
}

async fn check_handout_role<M>(tx: &mut AuthTx<'_, M>, check: HandoutCheck<'_>) -> AuthResult<()> {
    let (is_owner, permissions): (bool, Vec<String>) = sqlx::query_as(
        "SELECT is_owner, permissions FROM role
         WHERE tenant_id = $1 AND id = $2 AND retired_at IS NULL",
    )
    .bind(check.tenant_id)
    .bind(check.role_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| AuthError::NotFound("role not found".to_owned()))?;

    if is_owner {
        note_invite_refusal(
            tx,
            InviteRefusal {
                tenant_id: check.tenant_id,
                actor_person_id: check.actor.person_id,
                session_id: check.actor.session,
                permission: check.permission,
                source: check.source,
                place_id: check.place_id,
                role_id: check.role_id,
                reason: "owner_invitation_forbidden",
                now: check.now,
            },
        );
        return Err(AuthError::AccessDenied(
            "cannot invite with the owner role; the person must join first".to_owned(),
        ));
    }

    let place_path = check
        .actor_held
        .places
        .path_of(check.place_id)
        .cloned()
        .ok_or(Refusal::PlaceNotFound {
            place: check.place_id,
        })?;
    let newcomer = Uuid::now_v7();
    let before = MemberRows {
        person_id: newcomer,
        holder: Holder::Person,
        root: check.tenant_id,
        person: PersonStatus::Active,
        membership: MembershipStatus::Active,
        assignments: Vec::new(),
        personal: Vec::new(),
    };
    let mut after = before.clone();
    after.assignments.push(AssignmentRow {
        id: check.assignment_id,
        role: RoleRow {
            id: check.role_id,
            is_owner: false,
            permissions,
        },
        place: place_path,
        term: Term::default(),
    });
    let catalog = tx.catalog();
    if let Err(refusal) = check
        .actor_held
        .rights(&catalog)
        .may_change_member(&before, &after, &[])
    {
        note_invite_refusal(
            tx,
            InviteRefusal {
                tenant_id: check.tenant_id,
                actor_person_id: check.actor.person_id,
                session_id: check.actor.session,
                permission: check.permission,
                source: check.source,
                place_id: check.place_id,
                role_id: check.role_id,
                reason: refusal.code(),
                now: check.now,
            },
        );
        return Err(refusal.into());
    }
    Ok(())
}

async fn onboard_by_actor(
    tx: &mut AuthTx<'_, Identity>,
    actor: Actor,
    onboarding: &CounterOnboarding,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    if onboarding.expires_at <= now {
        return Err(AuthError::InvalidConfig(
            "an invitation ends later than now".to_owned(),
        ));
    }
    let tenant_id = onboarding.tenant_id;
    tx.change_rights_of(&BTreeSet::from([tenant_id])).await?;
    let actor_held = rights_of(tx, tenant_id, actor.person_id, &[onboarding.place_id], now).await?;
    let catalog = tx.catalog();
    let question = Question {
        permission: auth::MEMBERS_INVITE,
        place: onboarding.place_id,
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
                auth::MEMBERS_INVITE,
                onboarding.place_id,
                &denial,
                now,
            )
            .in_session(actor.session);
            tx.note_refusal(entry);
            return Err(AuthError::Denied(denial));
        }
        Err(err) => return Err(err),
    };
    let invited_by = actor_held
        .membership_id
        .ok_or_else(|| AuthError::NotFound("membership not found".to_owned()))?;

    if let Some(role_id) = onboarding.role_id {
        check_handout_role(
            tx,
            HandoutCheck {
                tenant_id,
                actor,
                actor_held: &actor_held,
                permission: auth::MEMBERS_INVITE,
                source,
                place_id: onboarding.place_id,
                role_id,
                assignment_id: onboarding.invitation_id,
                now,
            },
        )
        .await?;
        let invitation = NewInvitation {
            id: onboarding.invitation_id,
            tenant_id,
            place_id: onboarding.place_id,
            email: onboarding.email.clone(),
            locale: onboarding.locale.clone(),
            role_id,
            requires_second_factor: onboarding.requires_second_factor,
            token_hash: onboarding.token_hash.clone(),
            invited_by,
            expires_at: onboarding.expires_at,
        };
        insert_invitation(tx, &invitation, invited_by, now).await?;

        let draft = RegistrationDraft {
            invitation_id: String::new(),
            tenant_id,
            display_name: onboarding.display_name.clone(),
            locale: onboarding.locale.clone(),
            requires_second_factor: onboarding.requires_second_factor,
            created_at_counter: true,
            updated_at: now,
            expires_at: onboarding.expires_at,
        };
        let value = OneTimeValue {
            kind: RegistrationDraft::KIND,
            id_hash: RegistrationDraft::id_hash(onboarding.invitation_id),
            tenant_id,
            person_id: None,
            payload: serde_json::to_value(&draft)
                .map_err(|e| AuthError::Serialization(e.to_string()))?,
            expires_at: onboarding.expires_at,
        };
        upsert_value_in_tx(tx, &value, now).await?;

        let created_entry = AuditEntry::new(
            tenant_id,
            AuthAuditAction::InvitationCreated.into(),
            AuditResult::Done,
            AuditActor::Person {
                person: actor.person_id,
            },
            now,
        )
        .in_session(actor.session)
        .on_ground(audit_code(auth::MEMBERS_INVITE), source)
        .at_place(onboarding.place_id);
        let created_entry =
            with_id_detail(created_entry, "invitation_id", onboarding.invitation_id);
        let created_entry = with_id_detail(created_entry, "role_id", role_id);
        record_audit_entry(tx, &created_entry).await?;
    } else {
        let draft = CounterDraft {
            token_hash: String::new(),
            id: onboarding.invitation_id,
            tenant_id,
            place_id: onboarding.place_id,
            email: onboarding.email.entered().to_owned(),
            display_name: onboarding.display_name.clone(),
            locale: onboarding.locale.clone(),
            requires_second_factor: onboarding.requires_second_factor,
            invited_by,
            created_at: now,
            updated_at: now,
            expires_at: onboarding.expires_at,
        };
        let value = OneTimeValue {
            kind: CounterDraft::KIND,
            id_hash: CounterDraft::id_hash(&onboarding.token_hash),
            tenant_id,
            person_id: None,
            payload: serde_json::to_value(&draft)
                .map_err(|e| AuthError::Serialization(e.to_string()))?,
            expires_at: onboarding.expires_at,
        };
        upsert_value_in_tx(tx, &value, now).await?;
    }

    let mut entry = AuditEntry::new(
        tenant_id,
        AuthAuditAction::MemberOnboarded.into(),
        AuditResult::Done,
        AuditActor::Person {
            person: actor.person_id,
        },
        now,
    )
    .in_session(actor.session)
    .on_ground(audit_code(auth::MEMBERS_INVITE), source)
    .at_place(onboarding.place_id);
    entry = with_id_detail(entry, "invitation_id", onboarding.invitation_id);
    if let Some(role_id) = onboarding.role_id {
        entry = with_id_detail(entry, "role_id", role_id);
    }
    record_audit_entry(tx, &entry).await
}

async fn save_registration_draft(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    token_hash: &str,
    display_name: Option<String>,
    locale: Option<String>,
    now: DateTime<Utc>,
) -> AuthResult<SavedRegistration> {
    let row = sqlx::query(
        r#"
        SELECT id, role_id, place_id, invited_by, email, locale, requires_second_factor, expires_at
        FROM invitation
        WHERE tenant_id = $1 AND token_hash = $2
          AND accepted_at IS NULL AND revoked_at IS NULL
          AND email IS NOT NULL AND expires_at > $3
        FOR SHARE
        "#,
    )
    .bind(tenant_id)
    .bind(token_hash)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;

    if let Some(row) = row {
        let raw_email: String = row.try_get("email").map_err(map_pg_err)?;
        let email =
            Email::parse(&raw_email).map_err(|e| AuthError::Serialization(e.to_string()))?;
        let invitation = CheckedInvitation {
            id: row.try_get("id").map_err(map_pg_err)?,
            place_id: row.try_get("place_id").map_err(map_pg_err)?,
            role_id: row.try_get("role_id").map_err(map_pg_err)?,
            requires_second_factor: row.try_get("requires_second_factor").map_err(map_pg_err)?,
            email,
            locale: row.try_get("locale").map_err(map_pg_err)?,
            invited_by: row.try_get("invited_by").map_err(map_pg_err)?,
            expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
        };
        let id_hash = RegistrationDraft::id_hash(invitation.id);
        let existing_payload: Option<serde_json::Value> = sqlx::query_scalar(
            "SELECT payload FROM one_time_values WHERE kind = $1 AND id_hash = $2 AND expires_at > $3",
        )
        .bind(RegistrationDraft::KIND)
        .bind(&id_hash)
        .bind(now)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        let existing: Option<RegistrationDraft> = existing_payload
            .map(serde_json::from_value)
            .transpose()
            .map_err(|e| AuthError::Serialization(e.to_string()))?;
        let mut draft = RegistrationDraft {
            invitation_id: String::new(),
            tenant_id,
            display_name: display_name
                .or_else(|| existing.as_ref().and_then(|d| d.display_name.clone())),
            locale: locale
                .or_else(|| existing.as_ref().and_then(|d| d.locale.clone()))
                .or_else(|| invitation.locale.clone()),
            requires_second_factor: invitation.requires_second_factor,
            created_at_counter: existing.as_ref().is_some_and(|d| d.created_at_counter),
            updated_at: now,
            expires_at: invitation.expires_at,
        };
        let value = OneTimeValue {
            kind: RegistrationDraft::KIND,
            id_hash,
            tenant_id,
            person_id: None,
            payload: serde_json::to_value(&draft)
                .map_err(|e| AuthError::Serialization(e.to_string()))?,
            expires_at: invitation.expires_at,
        };
        upsert_value_in_tx(tx, &value, now).await?;
        draft.invitation_id = invitation.id.to_string();
        return Ok(SavedRegistration::WithRole { invitation, draft });
    }

    let id_hash = CounterDraft::id_hash(token_hash);
    let payload: Option<serde_json::Value> = sqlx::query_scalar(
        r#"
        SELECT payload FROM one_time_values
        WHERE kind = $1 AND id_hash = $2 AND tenant_id = $3 AND expires_at > $4
        FOR UPDATE
        "#,
    )
    .bind(CounterDraft::KIND)
    .bind(&id_hash)
    .bind(tenant_id)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let payload = payload
        .ok_or_else(|| AuthError::AccessDenied("invalid or expired invitation".to_owned()))?;
    let mut counter: CounterDraft =
        serde_json::from_value(payload).map_err(|e| AuthError::Serialization(e.to_string()))?;
    if let Some(name) = display_name {
        counter.display_name = Some(name);
    }
    if let Some(loc) = locale {
        counter.locale = Some(loc);
    }
    counter.updated_at = now;
    counter.token_hash.clear();
    let updated_payload =
        serde_json::to_value(&counter).map_err(|e| AuthError::Serialization(e.to_string()))?;
    sqlx::query(
        r#"
        UPDATE one_time_values SET payload = $4
        WHERE kind = $1 AND id_hash = $2 AND tenant_id = $3 AND expires_at > $5
        "#,
    )
    .bind(CounterDraft::KIND)
    .bind(&id_hash)
    .bind(tenant_id)
    .bind(&updated_payload)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    token_hash.clone_into(&mut counter.token_hash);
    Ok(SavedRegistration::Counter(counter))
}

async fn insert_invitation<M>(
    tx: &mut AuthTx<'_, M>,
    invitation: &NewInvitation,
    invited_by: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    sqlx::query(
        r#"
        INSERT INTO invitation (id, tenant_id, place_id, email, locale, role_id,
                                requires_second_factor, token_hash, invited_by, created_at,
                                expires_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        "#,
    )
    .bind(invitation.id)
    .bind(invitation.tenant_id)
    .bind(invitation.place_id)
    .bind(invitation.email.entered())
    .bind(&invitation.locale)
    .bind(invitation.role_id)
    .bind(invitation.requires_second_factor)
    .bind(&invitation.token_hash)
    .bind(invited_by)
    .bind(now)
    .bind(invitation.expires_at)
    .execute(tx.conn())
    .await
    .map_err(|err| match &err {
        sqlx::Error::Database(db) if db.code().as_deref() == Some("23503") => {
            AuthError::NotFound("no such place, role, or author in this organization".to_owned())
        }
        _ => map_pg_err(err),
    })?;
    Ok(())
}

/// Send the letter again: the former token stops working.
pub async fn renew_invitation(
    tx: &mut AuthTx<'_, Tenant>,
    invitation_id: Uuid,
    token_hash: &str,
    expires_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    if expires_at <= now {
        return Err(AuthError::InvalidConfig(
            "an invitation ends later than now".to_owned(),
        ));
    }
    tx.change_rights().await?;
    // Without the address there is nobody to write to.
    let renewed = sqlx::query(
        r#"
        UPDATE invitation SET token_hash = $3, expires_at = $4
        WHERE tenant_id = $1 AND id = $2 AND email IS NOT NULL
        "#,
    )
    .bind(tenant_id)
    .bind(invitation_id)
    .bind(token_hash)
    .bind(expires_at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    found(renewed.rows_affected())
}

async fn renew_invitation_by_actor(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    renewal: &InvitationRenewal,
    now: DateTime<Utc>,
) -> AuthResult<OpenInvitation> {
    let tenant_id = tx.tenant_id();
    if renewal.expires_at <= now {
        return Err(AuthError::InvalidConfig(
            "an invitation ends later than now".to_owned(),
        ));
    }
    tx.change_rights().await?;
    let row = sqlx::query(
        r#"
        SELECT id, place_id, email, locale, role_id, requires_second_factor, invited_by,
               created_at, expires_at
        FROM invitation
        WHERE tenant_id = $1 AND id = $2
          AND accepted_at IS NULL AND revoked_at IS NULL
          AND email IS NOT NULL AND expires_at > $3
        "#,
    )
    .bind(tenant_id)
    .bind(renewal.invitation_id)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| AuthError::NotFound("no open invitation".to_owned()))?;
    let mut open = decode_open(&row)?;
    let (permission, source, actor_held) =
        check_manage_invitation(tx, tenant_id, actor, open.place_id, now).await?;
    check_handout_role(
        tx,
        HandoutCheck {
            tenant_id,
            actor,
            actor_held: &actor_held,
            permission,
            source,
            place_id: open.place_id,
            role_id: open.role_id,
            assignment_id: open.id,
            now,
        },
    )
    .await?;

    let updated = sqlx::query(
        r#"
        UPDATE invitation SET token_hash = $3, expires_at = $4
        WHERE tenant_id = $1 AND id = $2
          AND accepted_at IS NULL AND revoked_at IS NULL
          AND email IS NOT NULL AND expires_at > $5
        "#,
    )
    .bind(tenant_id)
    .bind(renewal.invitation_id)
    .bind(&renewal.token_hash)
    .bind(renewal.expires_at)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    found(updated.rows_affected())?;
    open.expires_at = renewal.expires_at;

    let entry = AuditEntry::new(
        tenant_id,
        AuthAuditAction::InvitationRenewed.into(),
        AuditResult::Done,
        AuditActor::Person {
            person: actor.person_id,
        },
        now,
    )
    .in_session(actor.session)
    .on_ground(audit_code(permission), source)
    .at_place(open.place_id);
    let entry = with_id_detail(entry, "invitation_id", renewal.invitation_id);
    record_audit_entry(tx, &entry).await?;
    Ok(open)
}

pub async fn revoke_invitation(
    tx: &mut AuthTx<'_, Tenant>,
    invitation_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    tx.change_rights().await?;
    let revoked = sqlx::query(
        r#"
        UPDATE invitation SET revoked_at = $3, email = NULL, locale = NULL
        WHERE tenant_id = $1 AND id = $2 AND accepted_at IS NULL AND revoked_at IS NULL
        "#,
    )
    .bind(tenant_id)
    .bind(invitation_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    found(revoked.rows_affected())
}

async fn revoke_invitation_by_actor(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    actor: Actor,
    invitation_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    tx.change_rights_of(&BTreeSet::from([tenant_id])).await?;
    let invitation_place: Option<Uuid> = sqlx::query_scalar(
        r#"
        SELECT place_id FROM invitation
        WHERE tenant_id = $1 AND id = $2 AND accepted_at IS NULL AND revoked_at IS NULL
        "#,
    )
    .bind(tenant_id)
    .bind(invitation_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;

    let (place_id, permission, source) = if let Some(place_id) = invitation_place {
        let (permission, source, _) =
            check_manage_invitation(tx, tenant_id, actor, place_id, now).await?;
        let revoked = sqlx::query(
            r#"
            UPDATE invitation SET revoked_at = $3, email = NULL, locale = NULL
            WHERE tenant_id = $1 AND id = $2 AND accepted_at IS NULL AND revoked_at IS NULL
            "#,
        )
        .bind(tenant_id)
        .bind(invitation_id)
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        found(revoked.rows_affected())?;
        // Remove any unfinished registration draft (live or expired) in the same transaction.
        sqlx::query(
            "DELETE FROM one_time_values WHERE kind = $1 AND id_hash = $2 AND tenant_id = $3",
        )
        .bind(RegistrationDraft::KIND)
        .bind(RegistrationDraft::id_hash(invitation_id))
        .bind(tenant_id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        (place_id, permission, source)
    } else {
        let row: Option<(String, serde_json::Value)> = sqlx::query_as(
            r#"
            SELECT id_hash, payload
            FROM one_time_values
            WHERE kind = $1 AND tenant_id = $2 AND payload ->> 'id' = $3
            "#,
        )
        .bind(CounterDraft::KIND)
        .bind(tenant_id)
        .bind(invitation_id.to_string())
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        let (id_hash, payload) =
            row.ok_or_else(|| AuthError::NotFound("no open invitation".to_owned()))?;
        let draft: CounterDraft =
            serde_json::from_value(payload).map_err(|e| AuthError::Serialization(e.to_string()))?;
        if draft.tenant_id != tenant_id {
            return Err(AuthError::NotFound("no open invitation".to_owned()));
        }
        let (permission, source, _) =
            check_manage_invitation(tx, tenant_id, actor, draft.place_id, now).await?;
        let deleted = sqlx::query(
            "DELETE FROM one_time_values WHERE kind = $1 AND id_hash = $2 AND tenant_id = $3",
        )
        .bind(CounterDraft::KIND)
        .bind(id_hash)
        .bind(tenant_id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        found(deleted.rows_affected())?;
        (draft.place_id, permission, source)
    };

    let entry = AuditEntry::new(
        tenant_id,
        AuthAuditAction::InvitationRevoked.into(),
        AuditResult::Done,
        AuditActor::Person {
            person: actor.person_id,
        },
        now,
    )
    .in_session(actor.session)
    .on_ground(audit_code(permission), source)
    .at_place(place_id);
    let entry = with_id_detail(entry, "invitation_id", invitation_id);
    record_audit_entry(tx, &entry).await
}

/// Allow renewing or revoking an invitation when the actor holds `auth.members.invite` at its
/// place, or `auth.members.manage` (with fresh confirmation).
async fn check_manage_invitation<M>(
    tx: &mut AuthTx<'_, M>,
    tenant_id: Uuid,
    actor: Actor,
    place_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<(&'static str, Source, HeldRights)> {
    let held = rights_of(tx, tenant_id, actor.person_id, &[place_id], now).await?;
    let catalog = tx.catalog();
    let invite_q = Question {
        permission: auth::MEMBERS_INVITE,
        place: place_id,
        confirmation: actor.confirmation,
    };
    if let Access::Allowed(source) = held.check(&catalog, invite_q) {
        return Ok((auth::MEMBERS_INVITE, source, held));
    }
    let manage_q = Question {
        permission: auth::MEMBERS_MANAGE,
        place: place_id,
        confirmation: actor.confirmation,
    };
    match held.check(&catalog, manage_q) {
        Access::Allowed(source) => Ok((auth::MEMBERS_MANAGE, source, held)),
        Access::Denied(denial) => {
            let entry = AuditEntry::right_refused(
                tenant_id,
                AuditActor::Person {
                    person: actor.person_id,
                },
                auth::MEMBERS_INVITE,
                place_id,
                &denial,
                now,
            )
            .in_session(actor.session);
            tx.note_refusal(entry);
            Err(AuthError::Denied(denial))
        }
    }
}

/// Enter the queue of the organization for an invitation. Whoever accepts one does it before every
/// other lock, see "Order of Locks" in `docs/architecture.md`.
pub(super) async fn enter_with_invitation(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
) -> AuthResult<()> {
    tx.change_rights_of(&BTreeSet::from([tenant_id])).await
}

/// Refuse an invitation that cannot be used, before the person is created. The queue keeps the
/// answer true until the end of the transaction.
///
/// The address proves itself to whoever has the token, see [`InvitedAddress::proves`].
pub async fn check_invitation(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    token_hash: &str,
    now: DateTime<Utc>,
) -> AuthResult<InvitedAddress> {
    find_open(tx, tenant_id, token_hash, now)
        .await
        .map(|open| open.address)
}

/// Spend an invitation and let this person in with its role, or without it when the author could no
/// longer give it: the person has done nothing wrong. The invitation and the audit log say why.
/// All of it stays in one transaction with whatever else the caller writes, such as an external
/// account.
///
/// Of two people with one token the first gets in, and the second finds no invitation.
pub async fn accept_invitation(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    token_hash: &str,
    person_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Member> {
    accept_invitation_with_status(tx, tenant_id, token_hash, person_id, now)
        .await
        .map(|accepted| accepted.member)
}

/// Create a new person (proving the invited email from the open invitation) and accept the
/// invitation in one atomic transaction.
pub async fn register_with_invitation(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    token_hash: &str,
    mut person: NewPerson,
    now: DateTime<Utc>,
) -> AuthResult<AcceptedInvitation> {
    let open = find_open(tx, tenant_id, token_hash, now).await?;
    let email = Email::parse(&open.email).map_err(|e| AuthError::Serialization(e.to_string()))?;
    let contact = Contact::from(email);
    let proved = open
        .address
        .proves(&contact, now)
        .ok_or(AuthError::AddressNotProved)?;
    person.contacts.push(NewContact::proved(proved));
    let created = create_person(tx, person, now).await?;
    finish_invitation(tx, tenant_id, open, created.id, now).await
}

async fn accept_invitation_with_status(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    token_hash: &str,
    person_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<AcceptedInvitation> {
    let open = find_open(tx, tenant_id, token_hash, now).await?;
    finish_invitation(tx, tenant_id, open, person_id, now).await
}

async fn finish_invitation(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    open: Open,
    person_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<AcceptedInvitation> {
    forbid_stale_resurrection(tx, tenant_id, person_id, open.created_at).await?;
    let refused = broken_promise(tx, tenant_id, &open.promise, now).await?;
    let role_granted = refused.is_none();
    let membership = NewMembership {
        tenant_id,
        requires_second_factor: open.requires_second_factor,
        role: None,
    };
    let member = add_member(tx, person_id, membership, now).await?;
    if role_granted {
        keep_promise(tx, tenant_id, &open.promise, member.membership_id, now).await?;
    }
    sqlx::query(
        r#"
        UPDATE invitation
        SET accepted_at = $3, accepted_by = $4, role_refused = $5, email = NULL, locale = NULL
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(tenant_id)
    .bind(open.promise.invitation_id)
    .bind(now)
    .bind(person_id)
    .bind(refused)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    sqlx::query("DELETE FROM one_time_values WHERE kind = $1 AND id_hash = $2")
        .bind(RegistrationDraft::KIND)
        .bind(RegistrationDraft::id_hash(open.promise.invitation_id))
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    if let Some(reason) = refused {
        let action = ActionCode::from(AuthAuditAction::InvitationRoleRefused);
        let joined = AuditActor::Person { person: person_id };
        let mut entry = AuditEntry::new(tenant_id, action, AuditResult::Refused, joined, now)
            .at_place(open.promise.place_id)
            .done_to(person_id);
        entry.reason = AuditCode::try_from(reason).ok();
        let entry = with_id_detail(entry, "invitation_id", open.promise.invitation_id);
        let entry = with_id_detail(entry, "role_id", open.promise.role_id);
        record_audit_entry(tx, &entry).await?;
    }
    let accepted = AuditEntry::new(
        tenant_id,
        AuthAuditAction::InvitationAccepted.into(),
        AuditResult::Done,
        AuditActor::Person { person: person_id },
        now,
    )
    .at_place(open.promise.place_id)
    .done_to(person_id);
    let accepted = with_id_detail(accepted, "invitation_id", open.promise.invitation_id);
    let accepted = with_id_detail(accepted, "role_id", open.promise.role_id);
    let accepted = with_flag_detail(accepted, "role_granted", role_granted);
    record_audit_entry(tx, &accepted).await?;
    Ok(AcceptedInvitation {
        member,
        invitation_id: open.promise.invitation_id,
        place_id: open.promise.place_id,
        role_id: open.promise.role_id,
        role_granted,
    })
}

async fn take_counter_draft(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    token_hash: &str,
    now: DateTime<Utc>,
) -> AuthResult<CounterDraft> {
    let payload: Option<serde_json::Value> = sqlx::query_scalar(
        r#"
        DELETE FROM one_time_values
        WHERE kind = $1 AND id_hash = $2 AND tenant_id = $3 AND expires_at > $4
        RETURNING payload
        "#,
    )
    .bind(CounterDraft::KIND)
    .bind(CounterDraft::id_hash(token_hash))
    .bind(tenant_id)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let payload = payload
        .ok_or_else(|| AuthError::AccessDenied("invalid or expired invitation".to_owned()))?;
    let mut draft: CounterDraft =
        serde_json::from_value(payload).map_err(|e| AuthError::Serialization(e.to_string()))?;
    token_hash.clone_into(&mut draft.token_hash);
    Ok(draft)
}

async fn finish_counter_draft(
    tx: &mut AuthTx<'_, Identity>,
    draft: &CounterDraft,
    person_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Member> {
    forbid_stale_resurrection(tx, draft.tenant_id, person_id, draft.created_at).await?;
    let membership = NewMembership {
        tenant_id: draft.tenant_id,
        requires_second_factor: draft.requires_second_factor,
        role: None,
    };
    let member = add_member(tx, person_id, membership, now).await?;
    let accepted = AuditEntry::new(
        draft.tenant_id,
        AuthAuditAction::InvitationAccepted.into(),
        AuditResult::Done,
        AuditActor::Person { person: person_id },
        now,
    )
    .at_place(draft.place_id)
    .done_to(person_id);
    let accepted = with_id_detail(accepted, "invitation_id", draft.id);
    let accepted = with_flag_detail(accepted, "role_granted", false);
    record_audit_entry(tx, &accepted).await?;
    Ok(member)
}

/// Refuse an invitation or counter draft that predates the person's ended membership in this
/// organization so a stale token can never resurrect an ended membership.
async fn forbid_stale_resurrection(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    person_id: Uuid,
    created_at: DateTime<Utc>,
) -> AuthResult<()> {
    let ended_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT ended_at FROM membership
         WHERE tenant_id = $1 AND person_id = $2 AND status = 'ended'",
    )
    .bind(tenant_id)
    .bind(person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?
    .flatten();
    if ended_at.is_some_and(|ended| ended > created_at) {
        return Err(AuthError::Conflict(
            "invitation predates membership termination".to_owned(),
        ));
    }
    Ok(())
}

struct Open {
    promise: Promise,
    email: String,
    requires_second_factor: bool,
    created_at: DateTime<Utc>,
    address: InvitedAddress,
}

async fn find_open(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    token_hash: &str,
    now: DateTime<Utc>,
) -> AuthResult<Open> {
    enter_with_invitation(tx, tenant_id).await?;
    let row = sqlx::query(
        r#"
        SELECT id, role_id, place_id, invited_by, email, requires_second_factor, created_at
        FROM invitation
        WHERE tenant_id = $1 AND token_hash = $2
          AND accepted_at IS NULL AND revoked_at IS NULL
          AND email IS NOT NULL AND expires_at > $3
        "#,
    )
    .bind(tenant_id)
    .bind(token_hash)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let row =
        row.ok_or_else(|| AuthError::AccessDenied("invalid or expired invitation".to_owned()))?;
    let email: String = row.try_get("email").map_err(map_pg_err)?;
    let address = InvitedAddress::from_stored(&email)?;
    Ok(Open {
        promise: Promise {
            invitation_id: row.try_get("id").map_err(map_pg_err)?,
            invited_by: row.try_get("invited_by").map_err(map_pg_err)?,
            role_id: row.try_get("role_id").map_err(map_pg_err)?,
            place_id: row.try_get("place_id").map_err(map_pg_err)?,
        },
        email,
        requires_second_factor: row.try_get("requires_second_factor").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        address,
    })
}

fn found(rows: u64) -> AuthResult<()> {
    if rows == 0 {
        return Err(AuthError::NotFound("no open invitation".to_owned()));
    }
    Ok(())
}

fn decode_open(row: &PgRow) -> AuthResult<OpenInvitation> {
    Ok(OpenInvitation {
        id: row.try_get("id").map_err(map_pg_err)?,
        place_id: row.try_get("place_id").map_err(map_pg_err)?,
        email: row.try_get("email").map_err(map_pg_err)?,
        locale: row.try_get("locale").map_err(map_pg_err)?,
        role_id: row.try_get("role_id").map_err(map_pg_err)?,
        requires_second_factor: row.try_get("requires_second_factor").map_err(map_pg_err)?,
        invited_by: row.try_get("invited_by").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
        expires_at: row.try_get("expires_at").map_err(map_pg_err)?,
    })
}

fn audit_code(code: &str) -> AuditCode {
    AuditCode::try_from(code).unwrap_or_else(|_| AuditCode::unreadable())
}

fn with_id_detail(entry: AuditEntry, name: &str, id: Uuid) -> AuditEntry {
    entry
        .clone()
        .with_detail(audit_code(name), Detail::Id(id))
        .unwrap_or(entry)
}

fn with_flag_detail(entry: AuditEntry, name: &str, flag: bool) -> AuditEntry {
    entry
        .clone()
        .with_detail(audit_code(name), Detail::Flag(flag))
        .unwrap_or(entry)
}

struct InviteRefusal {
    tenant_id: Uuid,
    actor_person_id: Uuid,
    session_id: Option<Uuid>,
    permission: &'static str,
    source: Source,
    place_id: Uuid,
    role_id: Uuid,
    reason: &'static str,
    now: DateTime<Utc>,
}

fn note_invite_refusal<M>(tx: &mut AuthTx<'_, M>, refusal: InviteRefusal) {
    let entry = AuditEntry::new(
        refusal.tenant_id,
        AuthAuditAction::RightsChangeRefused.into(),
        AuditResult::Refused,
        AuditActor::Person {
            person: refusal.actor_person_id,
        },
        refusal.now,
    )
    .in_session(refusal.session_id)
    .on_ground(audit_code(refusal.permission), refusal.source)
    .because(audit_code(refusal.reason))
    .at_place(refusal.place_id);
    let entry = with_id_detail(entry, "role_id", refusal.role_id);
    tx.note_refusal(entry);
}
