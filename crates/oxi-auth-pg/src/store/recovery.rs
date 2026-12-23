//! Getting an account back (`RecoveryStore`).

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{
    AuditActor, AuditCode, AuditEntry, AuditError, AuditResult, AuthAuditAction, Detail,
};
use oxi_auth_core::contact::{Contact, ContactKind};
use oxi_auth_core::letters::{Occasion, SecurityEvent};
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::one_time::OneTimeRecord;
use oxi_auth_core::ports::{Actor, RecoveryStore};
use oxi_auth_core::recovery::{
    ContactReplacement, Helper, OLDER_WINS_GRACE, RecentAddition, RecoveryOrigin, RecoveryPass,
    recent_additions_cutoff,
};
use oxi_auth_core::rights::{Confirmation, MembershipStatus, Question, auth};
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use sqlx::Row;
use uuid::Uuid;

use super::contacts::{promote_primary_contact, remove_contact_immediately};
use super::credentials::keep_a_way_in;
use super::letters::Warning;
use super::people::change_rights_everywhere;
use super::roles::{rights_of, rights_of_membership};
use super::{
    PgAuthStore, add_contact, confirm_contact, make_primary, record_audit_entry, set_password,
    sign_out_everywhere,
};
use crate::db::{AuthTx, Identity, Tenant, map_pg_err};

impl RecoveryStore for PgAuthStore {
    async fn ask_for_confirmation(&self, tenant_id: Uuid, asked: bool) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = ask_for_confirmation(&mut tx, asked).await;
        tx.finish(result).await
    }

    async fn recent_additions(
        &self,
        person_id: Uuid,
        origin: RecoveryOrigin,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<RecentAddition>> {
        let mut tx = self.db.identity_read().await?;
        let result = recent_additions(&mut tx, person_id, origin, now).await;
        tx.finish(result).await
    }

    async fn reset_password(
        &self,
        token: &str,
        hash: SecretString,
        remove_recent: bool,
        occasion: &Occasion,
    ) -> AuthResult<Uuid> {
        let mut tx = self.db.identity_write().await?;
        let result = reset_password(&mut tx, token, &hash, remove_recent, occasion).await;
        tx.finish(result).await
    }

    async fn renew_password(
        &self,
        person_id: Uuid,
        hash: SecretString,
        by: AuditActor,
        occasion: &Occasion,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = renew_password(&mut tx, person_id, &hash, by, occasion).await;
        tx.finish(result).await
    }

    async fn replace_contact(
        &self,
        replacement: &ContactReplacement,
        occasion: &Occasion,
    ) -> AuthResult<Uuid> {
        let mut tx = self.db.identity_write().await?;
        let result = replace_contact(&mut tx, replacement, occasion).await;
        tx.finish(result).await
    }

    async fn confirm_recovery(
        &self,
        tenant_id: Uuid,
        person_id: Uuid,
        by: AuditActor,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = confirm_recovery(&mut tx, person_id, by, now).await;
        tx.finish(result).await
    }

    async fn confirm_recovery_by_actor(
        &self,
        tenant_id: Uuid,
        actor: Actor,
        membership_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = confirm_recovery_by_actor(&mut tx, actor, membership_id, now).await;
        tx.finish(result).await
    }
}

/// Turn the setting on or off; see [`RecoveryStore::ask_for_confirmation`].
pub async fn ask_for_confirmation(tx: &mut AuthTx<'_, Tenant>, asked: bool) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    // A recovery reads the setting in the same queue.
    tx.change_rights().await?;
    let result = sqlx::query(
        "UPDATE tenant_access SET recovery_needs_confirmation = $2 WHERE tenant_id = $1",
    )
    .bind(tenant_id)
    .bind(asked)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if result.rows_affected() == 0 {
        return Err(AuthError::NotFound("organization not found".to_owned()));
    }
    Ok(())
}

/// List entrances and second factors added after the recovery address and within 7 days.
pub async fn recent_additions(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    origin: RecoveryOrigin,
    now: DateTime<Utc>,
) -> AuthResult<Vec<RecentAddition>> {
    let origin_at = origin_contact_time(tx, person_id, origin.contact_id()).await?;
    let cutoff = recent_additions_cutoff(origin, origin_at, now);
    let mut additions = Vec::new();

    let contacts = sqlx::query(
        r#"
        SELECT kind, entered, value_key, COALESCE(verified_at, created_at) AS added_at
        FROM contact
        WHERE person_id = $1 AND use = 'sign_in' AND id <> $2
          AND COALESCE(verified_at, created_at) > $3
        "#,
    )
    .bind(person_id)
    .bind(origin.contact_id())
    .bind(cutoff)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for row in contacts {
        let kind_raw: String = row.try_get("kind").map_err(map_pg_err)?;
        let Some(contact_kind) = parse_contact_kind(&kind_raw) else {
            continue;
        };
        let entered: String = row.try_get("entered").map_err(map_pg_err)?;
        let value_key: String = row.try_get("value_key").map_err(map_pg_err)?;
        let added_at: DateTime<Utc> = row.try_get("added_at").map_err(map_pg_err)?;
        let masked = Contact::from_stored(contact_kind, entered, value_key)
            .map(|contact| contact.masked())
            .unwrap_or_else(|_| "***".to_owned());
        additions.push(RecentAddition::Contact {
            contact_kind,
            masked,
            added_at,
        });
    }

    let externals = sqlx::query(
        r#"
        SELECT provider_kind, linked_at
        FROM external_identity
        WHERE person_id = $1 AND use = 'sign_in' AND linked_at > $2
        "#,
    )
    .bind(person_id)
    .bind(cutoff)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for row in externals {
        let raw: String = row.try_get("provider_kind").map_err(map_pg_err)?;
        let added_at: DateTime<Utc> = row.try_get("linked_at").map_err(map_pg_err)?;
        let provider = OAuthProviderKind::from_code(&raw)
            .and_then(OAuthProviderKind::brand)
            .unwrap_or(raw.as_str())
            .to_owned();
        additions.push(RecentAddition::ExternalAccount { provider, added_at });
    }

    let passkeys: Vec<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT created_at FROM passkey
         WHERE person_id = $1 AND revoked_at IS NULL AND created_at > $2",
    )
    .bind(person_id)
    .bind(cutoff)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for added_at in passkeys {
        additions.push(RecentAddition::Passkey { added_at });
    }

    let totp: Option<DateTime<Utc>> = sqlx::query_scalar(
        "SELECT activated_at FROM totp_active WHERE person_id = $1 AND activated_at > $2",
    )
    .bind(person_id)
    .bind(cutoff)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if let Some(added_at) = totp {
        additions.push(RecentAddition::Totp { added_at });
    }

    additions.sort_by_key(RecentAddition::added_at);
    Ok(additions)
}

/// Exchange a token for a new password; see [`RecoveryStore::reset_password`].
///
/// The token is used up in this transaction and not before it, so whoever is refused has it still.
/// It is as long as a key, and nobody guesses it.
///
/// Lock order: organization queues -> `person` -> `one_time_values`, matching `sign_out_everywhere`
/// and `remove_contact` so concurrent cancellations never deadlock. Also verifies under the person
/// lock that the contact that proved the recovery is still a confirmed sign-in contact.
pub async fn reset_password(
    tx: &mut AuthTx<'_, Identity>,
    token: &str,
    hash: &SecretString,
    remove_recent: bool,
    occasion: &Occasion,
) -> AuthResult<Uuid> {
    let id_hash = RecoveryPass::id_hash(token);
    let payload: Option<serde_json::Value> = sqlx::query_scalar(
        r#"
        SELECT payload FROM one_time_values
        WHERE kind = $1 AND id_hash = $2 AND expires_at > $3
        "#,
    )
    .bind(RecoveryPass::KIND)
    .bind(&id_hash)
    .bind(occasion.at)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let pass = RecoveryPass::redeem(payload.ok_or(AuthError::InvalidRecoveryToken)?)?;
    let person_id = pass.person_id;

    change_rights_everywhere(tx, person_id).await?;
    let locked: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM person WHERE id = $1 AND status IN ('active', 'blocked') FOR NO KEY UPDATE",
    )
    .bind(person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if locked.is_none() {
        return Err(AuthError::InvalidRecoveryToken);
    }

    let origin_at = origin_contact_time(tx, person_id, pass.origin.contact_id()).await?;

    let consumed: Option<String> = sqlx::query_scalar(
        r#"
        DELETE FROM one_time_values
        WHERE kind = $1 AND id_hash = $2 AND expires_at > $3
        RETURNING kind
        "#,
    )
    .bind(RecoveryPass::KIND)
    .bind(&id_hash)
    .bind(occasion.at)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if consumed.is_none() {
        return Err(AuthError::InvalidRecoveryToken);
    }

    let by = AuditActor::Person { person: person_id };
    let wait = Wait::WhereAsked {
        but: pass.confirmed_by,
    };
    new_password_locked(tx, person_id, hash, wait, by, occasion).await?;
    // A reset always cancels scheduled entrance removals so a thief cannot pre-schedule the
    // owner's older address to disappear after recovery.
    cancel_all_pending_removals(tx, person_id).await?;
    if remove_recent {
        let cutoff = recent_additions_cutoff(pass.origin, origin_at, occasion.at);
        remove_recent_additions(
            tx,
            person_id,
            pass.origin.contact_id(),
            cutoff,
            by,
            occasion,
        )
        .await?;
    }
    Ok(person_id)
}

/// Give the person a new password without a token; see [`RecoveryStore::renew_password`].
pub async fn renew_password(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    hash: &SecretString,
    by: AuditActor,
    occasion: &Occasion,
) -> AuthResult<()> {
    change_rights_everywhere(tx, person_id).await?;
    new_password_locked(tx, person_id, hash, Wait::Nowhere, by, occasion).await?;
    cancel_all_pending_removals(tx, person_id).await
}

/// Give the person a new password without a token and also clean up contacts (except
/// `keep_contact_id`), external accounts, and second factors added within [`OLDER_WINS_GRACE`].
pub async fn renew_password_and_clean_recent(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    keep_contact_id: Uuid,
    hash: &SecretString,
    by: AuditActor,
    occasion: &Occasion,
) -> AuthResult<()> {
    change_rights_everywhere(tx, person_id).await?;
    new_password_locked(tx, person_id, hash, Wait::Nowhere, by, occasion).await?;
    cancel_all_pending_removals(tx, person_id).await?;
    let cutoff = occasion.at - OLDER_WINS_GRACE;
    remove_recent_additions(tx, person_id, keep_contact_id, cutoff, by, occasion).await
}

/// Where the person waits for somebody who confirms the new password.
enum Wait {
    WhereAsked { but: Option<Uuid> },
    Nowhere,
}

async fn new_password_locked(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    hash: &SecretString,
    wait: Wait,
    by: AuditActor,
    occasion: &Occasion,
) -> AuthResult<()> {
    set_password(tx, person_id, hash, false, occasion).await?;
    let (where_asked, but) = match wait {
        Wait::WhereAsked { but } => (true, but),
        Wait::Nowhere => (false, None),
    };
    // An organization the person has left neither waits for them nor hears of it.
    // The first mark counts: the organization sees how long the person has been waiting.
    let organizations: Vec<(Uuid, bool)> = sqlx::query_as(
        r#"
        UPDATE membership m
        SET recovery_pending_since = CASE
                WHEN $4 AND a.recovery_needs_confirmation AND m.tenant_id IS DISTINCT FROM $2
                THEN COALESCE(m.recovery_pending_since, $3)
                ELSE m.recovery_pending_since
            END
        FROM tenant_access a
        WHERE a.tenant_id = m.tenant_id AND m.person_id = $1 AND m.status <> 'ended'
        RETURNING m.tenant_id, m.recovery_pending_since IS NOT NULL
        "#,
    )
    .bind(person_id)
    .bind(but)
    .bind(occasion.at)
    .bind(where_asked)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for (tenant_id, waits) in organizations {
        let entry = AuditEntry::new(
            tenant_id,
            AuthAuditAction::PasswordReset.into(),
            AuditResult::Done,
            by,
            occasion.at,
        );
        let entry = detailed(entry.done_to(person_id), "waits_for_confirmation", waits)?;
        record_audit_entry(tx, &entry).await?;
    }
    Ok(())
}

/// Put a new contact in place of a lost one; see [`RecoveryStore::replace_contact`].
///
/// It asks for no right: whoever calls it has checked the one of the employee, and that the person
/// has no right the employee could not give. Returns the ID of the newly proved contact.
pub async fn replace_contact(
    tx: &mut AuthTx<'_, Identity>,
    replacement: &ContactReplacement,
    occasion: &Occasion,
) -> AuthResult<Uuid> {
    let person_id = replacement.person_id;
    let contact = replacement.contact()?;
    let organizations = change_rights_everywhere(tx, person_id).await?;
    // The person is locked from here on, and nobody lets them into another organization.
    sign_out_everywhere(tx, person_id, occasion.at).await?;
    let (home, by) = match replacement.helper {
        Helper::Employee {
            tenant_id,
            person_id: employee,
        } => {
            if employee == person_id {
                return Err(not_for_oneself());
            }
            if contact.kind() == ContactKind::Email && !replacement.proved_by_code {
                return Err(AuthError::AddressNotProved);
            }
            takes_part_only_in(tx, person_id, tenant_id).await?;
            // Re-verify inside the locked transaction that the employee is still active, still
            // holds `auth.members.recover`, and still passes `may_recover` against the target's
            // current rights (closing the 10-minute TOCTOU window).
            let catalog = tx.catalog();
            let actor_held = rights_of(tx, tenant_id, employee, &[tenant_id], occasion.at).await?;
            let question = Question {
                permission: auth::MEMBERS_RECOVER,
                place: tenant_id,
                confirmation: Confirmation::Fresh,
            };
            actor_held.check(&catalog, question).granted()?;
            let target_held =
                rights_of(tx, tenant_id, person_id, &[tenant_id], occasion.at).await?;
            actor_held.rights(&catalog).may_recover(&target_held.rows)?;
            (Some(tenant_id), AuditActor::Person { person: employee })
        }
        Helper::Above(actor) => (None, actor),
    };
    let new = add_contact(tx, person_id, &contact, occasion.at).await?;
    if new.id == replacement.lost {
        return Err(AuthError::Conflict(
            "the new contact is the lost one".to_owned(),
        ));
    }
    let proved = confirm_contact(tx, person_id, new.id, occasion).await?;
    cancel_all_pending_removals(tx, person_id).await?;
    if remove_contact_immediately(tx, person_id, replacement.lost, occasion)
        .await?
        .is_primary
    {
        make_primary(tx, person_id, proved.id).await?;
    }
    for tenant_id in organizations {
        // Where the person took part once, nobody needs to know who has helped them now.
        let by = match home {
            Some(home) if home != tenant_id => continue,
            _ => by,
        };
        let entry = AuditEntry::new(
            tenant_id,
            AuthAuditAction::ContactReplaced.into(),
            AuditResult::Done,
            by,
            occasion.at,
        );
        let proved_by_code = replacement.proved_by_code;
        let entry = detailed(entry.done_to(person_id), "proved_by_code", proved_by_code)?;
        record_audit_entry(tx, &entry).await?;
    }
    Ok(proved.id)
}

/// Let the person in here again; see [`RecoveryStore::confirm_recovery`].
pub async fn confirm_recovery(
    tx: &mut AuthTx<'_, Tenant>,
    person_id: Uuid,
    by: AuditActor,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    if by == (AuditActor::Person { person: person_id }) {
        return Err(not_for_oneself());
    }
    let tenant_id = tx.tenant_id();
    tx.change_rights().await?;
    let result = sqlx::query(
        r#"
        UPDATE membership SET recovery_pending_since = NULL, updated_at = $3
        WHERE tenant_id = $1 AND person_id = $2 AND recovery_pending_since IS NOT NULL
        "#,
    )
    .bind(tenant_id)
    .bind(person_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if result.rows_affected() == 0 {
        return Err(AuthError::NotFound(
            "nothing to confirm for this person".to_owned(),
        ));
    }
    let action = AuthAuditAction::RecoveryConfirmed.into();
    let entry = AuditEntry::new(tenant_id, action, AuditResult::Done, by, now)
        .at_place(tenant_id)
        .done_to(person_id);
    record_audit_entry(tx, &entry).await
}

async fn confirm_recovery_by_actor(
    tx: &mut AuthTx<'_, Tenant>,
    actor: Actor,
    membership_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    tx.change_rights().await?;
    let actor_held = rights_of(tx, tenant_id, actor.person_id, &[tenant_id], now).await?;
    let catalog = tx.catalog();
    let question = Question {
        permission: auth::MEMBERS_RECOVER,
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
                auth::MEMBERS_RECOVER,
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
    let target_held = rights_of_membership(tx, tenant_id, membership_id, &[tenant_id], now).await?;
    if target_held.rows.membership == MembershipStatus::Ended {
        return Err(AuthError::NotFound("membership not found".to_owned()));
    }
    let target_person = target_held.rows.person_id;
    if let Err(refusal) = actor_held.rights(&catalog).may_recover(&target_held.rows) {
        let entry = AuditEntry::new(
            tenant_id,
            AuthAuditAction::RightsChangeRefused.into(),
            AuditResult::Refused,
            AuditActor::Person {
                person: actor.person_id,
            },
            now,
        )
        .in_session(actor.session)
        .on_ground(audit_code(auth::MEMBERS_RECOVER), source)
        .because(audit_code(refusal.code()))
        .at_place(tenant_id)
        .done_to(target_person);
        let entry = entry
            .clone()
            .with_detail(audit_code("membership_id"), Detail::Id(membership_id))
            .unwrap_or(entry);
        tx.note_refusal(entry);
        return Err(refusal.into());
    }

    let result = sqlx::query(
        r#"
        UPDATE membership SET recovery_pending_since = NULL, updated_at = $3
        WHERE tenant_id = $1 AND id = $2 AND recovery_pending_since IS NOT NULL
        "#,
    )
    .bind(tenant_id)
    .bind(membership_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if result.rows_affected() == 0 {
        return Err(AuthError::NotFound(
            "nothing to confirm for this person".to_owned(),
        ));
    }
    let entry = AuditEntry::new(
        tenant_id,
        AuthAuditAction::RecoveryConfirmed.into(),
        AuditResult::Done,
        AuditActor::Person {
            person: actor.person_id,
        },
        now,
    )
    .in_session(actor.session)
    .at_place(tenant_id)
    .on_ground(audit_code(auth::MEMBERS_RECOVER), source)
    .done_to(target_person);
    record_audit_entry(tx, &entry).await
}

fn audit_code(code: &str) -> AuditCode {
    AuditCode::try_from(code).unwrap_or_else(|_| AuditCode::unreadable())
}

impl PgAuthStore {
    /// Record in every active organization of `person_id` that unknown devices were reopened for
    /// the second factor.
    pub async fn record_second_factor_reopened(
        &self,
        person_id: Uuid,
        by: AuditActor,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = record_second_factor_reopened(&mut tx, person_id, by, now).await;
        tx.finish(result).await
    }

    /// Renew a person's password and wipe contacts (except `keep_contact_id`), external accounts,
    /// and second factors added within the last 7 days, in one transaction.
    pub async fn renew_password_and_clean_recent(
        &self,
        person_id: Uuid,
        keep_contact_id: Uuid,
        hash: SecretString,
        by: AuditActor,
        occasion: &Occasion,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = renew_password_and_clean_recent(
            &mut tx,
            person_id,
            keep_contact_id,
            &hash,
            by,
            occasion,
        )
        .await;
        tx.finish(result).await
    }
}

/// Write `auth.second_factor_reopened` to every active organization of `person_id`.
pub async fn record_second_factor_reopened(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    by: AuditActor,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    change_rights_everywhere(tx, person_id).await?;
    let active: Vec<Uuid> = sqlx::query_scalar(
        "SELECT tenant_id FROM membership
         WHERE person_id = $1 AND status <> 'ended'
         ORDER BY tenant_id",
    )
    .bind(person_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for tenant_id in active {
        let entry = AuditEntry::new(
            tenant_id,
            AuthAuditAction::SecondFactorReopened.into(),
            AuditResult::Done,
            by,
            now,
        )
        .done_to(person_id);
        record_audit_entry(tx, &entry).await?;
    }
    Ok(())
}

async fn origin_contact_time(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    contact_id: Uuid,
) -> AuthResult<DateTime<Utc>> {
    let added_at: Option<DateTime<Utc>> = sqlx::query_scalar(
        r#"
        SELECT COALESCE(verified_at, created_at)
        FROM contact
        WHERE id = $1 AND person_id = $2 AND verified_at IS NOT NULL AND use = 'sign_in'
        "#,
    )
    .bind(contact_id)
    .bind(person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    added_at.ok_or(AuthError::InvalidRecoveryToken)
}

async fn cancel_all_pending_removals(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
) -> AuthResult<()> {
    sqlx::query(
        "UPDATE contact SET leaves_at = NULL WHERE person_id = $1 AND leaves_at IS NOT NULL",
    )
    .bind(person_id)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    sqlx::query(
        "UPDATE external_identity SET leaves_at = NULL
         WHERE person_id = $1 AND leaves_at IS NOT NULL",
    )
    .bind(person_id)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn remove_recent_additions(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    keep_contact_id: Uuid,
    cutoff: DateTime<Utc>,
    by: AuditActor,
    occasion: &Occasion,
) -> AuthResult<()> {
    let active_tenants: Vec<Uuid> = sqlx::query_scalar(
        "SELECT tenant_id FROM membership
         WHERE person_id = $1 AND status <> 'ended'
         ORDER BY tenant_id",
    )
    .bind(person_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;

    let recent_contacts = sqlx::query(
        r#"
        SELECT id, kind, entered, value_key, verified_at, is_primary
        FROM contact
        WHERE person_id = $1 AND use = 'sign_in' AND id <> $2
          AND COALESCE(verified_at, created_at) > $3
        "#,
    )
    .bind(person_id)
    .bind(keep_contact_id)
    .bind(cutoff)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;

    let mut lost_primary_email = false;
    let mut lost_primary_phone = false;
    for row in recent_contacts {
        let id: Uuid = row.try_get("id").map_err(map_pg_err)?;
        let kind_raw: String = row.try_get("kind").map_err(map_pg_err)?;
        let entered: String = row.try_get("entered").map_err(map_pg_err)?;
        let value_key: String = row.try_get("value_key").map_err(map_pg_err)?;
        let verified_at: Option<DateTime<Utc>> = row.try_get("verified_at").map_err(map_pg_err)?;
        let is_primary: bool = row.try_get("is_primary").map_err(map_pg_err)?;

        if let Some(kind) = parse_contact_kind(&kind_raw) {
            if verified_at.is_some() {
                let detail = Contact::from_stored(kind, entered, value_key)
                    .ok()
                    .map(|contact| contact.masked());
                Warning::about(SecurityEvent::contact_removed(kind))
                    .detail(detail)
                    .write(tx, person_id, occasion)
                    .await?;
            }
            if is_primary {
                match kind {
                    ContactKind::Email => lost_primary_email = true,
                    ContactKind::Phone => lost_primary_phone = true,
                    _ => {}
                }
            }
        }
        sqlx::query("DELETE FROM contact WHERE id = $1")
            .bind(id)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        for &tenant_id in &active_tenants {
            let entry = AuditEntry::new(
                tenant_id,
                AuthAuditAction::ContactRemoved.into(),
                AuditResult::Done,
                by,
                occasion.at,
            )
            .done_to(person_id);
            record_audit_entry(tx, &entry).await?;
        }
    }
    if lost_primary_email {
        promote_primary_contact(tx, person_id, ContactKind::Email).await?;
    }
    if lost_primary_phone {
        promote_primary_contact(tx, person_id, ContactKind::Phone).await?;
    }

    let removed_externals: Vec<String> = sqlx::query_scalar(
        r#"
        DELETE FROM external_identity
        WHERE person_id = $1 AND use = 'sign_in' AND linked_at > $2
        RETURNING provider_kind
        "#,
    )
    .bind(person_id)
    .bind(cutoff)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let provider_key = AuditCode::try_from("provider").unwrap_or_else(|_| AuditCode::unreadable());
    for raw in removed_externals {
        let brand = OAuthProviderKind::from_code(&raw)
            .and_then(OAuthProviderKind::brand)
            .map(str::to_owned);
        Warning::about(SecurityEvent::AccountUnlinked)
            .detail(brand)
            .write(tx, person_id, occasion)
            .await?;
        let provider_code =
            AuditCode::try_from(raw.as_str()).unwrap_or_else(|_| AuditCode::unreadable());
        for &tenant_id in &active_tenants {
            let base = AuditEntry::new(
                tenant_id,
                AuthAuditAction::ExternalIdentityUnlinked.into(),
                AuditResult::Done,
                by,
                occasion.at,
            )
            .done_to(person_id);
            let entry = base
                .clone()
                .with_detail(provider_key.clone(), Detail::Code(provider_code.clone()))
                .unwrap_or(base);
            record_audit_entry(tx, &entry).await?;
        }
    }

    let factor_key = AuditCode::try_from("factor").unwrap_or_else(|_| AuditCode::unreadable());
    let revoked_passkeys = sqlx::query(
        r#"
        UPDATE passkey SET revoked_at = $3
        WHERE person_id = $1 AND revoked_at IS NULL AND created_at > $2
        "#,
    )
    .bind(person_id)
    .bind(cutoff)
    .bind(occasion.at)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if revoked_passkeys.rows_affected() > 0 {
        Warning::about(SecurityEvent::SecondFactorRemoved)
            .detail(Some("passkey".to_owned()))
            .write(tx, person_id, occasion)
            .await?;
        let passkey_code =
            AuditCode::try_from("passkey").unwrap_or_else(|_| AuditCode::unreadable());
        for &tenant_id in &active_tenants {
            let base = AuditEntry::new(
                tenant_id,
                AuthAuditAction::SecondFactorRemoved.into(),
                AuditResult::Done,
                by,
                occasion.at,
            )
            .done_to(person_id);
            let entry = base
                .clone()
                .with_detail(factor_key.clone(), Detail::Code(passkey_code.clone()))
                .unwrap_or(base);
            record_audit_entry(tx, &entry).await?;
        }
    }

    let removed_totp =
        sqlx::query("DELETE FROM totp_active WHERE person_id = $1 AND activated_at > $2")
            .bind(person_id)
            .bind(cutoff)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
    if removed_totp.rows_affected() > 0 {
        Warning::about(SecurityEvent::SecondFactorRemoved)
            .detail(Some("totp".to_owned()))
            .write(tx, person_id, occasion)
            .await?;
        let totp_code = AuditCode::try_from("totp").unwrap_or_else(|_| AuditCode::unreadable());
        for &tenant_id in &active_tenants {
            let base = AuditEntry::new(
                tenant_id,
                AuthAuditAction::SecondFactorRemoved.into(),
                AuditResult::Done,
                by,
                occasion.at,
            )
            .done_to(person_id);
            let entry = base
                .clone()
                .with_detail(factor_key.clone(), Detail::Code(totp_code.clone()))
                .unwrap_or(base);
            record_audit_entry(tx, &entry).await?;
        }
    }

    sqlx::query("DELETE FROM totp_pending WHERE person_id = $1 AND created_at > $2")
        .bind(person_id)
        .bind(cutoff)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;

    keep_a_way_in(tx, person_id).await
}

fn parse_contact_kind(raw: &str) -> Option<ContactKind> {
    [ContactKind::Email, ContactKind::Phone]
        .into_iter()
        .find(|known| known.as_str() == raw)
}

fn not_for_oneself() -> AuthError {
    AuthError::AccessDenied("somebody else has to do this for the person".to_owned())
}

/// Refuse when the person takes part in another organization, also while suspended there. The
/// answer does not name it.
async fn takes_part_only_in(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    tenant_id: Uuid,
) -> AuthResult<()> {
    let (here, elsewhere): (bool, bool) = sqlx::query_as(
        r#"
        SELECT COALESCE(bool_or(tenant_id = $2), FALSE), COALESCE(bool_or(tenant_id <> $2), FALSE)
        FROM membership WHERE person_id = $1 AND status <> 'ended'
        "#,
    )
    .bind(person_id)
    .bind(tenant_id)
    .fetch_one(tx.conn())
    .await
    .map_err(map_pg_err)?;
    match (here, elsewhere) {
        (false, _) => Err(AuthError::NotFound("membership not found".to_owned())),
        (true, true) => Err(AuthError::TakesPartElsewhere),
        (true, false) => Ok(()),
    }
}

fn detailed(entry: AuditEntry, name: &str, value: bool) -> AuthResult<AuditEntry> {
    let journal = |err: AuditError| AuthError::Serialization(err.to_string());
    let name = AuditCode::try_from(name).map_err(journal)?;
    entry
        .with_detail(name, Detail::Flag(value))
        .map_err(journal)
}
