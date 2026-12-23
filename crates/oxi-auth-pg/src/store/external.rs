//! Sign-in through an external provider, and accounts of a person there.
//!
//! An account is found by its issuer and subject in the whole schema: the same person comes to
//! every organization. It is never found by an email.

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{
    AuditActor, AuditCode, AuditEntry, AuditResult, AuthAuditAction, Detail,
};
use oxi_auth_core::contact::Contact;
use oxi_auth_core::dto::MAX_EXPORT_ITEMS;
use oxi_auth_core::external::{
    ExternalAccount, ExternalSignIn, ExternalVisit, LinkedExternalAccount, PersonHere,
};
use oxi_auth_core::invitation::InvitedAddress;
use oxi_auth_core::letters::{Occasion, SecurityEvent};
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::people::{EntranceUse, Member, NewContact, NewMembership, NewName, NewPerson};
use oxi_auth_core::recovery::{RemovalOutcome, RemovalProof, decide_removal};
use oxi_auth_core::rights::{MembershipStatus, PersonStatus};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::credentials::{entrance_snapshot, keep_a_way_in};
use super::invitations::{accept_invitation, check_invitation, enter_with_invitation};
use super::letters::Warning;
use super::memberships::{decode_member, select_member};
use super::one_time::cancel_for_person;
use super::{add_member, create_person, record_audit_entry};
use crate::db::{AuthTx, Identity, map_pg_err};

/// Every sign-in through a provider asks this.
const FIND_FOR_EXTERNAL: &str = select_member!(
    ", e.person_id AS account_person_id, e.use
     FROM external_identity e
     JOIN person p ON p.id = e.person_id
     LEFT JOIN membership m ON m.person_id = p.id AND m.tenant_id = $1
     WHERE e.issuer = $2 AND e.subject = $3"
);

/// Sign in with a proved external account. Whatever is missing appears together or not at all:
/// the person, the account, the membership, and the mark on the invitation.
///
/// | The account | The person here | Outcome |
/// |---|---|---|
/// | known | takes part | signs in |
/// | known | does not, or has left | joins with an invitation or by open sign-up, otherwise [`MembershipRequired`] |
/// | known | suspended or blocked | [`InvalidCredentials`] |
/// | came with a merged record | | [`InvalidCredentials`] |
/// | unknown | | a new person with an invitation or by open sign-up, otherwise [`AccessDenied`] |
/// | unknown, its email is proved by another person | | [`ExistingAccount`]: sign in there and link, or say it is somebody new |
///
/// [`MembershipRequired`]: AuthError::MembershipRequired
/// [`InvalidCredentials`]: AuthError::InvalidCredentials
/// [`AccessDenied`]: AuthError::AccessDenied
/// [`ExistingAccount`]: AuthError::ExistingAccount
pub async fn sign_in_externally(
    tx: &mut AuthTx<'_, Identity>,
    visit: &ExternalVisit,
    now: DateTime<Utc>,
) -> AuthResult<ExternalSignIn> {
    let entered = |member| ExternalSignIn {
        member,
        is_new: false,
    };
    // The queue of the organization comes before the account and the person. Roles pass from the
    // invitation to the membership, and whoever changes a role must not miss them on the way.
    if visit.invitation.is_some() {
        enter_with_invitation(tx, visit.tenant_id).await?;
    }
    let known = match find(tx, visit).await? {
        Some(known) => known,
        None => {
            // Two pages of one person that finish at once create one record, not two.
            lock_account(tx, &visit.account).await?;
            match find(tx, visit).await? {
                Some(known) => known,
                None => {
                    let member = create(tx, visit, now).await?;
                    return Ok(ExternalSignIn {
                        member,
                        is_new: true,
                    });
                }
            }
        }
    };
    let person_id = match known {
        Known::Member(member) => return Ok(entered(member)),
        Known::Outsider(person_id) => person_id,
    };
    // Under the lock nobody blocks, merges, or lets in this person. Look again.
    lock_person(tx, person_id).await?;
    match find(tx, visit).await? {
        Some(Known::Member(member)) => Ok(entered(member)),
        Some(Known::Outsider(same)) if same == person_id => {
            check_admission(tx, visit, now, AuthError::MembershipRequired).await?;
            join(tx, visit, person_id, now).await.map(entered)
        }
        _ => Err(AuthError::Busy),
    }
}

/// Link a proved account to a person who is signed in. Linking it again changes nothing, and an
/// account that came to them with a merged record signs in from now on.
pub async fn link_external(
    tx: &mut AuthTx<'_, Identity>,
    who: PersonHere,
    account: &ExternalAccount,
    occasion: &Occasion,
) -> AuthResult<()> {
    if lock_person(tx, who.person_id).await? != PersonStatus::Active {
        return Err(AuthError::InvalidCredentials);
    }
    let provider = account.provider_kind.as_str();
    let entry = |result| {
        about(
            who,
            AuthAuditAction::ExternalIdentityLinked,
            result,
            provider,
            occasion.at,
        )
    };
    match insert_account(tx, who.person_id, account, occasion.at).await? {
        None => {
            let refused = AuthError::IdentityAlreadyLinked;
            tx.note_refusal(entry(AuditResult::Failed).because(code(refused.code())));
            return Err(refused);
        }
        Some(Linked::Already) => return Ok(()),
        Some(Linked::Now) => {}
    }
    record_audit_entry(tx, &entry(AuditResult::Done)).await?;
    Warning::about(SecurityEvent::AccountLinked)
        .detail(account.provider_kind.brand().map(str::to_owned))
        .write(tx, who.person_id, occasion)
        .await
}

/// The provider, but not the account: its number names a person.
fn about(
    who: PersonHere,
    action: AuthAuditAction,
    result: AuditResult,
    provider: &str,
    now: DateTime<Utc>,
) -> AuditEntry {
    let actor = AuditActor::Person {
        person: who.person_id,
    };
    let entry =
        AuditEntry::new(who.tenant_id, action.into(), result, actor, now).in_session(who.session);
    let named = entry
        .clone()
        .with_detail(code("provider"), Detail::Code(code(provider)));
    named.unwrap_or(entry)
}

fn code(text: &str) -> AuditCode {
    AuditCode::try_from(text).unwrap_or_else(|_| AuditCode::unreadable())
}

/// Linked external accounts of a person that currently sign them in, oldest first.
pub async fn list_external(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
) -> AuthResult<Vec<LinkedExternalAccount>> {
    let rows = sqlx::query(
        r#"
        SELECT id, provider_kind, issuer, subject, use, linked_at, leaves_at
        FROM external_identity
        WHERE person_id = $1 AND use = 'sign_in'
        ORDER BY linked_at, id
        "#,
    )
    .bind(person_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    rows.iter()
        .filter_map(|row| decode_external(row).transpose())
        .collect()
}

/// Unlink an account or schedule it to leave in 7 days under the "older wins over newer" rule.
/// The last way to sign in stays.
pub async fn unlink_external(
    tx: &mut AuthTx<'_, Identity>,
    who: PersonHere,
    issuer: &str,
    subject: &str,
    proof: RemovalProof,
    occasion: &Occasion,
) -> AuthResult<RemovalOutcome> {
    // Two devices must not remove the last two ways to sign in at once.
    let person_id = who.person_id;
    lock_mutable_person(tx, person_id).await?;
    let row = sqlx::query(
        r#"
        SELECT id, provider_kind, issuer, subject, use, linked_at, leaves_at
        FROM external_identity
        WHERE person_id = $1 AND issuer = $2 AND subject = $3
        "#,
    )
    .bind(person_id)
    .bind(issuer)
    .bind(subject)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| AuthError::NotFound("external identity not found".to_owned()))?;
    unlink_external_row(tx, who, row, proof, occasion).await
}

/// Unlink an account by its row ID or schedule it to leave in 7 days under the "older wins over
/// newer" rule. The last way to sign in stays.
pub async fn unlink_external_by_id(
    tx: &mut AuthTx<'_, Identity>,
    who: PersonHere,
    account_id: Uuid,
    proof: RemovalProof,
    occasion: &Occasion,
) -> AuthResult<RemovalOutcome> {
    // Two devices must not remove the last two ways to sign in at once.
    let person_id = who.person_id;
    lock_mutable_person(tx, person_id).await?;
    let row = sqlx::query(
        r#"
        SELECT id, provider_kind, issuer, subject, use, linked_at, leaves_at
        FROM external_identity
        WHERE person_id = $1 AND id = $2 AND use = 'sign_in'
        "#,
    )
    .bind(person_id)
    .bind(account_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| AuthError::NotFound("external identity not found".to_owned()))?;
    unlink_external_row(tx, who, row, proof, occasion).await
}

async fn unlink_external_row(
    tx: &mut AuthTx<'_, Identity>,
    who: PersonHere,
    row: PgRow,
    proof: RemovalProof,
    occasion: &Occasion,
) -> AuthResult<RemovalOutcome> {
    let person_id = who.person_id;
    let account_id: Uuid = row.try_get("id").map_err(map_pg_err)?;
    let provider: String = row.try_get("provider_kind").map_err(map_pg_err)?;
    let issuer: String = row.try_get("issuer").map_err(map_pg_err)?;
    let subject: String = row.try_get("subject").map_err(map_pg_err)?;
    let used_for: String = row.try_get("use").map_err(map_pg_err)?;
    let linked_at: DateTime<Utc> = row.try_get("linked_at").map_err(map_pg_err)?;
    let existing_leaves_at: Option<DateTime<Utc>> = row.try_get("leaves_at").map_err(map_pg_err)?;
    let brand = OAuthProviderKind::from_code(&provider)
        .and_then(OAuthProviderKind::brand)
        .map(str::to_owned);

    if EntranceUse::from(used_for.as_str()) != EntranceUse::SignIn {
        sqlx::query("DELETE FROM external_identity WHERE person_id = $1 AND id = $2")
            .bind(person_id)
            .bind(account_id)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        keep_a_way_in(tx, person_id).await?;
        let entry = about(
            who,
            AuthAuditAction::ExternalIdentityUnlinked,
            AuditResult::Done,
            &provider,
            occasion.at,
        );
        record_audit_entry(tx, &entry).await?;
        return Ok(RemovalOutcome::Removed);
    }

    let snapshot =
        entrance_snapshot(tx, person_id, linked_at, None, Some((&issuer, &subject))).await?;
    match decide_removal(&snapshot, proof, occasion.at)? {
        RemovalOutcome::Removed => {
            sqlx::query("DELETE FROM external_identity WHERE person_id = $1 AND id = $2")
                .bind(person_id)
                .bind(account_id)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
            keep_a_way_in(tx, person_id).await?;
            cancel_for_person(tx, person_id).await?;
            let entry = about(
                who,
                AuthAuditAction::ExternalIdentityUnlinked,
                AuditResult::Done,
                &provider,
                occasion.at,
            );
            record_audit_entry(tx, &entry).await?;
            Warning::about(SecurityEvent::AccountUnlinked)
                .detail(brand)
                .write(tx, person_id, occasion)
                .await?;
            Ok(RemovalOutcome::Removed)
        }
        RemovalOutcome::Scheduled { leaves_at } => {
            if let Some(existing) = existing_leaves_at {
                return Ok(RemovalOutcome::Scheduled {
                    leaves_at: existing,
                });
            }
            let leaves_at: DateTime<Utc> = sqlx::query_scalar(
                "UPDATE external_identity SET leaves_at = $3
                 WHERE person_id = $1 AND id = $2
                 RETURNING leaves_at",
            )
            .bind(person_id)
            .bind(account_id)
            .bind(leaves_at)
            .fetch_one(tx.conn())
            .await
            .map_err(map_pg_err)?;
            let entry = about(
                who,
                AuthAuditAction::ExternalIdentityUnlinkScheduled,
                AuditResult::Done,
                &provider,
                occasion.at,
            );
            record_audit_entry(tx, &entry).await?;
            Warning::about(SecurityEvent::AccountLeaving)
                .detail(brand)
                .until(leaves_at)
                .write(tx, person_id, occasion)
                .await?;
            Ok(RemovalOutcome::Scheduled { leaves_at })
        }
    }
}

/// Cancel a scheduled external account unlink before `leaves_at`.
pub async fn cancel_external_unlink(
    tx: &mut AuthTx<'_, Identity>,
    who: PersonHere,
    issuer: &str,
    subject: &str,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let person_id = who.person_id;
    lock_mutable_person(tx, person_id).await?;
    let provider: Option<String> = sqlx::query_scalar(
        "UPDATE external_identity SET leaves_at = NULL
         WHERE person_id = $1 AND issuer = $2 AND subject = $3
           AND use = 'sign_in' AND leaves_at IS NOT NULL
         RETURNING provider_kind",
    )
    .bind(person_id)
    .bind(issuer)
    .bind(subject)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let Some(provider) = provider else {
        return Err(AuthError::NotFound(
            "external identity unlink is not scheduled".to_owned(),
        ));
    };
    let entry = about(
        who,
        AuthAuditAction::ExternalIdentityUnlinkCancelled,
        AuditResult::Done,
        &provider,
        now,
    );
    record_audit_entry(tx, &entry).await
}

/// Cancel a scheduled external account unlink by its row ID before `leaves_at`.
pub async fn cancel_external_unlink_by_id(
    tx: &mut AuthTx<'_, Identity>,
    who: PersonHere,
    account_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let person_id = who.person_id;
    lock_mutable_person(tx, person_id).await?;
    let provider: Option<String> = sqlx::query_scalar(
        "UPDATE external_identity SET leaves_at = NULL
         WHERE person_id = $1 AND id = $2 AND use = 'sign_in' AND leaves_at IS NOT NULL
         RETURNING provider_kind",
    )
    .bind(person_id)
    .bind(account_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let Some(provider) = provider else {
        return Err(AuthError::NotFound(
            "external identity unlink is not scheduled".to_owned(),
        ));
    };
    let entry = about(
        who,
        AuthAuditAction::ExternalIdentityUnlinkCancelled,
        AuditResult::Done,
        &provider,
        now,
    );
    record_audit_entry(tx, &entry).await
}

/// External provider accounts linked to the person, oldest first (including `former` entries for
/// personal data export), bounded to [`MAX_EXPORT_ITEMS`] (500) rows.
pub async fn list_external_identities(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
) -> AuthResult<Vec<LinkedExternalAccount>> {
    let limit = i64::try_from(MAX_EXPORT_ITEMS)
        .map_err(|_| AuthError::InvalidConfig("export limit overflow".to_owned()))?;
    let rows = sqlx::query(
        r#"
        SELECT id, provider_kind, issuer, subject, use, linked_at, leaves_at
        FROM external_identity
        WHERE person_id = $1
        ORDER BY linked_at, id
        LIMIT $2
        "#,
    )
    .bind(person_id)
    .bind(limit)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    rows.iter()
        .map(|row| {
            let raw_kind: String = row.try_get("provider_kind").map_err(map_pg_err)?;
            let provider_kind = OAuthProviderKind::from_stored(&raw_kind).ok_or_else(|| {
                AuthError::Serialization(format!("unknown external provider_kind '{raw_kind}'"))
            })?;
            let used_for: String = row.try_get("use").map_err(map_pg_err)?;
            Ok(LinkedExternalAccount {
                id: row.try_get("id").map_err(map_pg_err)?,
                provider_kind,
                issuer: row.try_get("issuer").map_err(map_pg_err)?,
                subject: row.try_get("subject").map_err(map_pg_err)?,
                used_for: EntranceUse::from(used_for.as_str()),
                linked_at: row.try_get("linked_at").map_err(map_pg_err)?,
                leaves_at: row.try_get("leaves_at").map_err(map_pg_err)?,
            })
        })
        .collect()
}

async fn lock_mutable_person(tx: &mut AuthTx<'_, Identity>, person_id: Uuid) -> AuthResult<()> {
    match lock_person(tx, person_id).await? {
        PersonStatus::Active | PersonStatus::Blocked => Ok(()),
        _ => Err(AuthError::NotFound("person not found".to_owned())),
    }
}

/// `None` for a provider kind only a newer version knows.
fn decode_external(row: &PgRow) -> AuthResult<Option<LinkedExternalAccount>> {
    let kind: String = row.try_get("provider_kind").map_err(map_pg_err)?;
    let Some(provider_kind) = OAuthProviderKind::from_code(&kind) else {
        return Ok(None);
    };
    let used_for: String = row.try_get("use").map_err(map_pg_err)?;
    Ok(Some(LinkedExternalAccount {
        id: row.try_get("id").map_err(map_pg_err)?,
        provider_kind,
        issuer: row.try_get("issuer").map_err(map_pg_err)?,
        subject: row.try_get("subject").map_err(map_pg_err)?,
        used_for: EntranceUse::from(used_for.as_str()),
        linked_at: row.try_get("linked_at").map_err(map_pg_err)?,
        leaves_at: row.try_get("leaves_at").map_err(map_pg_err)?,
    }))
}

/// The person behind a known account.
enum Known {
    Member(Member),
    /// Does not take part in this organization, or has left it.
    Outsider(Uuid),
}

async fn find(tx: &mut AuthTx<'_, Identity>, visit: &ExternalVisit) -> AuthResult<Option<Known>> {
    let row = sqlx::query(FIND_FOR_EXTERNAL)
        .bind(visit.tenant_id)
        .bind(&visit.account.issuer)
        .bind(&visit.account.subject)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
    let Some(row) = row else { return Ok(None) };
    let used_for: String = row.try_get("use").map_err(map_pg_err)?;
    let status: String = row.try_get("person_status").map_err(map_pg_err)?;
    let is_open = EntranceUse::from(used_for.as_str()) == EntranceUse::SignIn
        && PersonStatus::from(status.as_str()) == PersonStatus::Active;
    // The account of a merged record answers like any wrong one, and it opens no new record either.
    if !is_open {
        return Err(AuthError::InvalidCredentials);
    }
    let membership: Option<Uuid> = row.try_get("membership_id").map_err(map_pg_err)?;
    let member = match membership {
        Some(_) => Some(decode_member(&row)?),
        None => None,
    };
    match member.filter(|member| member.status != MembershipStatus::Ended) {
        Some(member) if member.is_active() => Ok(Some(Known::Member(member))),
        Some(_) => Err(AuthError::InvalidCredentials),
        None => {
            let person_id = row.try_get("account_person_id").map_err(map_pg_err)?;
            Ok(Some(Known::Outsider(person_id)))
        }
    }
}

async fn create(
    tx: &mut AuthTx<'_, Identity>,
    visit: &ExternalVisit,
    now: DateTime<Utc>,
) -> AuthResult<Member> {
    let profile = &visit.profile;
    let address: Option<Contact> = profile.email.clone().map(Contact::from);
    let owner = match &address {
        Some(address) => owner_of(tx, visit.tenant_id, address).await?,
        None => None,
    };
    if profile.email_verified && !visit.is_new_person && owner == Some(AddressOwner::Member) {
        return Err(AuthError::ExistingAccount);
    }
    let refused = AuthError::AccessDenied(
        "external self-signup is disabled for this tenant; valid invitation required".to_owned(),
    );
    let invited = check_admission(tx, visit, now, refused).await?;
    // The provider and the person may name another address than the letter went to.
    let proved = invited.zip(address.as_ref());
    let proved = proved.and_then(|(invited, address)| invited.proves(address, now));
    // A second record would take the account, and it could no longer be linked to the first one.
    let reads_it = profile.email_verified || proved.is_some();
    if reads_it && !visit.is_new_person && owner.is_some() {
        return Err(AuthError::ExistingAccount);
    }
    let contact = match proved {
        Some(proved) if owner.is_none() => Some(NewContact::proved(proved)),
        _ => address.map(NewContact::unverified),
    };
    let person = NewPerson {
        display_name: profile.name.clone().map(|text| NewName {
            text,
            confirmed: false,
        }),
        contacts: contact.into_iter().collect(),
        ..NewPerson::default()
    };
    let person = create_person(tx, person, now).await?;
    insert_account(tx, person.id, &visit.account, now).await?;
    let member = join(tx, visit, person.id, now).await?;
    let who = PersonHere {
        person_id: person.id,
        tenant_id: visit.tenant_id,
        session: None,
    };
    let action = AuthAuditAction::ExternalIdentityLinked;
    let provider = visit.account.provider_kind.as_str();
    let entry = about(who, action, AuditResult::Done, provider, now);
    record_audit_entry(tx, &entry).await?;
    Ok(member)
}

/// Whether somebody who is not a member may come in. The invitation is not spent yet.
async fn check_admission(
    tx: &mut AuthTx<'_, Identity>,
    visit: &ExternalVisit,
    now: DateTime<Utc>,
    refused: AuthError,
) -> AuthResult<Option<InvitedAddress>> {
    if let Some(token_hash) = &visit.invitation {
        let invited = check_invitation(tx, visit.tenant_id, token_hash, now).await?;
        return Ok(Some(invited));
    }
    let is_open: Option<bool> =
        sqlx::query_scalar("SELECT allow_self_signup FROM tenant_access WHERE tenant_id = $1")
            .bind(visit.tenant_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
    if is_open == Some(true) {
        Ok(None)
    } else {
        Err(refused)
    }
}

async fn join(
    tx: &mut AuthTx<'_, Identity>,
    visit: &ExternalVisit,
    person_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Member> {
    if let Some(token_hash) = &visit.invitation {
        return accept_invitation(tx, visit.tenant_id, token_hash, person_id, now).await;
    }
    let membership = NewMembership {
        tenant_id: visit.tenant_id,
        requires_second_factor: false,
        // Nobody has chosen a role for them.
        role: None,
    };
    add_member(tx, person_id, membership, now).await
}

#[derive(PartialEq, Eq)]
enum AddressOwner {
    /// Takes part in this organization.
    Member,
    Elsewhere,
}

/// Who has proved this address to us.
async fn owner_of(
    tx: &mut AuthTx<'_, Identity>,
    tenant_id: Uuid,
    address: &Contact,
) -> AuthResult<Option<AddressOwner>> {
    let is_member: Option<bool> = sqlx::query_scalar(
        r#"
        SELECT EXISTS (
            SELECT FROM membership m
            WHERE m.person_id = c.person_id AND m.tenant_id = $1 AND m.status <> 'ended'
        )
        FROM contact c
        WHERE c.kind = $3 AND c.value_key = $2 AND c.verified_at IS NOT NULL
        "#,
    )
    .bind(tenant_id)
    .bind(address.key())
    .bind(address.kind().as_str())
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(is_member.map(|here| {
        if here {
            AddressOwner::Member
        } else {
            AddressOwner::Elsewhere
        }
    }))
}

enum Linked {
    Now,
    Already,
}

/// `None` when the account belongs to somebody else.
async fn insert_account(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    account: &ExternalAccount,
    now: DateTime<Utc>,
) -> AuthResult<Option<Linked>> {
    let is_new: Option<bool> = sqlx::query_scalar(
        r#"
        INSERT INTO external_identity (id, person_id, provider_kind, issuer, subject, linked_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (issuer, subject) DO UPDATE
        SET use = 'sign_in',
            leaves_at = CASE
                WHEN external_identity.use <> 'sign_in' THEN NULL
                ELSE external_identity.leaves_at
            END,
            linked_at = CASE
                WHEN external_identity.use <> 'sign_in' THEN EXCLUDED.linked_at
                ELSE external_identity.linked_at
            END
        WHERE external_identity.person_id = EXCLUDED.person_id
        RETURNING old.use IS DISTINCT FROM 'sign_in'
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(person_id)
    .bind(account.provider_kind.as_str())
    .bind(&account.issuer)
    .bind(&account.subject)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(is_new.map(|is_new| if is_new { Linked::Now } else { Linked::Already }))
}

/// Lock an account nobody has yet: there is no row to lock. It comes before every other lock of a
/// sign-in, and whoever holds it waits for nobody who wants it.
async fn lock_account(tx: &mut AuthTx<'_, Identity>, account: &ExternalAccount) -> AuthResult<()> {
    sqlx::query(
        r#"
        SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
            pg_catalog.format('oxi-auth.external.%s.%s %s', current_schema(), $1::text, $2::text),
            0
        ))
        "#,
    )
    .bind(&account.issuer)
    .bind(&account.subject)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

/// Be alone with the person. `hold_person` is not enough here: it lets in everybody who only adds
/// something, and two of them could join twice or remove the last two ways to sign in.
async fn lock_person(tx: &mut AuthTx<'_, Identity>, person_id: Uuid) -> AuthResult<PersonStatus> {
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM person WHERE id = $1 FOR NO KEY UPDATE")
            .bind(person_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
    status
        .map(|status| status.as_str().into())
        .ok_or_else(|| AuthError::NotFound("person not found".to_owned()))
}
