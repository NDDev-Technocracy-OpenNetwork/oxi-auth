//! What a portion writes. New people go in as whole columns, a few statements for all of them.
//! People who are here already are changed one by one: they are few.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{ActionCode, AuthAuditAction};
use oxi_auth_core::consent::{DocumentKey, Statement};
use oxi_auth_core::delegation::Cause;
use oxi_auth_core::import::{
    Changes, ContactToAdd, Decision, ImportedPerson, ImportedState, MembershipChange,
    MembershipTerms, PasswordChange, PersonHere, Rehearsal, Standing,
};
use oxi_auth_core::people::EntranceUse;
use oxi_auth_core::ports::{ImportWaitingErasure, MAX_WAITING_IMPORT_BATCH};
use oxi_auth_core::rights::PersonStatus;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::types::Json;
use uuid::Uuid;

use super::super::delegations::end_work;
use super::super::erasure::import_waiting_erasures;
use super::super::roles::take_everything;
use crate::db::{AuthTx, Identity, map_pg_err};

/// A record with what was decided about it.
pub(super) type Decided<'a> = (&'a ImportedPerson, &'a Decision);

/// Somebody took the address or the number after it was looked up. The next attempt sees it.
fn faster(err: sqlx::Error) -> AuthError {
    match map_pg_err(err) {
        AuthError::Conflict(_) => AuthError::Busy,
        other => other,
    }
}

const fn status_of(state: ImportedState) -> (&'static str, Option<Uuid>) {
    match state {
        ImportedState::Active | ImportedState::Leaving { .. } => ("active", None),
        ImportedState::Blocked => ("blocked", None),
        ImportedState::Merged { into } => ("merged", Some(into)),
        ImportedState::Erased => ("erased", None),
    }
}

fn version(number: u64) -> AuthResult<i64> {
    i64::try_from(number).map_err(|_| AuthError::Serialization("version overflow".to_owned()))
}

/// Only the rows of the people themselves.
pub(super) async fn new_people(
    tx: &mut AuthTx<'_, Identity>,
    new: &[Decided<'_>],
    now: DateTime<Utc>,
) -> AuthResult<()> {
    if new.is_empty() {
        return Ok(());
    }
    let (mut ids, mut created) = (Vec::new(), Vec::new());
    let (mut statuses, mut merged) = (Vec::new(), Vec::new());
    let (mut names, mut locales) = (Vec::new(), Vec::new());
    for (record, decision) in new {
        let (status, into) = status_of(record.state);
        ids.push(record.id);
        // Of a merged or an erased person nothing is known, not even when they came.
        let has_data = matches!(
            record.state,
            ImportedState::Active | ImportedState::Blocked | ImportedState::Leaving { .. }
        );
        created.push(if has_data { record.created_at } else { now });
        statuses.push(status);
        merged.push(into);
        let name = decision.changes.name.clone().flatten();
        names.push(name.map(|name| name.0));
        locales.push(decision.changes.locale.clone().flatten());
    }
    sqlx::query(
        r#"
        INSERT INTO person (id, status, status_changed_at, display_name, name_confirmed_at, locale,
                            merged_into, created_at, updated_at)
        SELECT id, status, $7, name, CASE WHEN name IS NOT NULL THEN $7 END, locale, merged_into,
               created_at, $7
        FROM unnest($1::uuid[], $2::text[], $3::text[], $4::text[], $5::uuid[], $6::timestamptz[])
             AS new (id, status, name, locale, merged_into, created_at)
        "#,
    )
    .bind(ids)
    .bind(statuses)
    .bind(names)
    .bind(locales)
    .bind(merged)
    .bind(created)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(faster)?;
    Ok(())
}

/// Contacts, passwords, memberships, and roles.
pub(super) async fn everything_of_new_people(
    tx: &mut AuthTx<'_, Identity>,
    new: &[Decided<'_>],
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let contacts = new.iter().flat_map(|(record, decision)| {
        let changes = &decision.changes;
        let main = |new: &ContactToAdd| changes.main.contains(&new.contact);
        changes
            .add
            .iter()
            .map(move |new| (record.id, new, main(new)))
    });
    insert_contacts(tx, contacts.collect(), now).await?;

    let (mut people, mut hashes, mut versions) = (Vec::new(), Vec::new(), Vec::new());
    for (record, decision) in new {
        if let Some(PasswordChange::Set {
            password,
            version: number,
        }) = &decision.changes.password
        {
            people.push(record.id);
            hashes.push(password.marked().expose_secret());
            versions.push(version(*number)?);
        }
    }
    if !people.is_empty() {
        sqlx::query(
            r#"
            INSERT INTO password_credential (person_id, hash, version, changed_at)
            SELECT person_id, hash, version, $4
            FROM unnest($1::uuid[], $2::text[], $3::bigint[]) AS new (person_id, hash, version)
            "#,
        )
        .bind(people)
        .bind(hashes)
        .bind(versions)
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(faster)?;
    }

    let memberships = new.iter().flat_map(|(record, decision)| {
        let changes = decision.changes.memberships.iter();
        changes.filter_map(|change| Some((record.id, change.tenant_id, change.terms.as_ref()?)))
    });
    insert_memberships(tx, memberships.collect(), now).await
}

async fn insert_contacts(
    tx: &mut AuthTx<'_, Identity>,
    new: Vec<(Uuid, &ContactToAdd, bool)>,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    if new.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = new.iter().map(|_| Uuid::now_v7()).collect();
    let people: Vec<Uuid> = new.iter().map(|(person, ..)| *person).collect();
    let (mut kinds, mut entered, mut keys) = (Vec::new(), Vec::new(), Vec::new());
    let (mut verified, mut uses, mut main) = (Vec::new(), Vec::new(), Vec::new());
    for (_, new, is_main) in &new {
        kinds.push(new.contact.kind().as_str());
        entered.push(new.contact.entered());
        keys.push(new.contact.key());
        let (at, used_for) = match new.standing {
            Standing::Proved { at } => (Some(at), EntranceUse::SignIn),
            Standing::Typed => (None, EntranceUse::AwaitsProof),
            Standing::Former { proved_at } => (Some(proved_at), EntranceUse::Former),
        };
        verified.push(at);
        uses.push(used_for.as_str());
        main.push(*is_main);
    }
    sqlx::query(
        r#"
        INSERT INTO contact (id, person_id, kind, entered, value_key, verified_at, use, is_primary,
                             created_at)
        SELECT id, person_id, kind, entered, value_key, verified_at, use, is_primary, $9
        FROM unnest($1::uuid[], $2::uuid[], $3::text[], $4::text[], $5::text[], $6::timestamptz[],
                    $7::text[], $8::boolean[])
             AS new (id, person_id, kind, entered, value_key, verified_at, use, is_primary)
        "#,
    )
    .bind(ids)
    .bind(people)
    .bind(kinds)
    .bind(entered)
    .bind(keys)
    .bind(verified)
    .bind(uses)
    .bind(main)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(faster)?;
    Ok(())
}

async fn insert_memberships(
    tx: &mut AuthTx<'_, Identity>,
    new: Vec<(Uuid, Uuid, &MembershipTerms)>,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    if new.is_empty() {
        return Ok(());
    }
    let ids: Vec<Uuid> = new.iter().map(|_| Uuid::now_v7()).collect();
    let status = |terms: &MembershipTerms| {
        if terms.suspended {
            "suspended"
        } else {
            "active"
        }
    };
    let (mut people, mut organizations) = (Vec::new(), Vec::new());
    let (mut statuses, mut factors) = (Vec::new(), Vec::new());
    let mut roles = Vec::new();
    for ((person, organization, terms), membership) in new.iter().zip(&ids) {
        people.push(*person);
        organizations.push(*organization);
        statuses.push(status(terms));
        factors.push(terms.requires_second_factor);
        roles.push((*organization, *membership, *terms));
    }
    sqlx::query(
        r#"
        INSERT INTO membership (id, tenant_id, person_id, status, status_changed_at,
                                requires_second_factor, created_at, updated_at)
        SELECT id, tenant_id, person_id, status, $6, requires_second_factor, $6, $6
        FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::text[], $5::boolean[])
             AS new (id, tenant_id, person_id, status, requires_second_factor)
        "#,
    )
    .bind(ids)
    .bind(organizations)
    .bind(people)
    .bind(statuses)
    .bind(factors)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(faster)?;
    give_roles(tx, &roles, now).await
}

/// Roles the member does not have yet. It goes past the rule of handing out: a command of the
/// server gives them, and nobody is named as the author.
pub(crate) async fn give_roles(
    tx: &mut AuthTx<'_, Identity>,
    given: &[(Uuid, Uuid, &MembershipTerms)],
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let (mut ids, mut organizations, mut memberships) = (Vec::new(), Vec::new(), Vec::new());
    let (mut roles, mut places) = (Vec::new(), Vec::new());
    for (organization, membership, terms) in given {
        for at in &terms.roles {
            ids.push(Uuid::now_v7());
            organizations.push(*organization);
            memberships.push(*membership);
            roles.push(at.role);
            places.push(at.place);
        }
    }
    if ids.is_empty() {
        return Ok(());
    }
    let retired: bool = sqlx::query_scalar(
        r#"
        WITH wanted (id, tenant_id, membership_id, role_id, place_id) AS (
            SELECT id, tenant_id, membership_id, role_id, place_id
            FROM unnest($1::uuid[], $2::uuid[], $3::uuid[], $4::uuid[], $5::uuid[])
                 AS u (id, tenant_id, membership_id, role_id, place_id)
        ),
        inserted AS (
            INSERT INTO role_assignment
                (id, tenant_id, membership_id, role_id, is_owner, place_id, created_at)
            SELECT w.id, w.tenant_id, w.membership_id, r.id, r.is_owner, w.place_id, $6
            FROM wanted w
            JOIN role r
              ON r.tenant_id = w.tenant_id AND r.id = w.role_id AND r.retired_at IS NULL
            WHERE NOT EXISTS (
                SELECT FROM role_assignment a
                WHERE a.tenant_id = w.tenant_id AND a.membership_id = w.membership_id
                  AND a.role_id = w.role_id AND a.place_id = w.place_id AND a.revoked_at IS NULL
            )
        )
        SELECT EXISTS (
            SELECT FROM wanted w
            JOIN role r ON r.tenant_id = w.tenant_id AND r.id = w.role_id
            WHERE r.retired_at IS NOT NULL
        )
        "#,
    )
    .bind(ids)
    .bind(organizations)
    .bind(memberships)
    .bind(roles)
    .bind(places)
    .bind(now)
    .fetch_one(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if retired {
        return Err(AuthError::Busy);
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerStanding {
    Working,
    ComeBack,
}

impl OwnerStanding {
    const fn as_rehearsal(self) -> bool {
        matches!(self, Self::Working)
    }

    const fn from_rehearsal(working: bool) -> Self {
        if working {
            Self::Working
        } else {
            Self::ComeBack
        }
    }
}

/// Tracks permanent owners per organization across all already-accepted decisions in a portion
/// (and across rehearsal portions), matching the `PERMANENT_OWNERS` guard:
/// an active working owner may only lose working ownership if another working owner stays;
/// a blocked/leaving owner who can still come back may only leave if another permanent owner stays.
#[derive(Default)]
pub(super) struct OwnerRoster {
    orgs: HashMap<Uuid, (Option<Uuid>, HashMap<Uuid, OwnerStanding>)>,
}

impl OwnerRoster {
    async fn load(
        &mut self,
        tx: &mut AuthTx<'_, Identity>,
        organization: Uuid,
        rehearsal: Option<&Rehearsal>,
    ) -> AuthResult<()> {
        if self.orgs.contains_key(&organization) {
            return Ok(());
        }
        let owner_role: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM role WHERE tenant_id = $1 AND is_owner LIMIT 1")
                .bind(organization)
                .fetch_optional(tx.conn())
                .await
                .map_err(map_pg_err)?;
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            r#"
            SELECT DISTINCT m.person_id, p.status
            FROM role_assignment a
            JOIN membership m ON m.tenant_id = a.tenant_id AND m.id = a.membership_id
            JOIN person p ON p.id = m.person_id
            WHERE a.tenant_id = $1 AND a.is_owner AND a.revoked_at IS NULL
              AND a.expires_at IS NULL AND m.status = 'active'
              AND p.status IN ('active', 'blocked', 'leaving')
            "#,
        )
        .bind(organization)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        let mut members: HashMap<Uuid, OwnerStanding> = rows
            .into_iter()
            .map(|(person_id, status)| {
                let standing = if status == "active" {
                    OwnerStanding::Working
                } else {
                    OwnerStanding::ComeBack
                };
                (person_id, standing)
            })
            .collect();
        if let Some(overlay) = rehearsal.and_then(|r| r.owner_overlay(organization)) {
            for (&person_id, &standing) in overlay {
                match standing {
                    Some(working) => {
                        members.insert(person_id, OwnerStanding::from_rehearsal(working));
                    }
                    None => {
                        members.remove(&person_id);
                    }
                }
            }
        }
        self.orgs.insert(organization, (owner_role, members));
        Ok(())
    }

    /// Returns the first organization that would be left without an appropriate permanent owner.
    pub(super) async fn check(
        &mut self,
        tx: &mut AuthTx<'_, Identity>,
        person_id: Uuid,
        here: Option<&PersonHere>,
        changes: &Changes,
        rehearsal: Option<&Rehearsal>,
    ) -> AuthResult<Option<Uuid>> {
        if !changes.touches_rights() {
            return Ok(None);
        }
        for organization in touched_organizations(here, changes) {
            self.load(tx, organization, rehearsal).await?;
            let Some((owner_role, members)) = self.orgs.get(&organization) else {
                continue;
            };
            let before = members.get(&person_id).copied();
            let after = standing_after(*owner_role, here, before, organization, changes);
            match (before, after) {
                (Some(OwnerStanding::Working), Some(OwnerStanding::Working)) | (None, _) => {}
                (Some(OwnerStanding::Working), _) => {
                    let other_working = members
                        .iter()
                        .any(|(&other, &s)| other != person_id && s == OwnerStanding::Working);
                    if !other_working {
                        return Ok(Some(organization));
                    }
                }
                (Some(OwnerStanding::ComeBack), Some(_)) => {}
                (Some(OwnerStanding::ComeBack), None) => {
                    let other_any = members.keys().any(|&other| other != person_id);
                    if !other_any {
                        return Ok(Some(organization));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Record an accepted decision's effect on permanent owners so later records in the portion
    /// (and later rehearsal portions) see the updated roster.
    pub(super) async fn follow(
        &mut self,
        tx: &mut AuthTx<'_, Identity>,
        person_id: Uuid,
        here: Option<&PersonHere>,
        changes: &Changes,
        mut rehearsal: Option<&mut Rehearsal>,
    ) -> AuthResult<()> {
        if !changes.touches_rights() {
            return Ok(());
        }
        for organization in touched_organizations(here, changes) {
            self.load(tx, organization, rehearsal.as_deref()).await?;
            let Some((owner_role, members)) = self.orgs.get_mut(&organization) else {
                continue;
            };
            let before = members.get(&person_id).copied();
            let after = standing_after(*owner_role, here, before, organization, changes);
            if before == after {
                continue;
            }
            match after {
                Some(standing) => {
                    members.insert(person_id, standing);
                }
                None => {
                    members.remove(&person_id);
                }
            }
            if let Some(rehearsal) = rehearsal.as_deref_mut() {
                rehearsal.set_owner_standing(
                    organization,
                    person_id,
                    after.map(OwnerStanding::as_rehearsal),
                );
            }
        }
        Ok(())
    }
}

fn touched_organizations(here: Option<&PersonHere>, changes: &Changes) -> BTreeSet<Uuid> {
    let mut orgs: BTreeSet<Uuid> = changes.memberships.iter().map(|c| c.tenant_id).collect();
    if changes.state.is_some()
        && let Some(here) = here
    {
        orgs.extend(here.memberships.keys().copied());
    }
    orgs
}

fn standing_after(
    owner_role: Option<Uuid>,
    here: Option<&PersonHere>,
    before: Option<OwnerStanding>,
    organization: Uuid,
    changes: &Changes,
) -> Option<OwnerStanding> {
    let person_status = match changes.state {
        Some(ImportedState::Active) => PersonStatus::Active,
        Some(ImportedState::Blocked) => PersonStatus::Blocked,
        Some(ImportedState::Leaving { .. }) => PersonStatus::Leaving,
        Some(ImportedState::Merged { .. }) => PersonStatus::Merged,
        Some(ImportedState::Erased) => PersonStatus::Erased,
        None => here.map_or(PersonStatus::Active, |here| here.status),
    };
    let standing = match person_status {
        PersonStatus::Active => OwnerStanding::Working,
        PersonStatus::Blocked | PersonStatus::Leaving => OwnerStanding::ComeBack,
        _ => return None,
    };
    match changes
        .memberships
        .iter()
        .find(|change| change.tenant_id == organization)
    {
        Some(change) => {
            let terms = change.terms.as_ref()?;
            if terms.suspended {
                return None;
            }
            let is_owner =
                owner_role.is_some_and(|role| terms.roles.iter().any(|at| at.role == role));
            is_owner.then_some(standing)
        }
        None => before.map(|_| standing),
    }
}

/// Remove contacts dropped by already-existing people before any contact is proved or added in the
/// portion, so an address moving from one existing person to another in either order never collides
/// on `contact_verified` or `contact_awaited`.
pub(super) async fn remove_contacts(
    tx: &mut AuthTx<'_, Identity>,
    known: &[Decided<'_>],
) -> AuthResult<()> {
    let (mut people, mut contacts) = (Vec::new(), Vec::new());
    for (record, decision) in known {
        for contact_id in &decision.changes.remove {
            people.push(record.id);
            contacts.push(*contact_id);
        }
    }
    if contacts.is_empty() {
        return Ok(());
    }
    sqlx::query(
        r#"
        DELETE FROM contact c
        USING unnest($1::uuid[], $2::uuid[]) AS gone (person_id, id)
        WHERE c.person_id = gone.person_id AND c.id = gone.id
        "#,
    )
    .bind(people)
    .bind(contacts)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

/// Everything about somebody who is here already. The person and the queues are locked.
pub(super) async fn changes(
    tx: &mut AuthTx<'_, Identity>,
    person: Uuid,
    here: &PersonHere,
    changes: &Changes,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    // Entering `leaving` is applied by `waiting_erasures` (`import_waiting_erasures`), which needs
    // the pre-leaving `active`/`blocked` status to record `was_blocked`, marks `leaving`, bumps
    // `security_epoch`, revokes sessions/one-time state, and ends active agent delegations.
    let is_entering_leaving = matches!(changes.state, Some(ImportedState::Leaving { .. }));
    let (status, merged_into) = if is_entering_leaving {
        (None, None)
    } else {
        changes.state.map(status_of).unzip()
    };
    let name = changes.name.clone();
    sqlx::query(
        r#"
        UPDATE person
        SET status = COALESCE($2, status),
            status_changed_at = CASE WHEN $2 IS NULL THEN status_changed_at ELSE $9 END,
            merged_into = CASE WHEN $2 IS NULL THEN merged_into ELSE $3 END,
            display_name = CASE WHEN $4 THEN $5 ELSE display_name END,
            name_confirmed_at = CASE WHEN NOT $4 THEN name_confirmed_at
                                     WHEN $5 IS NOT NULL THEN $9 END,
            locale = CASE WHEN $6 THEN $7 ELSE locale END,
            security_epoch = security_epoch + $8,
            updated_at = $9
        WHERE id = $1
        "#,
    )
    .bind(person)
    .bind(status)
    .bind(merged_into.flatten())
    .bind(name.is_some())
    .bind(name.flatten().map(|name| name.0))
    .bind(changes.locale.is_some())
    .bind(changes.locale.clone().flatten())
    .bind(i64::from(changes.signs_out && !is_entering_leaving))
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    change_contacts(tx, person, changes, now).await?;
    change_password(tx, person, changes.password.as_ref(), now).await?;
    if changes.state.is_some_and(|state| {
        !matches!(state, ImportedState::Active | ImportedState::Leaving { .. })
    }) {
        let organizations: Vec<Uuid> = here.memberships.keys().copied().collect();
        end_work(tx, &organizations, Cause::PersonBlocked { person }).await?;
    }
    for change in &changes.memberships {
        match (change.here, &change.terms) {
            (None, Some(terms)) => {
                insert_memberships(tx, vec![(person, change.tenant_id, terms)], now).await?;
            }
            (None, None) => {}
            (Some(membership), _) => {
                change_membership(tx, person, membership, change, now).await?;
            }
        }
    }
    Ok(())
}

async fn change_contacts(
    tx: &mut AuthTx<'_, Identity>,
    person: Uuid,
    changes: &Changes,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    for (contact, at) in &changes.prove {
        sqlx::query(
            "UPDATE contact SET verified_at = $3, use = 'sign_in' WHERE person_id = $1 AND id = $2",
        )
        .bind(person)
        .bind(contact)
        .bind(at)
        .execute(tx.conn())
        .await
        .map_err(faster)?;
    }
    let new = changes.add.iter().map(|new| (person, new, false)).collect();
    insert_contacts(tx, new, now).await?;
    for main in &changes.main {
        // The index allows one main address at any moment, so the old one steps down first.
        for sql in [
            "UPDATE contact SET is_primary = FALSE
             WHERE person_id = $1 AND kind = $2 AND is_primary AND value_key <> $3",
            "UPDATE contact SET is_primary = TRUE
             WHERE person_id = $1 AND kind = $2 AND value_key = $3 AND verified_at IS NOT NULL
               AND use = 'sign_in'",
        ] {
            sqlx::query(sql)
                .bind(person)
                .bind(main.kind().as_str())
                .bind(main.key())
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
        }
    }
    Ok(())
}

async fn change_password(
    tx: &mut AuthTx<'_, Identity>,
    person: Uuid,
    change: Option<&PasswordChange>,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let query = match change {
        None => return Ok(()),
        Some(PasswordChange::Remove) => {
            sqlx::query("DELETE FROM password_credential WHERE person_id = $1").bind(person)
        }
        Some(PasswordChange::Set {
            password,
            version: number,
        }) => sqlx::query(
            r#"
            INSERT INTO password_credential (person_id, hash, version, changed_at)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (person_id) DO UPDATE
            SET hash = EXCLUDED.hash, version = EXCLUDED.version, must_change = FALSE,
                changed_at = EXCLUDED.changed_at
            "#,
        )
        .bind(person)
        .bind(password.marked().expose_secret())
        .bind(version(*number)?)
        .bind(now),
    };
    query.execute(tx.conn()).await.map_err(map_pg_err)?;
    Ok(())
}

async fn change_membership(
    tx: &mut AuthTx<'_, Identity>,
    person: Uuid,
    membership: Uuid,
    change: &MembershipChange,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let organization = change.tenant_id;
    let status = match &change.terms {
        None => "ended",
        Some(terms) if terms.suspended => "suspended",
        Some(_) => "active",
    };
    let terms = change.terms.clone().unwrap_or_default();
    // A status that changes ends the sessions here. Somebody who comes back starts anew.
    sqlx::query(
        r#"
        UPDATE membership
        SET status = $3, requires_second_factor = $4, version = version + 1,
            status_changed_at = CASE WHEN status = $3 THEN status_changed_at ELSE $5 END,
            session_epoch = session_epoch + CASE WHEN status = $3 THEN 0 ELSE 1 END,
            ended_at = CASE WHEN $3 = 'ended' THEN $5 END,
            updated_at = $5
        WHERE tenant_id = $1 AND id = $2
        "#,
    )
    .bind(organization)
    .bind(membership)
    .bind(status)
    .bind(terms.requires_second_factor)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let cause = match status {
        "ended" => Some(Cause::MembershipEnded {
            person,
            organization,
        }),
        "suspended" => Some(Cause::MembershipSuspended {
            person,
            organization,
        }),
        _ => None,
    };
    if let Some(cause) = cause {
        end_work(tx, &[organization], cause).await?;
    }
    if change.terms.is_none() {
        return take_everything(tx, organization, membership, now).await;
    }
    let (roles, places): (Vec<Uuid>, Vec<Uuid>) =
        terms.roles.iter().map(|at| (at.role, at.place)).unzip();
    sqlx::query(
        r#"
        UPDATE role_assignment a SET revoked_at = $5
        WHERE a.tenant_id = $1 AND a.membership_id = $2 AND a.revoked_at IS NULL
          AND NOT EXISTS (SELECT FROM unnest($3::uuid[], $4::uuid[]) AS stays (role_id, place_id)
                          WHERE stays.role_id = a.role_id AND stays.place_id = a.place_id)
        "#,
    )
    .bind(organization)
    .bind(membership)
    .bind(roles)
    .bind(places)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    give_roles(tx, &[(organization, membership, &terms)], now).await
}

/// Open waiting erasure requests for every person entering `leaving` in this portion, batched by
/// [`MAX_WAITING_IMPORT_BATCH`] (500) through [`import_waiting_erasures`].
///
/// Every person row and membership row is already written, and all touched organization queues were
/// locked in `import_people` before any person lock was taken.
pub(super) async fn waiting_erasures(
    tx: &mut AuthTx<'_, Identity>,
    done: &[Decided<'_>],
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let items: Vec<ImportWaitingErasure> = done
        .iter()
        .filter_map(|(record, decision)| match decision.changes.state {
            Some(ImportedState::Leaving { asked_at, until }) => Some(ImportWaitingErasure {
                id: Uuid::new_v4(),
                person: record.id,
                asked_at,
                until,
                due_by: None,
            }),
            _ => None,
        })
        .collect();
    if items.is_empty() {
        return Ok(());
    }
    for chunk in items.chunks(MAX_WAITING_IMPORT_BATCH) {
        import_waiting_erasures(tx, chunk, now).await?;
    }
    Ok(())
}

/// Consents of the whole portion. The number of a request is random: one made from the number of
/// the person would lead back to them after an erasure.
pub(super) async fn consents(
    tx: &mut AuthTx<'_, Identity>,
    done: &[Decided<'_>],
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let speaking: Vec<Uuid> = done
        .iter()
        .filter(|(_, decision)| !decision.changes.consents.is_empty())
        .map(|(record, _)| record.id)
        .collect();
    if speaking.is_empty() {
        return Ok(());
    }
    let dossiers: Vec<Uuid> = speaking.iter().map(|_| Uuid::new_v4()).collect();
    sqlx::query(
        r#"
        INSERT INTO consent_dossier (id, person_id)
        SELECT id, person_id FROM unnest($1::uuid[], $2::uuid[]) AS new (id, person_id)
        ON CONFLICT (person_id) DO NOTHING
        "#,
    )
    .bind(dossiers)
    .bind(&speaking)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let last: Vec<(Uuid, Uuid, i64)> = sqlx::query_as(
        r#"
        SELECT d.person_id, d.id, COALESCE(max(e.number), 0)
        FROM consent_dossier d LEFT JOIN consent_entry e ON e.dossier_id = d.id
        WHERE d.person_id = ANY ($1)
        GROUP BY d.person_id, d.id
        "#,
    )
    .bind(&speaking)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let mut last: HashMap<Uuid, (Uuid, i64)> = last
        .into_iter()
        .map(|(person, dossier, number)| (person, (dossier, number)))
        .collect();

    let mut documents: BTreeMap<&DocumentKey, Uuid> = BTreeMap::new();
    for consent in done.iter().flat_map(|(_, made)| &made.changes.consents) {
        if !documents.contains_key(&consent.document) {
            let id: Uuid = sqlx::query_scalar(
                "SELECT id FROM consent_document
                 WHERE code = $1 AND tenant_id IS NOT DISTINCT FROM $2",
            )
            .bind(consent.document.code.as_str())
            .bind(consent.document.organization)
            .fetch_one(tx.conn())
            .await
            .map_err(map_pg_err)?;
            documents.insert(&consent.document, id);
        }
    }

    let (mut to, mut numbers, mut requests) = (Vec::new(), Vec::new(), Vec::new());
    let (mut about, mut said, mut methods) = (Vec::new(), Vec::new(), Vec::new());
    let (mut versions, mut languages) = (Vec::new(), Vec::new());
    let (mut digests, mut ends) = (Vec::new(), Vec::new());
    for (record, decision) in done {
        for consent in &decision.changes.consents {
            let (Some((dossier, number)), Some(document)) =
                (last.get_mut(&record.id), documents.get(&consent.document))
            else {
                return Err(AuthError::Busy);
            };
            *number += 1;
            to.push(*dossier);
            numbers.push(*number);
            requests.push(Uuid::new_v4());
            about.push(*document);
            said.push(consent.at);
            methods.push(consent.method.as_str());
            let (version, language, digest, until) = match &consent.statement {
                Statement::Withdrawn => (None, None, None, None),
                Statement::Accepted {
                    version,
                    language,
                    digest,
                    lasts_until,
                } => (
                    Some(*version),
                    Some(language.as_str()),
                    Some(digest.as_bytes().to_vec()),
                    *lasts_until,
                ),
            };
            versions.push(version);
            languages.push(language);
            digests.push(digest);
            ends.push(until);
        }
    }
    sqlx::query(
        r#"
        INSERT INTO consent_entry (dossier_id, number, request_id, document_id, said_at, linked_at,
                                   method, version, language, digest, lasts_until)
        SELECT dossier_id, number, request_id, document_id, said_at, $11, method, version, language,
               digest, lasts_until
        FROM unnest($1::uuid[], $2::bigint[], $3::uuid[], $4::uuid[], $5::timestamptz[],
                    $6::text[], $7::bigint[], $8::text[], $9::bytea[], $10::timestamptz[])
             AS new (dossier_id, number, request_id, document_id, said_at, method, version, language,
                     digest, lasts_until)
        "#,
    )
    .bind(to)
    .bind(numbers)
    .bind(requests)
    .bind(about)
    .bind(said)
    .bind(methods)
    .bind(versions)
    .bind(languages)
    .bind(digests)
    .bind(ends)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

/// What the next import compares with, together with the batch that created and last updated it.
pub(super) async fn written(
    tx: &mut AuthTx<'_, Identity>,
    batch_id: Uuid,
    done: &[Decided<'_>],
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let (people, written): (Vec<Uuid>, Vec<_>) = done
        .iter()
        .filter_map(|(record, decision)| Some((record.id, Json(decision.written.as_ref()?))))
        .unzip();
    if people.is_empty() {
        return Ok(());
    }
    sqlx::query(
        r#"
        INSERT INTO imported_person (person_id, batch_id, last_batch_id, written, imported_at)
        SELECT person_id, $3, $3, written, $4
        FROM unnest($1::uuid[], $2::jsonb[]) AS new (person_id, written)
        ON CONFLICT (person_id) DO UPDATE
        SET last_batch_id = EXCLUDED.last_batch_id,
            written = EXCLUDED.written,
            imported_at = EXCLUDED.imported_at
        "#,
    )
    .bind(people)
    .bind(written)
    .bind(batch_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

/// One entry at every organization the person belongs to.
pub(super) async fn audit(
    tx: &mut AuthTx<'_, Identity>,
    done: &[Decided<'_>],
    people: &HashMap<Uuid, PersonHere>,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let (mut ids, mut organizations, mut targets) = (Vec::new(), Vec::new(), Vec::new());
    for (record, decision) in done {
        let here = people.get(&record.id);
        let known = here.into_iter().flat_map(|here| here.memberships.keys());
        let changed = decision.changes.memberships.iter();
        let everywhere: BTreeSet<Uuid> = known
            .copied()
            .chain(changed.map(|change| change.tenant_id))
            .collect();
        for organization in everywhere {
            ids.push(Uuid::now_v7());
            organizations.push(organization);
            targets.push(record.id);
        }
    }
    if ids.is_empty() {
        return Ok(());
    }
    sqlx::query(
        r#"
        INSERT INTO audit_log (id, tenant_id, at, action, result, actor_kind, target_id)
        SELECT id, tenant_id, $4, $5, 'done', 'system', target_id
        FROM unnest($1::uuid[], $2::uuid[], $3::uuid[]) AS new (id, tenant_id, target_id)
        "#,
    )
    .bind(ids)
    .bind(organizations)
    .bind(targets)
    .bind(now)
    .bind(ActionCode::from(AuthAuditAction::PersonImported).as_str())
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}
