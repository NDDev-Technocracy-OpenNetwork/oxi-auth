//! Fail-closed rollback of one previously imported batch (`batch_id`).
//!
//! Never touches anyone who signed in (`first_signed_in_at IS NOT NULL`), opened a session
//! (native or exchanged), changed profile/password/contacts/memberships/roles, enrolled factors,
//! entered a merge or erasure, was updated by a later batch, or is the last permanent owner of an
//! organization.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use oxi_auth_core::import::{
    ImportKey, MembershipHere, MembershipTerms, RoleAt, RollbackOptions, RollbackReport,
    RollbackSkipReason, SkippedActivePerson, Written,
};
use oxi_auth_core::people::StoredContact;
use oxi_auth_core::rights::{MembershipStatus, PersonStatus};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::types::Json;
use uuid::Uuid;

use super::super::contacts::{decode_contact, select_contact};
use super::super::counter;
use super::{lock_people, take_turn};
use crate::db::{AuthTx, Identity, map_pg_err};

/// Candidate row loaded from `imported_person` joined with live person, credential, and activity
/// guards.
struct Candidate {
    person_id: Uuid,
    last_batch_id: Uuid,
    written: Written,
    status: PersonStatus,
    display_name: Option<String>,
    locale: Option<String>,
    merged_into: Option<Uuid>,
    first_signed_in_at: Option<DateTime<Utc>>,
    security_epoch: u64,
    password_version: Option<u64>,
    password_is_imported: bool,
    has_sessions: bool,
    has_merge: bool,
    has_erasure: bool,
    has_factors: bool,
    has_activity: bool,
    has_edited_membership: bool,
    contacts: Vec<StoredContact>,
    memberships: BTreeMap<Uuid, MembershipHere>,
}

/// Inspect what rolling back `batch_id` would do in a read-only transaction (writes nothing).
pub(super) async fn dry_run_rollback(
    tx: &mut AuthTx<'_, Identity>,
    batch_id: Uuid,
    key: &ImportKey,
    options: RollbackOptions,
    now: DateTime<Utc>,
) -> AuthResult<RollbackReport> {
    let candidates = load_candidates(tx, batch_id, now).await?;
    let found = u64::try_from(candidates.len()).unwrap_or(u64::MAX);
    let orgs = candidate_orgs(&candidates);
    let mut owners = load_owner_roster(tx, &orgs).await?;
    let (eligible, skipped_active) = evaluate(&candidates, batch_id, key, &mut owners);
    let eligible_count = u64::try_from(eligible.len()).unwrap_or(u64::MAX);
    let aborted = !options.skip_active && !skipped_active.is_empty();
    Ok(RollbackReport {
        batch_id,
        dry_run: true,
        found,
        eligible: eligible_count,
        rolled_back: 0,
        aborted,
        skipped_active,
    })
}

/// Execute (or dry-run inside an existing write transaction) fail-closed rollback of `batch_id`.
///
/// Lock order (`docs/architecture.md`):
/// 0. import queue (`take_turn`) -> 1. sorted organization queues (`change_rights_of`)
/// -> 2. sorted people (`lock_people`).
pub async fn rollback_import_batch(
    tx: &mut AuthTx<'_, Identity>,
    batch_id: Uuid,
    key: &ImportKey,
    options: RollbackOptions,
    now: DateTime<Utc>,
) -> AuthResult<RollbackReport> {
    if options.dry_run {
        return dry_run_rollback(tx, batch_id, key, options, now).await;
    }

    take_turn(tx).await?;
    let initial = load_batch_scope(tx, batch_id).await?;
    if initial.people.is_empty() {
        return Ok(RollbackReport {
            batch_id,
            dry_run: false,
            found: 0,
            eligible: 0,
            rolled_back: 0,
            aborted: false,
            skipped_active: Vec::new(),
        });
    }

    // Acquire organization queues before person locks so concurrent sign-in / rights changes
    // serialize without deadlock.
    if !initial.orgs.is_empty() {
        tx.change_rights_of(&initial.orgs).await?;
    }
    lock_people(tx, &initial.people).await?;

    // Re-read scope and full state AFTER locks to eliminate any TOCTOU race.
    let locked_scope = load_batch_scope(tx, batch_id).await?;
    if !locked_scope.orgs.is_subset(&initial.orgs)
        || !locked_scope.people.is_subset(&initial.people)
    {
        return Err(AuthError::Busy);
    }

    let candidates = load_candidates(tx, batch_id, now).await?;
    let found = u64::try_from(candidates.len()).unwrap_or(u64::MAX);
    let mut owners = load_owner_roster(tx, &locked_scope.orgs).await?;
    let (eligible, skipped_active) = evaluate(&candidates, batch_id, key, &mut owners);
    let eligible_count = u64::try_from(eligible.len()).unwrap_or(u64::MAX);

    if !skipped_active.is_empty() && !options.skip_active {
        return Ok(RollbackReport {
            batch_id,
            dry_run: false,
            found,
            eligible: eligible_count,
            rolled_back: 0,
            aborted: true,
            skipped_active,
        });
    }

    if eligible.is_empty() {
        return Ok(RollbackReport {
            batch_id,
            dry_run: false,
            found,
            eligible: 0,
            rolled_back: 0,
            aborted: false,
            skipped_active,
        });
    }

    delete_identity_owned_rows(tx, &eligible).await?;
    let deleted: i64 = sqlx::query_scalar("SELECT rollback_imported_people($1, $2)")
        .bind(batch_id)
        .bind(&eligible)
        .fetch_one(tx.conn())
        .await
        .map_err(map_pg_err)?;
    let rolled_back = u64::try_from(deleted).unwrap_or(0);

    Ok(RollbackReport {
        batch_id,
        dry_run: false,
        found,
        eligible: eligible_count,
        rolled_back,
        aborted: false,
        skipped_active,
    })
}

struct BatchScope {
    people: BTreeSet<Uuid>,
    orgs: BTreeSet<Uuid>,
}

async fn load_batch_scope(tx: &mut AuthTx<'_, Identity>, batch_id: Uuid) -> AuthResult<BatchScope> {
    let people_rows: Vec<Uuid> = sqlx::query_scalar(
        "SELECT person_id FROM imported_person WHERE batch_id = $1 ORDER BY person_id",
    )
    .bind(batch_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let people: BTreeSet<Uuid> = people_rows.iter().copied().collect();
    if people.is_empty() {
        return Ok(BatchScope {
            people,
            orgs: BTreeSet::new(),
        });
    }
    let org_rows: Vec<Uuid> = sqlx::query_scalar(
        "SELECT DISTINCT tenant_id FROM membership WHERE person_id = ANY ($1) ORDER BY tenant_id",
    )
    .bind(&people_rows)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(BatchScope {
        people,
        orgs: org_rows.into_iter().collect(),
    })
}

async fn load_candidates(
    tx: &mut AuthTx<'_, Identity>,
    batch_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<Vec<Candidate>> {
    let rows = sqlx::query(
        r#"
        SELECT i.person_id, i.last_batch_id, i.written,
               p.status, p.display_name, p.locale, p.merged_into, p.first_signed_in_at,
               p.security_epoch,
               w.version AS password_version,
               COALESCE(starts_with(w.hash, 'imported:'), FALSE) AS password_is_imported,
               (EXISTS (SELECT FROM session s WHERE s.person_id = p.id)
                OR EXISTS (SELECT FROM exchanged_session es WHERE es.person_id = p.id))
                   AS has_sessions,
               (p.merged_into IS NOT NULL
                OR EXISTS (SELECT FROM person_merge pm
                           WHERE pm.kept_id = p.id OR pm.gone_id = p.id)
                OR EXISTS (SELECT FROM person other WHERE other.merged_into = p.id))
                   AS has_merge,
               (EXISTS (SELECT FROM erasure_request er WHERE er.person_id = p.id)
                OR EXISTS (SELECT FROM erasure_person ep WHERE ep.person_id = p.id))
                   AS has_erasure,
               (EXISTS (SELECT FROM external_identity ei WHERE ei.person_id = p.id)
                OR EXISTS (SELECT FROM totp_active ta WHERE ta.person_id = p.id)
                OR EXISTS (SELECT FROM totp_pending tp WHERE tp.person_id = p.id)
                OR EXISTS (SELECT FROM passkey pk WHERE pk.person_id = p.id)
                OR EXISTS (SELECT FROM screen_pin sp WHERE sp.person_id = p.id))
                   AS has_factors,
               (EXISTS (SELECT FROM invitation inv WHERE inv.accepted_by = p.id)
                OR EXISTS (
                    SELECT FROM membership m
                    WHERE m.person_id = p.id AND (
                        EXISTS (SELECT FROM invitation inv2
                                WHERE inv2.tenant_id = m.tenant_id AND inv2.invited_by = m.id)
                        OR EXISTS (SELECT FROM personal_permission pp
                                   WHERE pp.tenant_id = m.tenant_id
                                     AND (pp.membership_id = m.id OR pp.granted_by = m.id))
                        OR EXISTS (SELECT FROM role_assignment ra_by
                                   WHERE ra_by.tenant_id = m.tenant_id
                                     AND ra_by.granted_by = m.id)
                        OR EXISTS (SELECT FROM delegation d
                                   WHERE d.tenant_id = m.tenant_id
                                     AND d.delegator_membership_id = m.id)
                        OR EXISTS (SELECT FROM delegation_subject ds
                                   WHERE ds.tenant_id = m.tenant_id
                                     AND ds.active_membership_id = m.id)
                        OR EXISTS (SELECT FROM access_key ak
                                   WHERE ak.tenant_id = m.tenant_id AND ak.issued_by = m.id)
                    )
                )) AS has_activity,
               EXISTS (
                   SELECT FROM membership m
                   WHERE m.person_id = p.id AND (
                       m.status <> 'active'
                       OR m.session_epoch <> 1
                       OR m.version <> 1
                       OR m.only_from_trusted
                       OR m.recovery_pending_since IS NOT NULL
                       OR EXISTS (
                           SELECT FROM role_assignment ra
                           WHERE ra.tenant_id = m.tenant_id AND ra.membership_id = m.id
                             AND (ra.granted_by IS NOT NULL OR ra.expires_at IS NOT NULL
                                  OR ra.revoked_at IS NOT NULL)
                       )
                   )
               ) AS has_edited_membership
        FROM imported_person i
        JOIN person p ON p.id = i.person_id
        LEFT JOIN password_credential w ON w.person_id = p.id
        WHERE i.batch_id = $1
        ORDER BY i.person_id
        "#,
    )
    .bind(batch_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;

    let mut candidates = Vec::with_capacity(rows.len());
    let mut index_by_id = HashMap::with_capacity(rows.len());
    let mut ids = Vec::with_capacity(rows.len());
    for row in &rows {
        let person_id: Uuid = row.try_get("person_id").map_err(map_pg_err)?;
        let status_str: String = row.try_get("status").map_err(map_pg_err)?;
        let written: Json<Written> = row.try_get("written").map_err(map_pg_err)?;
        let pw_ver: Option<i64> = row.try_get("password_version").map_err(map_pg_err)?;
        let password_version = pw_ver
            .map(|_| counter(row, "password_version"))
            .transpose()?;
        let idx = candidates.len();
        index_by_id.insert(person_id, idx);
        ids.push(person_id);
        candidates.push(Candidate {
            person_id,
            last_batch_id: row.try_get("last_batch_id").map_err(map_pg_err)?,
            written: written.0,
            status: status_str.as_str().into(),
            display_name: row.try_get("display_name").map_err(map_pg_err)?,
            locale: row.try_get("locale").map_err(map_pg_err)?,
            merged_into: row.try_get("merged_into").map_err(map_pg_err)?,
            first_signed_in_at: row.try_get("first_signed_in_at").map_err(map_pg_err)?,
            security_epoch: counter(row, "security_epoch")?,
            password_version,
            password_is_imported: row.try_get("password_is_imported").map_err(map_pg_err)?,
            has_sessions: row.try_get("has_sessions").map_err(map_pg_err)?,
            has_merge: row.try_get("has_merge").map_err(map_pg_err)?,
            has_erasure: row.try_get("has_erasure").map_err(map_pg_err)?,
            has_factors: row.try_get("has_factors").map_err(map_pg_err)?,
            has_activity: row.try_get("has_activity").map_err(map_pg_err)?,
            has_edited_membership: row.try_get("has_edited_membership").map_err(map_pg_err)?,
            contacts: Vec::new(),
            memberships: BTreeMap::new(),
        });
    }
    if ids.is_empty() {
        return Ok(candidates);
    }

    // Load all contacts of batch candidates.
    let contact_rows = sqlx::query(select_contact!("WHERE person_id = ANY ($1) ORDER BY id"))
        .bind(&ids)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
    for row in &contact_rows {
        let Some(stored) = decode_contact(row)? else {
            continue;
        };
        if let Some(&idx) = index_by_id.get(&stored.person_id) {
            candidates[idx].contacts.push(stored);
        }
    }

    // Load all memberships and active role assignments of batch candidates.
    let membership_rows = sqlx::query(
        r#"
        SELECT m.id, m.tenant_id, m.person_id, m.status, m.requires_second_factor,
               COALESCE(held.roles, '{}') AS roles, COALESCE(held.places, '{}') AS places,
               COALESCE(held.for_a_time, FALSE) AS for_a_time
        FROM membership m
        LEFT JOIN LATERAL (
            SELECT array_agg(a.role_id) AS roles, array_agg(a.place_id) AS places,
                   bool_or(a.expires_at IS NOT NULL) AS for_a_time
            FROM role_assignment a
            WHERE a.tenant_id = m.tenant_id AND a.membership_id = m.id AND a.revoked_at IS NULL
              AND (a.expires_at IS NULL OR a.expires_at > $2)
        ) held ON TRUE
        WHERE m.person_id = ANY ($1)
        "#,
    )
    .bind(&ids)
    .bind(now)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for row in &membership_rows {
        let person_id: Uuid = row.try_get("person_id").map_err(map_pg_err)?;
        let Some(&idx) = index_by_id.get(&person_id) else {
            continue;
        };
        let status: String = row.try_get("status").map_err(map_pg_err)?;
        let roles: Vec<Uuid> = row.try_get("roles").map_err(map_pg_err)?;
        let places: Vec<Uuid> = row.try_get("places").map_err(map_pg_err)?;
        let terms = MembershipTerms {
            suspended: status == "suspended",
            requires_second_factor: row.try_get("requires_second_factor").map_err(map_pg_err)?,
            roles: roles
                .into_iter()
                .zip(places)
                .map(|(role, place)| RoleAt { role, place })
                .collect(),
        };
        let organization: Uuid = row.try_get("tenant_id").map_err(map_pg_err)?;
        candidates[idx].memberships.insert(
            organization,
            MembershipHere {
                id: row.try_get("id").map_err(map_pg_err)?,
                status: status.as_str().into(),
                terms,
                has_own_roles: row.try_get("for_a_time").map_err(map_pg_err)?,
            },
        );
    }

    Ok(candidates)
}

fn candidate_orgs(candidates: &[Candidate]) -> BTreeSet<Uuid> {
    candidates
        .iter()
        .flat_map(|c| c.memberships.keys().copied())
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OwnerStanding {
    Working,
    ComeBack,
}

async fn load_owner_roster(
    tx: &mut AuthTx<'_, Identity>,
    orgs: &BTreeSet<Uuid>,
) -> AuthResult<HashMap<Uuid, HashMap<Uuid, OwnerStanding>>> {
    if orgs.is_empty() {
        return Ok(HashMap::new());
    }
    let org_ids: Vec<Uuid> = orgs.iter().copied().collect();
    let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
        r#"
        SELECT DISTINCT m.tenant_id, m.person_id, p.status
        FROM role_assignment a
        JOIN membership m ON m.tenant_id = a.tenant_id AND m.id = a.membership_id
        JOIN person p ON p.id = m.person_id
        WHERE a.tenant_id = ANY ($1) AND a.is_owner AND a.revoked_at IS NULL
          AND a.expires_at IS NULL AND m.status = 'active'
          AND p.status IN ('active', 'blocked', 'leaving')
        "#,
    )
    .bind(&org_ids)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;

    let mut roster: HashMap<Uuid, HashMap<Uuid, OwnerStanding>> = HashMap::new();
    for (tenant_id, person_id, status) in rows {
        let standing = if status == "active" {
            OwnerStanding::Working
        } else {
            OwnerStanding::ComeBack
        };
        roster
            .entry(tenant_id)
            .or_default()
            .insert(person_id, standing);
    }
    Ok(roster)
}

fn evaluate(
    candidates: &[Candidate],
    batch_id: Uuid,
    key: &ImportKey,
    owners: &mut HashMap<Uuid, HashMap<Uuid, OwnerStanding>>,
) -> (Vec<Uuid>, Vec<SkippedActivePerson>) {
    let mut eligible = Vec::new();
    let mut skipped = Vec::new();

    for candidate in candidates {
        let mut reasons = BTreeSet::new();

        if candidate.first_signed_in_at.is_some() {
            reasons.insert(RollbackSkipReason::SignedIn);
        }
        if candidate.has_sessions {
            reasons.insert(RollbackSkipReason::HasSessions);
        }
        if !candidate
            .written
            .is_still_signed_in(candidate.security_epoch)
        {
            reasons.insert(RollbackSkipReason::SecurityEpochChanged);
        }
        if candidate.last_batch_id != batch_id {
            reasons.insert(RollbackSkipReason::UpdatedByLaterBatch);
        }
        if candidate.status == PersonStatus::Erased {
            reasons.insert(RollbackSkipReason::AlreadyErased);
        }
        if candidate.status == PersonStatus::Merged
            || candidate.merged_into.is_some()
            || candidate.has_merge
        {
            reasons.insert(RollbackSkipReason::HasMerge);
        }
        if candidate.status == PersonStatus::Leaving || candidate.has_erasure {
            reasons.insert(RollbackSkipReason::HasErasure);
        }
        if candidate.has_factors {
            reasons.insert(RollbackSkipReason::HasFactors);
        }

        // Salt mismatch prevents verifying digests; fail closed.
        let key_matches = candidate.written.matches_key(key);
        if !key_matches
            || !candidate.written.matches_profile(
                key,
                candidate.person_id,
                candidate.status,
                candidate.display_name.as_deref(),
                candidate.locale.as_deref(),
            )
            || !candidate
                .written
                .matches_password(candidate.password_version, candidate.password_is_imported)
        {
            // Avoid double-reporting `ProfileChanged` when status is already explained by
            // `AlreadyErased` / `HasMerge` / `HasErasure`.
            if !reasons.contains(&RollbackSkipReason::AlreadyErased)
                && !reasons.contains(&RollbackSkipReason::HasMerge)
                && !reasons.contains(&RollbackSkipReason::HasErasure)
            {
                reasons.insert(RollbackSkipReason::ProfileChanged);
            }
        }
        if !key_matches
            || !candidate
                .written
                .matches_contacts(key, candidate.person_id, &candidate.contacts)
        {
            reasons.insert(RollbackSkipReason::ContactsChanged);
        }
        if candidate.has_activity
            || candidate.has_edited_membership
            || !candidate
                .written
                .matches_memberships(&candidate.memberships)
        {
            reasons.insert(RollbackSkipReason::MembershipsOrActivityChanged);
        }

        // Check permanent-owner invariant sequentially so rolling back a batch containing every
        // owner of an organization always leaves at least one surviving owner intact.
        if reasons.is_empty() && would_break_last_owner(candidate.person_id, candidate, owners) {
            reasons.insert(RollbackSkipReason::LastOwner);
        }

        if reasons.is_empty() {
            for &org_id in candidate.memberships.keys() {
                if let Some(org_owners) = owners.get_mut(&org_id) {
                    org_owners.remove(&candidate.person_id);
                }
            }
            eligible.push(candidate.person_id);
        } else {
            skipped.push(SkippedActivePerson {
                person_id: candidate.person_id,
                reasons,
            });
        }
    }

    (eligible, skipped)
}

fn would_break_last_owner(
    person_id: Uuid,
    candidate: &Candidate,
    owners: &HashMap<Uuid, HashMap<Uuid, OwnerStanding>>,
) -> bool {
    for (&org_id, membership) in &candidate.memberships {
        if membership.status == MembershipStatus::Ended {
            continue;
        }
        let Some(org_owners) = owners.get(&org_id) else {
            continue;
        };
        let Some(&standing) = org_owners.get(&person_id) else {
            continue;
        };
        match standing {
            OwnerStanding::Working => {
                let other_working = org_owners
                    .iter()
                    .any(|(&other, &s)| other != person_id && s == OwnerStanding::Working);
                if !other_working {
                    return true;
                }
            }
            OwnerStanding::ComeBack => {
                let other_any = org_owners.keys().any(|&other| other != person_id);
                if !other_any {
                    return true;
                }
            }
        }
    }
    false
}

/// Delete all rows in tables where `auth_identity` has `Rights::Full` before calling
/// `rollback_imported_people` for `role_assignment`, `membership`, `imported_person`, and `person`.
async fn delete_identity_owned_rows(
    tx: &mut AuthTx<'_, Identity>,
    people: &[Uuid],
) -> AuthResult<()> {
    for sql in [
        "DELETE FROM one_time_values WHERE person_id = ANY ($1)",
        "DELETE FROM one_time_codes WHERE person_id = ANY ($1)",
        "DELETE FROM security_letter WHERE person_id = ANY ($1)",
        "DELETE FROM contact WHERE person_id = ANY ($1)",
        "DELETE FROM password_credential WHERE person_id = ANY ($1)",
        "DELETE FROM consent_dossier WHERE person_id = ANY ($1)",
    ] {
        sqlx::query(sql)
            .bind(people)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
    }
    Ok(())
}
