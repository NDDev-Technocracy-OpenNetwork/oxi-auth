//! What is here about the people of one portion, in a few queries whatever its size.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Utc};
use oxi_auth_core::consent::DocumentKey;
use oxi_auth_core::import::{
    ConsentHere, ImportedPerson, ImportedState, MembershipHere, MembershipTerms, OrganizationHere,
    PersonHere, RoleAt, Surroundings, Written,
};
use oxi_auth_core::people::{EntranceUse, StoredContact};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::types::Json;
use uuid::Uuid;

use super::super::consents::published;
use super::super::contacts::{decode_contact, select_contact};
use super::super::counter;
use crate::db::{AuthTx, Identity, map_pg_err};

/// Everything a decision needs.
pub(super) struct Known {
    pub people: HashMap<Uuid, PersonHere>,
    pub around: Surroundings,
}

pub(super) async fn read(
    tx: &mut AuthTx<'_, Identity>,
    records: &[&ImportedPerson],
    now: DateTime<Utc>,
) -> AuthResult<Known> {
    let ids: Vec<Uuid> = records.iter().map(|record| record.id).collect();
    let mut people = people(tx, &ids).await?;
    let mut around = Surroundings::default();
    contacts(tx, &ids, records, &mut people, &mut around).await?;
    memberships(tx, &ids, &mut people, now).await?;
    organizations(tx, records, &mut around).await?;
    staying(tx, records, &mut around).await?;
    consents(tx, records, &mut people, &mut around).await?;
    Ok(Known { people, around })
}

async fn people(
    tx: &mut AuthTx<'_, Identity>,
    ids: &[Uuid],
) -> AuthResult<HashMap<Uuid, PersonHere>> {
    let rows = sqlx::query(
        r#"
        SELECT p.id, p.status, p.display_name, p.locale, p.merged_into, p.security_epoch,
               w.version AS password_version, i.written,
               EXISTS (SELECT FROM external_identity e
                       WHERE e.person_id = p.id AND e.use = 'sign_in') AS has_external_account,
               (EXISTS (SELECT FROM totp_active t WHERE t.person_id = p.id)
                OR EXISTS (SELECT FROM passkey k
                           WHERE k.person_id = p.id AND k.revoked_at IS NULL)) AS has_second_factor,
               (SELECT max(r.finished_at)
                FROM erasure_request r
                WHERE r.person_id = p.id AND r.stage = 'given_back') AS given_back_at
        FROM person p
        LEFT JOIN password_credential w ON w.person_id = p.id
        LEFT JOIN imported_person i ON i.person_id = p.id
        WHERE p.id = ANY ($1)
        "#,
    )
    .bind(ids)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let mut people = HashMap::with_capacity(rows.len());
    for row in &rows {
        let status: String = row.try_get("status").map_err(map_pg_err)?;
        let version: Option<i64> = row.try_get("password_version").map_err(map_pg_err)?;
        let written: Option<Json<Written>> = row.try_get("written").map_err(map_pg_err)?;
        let person = PersonHere {
            status: status.as_str().into(),
            display_name: row.try_get("display_name").map_err(map_pg_err)?,
            locale: row.try_get("locale").map_err(map_pg_err)?,
            merged_into: row.try_get("merged_into").map_err(map_pg_err)?,
            epoch: counter(row, "security_epoch")?,
            password_version: version
                .map(|_| counter(row, "password_version"))
                .transpose()?,
            contacts: Vec::new(),
            memberships: BTreeMap::new(),
            has_external_account: row.try_get("has_external_account").map_err(map_pg_err)?,
            has_second_factor: row.try_get("has_second_factor").map_err(map_pg_err)?,
            given_back_at: row.try_get("given_back_at").map_err(map_pg_err)?,
            consents: Vec::new(),
            written: written.map(|written| written.0),
        };
        people.insert(row.try_get("id").map_err(map_pg_err)?, person);
    }
    Ok(people)
}

/// Contacts of these people, and whoever else has their addresses.
async fn contacts(
    tx: &mut AuthTx<'_, Identity>,
    ids: &[Uuid],
    records: &[&ImportedPerson],
    people: &mut HashMap<Uuid, PersonHere>,
    around: &mut Surroundings,
) -> AuthResult<()> {
    let (kinds, keys): (Vec<&str>, Vec<&str>) = records
        .iter()
        .flat_map(|record| &record.contacts)
        .map(|new| (new.contact.kind().as_str(), new.contact.key()))
        .unzip();
    let rows = sqlx::query(select_contact!(
        "WHERE person_id = ANY ($1)
         UNION
         SELECT c.id, c.person_id, c.kind, c.entered, c.value_key, c.verified_at, c.is_primary,
                c.use, c.leaves_at
         FROM unnest($2::text[], $3::text[]) AS asked (kind, value_key)
         JOIN contact c ON c.kind = asked.kind AND c.value_key = asked.value_key
          AND c.verified_at IS NOT NULL
         UNION
         SELECT c.id, c.person_id, c.kind, c.entered, c.value_key, c.verified_at, c.is_primary,
                c.use, c.leaves_at
         FROM unnest($2::text[], $3::text[]) AS asked (kind, value_key)
         JOIN contact c ON c.kind = asked.kind AND c.value_key = asked.value_key
          AND c.use = 'awaits_proof'
         ORDER BY id"
    ))
    .bind(ids)
    .bind(kinds)
    .bind(keys)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for row in &rows {
        let Some(stored) = decode_contact(row)? else {
            continue;
        };
        let StoredContact {
            contact,
            person_id,
            verified_at,
            ..
        } = &stored;
        let waits = stored.used_for == EntranceUse::AwaitsProof;
        if verified_at.is_some() || waits {
            around
                .owners
                .add(contact, verified_at.is_some(), *person_id);
        }
        if let Some(person) = people.get_mut(person_id) {
            person.contacts.push(stored);
        }
    }
    Ok(())
}

async fn memberships(
    tx: &mut AuthTx<'_, Identity>,
    ids: &[Uuid],
    people: &mut HashMap<Uuid, PersonHere>,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let rows = sqlx::query(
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
    .bind(ids)
    .bind(now)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for row in &rows {
        let person: Uuid = row.try_get("person_id").map_err(map_pg_err)?;
        let Some(person) = people.get_mut(&person) else {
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
        let membership = MembershipHere {
            id: row.try_get("id").map_err(map_pg_err)?,
            status: status.as_str().into(),
            terms,
            has_own_roles: row.try_get("for_a_time").map_err(map_pg_err)?,
        };
        let organization = row.try_get("tenant_id").map_err(map_pg_err)?;
        person.memberships.insert(organization, membership);
    }
    Ok(())
}

async fn organizations(
    tx: &mut AuthTx<'_, Identity>,
    records: &[&ImportedPerson],
    around: &mut Surroundings,
) -> AuthResult<()> {
    let memberships = || records.iter().flat_map(|record| &record.memberships);
    let asked: BTreeSet<Uuid> = memberships().map(|m| m.tenant_id).collect();
    if asked.is_empty() {
        return Ok(());
    }
    let asked: Vec<Uuid> = asked.into_iter().collect();
    let places: BTreeSet<Uuid> = memberships()
        .flat_map(|membership| &membership.roles)
        .map(|role| role.place)
        .collect();
    let known: Vec<Uuid> =
        sqlx::query_scalar("SELECT tenant_id FROM tenant_access WHERE tenant_id = ANY ($1)")
            .bind(&asked)
            .fetch_all(tx.conn())
            .await
            .map_err(map_pg_err)?;
    for organization in known {
        let empty = OrganizationHere::default();
        around.organizations.insert(organization, empty);
    }
    if places.is_empty() {
        return Ok(());
    }
    let rows: Vec<(Uuid, Uuid, Option<String>, bool)> = sqlx::query_as(
        "SELECT tenant_id, id, code, is_owner FROM role
         WHERE tenant_id = ANY ($1) AND retired_at IS NULL",
    )
    .bind(&asked)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for (organization, id, code, is_owner) in rows {
        let Some(known) = around.organizations.get_mut(&organization) else {
            continue;
        };
        if is_owner {
            known.owner_role = Some(id);
        }
        known.roles.insert(id.to_string(), id);
        if let Some(code) = code {
            known.roles.insert(code, id);
        }
    }
    let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT tenant_id, id FROM place WHERE tenant_id = ANY ($1) AND id = ANY ($2)",
    )
    .bind(&asked)
    .bind(places.into_iter().collect::<Vec<_>>())
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for (organization, place) in rows {
        if let Some(known) = around.organizations.get_mut(&organization) {
            known.places.insert(place);
        }
    }
    Ok(())
}

async fn staying(
    tx: &mut AuthTx<'_, Identity>,
    records: &[&ImportedPerson],
    around: &mut Surroundings,
) -> AuthResult<()> {
    let asked: Vec<Uuid> = records
        .iter()
        .filter_map(|record| match record.state {
            ImportedState::Merged { into } => Some(into),
            _ => None,
        })
        .collect();
    if asked.is_empty() {
        return Ok(());
    }
    let staying: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM person WHERE id = ANY ($1) AND status IN ('active', 'blocked')",
    )
    .bind(asked)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    around.staying.extend(staying);
    Ok(())
}

/// Most portions bring none, and then nothing is asked.
async fn consents(
    tx: &mut AuthTx<'_, Identity>,
    records: &[&ImportedPerson],
    people: &mut HashMap<Uuid, PersonHere>,
    around: &mut Surroundings,
) -> AuthResult<()> {
    let speaking: Vec<&&ImportedPerson> = records
        .iter()
        .filter(|record| !record.consents.is_empty())
        .collect();
    if speaking.is_empty() {
        return Ok(());
    }
    let asked: BTreeSet<&DocumentKey> = speaking
        .iter()
        .flat_map(|record| &record.consents)
        .map(|consent| &consent.document)
        .collect();
    for key in asked {
        around.documents.extend(published(tx, key).await?);
    }
    let rows = sqlx::query(
        r#"
        SELECT s.person_id, d.tenant_id, d.code, e.said_at,
               e.version IS NULL AS is_withdrawal
        FROM consent_dossier s
        JOIN consent_entry e ON e.dossier_id = s.id
        JOIN consent_document d ON d.id = e.document_id
        WHERE s.person_id = ANY ($1)
        "#,
    )
    .bind(speaking.iter().map(|record| record.id).collect::<Vec<_>>())
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for row in &rows {
        let person: Uuid = row.try_get("person_id").map_err(map_pg_err)?;
        let Some(person) = people.get_mut(&person) else {
            continue;
        };
        let code: String = row.try_get("code").map_err(map_pg_err)?;
        let code = code
            .try_into()
            .map_err(|_| AuthError::Serialization("stored consent document code".to_owned()))?;
        let organization = row.try_get("tenant_id").map_err(map_pg_err)?;
        person.consents.push(ConsentHere {
            document: DocumentKey { organization, code },
            at: row.try_get("said_at").map_err(map_pg_err)?,
            is_withdrawal: row.try_get("is_withdrawal").map_err(map_pg_err)?,
        });
    }
    Ok(())
}
