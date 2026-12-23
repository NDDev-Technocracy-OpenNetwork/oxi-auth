//! Emails and phone numbers of people (`ContactStore`).
//!
//! Every change locks the person first, so two devices of one person cannot leave them without a
//! main address or without a way to sign in. Two different people who prove one address at the same
//! moment are told apart by the unique index: the second waits for the first and is refused.

use chrono::{DateTime, Utc};
use oxi_auth_core::contact::{Contact, ContactError, ContactKind};
use oxi_auth_core::letters::{Occasion, SecurityEvent};
use oxi_auth_core::people::{EntranceUse, StoredContact};
use oxi_auth_core::ports::ContactStore;
use oxi_auth_core::recovery::{RemovalOutcome, RemovalProof, decide_removal};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::PgAuthStore;
use super::credentials::{entrance_snapshot, keep_a_way_in};
use super::letters::Warning;
use super::one_time::cancel_for_person;
use crate::db::{AuthTx, Identity, map_pg_err};

macro_rules! select_contact {
    ($rest:literal) => {
        concat!(
            "SELECT id, person_id, kind, entered, value_key, verified_at, is_primary, use,
                    leaves_at
             FROM contact ",
            $rest
        )
    };
}

pub(super) use select_contact;

/// Every code by email and every external sign-in asks this.
pub(crate) const FIND_BY_CONTACT: &str =
    select_contact!("WHERE kind = $1 AND value_key = $2 AND verified_at IS NOT NULL");

/// Rows of one step of [`PgAuthStore::check_contact_keys`].
const CHECKED_AT_ONCE: i64 = 1_000;
/// Maximum active (`use = 'sign_in'`) contacts permitted per person.
pub const MAX_CONTACTS_PER_PERSON: i64 = 50;

impl ContactStore for PgAuthStore {
    async fn contacts_of(&self, person_id: Uuid) -> AuthResult<Vec<StoredContact>> {
        let mut tx = self.db.identity_read().await?;
        let rows = sqlx::query(select_contact!("WHERE person_id = $1 ORDER BY id"))
            .bind(person_id)
            .fetch_all(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.iter()
            .filter_map(|row| decode_contact(row).transpose())
            .collect()
    }

    async fn find_by_contact(&self, contact: &Contact) -> AuthResult<Option<StoredContact>> {
        let mut tx = self.db.identity_read().await?;
        let found = find_proved(&mut tx, contact).await;
        tx.finish(found).await
    }

    async fn find_waiting_contact(&self, contact: &Contact) -> AuthResult<Option<StoredContact>> {
        let mut tx = self.db.identity_read().await?;
        let row = sqlx::query(select_contact!(
            "WHERE kind = $1 AND value_key = $2 AND verified_at IS NULL AND use = 'awaits_proof'
               AND NOT EXISTS (
                   SELECT FROM contact proved
                   WHERE proved.kind = $1 AND proved.value_key = $2
                     AND proved.verified_at IS NOT NULL
               )"
        ))
        .bind(contact.kind().as_str())
        .bind(contact.key())
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        row.as_ref()
            .map_or(Ok(None), |row| recognized(row).map(Some))
    }

    async fn add_contact(
        &self,
        person_id: Uuid,
        contact: &Contact,
        now: DateTime<Utc>,
    ) -> AuthResult<StoredContact> {
        let mut tx = self.db.identity_write().await?;
        let added = add_contact(&mut tx, person_id, contact, now).await;
        tx.finish(added).await
    }

    async fn confirm_contact(
        &self,
        person_id: Uuid,
        contact_id: Uuid,
        occasion: &Occasion,
    ) -> AuthResult<StoredContact> {
        let mut tx = self.db.identity_write().await?;
        let confirmed = confirm_contact(&mut tx, person_id, contact_id, occasion).await;
        tx.finish(confirmed).await
    }

    async fn make_primary(&self, person_id: Uuid, contact_id: Uuid) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = make_primary(&mut tx, person_id, contact_id).await;
        tx.finish(result).await
    }

    async fn remove_contact(
        &self,
        person_id: Uuid,
        contact_id: Uuid,
        proof: RemovalProof,
        occasion: &Occasion,
    ) -> AuthResult<RemovalOutcome> {
        let mut tx = self.db.identity_write().await?;
        let result = remove_contact(&mut tx, person_id, contact_id, proof, occasion).await;
        tx.finish(result).await
    }

    async fn cancel_contact_removal(&self, person_id: Uuid, contact_id: Uuid) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = cancel_contact_removal(&mut tx, person_id, contact_id).await;
        tx.finish(result).await
    }
}

/// What [`PgAuthStore::check_contact_keys`] has found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContactKeyReport {
    pub checked: u64,
    /// Rows a person cannot be found by any more, and why. Without the address: it is personal.
    pub wrong: Vec<(Uuid, ContactError)>,
}

impl PgAuthStore {
    /// Compare the key of every contact with what the current rule gives. A new version of the
    /// phone library or of the rule may read an address differently, and then its owner is not
    /// found. Changes nothing and holds no transaction between its steps.
    pub async fn check_contact_keys(&self) -> AuthResult<ContactKeyReport> {
        let mut report = ContactKeyReport::default();
        let mut after = Uuid::nil();
        loop {
            let mut tx = self.db.identity_read().await?;
            let rows = sqlx::query(select_contact!("WHERE id > $1 ORDER BY id LIMIT $2"))
                .bind(after)
                .bind(CHECKED_AT_ONCE)
                .fetch_all(tx.conn())
                .await
                .map_err(map_pg_err)?;
            tx.commit().await?;
            let Some(last) = rows.last() else {
                return Ok(report);
            };
            after = last.try_get("id").map_err(map_pg_err)?;
            for row in &rows {
                let Some(kind) = kind_of(row)? else { continue };
                report.checked += 1;
                let stored = Contact::from_stored(
                    kind,
                    row.try_get("entered").map_err(map_pg_err)?,
                    row.try_get("value_key").map_err(map_pg_err)?,
                );
                if let Err(err) = stored.and_then(|contact| contact.check_stored_key()) {
                    report
                        .wrong
                        .push((row.try_get("id").map_err(map_pg_err)?, err));
                }
            }
        }
    }
}

/// Add an address nobody has proved yet, or return the row the person already has. A former one
/// does not count: the person has to prove it again.
pub async fn add_contact(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    contact: &Contact,
    now: DateTime<Utc>,
) -> AuthResult<StoredContact> {
    lock_person(tx, person_id).await?;
    let known = sqlx::query(select_contact!(
        "WHERE person_id = $1 AND kind = $2 AND value_key = $3 AND use <> 'former'
         ORDER BY verified_at NULLS LAST LIMIT 1"
    ))
    .bind(person_id)
    .bind(contact.kind().as_str())
    .bind(contact.key())
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if let Some(row) = known {
        return recognized(&row);
    }
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM contact WHERE person_id = $1 AND use = 'sign_in'")
            .bind(person_id)
            .fetch_one(tx.conn())
            .await
            .map_err(map_pg_err)?;
    if count >= MAX_CONTACTS_PER_PERSON {
        return Err(AuthError::Conflict(format!(
            "maximum of {MAX_CONTACTS_PER_PERSON} contacts per person reached"
        )));
    }
    let id = Uuid::now_v7();
    sqlx::query(
        r#"
        INSERT INTO contact (id, person_id, kind, entered, value_key, created_at)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
    )
    .bind(id)
    .bind(person_id)
    .bind(contact.kind().as_str())
    .bind(contact.entered())
    .bind(contact.key())
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(StoredContact {
        id,
        person_id,
        contact: contact.clone(),
        verified_at: None,
        is_primary: false,
        used_for: EntranceUse::SignIn,
        leaves_at: None,
    })
}

/// The person has proved the address: from now on it is theirs alone, signs in, and receives codes.
/// The first one of its kind becomes the main one.
pub async fn confirm_contact(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    contact_id: Uuid,
    occasion: &Occasion,
) -> AuthResult<StoredContact> {
    lock_person(tx, person_id).await?;
    let asked = contact_of(tx, person_id, contact_id).await?;
    if asked.verified_at.is_some() && asked.used_for == EntranceUse::SignIn {
        return Ok(asked);
    }
    let owner = find_proved(tx, &asked.contact).await?;
    let proved = match owner {
        None => asked.id,
        Some(former) if former.person_id == person_id && former.used_for == EntranceUse::Former => {
            if former.id != asked.id {
                delete(tx, asked.id).await?;
            }
            former.id
        }
        Some(_) => return Err(AuthError::ContactTaken),
    };
    let row = sqlx::query(
        r#"
        UPDATE contact c
        SET verified_at = $2, use = 'sign_in', leaves_at = NULL, is_primary = NOT EXISTS (
            SELECT FROM contact main
            WHERE main.person_id = c.person_id AND main.kind = c.kind AND main.is_primary
        )
        WHERE c.id = $1
        RETURNING id, person_id, kind, entered, value_key, verified_at, is_primary, use, leaves_at
        "#,
    )
    .bind(proved)
    .bind(occasion.at)
    .fetch_one(tx.conn())
    .await
    // Somebody else proved it after the look above.
    .map_err(|err| match map_pg_err(err) {
        AuthError::Conflict(_) => AuthError::ContactTaken,
        other => other,
    })?;
    let proved = recognized(&row)?;
    // Whoever has just read a letter there needs no other one.
    Warning::about(SecurityEvent::contact_added(proved.contact.kind()))
        .detail(proved.contact.masked())
        .except(proved.id)
        .write(tx, person_id, occasion)
        .await?;
    Ok(proved)
}

/// Letters go to this address from now on.
pub async fn make_primary(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    contact_id: Uuid,
) -> AuthResult<()> {
    lock_person(tx, person_id).await?;
    let contact = contact_of(tx, person_id, contact_id).await?;
    if contact.verified_at.is_none()
        || contact.used_for != EntranceUse::SignIn
        || contact.leaves_at.is_some()
    {
        return Err(AuthError::Conflict(
            "only a proved non-leaving address can be the main one".to_owned(),
        ));
    }
    // The index allows one main address at any moment, so the old one steps down first.
    for sql in [
        "UPDATE contact SET is_primary = FALSE
         WHERE person_id = $1 AND kind = $2 AND is_primary AND id <> $3",
        "UPDATE contact SET is_primary = TRUE WHERE person_id = $1 AND kind = $2 AND id = $3",
    ] {
        sqlx::query(sql)
            .bind(person_id)
            .bind(contact.contact.kind().as_str())
            .bind(contact.id)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
    }
    Ok(())
}

/// Remove an address or schedule it to leave in 7 days under the "older wins over newer" rule.
///
/// Unproved addresses are removed immediately. A proved address is removed immediately when it is
/// fresh (within 7 days) or when confirmed by a second factor older than 7 days; otherwise
/// `leaves_at` is set to `now + 7 days` and all proved addresses receive a warning letter. The
/// last way to sign in stays.
pub async fn remove_contact(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    contact_id: Uuid,
    proof: RemovalProof,
    occasion: &Occasion,
) -> AuthResult<RemovalOutcome> {
    lock_person(tx, person_id).await?;
    let contact = contact_of(tx, person_id, contact_id).await?;
    if !matches!(
        contact.used_for,
        EntranceUse::SignIn | EntranceUse::AwaitsProof
    ) {
        return Err(AuthError::Conflict(
            "the address of a merged record stays taken".to_owned(),
        ));
    }
    let Some(verified_at) = contact.verified_at else {
        delete(tx, contact.id).await?;
        cancel_for_person(tx, person_id).await?;
        return Ok(RemovalOutcome::Removed);
    };
    let snapshot = entrance_snapshot(tx, person_id, verified_at, Some(contact.id), None).await?;
    match decide_removal(&snapshot, proof, occasion.at)? {
        RemovalOutcome::Removed => {
            // Before the removal, so that the letter goes to this address as well.
            Warning::about(SecurityEvent::contact_removed(contact.contact.kind()))
                .detail(contact.contact.masked())
                .write(tx, person_id, occasion)
                .await?;
            delete(tx, contact.id).await?;
            keep_a_way_in(tx, person_id).await?;
            cancel_for_person(tx, person_id).await?;
            if contact.is_primary {
                promote_primary_contact(tx, person_id, contact.contact.kind()).await?;
            }
            Ok(RemovalOutcome::Removed)
        }
        RemovalOutcome::Scheduled { leaves_at } => {
            if let Some(existing) = contact.leaves_at {
                return Ok(RemovalOutcome::Scheduled {
                    leaves_at: existing,
                });
            }
            let leaves_at: DateTime<Utc> = sqlx::query_scalar(
                "UPDATE contact SET leaves_at = $2 WHERE id = $1 RETURNING leaves_at",
            )
            .bind(contact.id)
            .bind(leaves_at)
            .fetch_one(tx.conn())
            .await
            .map_err(map_pg_err)?;
            Warning::about(SecurityEvent::contact_leaving(contact.contact.kind()))
                .detail(contact.contact.masked())
                .until(leaves_at)
                .write(tx, person_id, occasion)
                .await?;
            Ok(RemovalOutcome::Scheduled { leaves_at })
        }
    }
}

/// Immediately remove a contact without the 7-day cooling-off period, used by employee/operator
/// contact replacement where a fresh replacement contact was just proved.
pub(super) async fn remove_contact_immediately(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    contact_id: Uuid,
    occasion: &Occasion,
) -> AuthResult<StoredContact> {
    lock_person(tx, person_id).await?;
    let contact = contact_of(tx, person_id, contact_id).await?;
    if contact.used_for != EntranceUse::SignIn {
        return Err(AuthError::Conflict(
            "the address of a merged record stays taken".to_owned(),
        ));
    }
    if contact.verified_at.is_some() {
        Warning::about(SecurityEvent::contact_removed(contact.contact.kind()))
            .detail(contact.contact.masked())
            .write(tx, person_id, occasion)
            .await?;
    }
    delete(tx, contact.id).await?;
    cancel_for_person(tx, person_id).await?;
    // An unproved address is no way in, so nobody is kept from removing it.
    if contact.verified_at.is_some() {
        keep_a_way_in(tx, person_id).await?;
    }
    if contact.is_primary {
        promote_primary_contact(tx, person_id, contact.contact.kind()).await?;
    }
    Ok(contact)
}

/// Cancel a scheduled contact removal before `leaves_at`.
pub async fn cancel_contact_removal(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    contact_id: Uuid,
) -> AuthResult<()> {
    lock_person(tx, person_id).await?;
    let result = sqlx::query(
        "UPDATE contact SET leaves_at = NULL
         WHERE person_id = $1 AND id = $2 AND leaves_at IS NOT NULL",
    )
    .bind(person_id)
    .bind(contact_id)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if result.rows_affected() == 0 {
        return Err(AuthError::NotFound(
            "contact removal is not scheduled".to_owned(),
        ));
    }
    Ok(())
}

/// Make the oldest remaining proved contact of `kind` the primary one (preferring non-leaving).
pub(super) async fn promote_primary_contact(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    kind: ContactKind,
) -> AuthResult<()> {
    sqlx::query(
        r#"
        UPDATE contact SET is_primary = TRUE WHERE id = (
            SELECT id FROM contact
            WHERE person_id = $1 AND kind = $2 AND verified_at IS NOT NULL AND use = 'sign_in'
            ORDER BY leaves_at NULLS FIRST, verified_at, id LIMIT 1
        )
        "#,
    )
    .bind(person_id)
    .bind(kind.as_str())
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn delete(tx: &mut AuthTx<'_, Identity>, contact_id: Uuid) -> AuthResult<()> {
    sqlx::query("DELETE FROM contact WHERE id = $1")
        .bind(contact_id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(())
}

/// Nobody else changes the contacts of this person until the transaction ends, and nobody merges or
/// erases them. `hold_person` is not enough here: it is shared, so two devices would each see the
/// address the other one is removing.
async fn lock_person(tx: &mut AuthTx<'_, Identity>, person_id: Uuid) -> AuthResult<()> {
    let person: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM person WHERE id = $1 AND status IN ('active', 'blocked')
         FOR NO KEY UPDATE",
    )
    .bind(person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    person
        .map(|_| ())
        .ok_or_else(|| AuthError::NotFound("person not found".to_owned()))
}

/// The person is part of the question: the number of a stranger's contact finds nothing.
async fn contact_of(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    contact_id: Uuid,
) -> AuthResult<StoredContact> {
    let row = sqlx::query(select_contact!("WHERE person_id = $1 AND id = $2"))
        .bind(person_id)
        .bind(contact_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?
        .ok_or_else(|| AuthError::NotFound("contact not found".to_owned()))?;
    recognized(&row)
}

pub(super) async fn find_proved(
    tx: &mut AuthTx<'_, Identity>,
    contact: &Contact,
) -> AuthResult<Option<StoredContact>> {
    let row = sqlx::query(FIND_BY_CONTACT)
        .bind(contact.kind().as_str())
        .bind(contact.key())
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
    row.as_ref()
        .map_or(Ok(None), |row| recognized(row).map(Some))
}

/// `None` for a kind only a newer version knows.
fn kind_of(row: &PgRow) -> AuthResult<Option<ContactKind>> {
    let kind: String = row.try_get("kind").map_err(map_pg_err)?;
    Ok([ContactKind::Email, ContactKind::Phone]
        .into_iter()
        .find(|known| known.as_str() == kind))
}

pub(super) fn decode_contact(row: &PgRow) -> AuthResult<Option<StoredContact>> {
    let Some(kind) = kind_of(row)? else {
        return Ok(None);
    };
    let used_for: String = row.try_get("use").map_err(map_pg_err)?;
    let contact = Contact::from_stored(
        kind,
        row.try_get("entered").map_err(map_pg_err)?,
        row.try_get("value_key").map_err(map_pg_err)?,
    )
    .map_err(|err| AuthError::Serialization(err.to_string()))?;
    Ok(Some(StoredContact {
        id: row.try_get("id").map_err(map_pg_err)?,
        person_id: row.try_get("person_id").map_err(map_pg_err)?,
        contact,
        verified_at: row.try_get("verified_at").map_err(map_pg_err)?,
        is_primary: row.try_get("is_primary").map_err(map_pg_err)?,
        used_for: used_for.as_str().into(),
        leaves_at: row.try_get("leaves_at").map_err(map_pg_err)?,
    }))
}

/// For a row that was asked for by its number or by a kind this version knows.
fn recognized(row: &PgRow) -> AuthResult<StoredContact> {
    decode_contact(row)?.ok_or_else(|| AuthError::NotFound("contact not found".to_owned()))
}
