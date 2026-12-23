//! Letters that warn a person about their account (`LetterStore`).

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{
    AuditActor, AuditCode, AuditEntry, AuditResult, AuthAuditAction, Detail,
};
use oxi_auth_core::contact::{Contact, ContactKind, Email};
use oxi_auth_core::letters::{
    DeviceName, LETTER_LEASE, LETTER_LIFETIME, Occasion, SecurityEvent, SecurityLetter,
};
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::ports::LetterStore;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::PgAuthStore;
use super::contacts::promote_primary_contact;
use super::credentials::keep_a_way_in;
use super::one_time::cancel_for_person;
use super::record_audit_entry;
use crate::db::{AuthDb, AuthTx, Identity, map_pg_err};

/// Every copy of the server asks this again and again.
///
/// Updates through `ctid = ANY (ARRAY(...))` so PostgreSQL keeps using `letter_due` and a `Tid
/// Scan` instead of switching to a Hash Join `Seq Scan` under a generic plan.
pub(crate) const TAKE_LETTERS: &str = r#"
    WITH taken AS (
        UPDATE security_letter letter SET next_try_at = $3
        WHERE letter.ctid = ANY (ARRAY(
            SELECT ctid FROM security_letter
            WHERE next_try_at <= $1
            ORDER BY next_try_at LIMIT $2 FOR UPDATE SKIP LOCKED
        ))
        RETURNING letter.id, letter.person_id, letter.address, letter.event, letter.detail,
                  letter.at, letter.until, letter.site, letter.device, letter.tenant_id,
                  letter.place_id, letter.failures
    )
    SELECT taken.id, taken.person_id, taken.address, person.locale, taken.event, taken.detail,
           taken.at, taken.until, taken.site, taken.device, place.path, taken.failures
    FROM taken
    JOIN person ON person.id = taken.person_id
    LEFT JOIN place ON place.tenant_id = taken.tenant_id AND place.id = taken.place_id
"#;

const FINISH_LEAVING_BATCH: i64 = 50;

impl LetterStore for PgAuthStore {
    async fn warn_person(
        &self,
        person_id: Uuid,
        event: SecurityEvent,
        occasion: &Occasion,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let written = Warning::about(event)
            .write(&mut tx, person_id, occasion)
            .await;
        tx.finish(written).await
    }

    async fn drop_old_letters(&self, now: DateTime<Utc>) -> AuthResult<u64> {
        let cutoff = now
            .checked_sub_signed(LETTER_LIFETIME)
            .unwrap_or(DateTime::<Utc>::MIN_UTC);
        let mut tx = self.db.identity_write().await?;
        let mut total = 0_u64;
        loop {
            let dropped = sqlx::query(
                r#"
                DELETE FROM security_letter
                WHERE ctid = ANY (ARRAY(
                    SELECT ctid FROM security_letter
                    WHERE at < $1
                    ORDER BY at
                    LIMIT 500
                    FOR UPDATE SKIP LOCKED
                ))
                "#,
            )
            .bind(cutoff)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?
            .rows_affected();
            total = total.saturating_add(dropped);
            if dropped < 500 {
                break;
            }
        }
        tx.commit().await?;
        Ok(total)
    }

    async fn take_letters(
        &self,
        now: DateTime<Utc>,
        limit: u16,
    ) -> AuthResult<Vec<SecurityLetter>> {
        loop {
            let mut tx = self.db.identity_write().await?;
            let lease_until = now
                .checked_add_signed(LETTER_LEASE)
                .unwrap_or(DateTime::<Utc>::MAX_UTC);
            let rows = sqlx::query(TAKE_LETTERS)
                .bind(now)
                .bind(i64::from(limit))
                .bind(lease_until)
                .fetch_all(tx.conn())
                .await
                .map_err(map_pg_err)?;
            // A letter of a newer version is not lost: the newer copy finds it due again.
            // A corrupt row is deleted in the same transaction so it cannot poison healthy letters
            // or re-block the queue after the lease.
            let mut letters = Vec::with_capacity(rows.len());
            let mut poison_ids = Vec::new();
            for row in &rows {
                match decode_letter(row) {
                    Ok(Some(letter)) => letters.push(letter),
                    Ok(None) => {}
                    Err(AuthError::Serialization(_)) => {
                        if let Ok(id) = row.try_get::<Uuid, _>("id") {
                            poison_ids.push(id);
                        }
                        tracing::error!(
                            name: "serialization_error",
                            target: "oxi_auth.mail",
                            error_category = "internal",
                            "dropping unreadable security letter row"
                        );
                    }
                    Err(err) => return Err(err),
                }
            }
            if !poison_ids.is_empty() {
                sqlx::query("DELETE FROM security_letter WHERE id = ANY($1)")
                    .bind(&poison_ids)
                    .execute(tx.conn())
                    .await
                    .map_err(map_pg_err)?;
            }
            tx.commit().await?;
            if !letters.is_empty() || poison_ids.is_empty() || rows.len() < usize::from(limit) {
                return Ok(letters);
            }
        }
    }

    async fn finish_letter(&self, id: Uuid) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        sqlx::query("DELETE FROM security_letter WHERE id = $1")
            .bind(id)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await
    }

    async fn put_off_letter(&self, id: Uuid, next_try_at: DateTime<Utc>) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        sqlx::query(
            "UPDATE security_letter SET next_try_at = $2, failures = failures + 1 WHERE id = $1",
        )
        .bind(id)
        .bind(next_try_at)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await
    }

    async fn finish_leaving_entrances(&self, now: DateTime<Utc>) -> AuthResult<u64> {
        finish_leaving_entrances(&self.db, now).await
    }
}

/// Complete scheduled contact removals and external account unlinks whose `leaves_at <= now`.
///
/// Locks one person at a time (`FOR NO KEY UPDATE`), checks that another non-leaving way in still
/// exists before removing each due entrance, clears pending one-time codes, and writes the final
/// removal warning letter in the same transaction. If a due entrance has become the last way in,
/// clears `leaves_at` instead of locking the person out.
pub async fn finish_leaving_entrances(db: &AuthDb, now: DateTime<Utc>) -> AuthResult<u64> {
    let mut tx = db.identity_read().await?;
    let people: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT due.person_id FROM (
            SELECT c.person_id
            FROM contact c
            WHERE c.leaves_at <= $1 AND c.kind IN ('email', 'phone')
            UNION
            SELECT e.person_id
            FROM external_identity e
            WHERE e.leaves_at <= $1
        ) due
        JOIN person p ON p.id = due.person_id
        WHERE p.status IN ('active', 'blocked')
        ORDER BY due.person_id
        LIMIT $2
        "#,
    )
    .bind(now)
    .bind(FINISH_LEAVING_BATCH)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    tx.commit().await?;

    let mut finished = 0_u64;
    let occasion = Occasion::at(now);
    for person_id in people {
        let outcome: AuthResult<u64> = async {
            let mut tx = db.identity_write().await?;
            let count = finish_leaving_for_person(&mut tx, person_id, &occasion).await;
            tx.finish(count).await
        }
        .await;
        match outcome {
            Ok(count) => finished += count,
            Err(_) => {
                tracing::warn!(
                    name: "leaving_entrance_finish_failed",
                    target: "oxi_auth.lifecycle",
                    error_category = "database",
                    "failed to finalize scheduled entrance removal for one person; continuing batch"
                );
            }
        }
    }
    Ok(finished)
}

pub(crate) async fn finish_leaving_for_person(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    occasion: &Occasion,
) -> AuthResult<u64> {
    let locked: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM person WHERE id = $1 AND status IN ('active', 'blocked')
         FOR NO KEY UPDATE",
    )
    .bind(person_id)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if locked.is_none() {
        return Ok(0);
    }

    let active_tenants: Vec<Uuid> = sqlx::query_scalar(
        "SELECT tenant_id FROM membership
         WHERE person_id = $1 AND status <> 'ended'
         ORDER BY tenant_id",
    )
    .bind(person_id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;

    let mut finished = 0_u64;
    let due_contacts = sqlx::query(
        r#"
        SELECT id, kind, entered, value_key, is_primary
        FROM contact
        WHERE person_id = $1 AND leaves_at <= $2
        ORDER BY leaves_at, id
        "#,
    )
    .bind(person_id)
    .bind(occasion.at)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;

    for row in due_contacts {
        let id: Uuid = row.try_get("id").map_err(map_pg_err)?;
        let kind_raw: String = row.try_get("kind").map_err(map_pg_err)?;
        let entered: String = row.try_get("entered").map_err(map_pg_err)?;
        let value_key: String = row.try_get("value_key").map_err(map_pg_err)?;
        let is_primary: bool = row.try_get("is_primary").map_err(map_pg_err)?;

        match keep_a_way_in(tx, person_id).await {
            Ok(()) => {}
            Err(AuthError::LastAuthMethodGuard) => {
                sqlx::query("UPDATE contact SET leaves_at = NULL WHERE id = $1")
                    .bind(id)
                    .execute(tx.conn())
                    .await
                    .map_err(map_pg_err)?;
                continue;
            }
            Err(err) => return Err(err),
        }
        if let Some(kind) = [ContactKind::Email, ContactKind::Phone]
            .into_iter()
            .find(|known| known.as_str() == kind_raw)
        {
            let detail = Contact::from_stored(kind, entered, value_key)
                .ok()
                .map(|contact| contact.masked());
            Warning::about(SecurityEvent::contact_removed(kind))
                .detail(detail)
                .write(tx, person_id, occasion)
                .await?;
            sqlx::query("DELETE FROM contact WHERE id = $1")
                .bind(id)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
            cancel_for_person(tx, person_id).await?;
            if is_primary {
                promote_primary_contact(tx, person_id, kind).await?;
            }
            for &tenant_id in &active_tenants {
                let entry = AuditEntry::new(
                    tenant_id,
                    AuthAuditAction::ContactRemoved.into(),
                    AuditResult::Done,
                    AuditActor::System,
                    occasion.at,
                )
                .done_to(person_id);
                record_audit_entry(tx, &entry).await?;
            }
            finished += 1;
        }
    }

    let due_externals = sqlx::query(
        r#"
        SELECT id, provider_kind
        FROM external_identity
        WHERE person_id = $1 AND leaves_at <= $2
        ORDER BY leaves_at, id
        "#,
    )
    .bind(person_id)
    .bind(occasion.at)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;

    for row in due_externals {
        let id: Uuid = row.try_get("id").map_err(map_pg_err)?;
        let provider: String = row.try_get("provider_kind").map_err(map_pg_err)?;

        match keep_a_way_in(tx, person_id).await {
            Ok(()) => {}
            Err(AuthError::LastAuthMethodGuard) => {
                sqlx::query("UPDATE external_identity SET leaves_at = NULL WHERE id = $1")
                    .bind(id)
                    .execute(tx.conn())
                    .await
                    .map_err(map_pg_err)?;
                continue;
            }
            Err(err) => return Err(err),
        }
        sqlx::query("DELETE FROM external_identity WHERE id = $1")
            .bind(id)
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
        cancel_for_person(tx, person_id).await?;
        let brand = OAuthProviderKind::from_code(&provider)
            .and_then(OAuthProviderKind::brand)
            .map(str::to_owned);
        Warning::about(SecurityEvent::AccountUnlinked)
            .detail(brand)
            .write(tx, person_id, occasion)
            .await?;
        let provider_key =
            AuditCode::try_from("provider").unwrap_or_else(|_| AuditCode::unreadable());
        let provider_code =
            AuditCode::try_from(provider.as_str()).unwrap_or_else(|_| AuditCode::unreadable());
        for &tenant_id in &active_tenants {
            let base = AuditEntry::new(
                tenant_id,
                AuthAuditAction::ExternalIdentityUnlinked.into(),
                AuditResult::Done,
                AuditActor::System,
                occasion.at,
            )
            .done_to(person_id);
            let entry = base
                .clone()
                .with_detail(provider_key.clone(), Detail::Code(provider_code.clone()))
                .unwrap_or(base);
            record_audit_entry(tx, &entry).await?;
        }
        finished += 1;
    }

    Ok(finished)
}

/// A letter to every proved email of a person, written in the transaction of the change.
///
/// To all of them and not only to the main one: whoever takes over an account adds an address of
/// their own first. A person without an email gets no letter.
#[derive(Debug)]
pub(crate) struct Warning {
    event: SecurityEvent,
    detail: Option<String>,
    until: Option<DateTime<Utc>>,
    except: Option<Uuid>,
}

impl Warning {
    pub(crate) const fn about(event: SecurityEvent) -> Self {
        Self {
            event,
            detail: None,
            until: None,
            except: None,
        }
    }

    /// Of our own words, or an address without its middle.
    pub(crate) fn detail(mut self, detail: impl Into<Option<String>>) -> Self {
        self.detail = detail.into();
        self
    }

    /// When a scheduled removal will take effect.
    pub(crate) const fn until(mut self, until: DateTime<Utc>) -> Self {
        self.until = Some(until);
        self
    }

    /// Not to this contact.
    pub(crate) const fn except(mut self, contact_id: Uuid) -> Self {
        self.except = Some(contact_id);
        self
    }

    pub(crate) async fn write(
        self,
        tx: &mut AuthTx<'_, Identity>,
        person_id: Uuid,
        occasion: &Occasion,
    ) -> AuthResult<()> {
        let status: Option<String> =
            sqlx::query_scalar("SELECT status FROM person WHERE id = $1 FOR SHARE")
                .bind(person_id)
                .fetch_optional(tx.conn())
                .await
                .map_err(map_pg_err)?;
        if !matches!(status.as_deref(), Some("active" | "blocked")) {
            return Ok(());
        }
        let (tenant_id, place_id) = occasion.place.unzip();
        sqlx::query(
            r#"
            INSERT INTO security_letter (id, person_id, address, event, detail, at, until, site,
                                         device, tenant_id, place_id, next_try_at)
            SELECT pg_catalog.uuidv7(), person_id, value_key, $2, $3, $4, $5, $6, $7, $8, $9, $4
            FROM contact
            WHERE person_id = $1 AND kind = 'email' AND verified_at IS NOT NULL
              AND use = 'sign_in' AND id IS DISTINCT FROM $10
            "#,
        )
        .bind(person_id)
        .bind(self.event.as_str())
        .bind(self.detail)
        .bind(occasion.at)
        .bind(self.until)
        .bind(&occasion.site)
        .bind(occasion.device.as_ref().map(DeviceName::as_str))
        .bind(tenant_id)
        .bind(place_id)
        .bind(self.except)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        Ok(())
    }
}

/// `None` for an event only a newer version knows.
///
/// Any row-level column decode failure (unexpected NULL, out-of-range timestamp, corrupt array)
/// maps to [`AuthError::Serialization`] so [`take_letters`] drops the unreadable row as a poison
/// pill inside the same transaction instead of aborting the batch.
fn decode_letter(row: &PgRow) -> AuthResult<Option<SecurityLetter>> {
    let row_err = |_| AuthError::Serialization("unreadable security letter column".to_owned());
    let event: String = row.try_get("event").map_err(row_err)?;
    let Some(event) = SecurityEvent::from_code(&event) else {
        return Ok(None);
    };
    let address: String = row.try_get("address").map_err(row_err)?;
    let failures: i64 = row.try_get("failures").map_err(row_err)?;
    let device: Option<String> = row.try_get("device").map_err(row_err)?;
    let path: Option<Vec<Uuid>> = row.try_get("path").map_err(row_err)?;
    Ok(Some(SecurityLetter {
        id: row.try_get("id").map_err(row_err)?,
        person_id: row.try_get("person_id").map_err(row_err)?,
        recipient: stored_email(address)?,
        locale: row.try_get("locale").map_err(row_err)?,
        event,
        detail: row.try_get("detail").map_err(row_err)?,
        at: row.try_get("at").map_err(row_err)?,
        until: row.try_get("until").map_err(row_err)?,
        site: row.try_get("site").map_err(row_err)?,
        device: device.map(DeviceName::from_stored),
        place: path.unwrap_or_default(),
        failures: u32::try_from(failures).unwrap_or(u32::MAX),
    }))
}

fn stored_email(key: String) -> AuthResult<Email> {
    match Contact::from_stored(ContactKind::Email, key.clone(), key) {
        Ok(Contact::Email(email)) => Ok(email),
        Ok(_) => Err(AuthError::Serialization("a letter to no email".to_owned())),
        Err(err) => Err(AuthError::Serialization(err.to_string())),
    }
}
