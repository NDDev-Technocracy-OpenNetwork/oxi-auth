//! People (`PeopleStore`).

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use oxi_auth_core::delegation::Cause;
use oxi_auth_core::people::{
    Member, NewContact, NewMembership, NewPerson, Person, validate_display_name, validate_locale,
};
use oxi_auth_core::ports::PeopleStore;
use oxi_auth_core::rights::PersonStatus;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::delegations::end_work;
use super::one_time::cancel_for_person;
use super::{PgAuthStore, add_member, counter};
use crate::db::{AuthTx, Identity, map_pg_err};

impl PeopleStore for PgAuthStore {
    async fn create_person(&self, person: NewPerson, now: DateTime<Utc>) -> AuthResult<Person> {
        let mut tx = self.db.identity_write().await?;
        let person = create_person(&mut tx, person, now).await;
        tx.finish(person).await
    }

    async fn create_member(
        &self,
        person: NewPerson,
        membership: NewMembership,
        now: DateTime<Utc>,
    ) -> AuthResult<Member> {
        let mut tx = self.db.identity_write().await?;
        let member = create_member(&mut tx, person, membership, now).await;
        tx.finish(member).await
    }

    async fn find_person(&self, person_id: Uuid) -> AuthResult<Option<Person>> {
        let mut tx = self.db.identity_read().await?;
        let row = sqlx::query(
            r#"
            SELECT id, status, display_name, name_confirmed_at, locale, security_epoch,
                   merged_into, created_at
            FROM person
            WHERE id = $1
            "#,
        )
        .bind(person_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        row.as_ref().map(decode_person).transpose()
    }

    async fn account_name(&self, person_id: Uuid) -> AuthResult<Option<String>> {
        let mut tx = self.db.identity_read().await?;
        let name: Option<Option<String>> = sqlx::query_scalar(
            r#"
            SELECT COALESCE(
                (SELECT c.entered FROM contact c
                 WHERE c.person_id = p.id AND c.is_primary AND c.kind IN ('email', 'phone')
                 ORDER BY c.kind LIMIT 1),
                p.display_name
            )
            FROM person p
            WHERE p.id = $1
            "#,
        )
        .bind(person_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(name.flatten())
    }

    async fn rename(
        &self,
        person_id: Uuid,
        display_name: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = rename(&mut tx, person_id, display_name, now).await;
        tx.finish(result).await
    }

    async fn set_locale(
        &self,
        person_id: Uuid,
        locale: Option<&str>,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = set_locale(&mut tx, person_id, locale, now).await;
        tx.finish(result).await
    }

    async fn block_person(&self, person_id: Uuid, now: DateTime<Utc>) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = block_person(&mut tx, person_id, now).await;
        tx.finish(result).await
    }

    async fn unblock_person(&self, person_id: Uuid, now: DateTime<Utc>) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = unblock_person(&mut tx, person_id, now).await;
        tx.finish(result).await
    }

    async fn sign_out_everywhere(&self, person_id: Uuid, now: DateTime<Utc>) -> AuthResult<u64> {
        let mut tx = self.db.identity_write().await?;
        let result = sign_out_everywhere(&mut tx, person_id, now).await;
        tx.finish(result).await
    }

    async fn health_check(&self) -> AuthResult<()> {
        self.verify_readiness().await
    }
}

/// Create a person in the caller's transaction, for a project that stores its own profile next to
/// the person: both appear together or not at all.
///
/// ```no_run
/// # use oxi_auth_core::people::NewPerson;
/// # use oxi_auth_pg::{AuthDb, store::create_person};
/// # async fn sign_up(auth: &AuthDb, pool: sqlx::PgPool, reader: NewPerson)
/// #     -> Result<(), Box<dyn std::error::Error>> {
/// let now = chrono::Utc::now();
/// let mut tx = pool.begin().await?;
/// let person = auth
///     .in_identity(&mut tx, async |module| create_person(module, reader, now).await)
///     .await?;
/// sqlx::query("INSERT INTO reader_profile (person_id) VALUES ($1)")
///     .bind(person.id)
///     .execute(&mut *tx)
///     .await?;
/// tx.commit().await?;
/// # Ok(())
/// # }
/// ```
pub async fn create_person(
    tx: &mut AuthTx<'_, Identity>,
    person: NewPerson,
    now: DateTime<Utc>,
) -> AuthResult<Person> {
    create_person_with_id(tx, Uuid::now_v7(), person, now).await
}

/// Create a person with an explicit `id` inside the caller's transaction (for example when
/// importing records from an older system). Refuses any `id` permanently recorded in
/// `erasure_person` so an erased person can never be brought back.
pub async fn create_person_with_id(
    tx: &mut AuthTx<'_, Identity>,
    id: Uuid,
    person: NewPerson,
    now: DateTime<Utc>,
) -> AuthResult<Person> {
    person.validate()?;
    let erased: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM erasure_person WHERE person_id = $1)")
            .bind(id)
            .fetch_one(tx.conn())
            .await
            .map_err(map_pg_err)?;
    if erased {
        return Err(AuthError::Conflict(
            "person id was erased and cannot be created again".to_owned(),
        ));
    }
    let (display_name, name_confirmed_at) = match person.display_name {
        Some(name) => (
            Some(name.validate()?.to_owned()),
            name.confirmed.then_some(now),
        ),
        None => (None, None),
    };
    let locale = person
        .locale
        .as_deref()
        .map(|raw| validate_locale(raw).map(|tag| tag.as_str().to_owned()))
        .transpose()?;
    sqlx::query(
        r#"
        INSERT INTO person (id, status_changed_at, display_name, name_confirmed_at, locale,
                            created_at, updated_at)
        VALUES ($1, $5, $2, $3, $4, $5, $5)
        "#,
    )
    .bind(id)
    .bind(&display_name)
    .bind(name_confirmed_at)
    .bind(&locale)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for contact in &person.contacts {
        insert_contact(tx, id, contact, now).await?;
    }
    if let Some(hash) = &person.password_hash {
        sqlx::query(
            "INSERT INTO password_credential (person_id, hash, changed_at) VALUES ($1, $2, $3)",
        )
        .bind(id)
        .bind(hash.expose_secret())
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    }
    Ok(Person {
        id,
        status: PersonStatus::Active,
        display_name,
        name_confirmed_at,
        locale,
        security_epoch: 1,
        merged_into: None,
        created_at: now,
    })
}

/// [`create_person`] and their first membership.
pub async fn create_member(
    tx: &mut AuthTx<'_, Identity>,
    person: NewPerson,
    membership: NewMembership,
    now: DateTime<Utc>,
) -> AuthResult<Member> {
    let person = create_person(tx, person, now).await?;
    add_member(tx, person.id, membership, now).await
}

/// The person has typed or approved this name.
pub async fn rename(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    display_name: &str,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let display_name = validate_display_name(display_name)?;
    let result = sqlx::query(
        r#"
        UPDATE person
        SET display_name = $2, name_confirmed_at = $3, updated_at = $3
        WHERE id = $1 AND status IN ('active', 'blocked')
        "#,
    )
    .bind(person_id)
    .bind(display_name)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    found(result.rows_affected())
}

pub async fn set_locale(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    locale: Option<&str>,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let locale = locale
        .map(|raw| validate_locale(raw).map(|tag| tag.as_str().to_owned()))
        .transpose()?;
    let result = sqlx::query(
        r#"
        UPDATE person SET locale = $2, updated_at = $3
        WHERE id = $1 AND status IN ('active', 'blocked')
        "#,
    )
    .bind(person_id)
    .bind(locale.as_deref())
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    found(result.rows_affected())
}

/// Close every organization to the person, end their sessions and the work of their agents.
pub async fn block_person(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let queues = enter_queues(tx, person_id).await?;
    // Wait for add_member's FOR SHARE before checking the queues. Under READ COMMITTED the
    // next statement sees the membership it committed, even if the wait began before that.
    sqlx::query("SELECT 1 FROM person WHERE id = $1 FOR NO KEY UPDATE")
        .bind(person_id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    let organizations = check_queues(tx, person_id, queues).await?;
    let result = sqlx::query(
        r#"
        UPDATE person
        SET status = 'blocked', status_changed_at = $2, security_epoch = security_epoch + 1,
            updated_at = $2
        WHERE id = $1 AND status IN ('active', 'blocked')
        "#,
    )
    .bind(person_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    found(result.rows_affected())?;
    cancel_for_person(tx, person_id).await?;
    let cause = Cause::PersonBlocked { person: person_id };
    end_work(tx, &organizations, cause).await
}

/// Only a blocked person comes back.
pub async fn unblock_person(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    change_rights_everywhere(tx, person_id).await?;
    let result = sqlx::query(
        r#"
        UPDATE person SET status = 'active', status_changed_at = $2, updated_at = $2
        WHERE id = $1 AND status IN ('active', 'blocked')
        "#,
    )
    .bind(person_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    found(result.rows_affected())
}

/// Enter the queues of all organizations of the person. Returns these organizations.
pub(super) async fn change_rights_everywhere(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
) -> AuthResult<Vec<Uuid>> {
    let queues = enter_queues(tx, person_id).await?;
    check_queues(tx, person_id, queues).await
}

async fn enter_queues(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
) -> AuthResult<BTreeSet<Uuid>> {
    let organizations = organizations_of(tx, person_id).await?;
    tx.change_rights_of(&organizations).await?;
    Ok(organizations)
}

async fn check_queues(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    organizations: BTreeSet<Uuid>,
) -> AuthResult<Vec<Uuid>> {
    // Another organization let the person in meanwhile. Its queue may come before the ones held.
    if organizations_of(tx, person_id).await? != organizations {
        return Err(AuthError::Busy);
    }
    Ok(organizations.into_iter().collect())
}

pub(super) async fn organizations_of(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
) -> AuthResult<BTreeSet<Uuid>> {
    let organizations: Vec<Uuid> =
        sqlx::query_scalar("SELECT tenant_id FROM membership WHERE person_id = $1")
            .bind(person_id)
            .fetch_all(tx.conn())
            .await
            .map_err(map_pg_err)?;
    Ok(organizations.into_iter().collect())
}

/// Hold the person until the end of the transaction. Whoever writes something of a person starts
/// here: a merge or an erasure then waits, or it was faster and this one is refused.
///
/// An operation that goes on to change the row of the person itself must not take this lock: two
/// of them would wait for each other. Its `UPDATE` names the statuses in its condition instead.
pub(crate) async fn hold_person(tx: &mut AuthTx<'_, Identity>, person_id: Uuid) -> AuthResult<()> {
    let held = sqlx::query(
        "SELECT 1 FROM person WHERE id = $1 AND status IN ('active', 'blocked') FOR SHARE",
    )
    .bind(person_id)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    found(held.rows_affected())
}

/// End every session of the person. Returns the new security epoch. A record that was merged,
/// erased, or is about to be has none.
pub async fn sign_out_everywhere(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<u64> {
    let row = sqlx::query(
        r#"
        UPDATE person SET security_epoch = security_epoch + 1, updated_at = $2
        WHERE id = $1 AND status IN ('active', 'blocked')
        RETURNING security_epoch
        "#,
    )
    .bind(person_id)
    .bind(now)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)?
    .ok_or_else(|| AuthError::NotFound("person not found".to_owned()))?;
    cancel_for_person(tx, person_id).await?;
    counter(&row, "security_epoch")
}

async fn insert_contact(
    tx: &mut AuthTx<'_, Identity>,
    person_id: Uuid,
    new: &NewContact,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    sqlx::query(
        r#"
        INSERT INTO contact (id, person_id, kind, entered, value_key, verified_at, is_primary,
                             created_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(person_id)
    .bind(new.contact().kind().as_str())
    .bind(new.contact().entered())
    .bind(new.contact().key())
    .bind(new.proved_at())
    .bind(new.is_primary())
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(|err| match map_pg_err(err) {
        AuthError::Conflict(_) => AuthError::ContactTaken,
        other => other,
    })?;
    Ok(())
}

fn found(rows: u64) -> AuthResult<()> {
    if rows == 0 {
        return Err(AuthError::NotFound("person not found".to_owned()));
    }
    Ok(())
}

fn decode_person(row: &PgRow) -> AuthResult<Person> {
    let status: String = row.try_get("status").map_err(map_pg_err)?;
    Ok(Person {
        id: row.try_get("id").map_err(map_pg_err)?,
        status: status.as_str().into(),
        display_name: row.try_get("display_name").map_err(map_pg_err)?,
        name_confirmed_at: row.try_get("name_confirmed_at").map_err(map_pg_err)?,
        locale: row.try_get("locale").map_err(map_pg_err)?,
        security_epoch: counter(row, "security_epoch")?,
        merged_into: row.try_get("merged_into").map_err(map_pg_err)?,
        created_at: row.try_get("created_at").map_err(map_pg_err)?,
    })
}
