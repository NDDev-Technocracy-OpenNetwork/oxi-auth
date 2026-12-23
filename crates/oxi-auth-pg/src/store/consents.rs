//! Documents and consents (`ConsentStore`). Rules and reasons are in `oxi_auth_core::consent`.

mod rows;

use chrono::{DateTime, Duration, SubsecRound, Utc};
use oxi_auth_core::Clock;
use oxi_auth_core::consent::{
    Acceptance, Consents, Document, DocumentKey, Dossier, DossierId, Entry, NewVersion, Pending,
    PendingAcceptance, PendingEntry, PendingKey, PendingSecret, PublishError, Published, Refusal,
    Rows, Speaker, Statement, Text, Version, VersionLabel, Withdrawal, WithdrawalRequest,
    WithdrawalRule,
};
use oxi_auth_core::ports::{AcceptanceSpec, ConsentStore, SpokenBy, WithdrawalSpec};
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use self::rows::{broken, digest, document_key, get, statement, word};
use super::PgAuthStore;
use crate::db::{AuthTx, Identity, map_pg_err};

impl ConsentStore for PgAuthStore {
    async fn publish_document(
        &self,
        document: DocumentKey,
        mut version: NewVersion,
    ) -> AuthResult<Published<Version>> {
        version.in_force_from = stored(version.in_force_from);
        let mut tx = self.db.identity_write().await?;
        let id = document_id_or_new(&mut tx, &document).await?;
        let known = load_document(&mut tx, id, document).await?;
        let published = known.publish(version).map_err(refused_document)?;
        if let Published::New(version) = &published {
            // Two publishers at once meet at the primary key, and one gets a conflict.
            sqlx::query(
                r#"
                INSERT INTO consent_version
                    (document_id, number, label, in_force_from, accept_again, lasts_days)
                VALUES ($1, $2, $3, $4, $5, $6)
                "#,
            )
            .bind(id)
            .bind(version.number)
            .bind(version.label.as_str())
            .bind(version.in_force_from)
            .bind(version.accept_again)
            .bind(version.lasts_days.map(i64::from))
            .execute(tx.conn())
            .await
            .map_err(map_pg_err)?;
            for text in &version.texts {
                insert_text(&mut tx, id, version.number, text).await?;
            }
        }
        tx.commit().await?;
        Ok(published)
    }

    async fn add_document_text(
        &self,
        document: DocumentKey,
        version: VersionLabel,
        text: Text,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let id = document_id(&mut tx, &document)
            .await?
            .ok_or_else(no_document)?;
        let known = load_document(&mut tx, id, document).await?;
        if let Published::New((number, text)) =
            known.add_text(&version, text).map_err(refused_document)?
        {
            insert_text(&mut tx, id, number, &text).await?;
        }
        tx.commit().await
    }

    async fn documents(&self, documents: Vec<DocumentKey>) -> AuthResult<Vec<Document>> {
        let mut tx = self.db.identity_read().await?;
        let mut found = Vec::with_capacity(documents.len());
        for key in documents {
            if let Some(id) = document_id(&mut tx, &key).await? {
                found.push(load_document(&mut tx, id, key).await?);
            }
        }
        tx.commit().await?;
        Ok(found)
    }

    async fn consents_of(&self, person: Uuid) -> AuthResult<Consents> {
        let mut tx = self.db.identity_read().await?;
        let own = match dossier_of(&mut tx, person).await? {
            Some(id) => load_dossier(&mut tx, id).await?,
            None => Dossier::empty(DossierId::generate()),
        };
        let joined = load_joined(&mut tx, person).await?;
        tx.commit().await?;
        Ok(Consents::new(own, joined))
    }

    async fn accept(
        &self,
        person: Uuid,
        spec: AcceptanceSpec,
        by: SpokenBy,
        clock: &dyn Clock,
    ) -> AuthResult<Rows> {
        let mut tx = self.db.identity_write().await?;
        let rows = accept_consent(&mut tx, person, spec, by, clock).await?;
        tx.commit().await?;
        Ok(rows)
    }

    async fn withdraw(
        &self,
        person: Uuid,
        spec: WithdrawalSpec,
        by: SpokenBy,
        rule: WithdrawalRule,
        clock: &dyn Clock,
    ) -> AuthResult<Withdrawal> {
        let mut tx = self.db.identity_write().await?;
        let withdrawal = withdraw_consent(&mut tx, person, spec, by, rule, clock).await?;
        tx.commit().await?;
        Ok(withdrawal)
    }

    async fn accept_early(
        &self,
        secret: &PendingSecret,
        spec: AcceptanceSpec,
        waits: Duration,
        clock: &dyn Clock,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let document_id = document_id(&mut tx, &spec.document)
            .await?
            .ok_or_else(no_document)?;
        let document = load_document(&mut tx, document_id, spec.document.clone()).await?;
        let key = secret.key();
        let known = load_pending(&mut tx, &key).await?;
        let now = stored(clock.now());
        // Sweep up to 100 expired registrations with every new one, using literal `LIMIT 100`
        // and `ctid = ANY (ARRAY(...))` so PostgreSQL keeps using `consent_pending_expires_at`
        // under a generic plan.
        sqlx::query(
            r#"
            DELETE FROM consent_pending
            WHERE ctid = ANY (ARRAY(
                SELECT ctid FROM consent_pending
                WHERE expires_at <= $1 AND key <> $2
                ORDER BY expires_at
                LIMIT 100
                FOR UPDATE SKIP LOCKED
            ))
            "#,
        )
        .bind(now)
        .bind(key.as_str())
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
        let pending = match known {
            Some(pending) => pending,
            None => Pending::begin(key, now, waits)?,
        };
        let asked = acceptance(&spec, Speaker::Person);
        if let PendingAcceptance::New(entry) = pending.accept(secret, &document, &asked, now)? {
            insert_pending(&mut tx, &pending, document_id, &entry).await?;
        }
        tx.commit().await
    }

    async fn claim_early(
        &self,
        person: Uuid,
        tenant_id: Uuid,
        secret: &PendingSecret,
        clock: &dyn Clock,
    ) -> AuthResult<usize> {
        let mut tx = self.db.identity_write().await?;
        let claimed = claim_early_consents(&mut tx, person, tenant_id, secret, clock).await;
        // A refusal rolls back before it is told: the sweep passes over rows that are still locked.
        tx.finish(claimed).await
    }

    async fn unlink_consents(&self, people: Vec<Uuid>) -> AuthResult<u64> {
        let mut tx = self.db.identity_write().await?;
        let unlinked = unlink_consents(&mut tx, &people).await?;
        tx.commit().await?;
        Ok(unlinked)
    }
}

/// Accept in the caller's transaction, for example the one that finishes a registration.
pub async fn accept_consent(
    tx: &mut AuthTx<'_, Identity>,
    person: Uuid,
    spec: AcceptanceSpec,
    by: SpokenBy,
    clock: &dyn Clock,
) -> AuthResult<Rows> {
    let id = document_id(tx, &spec.document)
        .await?
        .ok_or_else(no_document)?;
    let document = load_document(tx, id, spec.document.clone()).await?;
    let (consents, speaker) = lock_consents(tx, person, by).await?;
    let rows = consents.accept(&document, &acceptance(&spec, speaker), stored(clock.now()))?;
    write(tx, &rows).await?;
    Ok(rows)
}

/// Take a consent back in the caller's transaction, so a project can close the account of the
/// person together with it.
pub async fn withdraw_consent(
    tx: &mut AuthTx<'_, Identity>,
    person: Uuid,
    spec: WithdrawalSpec,
    by: SpokenBy,
    rule: WithdrawalRule,
    clock: &dyn Clock,
) -> AuthResult<Withdrawal> {
    document_id(tx, &spec.document)
        .await?
        .ok_or_else(no_document)?;
    let (consents, speaker) = lock_consents(tx, person, by).await?;
    let asked = WithdrawalRequest {
        request: spec.request,
        method: spec.method,
        speaker,
    };
    let withdrawal = consents.withdraw(&spec.document, &asked, &rule, stored(clock.now()))?;
    if let Withdrawal::Optional(rows) | Withdrawal::Mandatory(rows) = &withdrawal {
        write(tx, rows).await?;
    }
    Ok(withdrawal)
}

/// Claim in the caller's transaction, for example the one that creates the account.
pub async fn claim_early_consents(
    tx: &mut AuthTx<'_, Identity>,
    person: Uuid,
    tenant_id: Uuid,
    secret: &PendingSecret,
    clock: &dyn Clock,
) -> AuthResult<usize> {
    let (consents, _) = lock_consents(tx, person, SpokenBy::Person).await?;
    let key = secret.key();
    let pending = load_pending(tx, &key)
        .await?
        .ok_or(Refusal::NothingPending)?;
    let rows = Rows {
        entries: consents.claim(&pending, secret, tenant_id, stored(clock.now()))?,
        repeated: false,
    };
    sqlx::query("DELETE FROM consent_pending WHERE key = $1")
        .bind(key.as_str())
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    write(tx, &rows).await?;
    Ok(rows.entries.len())
}

/// Part of an erasure. Give the person and everybody joined to them.
pub async fn unlink_consents(tx: &mut AuthTx<'_, Identity>, people: &[Uuid]) -> AuthResult<u64> {
    let deleted = sqlx::query("DELETE FROM consent_dossier WHERE person_id = ANY($1)")
        .bind(people)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(deleted.rows_affected())
}

/// A document with all its versions, or `None` when it was never published.
pub(super) async fn published(
    tx: &mut AuthTx<'_, Identity>,
    key: &DocumentKey,
) -> AuthResult<Option<Document>> {
    match document_id(tx, key).await? {
        Some(id) => load_document(tx, id, key.clone()).await.map(Some),
        None => Ok(None),
    }
}

/// The database keeps microseconds. Cut before the decision, so a repeat gets the same answer.
fn stored(time: DateTime<Utc>) -> DateTime<Utc> {
    time.trunc_subsecs(6)
}

fn no_document() -> AuthError {
    AuthError::NotFound("consent document is not published".to_owned())
}

fn refused_document(error: PublishError) -> AuthError {
    match error {
        PublishError::LabelTaken(_) | PublishError::TextTaken(_) => {
            AuthError::Conflict(error.to_string())
        }
        PublishError::NoSuchVersion(_) => AuthError::NotFound(error.to_string()),
        _ => AuthError::InvalidConfig(format!("consent document: {error}")),
    }
}

fn acceptance(spec: &AcceptanceSpec, speaker: Speaker) -> Acceptance {
    Acceptance {
        request: spec.request,
        version: spec.version,
        language: spec.language.clone(),
        method: spec.method.clone(),
        speaker,
    }
}

/// Lock the people and read what this one has said. Dossiers are made at the first need.
async fn lock_consents(
    tx: &mut AuthTx<'_, Identity>,
    person: Uuid,
    by: SpokenBy,
) -> AuthResult<(Consents, Speaker)> {
    let representative = match &by {
        SpokenBy::Person => None,
        SpokenBy::Representative { person, .. } => Some(*person),
    };
    let mut people = vec![person];
    people.extend(representative.filter(|other| *other != person));
    // In the order of their numbers, like every lock on people.
    let locked = sqlx::query(
        r#"
        SELECT id FROM person
        WHERE id = ANY($1) AND status = 'active'
        ORDER BY id
        FOR NO KEY UPDATE
        "#,
    )
    .bind(&people)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if locked.len() != people.len() {
        return Err(AuthError::NotFound("person not found".to_owned()));
    }
    let own = dossier_or_new(tx, person).await?;
    let speaker = match by {
        SpokenBy::Person => Speaker::Person,
        SpokenBy::Representative {
            person,
            representation,
        } => Speaker::Representative {
            dossier: dossier_or_new(tx, person).await?,
            basis: representation.basis,
            until: stored(representation.until),
        },
    };
    let own = load_dossier(tx, own).await?;
    Ok((Consents::new(own, load_joined(tx, person).await?), speaker))
}

/// Dossiers of the records that were merged into this person, directly or through a chain. They
/// stay apart, so a merge can be undone.
async fn load_joined(tx: &mut AuthTx<'_, Identity>, person: Uuid) -> AuthResult<Vec<Dossier>> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        r#"
        WITH RECURSIVE absorbed (id) AS (
            SELECT id FROM person WHERE merged_into = $1
            UNION
            SELECT p.id FROM person p
            JOIN absorbed a ON p.merged_into = a.id
        )
        SELECT d.id FROM consent_dossier d
        JOIN absorbed a ON a.id = d.person_id
        "#,
    )
    .bind(person)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let mut joined = Vec::with_capacity(ids.len());
    for id in ids {
        joined.push(load_dossier(tx, DossierId::from_uuid(id)).await?);
    }
    Ok(joined)
}

async fn dossier_of(tx: &mut AuthTx<'_, Identity>, person: Uuid) -> AuthResult<Option<DossierId>> {
    let id: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM consent_dossier WHERE person_id = $1")
            .bind(person)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
    Ok(id.map(DossierId::from_uuid))
}

/// The person is locked, so nobody else makes one at the same time.
async fn dossier_or_new(tx: &mut AuthTx<'_, Identity>, person: Uuid) -> AuthResult<DossierId> {
    if let Some(id) = dossier_of(tx, person).await? {
        return Ok(id);
    }
    let id = DossierId::generate();
    sqlx::query("INSERT INTO consent_dossier (id, person_id) VALUES ($1, $2)")
        .bind(id.as_uuid())
        .bind(person)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(id)
}

async fn document_id(tx: &mut AuthTx<'_, Identity>, key: &DocumentKey) -> AuthResult<Option<Uuid>> {
    sqlx::query_scalar(
        "SELECT id FROM consent_document WHERE code = $1 AND tenant_id IS NOT DISTINCT FROM $2",
    )
    .bind(key.code.as_str())
    .bind(key.organization)
    .fetch_optional(tx.conn())
    .await
    .map_err(map_pg_err)
}

async fn document_id_or_new(tx: &mut AuthTx<'_, Identity>, key: &DocumentKey) -> AuthResult<Uuid> {
    if let Some(id) = document_id(tx, key).await? {
        return Ok(id);
    }
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO consent_document (id, tenant_id, code) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(key.organization)
        .bind(key.code.as_str())
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(id)
}

async fn insert_text(
    tx: &mut AuthTx<'_, Identity>,
    document_id: Uuid,
    version: i64,
    text: &Text,
) -> AuthResult<()> {
    sqlx::query(
        r#"
        INSERT INTO consent_text (document_id, version, language, digest, link)
        VALUES ($1, $2, $3, $4, $5)
        "#,
    )
    .bind(document_id)
    .bind(version)
    .bind(text.language.as_str())
    .bind(text.digest.as_bytes().as_slice())
    .bind(text.link.as_str())
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn load_document(
    tx: &mut AuthTx<'_, Identity>,
    id: Uuid,
    key: DocumentKey,
) -> AuthResult<Document> {
    let mut versions = sqlx::query(
        r#"
        SELECT number, label, in_force_from, accept_again, lasts_days
        FROM consent_version WHERE document_id = $1
        "#,
    )
    .bind(id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?
    .into_iter()
    .map(|row| {
        let lasts: Option<i64> = get(&row, "lasts_days")?;
        Ok(Version {
            number: get(&row, "number")?,
            label: word(&row, "label")?,
            in_force_from: get(&row, "in_force_from")?,
            accept_again: get(&row, "accept_again")?,
            lasts_days: lasts.map(u32::try_from).transpose().map_err(broken)?,
            texts: Vec::new(),
        })
    })
    .collect::<AuthResult<Vec<Version>>>()?;
    // Read after the versions: one published in between is then unknown, and not without texts.
    let texts = sqlx::query(
        "SELECT version, language, digest, link FROM consent_text WHERE document_id = $1",
    )
    .bind(id)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for row in &texts {
        let number: i64 = get(row, "version")?;
        let text = Text {
            language: word(row, "language")?,
            digest: digest(row)?.ok_or_else(|| broken("a text without a digest"))?,
            link: word(row, "link")?,
        };
        if let Some(version) = versions.iter_mut().find(|v| v.number == number) {
            version.texts.push(text);
        }
    }
    Document::load(key, versions).map_err(broken)
}

async fn load_dossier(tx: &mut AuthTx<'_, Identity>, id: DossierId) -> AuthResult<Dossier> {
    let entries = sqlx::query(
        r#"
        SELECT e.number, e.request_id, d.tenant_id, d.code, e.said_at, e.linked_at, e.method,
               e.representative_id, e.basis, e.represents_until,
               e.version, e.language, e.digest, e.lasts_until
        FROM consent_entry e
        JOIN consent_document d ON d.id = e.document_id
        WHERE e.dossier_id = $1
        ORDER BY e.number
        "#,
    )
    .bind(id.as_uuid())
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?
    .iter()
    .map(|row| {
        let representative: Option<Uuid> = get(row, "representative_id")?;
        Ok(Entry {
            dossier: id,
            number: get(row, "number")?,
            request: get(row, "request_id")?,
            document: document_key(row)?,
            at: get(row, "said_at")?,
            linked_at: get(row, "linked_at")?,
            method: word(row, "method")?,
            speaker: match representative {
                None => Speaker::Person,
                Some(dossier) => Speaker::Representative {
                    dossier: DossierId::from_uuid(dossier),
                    basis: word(row, "basis")?,
                    until: get(row, "represents_until")?,
                },
            },
            statement: statement(row)?.unwrap_or(Statement::Withdrawn),
        })
    })
    .collect::<AuthResult<Vec<Entry>>>()?;
    Dossier::load(id, entries).map_err(broken)
}

/// Locks the rows, so of two claims at once the second one finds nothing.
async fn load_pending(
    tx: &mut AuthTx<'_, Identity>,
    key: &PendingKey,
) -> AuthResult<Option<Pending>> {
    let rows = sqlx::query(
        r#"
        SELECT p.request_id, p.expires_at, d.tenant_id, d.code, p.said_at, p.method,
               p.version, p.language, p.digest, p.lasts_until
        FROM consent_pending p
        JOIN consent_document d ON d.id = p.document_id
        WHERE p.key = $1
        ORDER BY p.said_at, p.request_id
        FOR UPDATE OF p
        "#,
    )
    .bind(key.as_str())
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    let mut ends = Vec::with_capacity(rows.len());
    let mut entries = Vec::with_capacity(rows.len());
    for row in &rows {
        ends.push(get(row, "expires_at")?);
        entries.push(PendingEntry {
            request: get(row, "request_id")?,
            document: document_key(row)?,
            at: get(row, "said_at")?,
            method: word(row, "method")?,
            statement: statement(row)?.ok_or_else(|| broken("a pending withdrawal"))?,
        });
    }
    // Two first acceptances at once may each have started a term. The earlier one holds.
    Ok(ends.into_iter().min().map(|expires_at| Pending {
        key: key.clone(),
        expires_at,
        entries,
    }))
}

async fn insert_pending(
    tx: &mut AuthTx<'_, Identity>,
    pending: &Pending,
    document_id: Uuid,
    entry: &PendingEntry,
) -> AuthResult<()> {
    let Statement::Accepted {
        version,
        language,
        digest,
        lasts_until,
    } = &entry.statement
    else {
        return Err(broken("a pending withdrawal"));
    };
    sqlx::query(
        r#"
        INSERT INTO consent_pending (
            key, request_id, expires_at, document_id, said_at, method,
            version, language, digest, lasts_until
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        "#,
    )
    .bind(pending.key.as_str())
    .bind(entry.request)
    .bind(pending.expires_at)
    .bind(document_id)
    .bind(entry.at)
    .bind(entry.method.as_str())
    .bind(version)
    .bind(language.as_str())
    .bind(digest.as_bytes().as_slice())
    .bind(lasts_until)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

async fn write(tx: &mut AuthTx<'_, Identity>, rows: &Rows) -> AuthResult<()> {
    if rows.repeated {
        return Ok(());
    }
    for entry in &rows.entries {
        let document = document_id(tx, &entry.document)
            .await?
            .ok_or_else(no_document)?;
        let (representative, basis, until) = match &entry.speaker {
            Speaker::Person => (None, None, None),
            Speaker::Representative {
                dossier,
                basis,
                until,
            } => (Some(dossier.as_uuid()), Some(basis.as_str()), Some(until)),
        };
        let (version, language, digest, lasts_until) = match &entry.statement {
            Statement::Withdrawn => (None, None, None, None),
            Statement::Accepted {
                version,
                language,
                digest,
                lasts_until,
            } => (
                Some(version),
                Some(language.as_str()),
                Some(digest.as_bytes().as_slice()),
                lasts_until.as_ref(),
            ),
        };
        sqlx::query(
            r#"
            INSERT INTO consent_entry (
                dossier_id, number, request_id, document_id, said_at, linked_at, method,
                representative_id, basis, represents_until,
                version, language, digest, lasts_until
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
            "#,
        )
        .bind(entry.dossier.as_uuid())
        .bind(entry.number)
        .bind(entry.request)
        .bind(document)
        .bind(entry.at)
        .bind(entry.linked_at)
        .bind(entry.method.as_str())
        .bind(representative)
        .bind(basis)
        .bind(until)
        .bind(version)
        .bind(language)
        .bind(digest)
        .bind(lasts_until)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    }
    Ok(())
}
