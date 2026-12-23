//! The audit log (`AuditStore`).

use std::time::Duration;

use chrono::{DateTime, Utc};
use oxi_auth_core::audit::{AuditAbout, AuditActor, AuditEntry, AuditQuery, AuditRecord};
use oxi_auth_core::ports::AuditStore;
use oxi_auth_core::rights::Source;
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::postgres::{PgArguments, PgRow};
use sqlx::query::Query;
use sqlx::{AssertSqlSafe, Postgres, Row};
use uuid::Uuid;

use super::PgAuthStore;
use crate::db::{AuthTx, map_pg_err};

const COLUMNS: &str = "id, at, action, result, actor_kind, actor_id, on_behalf_of, delegation_id, \
     session_id, permission, basis, basis_id, reason, place_id, subject_kind, subject_id, \
     target_id, details";

/// Write an entry in the transaction of the change it tells about, also inside a transaction of
/// the project. In the tenant mode the entry must be of the same organization.
pub async fn record_audit_entry<M>(tx: &mut AuthTx<'_, M>, entry: &AuditEntry) -> AuthResult<()> {
    let (kind, actor, on_behalf_of, delegation) = match entry.actor {
        AuditActor::Person { person } => ("person", Some(person), None, None),
        AuditActor::Service { service } => ("service", Some(service), None, None),
        AuditActor::Agent {
            agent,
            delegator,
            delegation,
        } => ("agent", Some(agent), Some(delegator), Some(delegation)),
        AuditActor::System => ("system", None, None, None),
        AuditActor::Anonymous => ("anonymous", None, None, None),
    };
    // What Operator does is not told to the client, only what happens to its keys.
    if let Some(Source::Operator { .. }) = entry.ground {
        return Err(AuthError::InvalidConfig(
            "work of Operator does not go to the audit log".to_owned(),
        ));
    }
    let (basis, basis_id) = entry
        .ground
        .map(|source| match source {
            Source::Owner { assignment } => ("owner", assignment),
            Source::Role { assignment, .. } => ("role", assignment),
            Source::Personal { row } => ("personal", row),
            Source::Operator { key } => ("operator", key),
        })
        .unzip();
    let (subject_kind, subject_id) = entry
        .subject
        .as_ref()
        .map(|subject| (subject.kind(), subject.id()))
        .unzip();
    sqlx::query(
        r#"
        INSERT INTO audit_log (
            id, tenant_id, at, action, result, actor_kind, actor_id, on_behalf_of, delegation_id,
            session_id, permission, basis, basis_id, reason, place_id, subject_kind, subject_id,
            target_id, details
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18,
                $19)
        "#,
    )
    .bind(entry.id)
    .bind(entry.tenant_id)
    .bind(entry.at())
    .bind(entry.action.as_str())
    .bind(entry.result.as_str())
    .bind(kind)
    .bind(actor)
    .bind(on_behalf_of)
    .bind(delegation)
    .bind(entry.session)
    .bind(entry.permission.as_ref().map(|code| code.as_str()))
    .bind(basis)
    .bind(basis_id)
    .bind(entry.reason.as_ref().map(|reason| reason.as_str()))
    .bind(entry.place)
    .bind(subject_kind)
    .bind(subject_id)
    .bind(entry.target)
    .bind(entry.details_json())
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

const HOUR: Duration = Duration::from_secs(60 * 60);
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

/// What a rotation of the audit log did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditRotation {
    /// Months prepared ahead.
    pub created: i64,
    /// Months past the term that are gone.
    pub dropped: i64,
    /// Months past the term that were in use. The next rotation takes them.
    pub waiting: i64,
    /// Entries of a month that is not prepared. They are safe, but somebody has to look why.
    pub strays: i64,
}

impl PgAuthStore {
    /// [`Self::rotate_audit`] now and once a day, after a failure in an hour. Never returns: an
    /// application that embeds the module spawns it at the start. Three months are always ready, so
    /// nothing is urgent.
    pub(crate) async fn rotate_audit_daily(&self) {
        loop {
            let wait = match self.rotate_audit().await {
                Ok(rotation) if rotation.strays > 0 => {
                    tracing::error!(
                        name: "audit_month_missing",
                        target: "oxi_auth.lifecycle",
                        error_category = "database",
                        "entries of the audit log wait for a month that is not prepared"
                    );
                    DAY
                }
                Ok(_) => DAY,
                Err(_) => {
                    tracing::error!(
                        name: "audit_rotation_failed",
                        target: "oxi_auth.lifecycle",
                        error_category = "database",
                        "the coming months of the audit log were not prepared"
                    );
                    HOUR
                }
            };
            tokio::time::sleep(wait).await;
        }
    }

    /// Prepare the coming months of the audit log and drop those past the term. Once a day is
    /// enough. Several copies may do it at once.
    pub async fn rotate_audit(&self) -> AuthResult<AuditRotation> {
        let mut tx = self.db.identity_write().await?;
        let row = sqlx::query("SELECT created, dropped, waiting, strays FROM audit_rotate()")
            .fetch_one(tx.conn())
            .await
            .map_err(map_pg_err)?;
        let rotation = AuditRotation {
            created: row.try_get("created").map_err(map_pg_err)?,
            dropped: row.try_get("dropped").map_err(map_pg_err)?,
            waiting: row.try_get("waiting").map_err(map_pg_err)?,
            strays: row.try_get("strays").map_err(map_pg_err)?,
        };
        tx.commit().await?;
        Ok(rotation)
    }

    /// Refusals that did not get into the audit log since the start.
    #[must_use]
    pub fn skipped_refusals(&self) -> u64 {
        self.db
            .refusals()
            .map_or(0, crate::refusals::Refusals::skipped)
    }

    /// Wait until the refusals handed over so far are written, a few seconds at most.
    pub async fn settle_refusals(&self) {
        if let Some(refusals) = self.db.refusals() {
            refusals.settle().await;
        }
    }
}

impl AuditStore for PgAuthStore {
    async fn record(&self, entry: AuditEntry) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(entry.tenant_id).await?;
        record_audit_entry(&mut tx, &entry).await?;
        tx.commit().await
    }

    fn record_refusal(&self, entry: AuditEntry) {
        if let Some(refusals) = self.db.refusals() {
            refusals.put(entry);
        }
    }

    async fn read_audit(&self, tenant_id: Uuid, query: AuditQuery) -> AuthResult<Vec<AuditRecord>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let sql = page_sql(&query);
        let rows = bind_page(sqlx::query(AssertSqlSafe(sql)), tenant_id, &query)
            .fetch_all(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.iter()
            .map(decode)
            .collect::<Result<_, _>>()
            .map_err(map_pg_err)
    }
}

/// Numbers of the parameters are fixed, whatever the page needs of them: the organization, the
/// limit, the moment and the number of the last entry, the places, two for what it is about, the
/// action, and the time bounds.
pub(crate) fn page_sql(query: &AuditQuery) -> String {
    let mut conditions = vec!["tenant_id = $1".to_owned()];
    match query.about {
        AuditAbout::Everything => {}
        AuditAbout::Subject(_) => {
            conditions.push("subject_kind = $6 AND subject_id = $7".to_owned());
        }
        AuditAbout::DoneBy(_) => conditions.push("actor_id = $6::uuid".to_owned()),
        AuditAbout::DoneFor(_) => conditions.push("on_behalf_of = $6::uuid".to_owned()),
        AuditAbout::DoneTo(_) => conditions.push("target_id = $6::uuid".to_owned()),
    }
    if query.action.is_some() {
        conditions.push("action = $8".to_owned());
    }
    if query.since.is_some() {
        conditions.push("at >= $9".to_owned());
    }
    if query.until.is_some() {
        conditions.push("at <= $10".to_owned());
    }
    if query.before.is_some() {
        // The first half lets PostgreSQL skip later months and start in the index at the moment.
        conditions.push("at <= $3 AND (at, id) < ($3, $4)".to_owned());
    }
    let newest = "ORDER BY at DESC, id DESC LIMIT $2";
    let base = conditions.join(" AND ");
    match (&query.places, query.include_placeless, &query.about) {
        // The newest of each place, and of these the newest. Otherwise a reader with one small
        // branch would go through the whole organization to fill a page.
        (Some(_), false, AuditAbout::Everything) => format!(
            "SELECT {COLUMNS} FROM (SELECT DISTINCT place FROM unnest($5::uuid[]) p (place)) p \
             CROSS JOIN LATERAL (SELECT {COLUMNS} FROM audit_log WHERE {base} AND place_id = p.place \
             {newest}) entry {newest}"
        ),
        // A reader with the right at the root while a branch below is closed or denied: per-place
        // index scans plus the partial index for placeless rows, merged without touching closed
        // branches.
        (Some(_), true, AuditAbout::Everything) => format!(
            "SELECT {COLUMNS} FROM (\
             (SELECT {COLUMNS} FROM (SELECT DISTINCT place FROM unnest($5::uuid[]) p (place)) p \
              CROSS JOIN LATERAL (SELECT {COLUMNS} FROM audit_log WHERE {base} AND place_id = p.place \
              {newest}) entry {newest}) \
             UNION ALL \
             (SELECT {COLUMNS} FROM audit_log WHERE {base} AND place_id IS NULL {newest})\
             ) combined {newest}"
        ),
        (Some(_), false, _) => {
            conditions.push("place_id = ANY ($5)".to_owned());
            format!(
                "SELECT {COLUMNS} FROM audit_log WHERE {} {newest}",
                conditions.join(" AND ")
            )
        }
        (Some(_), true, _) => {
            conditions.push("(place_id = ANY ($5) OR place_id IS NULL)".to_owned());
            format!(
                "SELECT {COLUMNS} FROM audit_log WHERE {} {newest}",
                conditions.join(" AND ")
            )
        }
        (None, _, _) => format!("SELECT {COLUMNS} FROM audit_log WHERE {base} {newest}"),
    }
}

pub(crate) type PageQuery<'q> = Query<'q, Postgres, PgArguments>;

pub(crate) fn bind_page<'q>(
    sql: PageQuery<'q>,
    tenant_id: Uuid,
    query: &AuditQuery,
) -> PageQuery<'q> {
    let (at, id): (Option<DateTime<Utc>>, Option<Uuid>) =
        query.before.map(|before| (before.at, before.id)).unzip();
    let (first, second) = match &query.about {
        AuditAbout::Everything => (None, None),
        AuditAbout::Subject(subject) => (
            Some(subject.kind().to_owned()),
            Some(subject.id().to_owned()),
        ),
        AuditAbout::DoneBy(id) | AuditAbout::DoneFor(id) | AuditAbout::DoneTo(id) => {
            (Some(id.to_string()), None)
        }
    };
    let action = query.action.as_ref().map(|code| code.as_str().to_owned());
    sql.bind(tenant_id)
        .bind(i64::from(query.limit.clamp(1, 500)))
        .bind(at)
        .bind(id)
        .bind(query.places.clone())
        .bind(first)
        .bind(second)
        .bind(action)
        .bind(query.since)
        .bind(query.until)
}

fn decode(row: &PgRow) -> Result<AuditRecord, sqlx::Error> {
    Ok(AuditRecord {
        id: row.try_get("id")?,
        at: row.try_get("at")?,
        action: row.try_get("action")?,
        result: row.try_get("result")?,
        actor_kind: row.try_get("actor_kind")?,
        actor_id: row.try_get("actor_id")?,
        on_behalf_of: row.try_get("on_behalf_of")?,
        delegation_id: row.try_get("delegation_id")?,
        session_id: row.try_get("session_id")?,
        permission: row.try_get("permission")?,
        basis: row.try_get("basis")?,
        basis_id: row.try_get("basis_id")?,
        reason: row.try_get("reason")?,
        place_id: row.try_get("place_id")?,
        subject_kind: row.try_get("subject_kind")?,
        subject_id: row.try_get("subject_id")?,
        target_id: row.try_get("target_id")?,
        details: row.try_get("details")?,
    })
}
