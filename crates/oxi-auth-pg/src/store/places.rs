//! Organizations and the places inside them (`PlaceStore`).

use chrono::{DateTime, Utc};
use oxi_auth_core::delegation::Cause;
use oxi_auth_core::ports::{
    ByServer, NewOrganization, PlaceSpec, PlaceStore, StoredPlace, TenantPolicy,
};
use oxi_auth_core::rights::{PlacePath, PlaceRow};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::Row;
use sqlx::postgres::PgRow;
use uuid::Uuid;

use super::delegations::end_work;
use super::{PgAuthStore, counter};
use crate::db::{AuthTx, Identity, Tenant, map_pg_err};

impl PlaceStore for PgAuthStore {
    async fn organization_exists(&self, tenant_id: Uuid) -> AuthResult<bool> {
        let mut tx = self.db.identity_read().await?;
        let exists =
            sqlx::query_scalar("SELECT EXISTS (SELECT FROM tenant_access WHERE tenant_id = $1)")
                .bind(tenant_id)
                .fetch_one(tx.conn())
                .await
                .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(exists)
    }

    async fn policy_of(&self, tenant_id: Uuid) -> AuthResult<TenantPolicy> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let row = sqlx::query(
            "SELECT version, allow_self_signup, recovery_needs_confirmation
             FROM tenant_access WHERE tenant_id = $1",
        )
        .bind(tenant_id)
        .fetch_optional(tx.conn())
        .await
        .map_err(map_pg_err)?
        .ok_or_else(organization_missing)?;
        tx.commit().await?;
        Ok(TenantPolicy {
            tenant_id,
            allow_self_signup: row.try_get("allow_self_signup").map_err(map_pg_err)?,
            recovery_needs_confirmation: row
                .try_get("recovery_needs_confirmation")
                .map_err(map_pg_err)?,
            version: counter(&row, "version")?,
        })
    }

    async fn set_self_signup(&self, tenant_id: Uuid, allowed: bool) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result =
            sqlx::query("UPDATE tenant_access SET allow_self_signup = $2 WHERE tenant_id = $1")
                .bind(tenant_id)
                .bind(allowed)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)?;
        if result.rows_affected() == 0 {
            return Err(organization_missing());
        }
        tx.commit().await
    }

    async fn create_organization(
        &self,
        organization: NewOrganization,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.identity_write().await?;
        let result = create_organization(&mut tx, organization, now).await;
        tx.finish(result).await
    }

    async fn put_places(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        places: Vec<PlaceSpec>,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = put_places(&mut tx, by, &places, now).await;
        tx.finish(result).await
    }

    async fn move_place(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        place_id: Uuid,
        under: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = move_place(&mut tx, by, place_id, under, now).await;
        tx.finish(result).await
    }

    async fn suspend_place(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        place_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = suspend_place(&mut tx, by, place_id, now).await;
        tx.finish(result).await
    }

    async fn resume_place(
        &self,
        by: ByServer,
        tenant_id: Uuid,
        place_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<()> {
        let mut tx = self.db.tenant_write(tenant_id).await?;
        let result = resume_place(&mut tx, by, place_id, now).await;
        tx.finish(result).await
    }

    async fn path_of(&self, tenant_id: Uuid, place_id: Uuid) -> AuthResult<Option<Vec<Uuid>>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let path = sqlx::query_scalar("SELECT path FROM place WHERE tenant_id = $1 AND id = $2")
            .bind(tenant_id)
            .bind(place_id)
            .fetch_optional(tx.conn())
            .await
            .map_err(map_pg_err)?;
        tx.commit().await?;
        Ok(path)
    }

    async fn places_of(&self, tenant_id: Uuid) -> AuthResult<Vec<StoredPlace>> {
        let mut tx = self.db.tenant_read(tenant_id).await?;
        let rows = sqlx::query(
            r#"
            SELECT path, status, kind, name FROM place WHERE tenant_id = $1
            ORDER BY cardinality(path), id
            "#,
        )
        .bind(tenant_id)
        .fetch_all(tx.conn())
        .await
        .map_err(map_pg_err)?;
        tx.commit().await?;
        rows.iter().map(decode_place).collect()
    }
}

/// An organization, its root place, the role of its owner, and the roles of the project.
pub async fn create_organization(
    tx: &mut AuthTx<'_, Identity>,
    organization: NewOrganization,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let (kind, name) = organization.validate()?;
    let tenant_id = organization.tenant_id;
    let allow_self_signup = organization.allow_self_signup;
    sqlx::query(
        r#"
        INSERT INTO tenant_access (tenant_id, allow_self_signup, created_at) VALUES ($1, $2, $3)
        "#,
    )
    .bind(tenant_id)
    .bind(allow_self_signup)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    sqlx::query(
        r#"
        INSERT INTO place (id, tenant_id, parent_path, kind, name, created_at, updated_at)
        VALUES ($1, $1, '{}', $2, $3, $4, $4)
        "#,
    )
    .bind(tenant_id)
    .bind(kind)
    .bind(name)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    sqlx::query(
        r#"
        INSERT INTO role (id, tenant_id, name, is_owner, created_at, updated_at)
        VALUES ($1, $2, 'Owner', TRUE, $3, $3)
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(tenant_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    sqlx::query(
        r#"
        INSERT INTO role (id, tenant_id, code, name, permissions, template_version, created_at,
                          updated_at)
        SELECT uuidv7(), $1, t.code, t.name, t.permissions, t.version, $2, $2 FROM role_template t
        "#,
    )
    .bind(tenant_id)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    Ok(())
}

/// Bring the places to this description. A place comes after the one above it. An id of another
/// organization is a [`AuthError::TenantIsolationViolation`]: the row rule refuses it.
///
/// A place that moves takes everything below it along: the database rewrites those paths itself.
pub async fn put_places(
    tx: &mut AuthTx<'_, Tenant>,
    _: ByServer,
    places: &[PlaceSpec],
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let validated: Vec<(&PlaceSpec, &str, &str)> = places
        .iter()
        .map(|place| {
            let (kind, name) = place.validate()?;
            Ok((place, kind, name))
        })
        .collect::<AuthResult<_>>()?;
    let tenant_id = tx.tenant_id();
    tx.change_rights().await?;
    for (place, kind, name) in validated {
        let result = sqlx::query(
            r#"
            INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name, created_at,
                               updated_at)
            SELECT $2, $1, up.id, up.path, $4, $5, $6, $6
            FROM place up
            WHERE up.tenant_id = $1 AND up.id = $3
            ON CONFLICT (id) DO UPDATE
            SET parent_id = EXCLUDED.parent_id, parent_path = EXCLUDED.parent_path,
                kind = EXCLUDED.kind, name = EXCLUDED.name, updated_at = EXCLUDED.updated_at
            WHERE place.tenant_id = EXCLUDED.tenant_id
            "#,
        )
        .bind(tenant_id)
        .bind(place.id)
        .bind(place.parent_id)
        .bind(kind)
        .bind(name)
        .bind(now)
        .execute(tx.conn())
        .await
        .map_err(|err| cannot_stand(place.id, err))?;
        if result.rows_affected() == 0 {
            return Err(AuthError::NotFound(format!(
                "no place {} to put {} under",
                place.parent_id, place.id
            )));
        }
    }
    let named: Vec<Uuid> = places.iter().map(|place| place.id).collect();
    end_work_under_closed(tx, tenant_id, &named).await?;
    rights_changed(tx, tenant_id).await
}

/// Put a place under another one, with everything below it. The root does not move.
pub async fn move_place(
    tx: &mut AuthTx<'_, Tenant>,
    _: ByServer,
    place_id: Uuid,
    under: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    tx.change_rights().await?;
    let moved = sqlx::query(
        r#"
        UPDATE place SET parent_id = up.id, parent_path = up.path, updated_at = $4
        FROM place up
        WHERE place.tenant_id = $1 AND place.id = $2 AND up.tenant_id = $1 AND up.id = $3
        "#,
    )
    .bind(tenant_id)
    .bind(place_id)
    .bind(under)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(|err| cannot_stand(place_id, err))?;
    if moved.rows_affected() == 0 {
        return Err(AuthError::NotFound("place not found".to_owned()));
    }
    end_work_under_closed(tx, tenant_id, &[place_id]).await?;
    rights_changed(tx, tenant_id).await
}

/// A place that came under a suspended one is closed too. What agents were doing there must not wake
/// up when the branch opens.
async fn end_work_under_closed(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    places: &[Uuid],
) -> AuthResult<()> {
    let closed: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT DISTINCT up.id FROM place here
        JOIN place up ON up.tenant_id = here.tenant_id AND up.id = ANY (here.path)
        WHERE here.tenant_id = $1 AND here.id = ANY ($2) AND up.status = 'suspended'
        ORDER BY up.id
        "#,
    )
    .bind(tenant_id)
    .bind(places)
    .fetch_all(tx.conn())
    .await
    .map_err(map_pg_err)?;
    for place in closed {
        end_work(tx, &[tenant_id], Cause::PlaceSuspended { place }).await?;
    }
    Ok(())
}

/// The checks of the table: a circle, a second root, or a path that is too long.
fn cannot_stand(place: Uuid, err: sqlx::Error) -> AuthError {
    match &err {
        sqlx::Error::Database(db) if db.code().as_deref() == Some("23514") => {
            AuthError::InvalidConfig(format!("place {place} cannot stand there"))
        }
        _ => map_pg_err(err),
    }
}

/// Stop work at a place and everywhere below it. What agents were doing there ends for good.
pub async fn suspend_place(
    tx: &mut AuthTx<'_, Tenant>,
    _: ByServer,
    place_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    set_place_status(tx, tenant_id, place_id, "suspended", now).await?;
    end_work(tx, &[tenant_id], Cause::PlaceSuspended { place: place_id }).await
}

pub async fn resume_place(
    tx: &mut AuthTx<'_, Tenant>,
    _: ByServer,
    place_id: Uuid,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    let tenant_id = tx.tenant_id();
    set_place_status(tx, tenant_id, place_id, "active", now).await
}

async fn set_place_status(
    tx: &mut AuthTx<'_, Tenant>,
    tenant_id: Uuid,
    place_id: Uuid,
    status: &str,
    now: DateTime<Utc>,
) -> AuthResult<()> {
    tx.change_rights().await?;
    let result = sqlx::query(
        "UPDATE place SET status = $3, updated_at = $4 WHERE tenant_id = $1 AND id = $2",
    )
    .bind(tenant_id)
    .bind(place_id)
    .bind(status)
    .bind(now)
    .execute(tx.conn())
    .await
    .map_err(map_pg_err)?;
    if result.rows_affected() == 0 {
        return Err(AuthError::NotFound("place not found".to_owned()));
    }
    rights_changed(tx, tenant_id).await
}

async fn rights_changed(tx: &mut AuthTx<'_, Tenant>, tenant_id: Uuid) -> AuthResult<()> {
    sqlx::query("UPDATE tenant_access SET version = version + 1 WHERE tenant_id = $1")
        .bind(tenant_id)
        .execute(tx.conn())
        .await
        .map_err(map_pg_err)?;
    Ok(())
}

fn organization_missing() -> AuthError {
    AuthError::NotFound("organization not found".to_owned())
}

fn decode_place(row: &PgRow) -> AuthResult<StoredPlace> {
    let path: Vec<Uuid> = row.try_get("path").map_err(map_pg_err)?;
    let status: String = row.try_get("status").map_err(map_pg_err)?;
    Ok(StoredPlace {
        row: PlaceRow {
            path: PlacePath::try_from(path).map_err(|e| AuthError::Serialization(e.to_string()))?,
            status: status.as_str().into(),
        },
        kind: row.try_get("kind").map_err(map_pg_err)?,
        name: row.try_get("name").map_err(map_pg_err)?,
    })
}
