//! The permissions of this release against those of the releases before it, and its role
//! templates.
//!
//! The migrator records what is new. The server only compares: it must not start with a permission
//! that means something else to its neighbour.

use oxi_auth_core::rights::{PermissionCatalog, ReleasedPermission};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::{AssertSqlSafe, Connection, PgConnection};

use crate::db::map_pg_err;
use crate::rls::SchemaName;
use crate::verify::Finding;

const CATALOG: &str = "permission_catalog";
const RELEASES: &str = "permission_release";
const TEMPLATES: &str = "role_template";

/// Codes the program does not mention, for [`crate::MigrationReport`].
pub(crate) type Unmentioned = Vec<String>;

/// Before anything is migrated: refuse a catalog that contradicts the released one or forgets a
/// part of it.
pub(crate) async fn check_catalog(
    conn: &mut PgConnection,
    schema: &SchemaName,
    catalog: &PermissionCatalog,
) -> AuthResult<Unmentioned> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
        .bind(schema.table(CATALOG))
        .fetch_one(&mut *conn)
        .await
        .map_err(map_pg_err)?;
    if !exists {
        return Ok(Vec::new());
    }
    let released = read_released(conn, schema).await?;
    refuse_conflicts(schema, catalog, &released)?;
    refuse_silent_changes(conn, schema, catalog).await?;
    let unmentioned = catalog.unmentioned(&released);
    if unmentioned.is_empty() {
        return Ok(unmentioned);
    }
    // An earlier release that comes back does not know the codes of a newer one either.
    let was_here: bool = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT EXISTS (SELECT FROM {} WHERE fingerprint = $1)",
        schema.table(RELEASES)
    )))
    .bind(catalog.fingerprint())
    .fetch_one(conn)
    .await
    .map_err(map_pg_err)?;
    if was_here {
        return Ok(unmentioned);
    }
    Err(AuthError::InvalidConfig(format!(
        "schema '{}': permissions {} of an earlier release are missing from the catalog. Name them \
         as retired: roles that contain an unknown permission cannot be handed out",
        schema.as_str(),
        unmentioned.join(", ")
    )))
}

/// After the migration, still under its lock: what is new here is fixed from now on.
pub(crate) async fn record_catalog(
    conn: &mut PgConnection,
    schema: &SchemaName,
    catalog: &PermissionCatalog,
) -> AuthResult<()> {
    let mut tx = conn.begin().await.map_err(map_pg_err)?;
    let insert = format!(
        "INSERT INTO {} (code, scope, implies) VALUES ($1, $2, $3) ON CONFLICT (code) DO NOTHING",
        schema.table(CATALOG)
    );
    for permission in catalog.as_released() {
        let implies: Vec<String> = permission.implies.into_iter().collect();
        sqlx::query(AssertSqlSafe(insert.clone()))
            .bind(permission.code)
            .bind(permission.scope)
            .bind(implies)
            .execute(&mut *tx)
            .await
            .map_err(map_pg_err)?;
    }
    sqlx::query(AssertSqlSafe(format!(
        "INSERT INTO {} (fingerprint) VALUES ($1) ON CONFLICT (fingerprint) DO NOTHING",
        schema.table(RELEASES)
    )))
    .bind(catalog.fingerprint())
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;
    renew_templates(&mut tx, schema, catalog).await?;
    tx.commit().await.map_err(map_pg_err)
}

/// A template with the same version says the same.
async fn refuse_silent_changes(
    conn: &mut PgConnection,
    schema: &SchemaName,
    catalog: &PermissionCatalog,
) -> AuthResult<()> {
    let find = format!(
        "SELECT EXISTS (SELECT FROM {} WHERE code = $1 AND version = $2
                        AND (name <> $3 OR permissions <> $4))",
        schema.table(TEMPLATES)
    );
    for template in catalog.templates() {
        let changed: bool = sqlx::query_scalar(AssertSqlSafe(find.clone()))
            .bind(&template.code)
            .bind(i64::from(template.version))
            .bind(template.name.trim())
            .bind(&template.permissions)
            .fetch_one(&mut *conn)
            .await
            .map_err(map_pg_err)?;
        if changed {
            return Err(AuthError::InvalidConfig(format!(
                "schema '{}': the role template {} has changed, raise its version",
                schema.as_str(),
                template.code
            )));
        }
    }
    Ok(())
}

/// Bring the roles of every organization to the newer templates. An earlier release that comes
/// back changes nothing.
///
/// Even the owner of the table sees no rows under `FORCE ROW LEVEL SECURITY`, so it is lifted for
/// this one transaction. That locks the table, but only when a template is new or newer.
async fn renew_templates(
    conn: &mut PgConnection,
    schema: &SchemaName,
    catalog: &PermissionCatalog,
) -> AuthResult<()> {
    let role = schema.table("role");
    let record = format!(
        "INSERT INTO {templates} AS known (code, name, permissions, version)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (code) DO UPDATE
         SET name = EXCLUDED.name, permissions = EXCLUDED.permissions,
             version = EXCLUDED.version, released_at = now()
         WHERE known.version < EXCLUDED.version",
        templates = schema.table(TEMPLATES)
    );
    // Every organization has the role of its owner. A role somebody has made by hand may have
    // taken the name; the organization then goes on without ours.
    let add = format!(
        "INSERT INTO {role} (id, tenant_id, code, name, permissions, template_version)
         SELECT uuidv7(), o.tenant_id, $1, $2, $3, $4 FROM {role} o WHERE o.is_owner
         ON CONFLICT DO NOTHING"
    );
    let renew = format!(
        "UPDATE {role} AS r
         SET permissions = $3, template_version = $4, updated_at = now(),
             name = CASE WHEN EXISTS (SELECT FROM {role} o
                                      WHERE o.tenant_id = r.tenant_id AND o.id <> r.id
                                        AND o.retired_at IS NULL AND lower(o.name) = lower($2))
                         THEN r.name ELSE $2 END
         WHERE r.code = $1 AND r.customized_at IS NULL AND r.retired_at IS NULL
           AND r.template_version < $4"
    );
    let mut lifted = false;
    for template in catalog.templates() {
        let run = |sql: &str| {
            sqlx::query(AssertSqlSafe(sql.to_owned()))
                .bind(&template.code)
                .bind(template.name.trim())
                .bind(&template.permissions)
                .bind(i64::from(template.version))
        };
        let newer = run(&record).execute(&mut *conn).await.map_err(map_pg_err)?;
        if newer.rows_affected() == 0 {
            continue;
        }
        if !lifted {
            let lift = format!(
                "SET LOCAL lock_timeout = '2s'; ALTER TABLE {role} NO FORCE ROW LEVEL SECURITY"
            );
            sqlx::raw_sql(AssertSqlSafe(lift))
                .execute(&mut *conn)
                .await
                .map_err(map_pg_err)?;
            lifted = true;
        }
        for sql in [&renew, &add] {
            run(sql).execute(&mut *conn).await.map_err(map_pg_err)?;
        }
    }
    if lifted {
        let force = format!("ALTER TABLE {role} FORCE ROW LEVEL SECURITY");
        sqlx::raw_sql(AssertSqlSafe(force))
            .execute(&mut *conn)
            .await
            .map_err(map_pg_err)?;
    }
    Ok(())
}

/// For the start of a server and its readiness. A conflict is an error, because no migration
/// repairs it; a permission that is not recorded yet is a finding. Also returns the recorded
/// permissions so the live catalog keeps personal denies of retired permissions active.
pub(crate) async fn inspect_catalog(
    conn: &mut PgConnection,
    schema: &SchemaName,
    catalog: &PermissionCatalog,
) -> AuthResult<(Vec<Finding>, Vec<ReleasedPermission>)> {
    let released = read_released(conn, schema).await?;
    refuse_conflicts(schema, catalog, &released)?;
    let findings = catalog
        .as_released()
        .into_iter()
        .filter(|own| released.iter().all(|known| known.code != own.code))
        .map(|own| Finding {
            object: CATALOG.to_owned(),
            problem: format!("permission {} is not recorded", own.code),
        })
        .collect();
    Ok((findings, released))
}

fn refuse_conflicts(
    schema: &SchemaName,
    catalog: &PermissionCatalog,
    released: &[ReleasedPermission],
) -> AuthResult<()> {
    let conflicts = catalog.conflicts(released);
    if conflicts.is_empty() {
        return Ok(());
    }
    let list: Vec<String> = conflicts.iter().map(ToString::to_string).collect();
    Err(AuthError::InvalidConfig(format!(
        "schema '{}': the catalog contradicts an earlier release, give the new meaning a new code: {}",
        schema.as_str(),
        list.join("; ")
    )))
}

async fn read_released(
    conn: &mut PgConnection,
    schema: &SchemaName,
) -> AuthResult<Vec<ReleasedPermission>> {
    let rows: Vec<(String, String, Vec<String>)> = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT code, scope, implies FROM {} ORDER BY code",
        schema.table(CATALOG)
    )))
    .fetch_all(conn)
    .await
    .map_err(map_pg_err)?;
    Ok(rows
        .into_iter()
        .map(|(code, scope, implies)| ReleasedPermission {
            code,
            scope,
            implies: implies.into_iter().collect(),
        })
        .collect())
}
