use sqlx::{PgConnection, Row};

use crate::error::RlsError;
use crate::types::TENANT_ID_GUC;

/// Verification policy enforced on every physical connection at startup and `after_connect`.
#[derive(Debug, Clone)]
pub struct RoleVerificationPolicy {
    /// Optional exact expected login role name.
    pub expected_role: Option<String>,
    /// Schemas whose table owners must never be owned or inherited by this role.
    pub protected_schemas: Vec<String>,
    /// Explicit DDL/migrator/owner roles that this runtime role must never be a member of.
    pub forbidden_roles: Vec<String>,
    /// If `true`, rejects any role that owns or is a member of the owner of any table in `protected_schemas`.
    pub forbid_table_ownership: bool,
}

/// Verified runtime role attestation returned by [`verify_runtime_role_on_conn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeRoleReport {
    pub session_user: String,
    pub current_user: String,
    pub is_superuser: bool,
    pub can_bypass_rls: bool,
}

/// Verifies that the active PostgreSQL connection operates under a restricted least-privilege
/// runtime role (`rolsuper = false`, `rolbypassrls = false`, no `SET ROLE`/inherited membership
/// into superuser, `BYPASSRLS`, forbidden, or table-owner roles).
pub async fn verify_runtime_role_on_conn(
    conn: &mut PgConnection,
    policy: &RoleVerificationPolicy,
) -> Result<RuntimeRoleReport, RlsError> {
    let identity = sqlx::query(
        r#"
        SELECT
            session_user::text AS session_user,
            current_user::text AS current_user,
            su.rolsuper AS session_super,
            su.rolbypassrls AS session_bypass,
            su.rolcreaterole AS session_createrole,
            cu.rolsuper AS current_super,
            cu.rolbypassrls AS current_bypass,
            cu.rolcreaterole AS current_createrole
        FROM pg_catalog.pg_roles su
        JOIN pg_catalog.pg_roles cu ON cu.rolname = current_user
        WHERE su.rolname = session_user
        "#,
    )
    .fetch_one(&mut *conn)
    .await?;

    let session_user: String = identity.try_get("session_user")?;
    let current_user: String = identity.try_get("current_user")?;
    let session_super: bool = identity.try_get("session_super")?;
    let session_bypass: bool = identity.try_get("session_bypass")?;
    let session_createrole: bool = identity.try_get("session_createrole")?;
    let current_super: bool = identity.try_get("current_super")?;
    let current_bypass: bool = identity.try_get("current_bypass")?;
    let current_createrole: bool = identity.try_get("current_createrole")?;

    if session_user != current_user {
        return Err(RlsError::RoleVerificationFailed {
            role: current_user,
            reason: format!(
                "current_user differs from session_user '{session_user}'; active role switch is forbidden"
            ),
        });
    }

    if let Some(expected) = &policy.expected_role
        && &session_user != expected
    {
        return Err(RlsError::RoleVerificationFailed {
            role: session_user,
            reason: format!("expected runtime role '{expected}'"),
        });
    }

    if session_super || current_super {
        return Err(RlsError::RoleVerificationFailed {
            role: session_user,
            reason: "role has rolsuper = true (superusers bypass PostgreSQL RLS)".to_owned(),
        });
    }

    if session_bypass || current_bypass {
        return Err(RlsError::RoleVerificationFailed {
            role: session_user,
            reason: "role has rolbypassrls = true (BYPASSRLS roles bypass PostgreSQL RLS)"
                .to_owned(),
        });
    }

    if session_createrole || current_createrole {
        return Err(RlsError::RoleVerificationFailed {
            role: session_user,
            reason:
                "role has rolcreaterole = true (role administration is forbidden for runtime roles)"
                    .to_owned(),
        });
    }

    // Check both inherited AND non-inherited membership ('MEMBER') into any superuser, BYPASSRLS,
    // or CREATEROLE role. `pg_has_role(..., 'MEMBER')` catches roles reachable via `SET ROLE` too.
    let privileged_memberships: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT r.rolname::text
        FROM pg_catalog.pg_roles r
        WHERE (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole)
          AND (
              pg_catalog.pg_has_role(session_user, r.oid, 'MEMBER')
              OR pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')
          )
        ORDER BY r.rolname
        "#,
    )
    .fetch_all(&mut *conn)
    .await?;

    if !privileged_memberships.is_empty() {
        return Err(RlsError::RoleVerificationFailed {
            role: session_user,
            reason: format!(
                "role holds membership in privileged superuser/bypassrls/createrole role(s): {}",
                privileged_memberships.join(", ")
            ),
        });
    }

    // Check explicit forbidden roles (such as DDL owner / migrator roles).
    if !policy.forbidden_roles.is_empty() {
        let forbidden_hits: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT r.rolname::text
            FROM pg_catalog.pg_roles r
            WHERE r.rolname = ANY($1)
              AND (
                  pg_catalog.pg_has_role(session_user, r.oid, 'MEMBER')
                  OR pg_catalog.pg_has_role(current_user, r.oid, 'MEMBER')
              )
            ORDER BY r.rolname
            "#,
        )
        .bind(&policy.forbidden_roles)
        .fetch_all(&mut *conn)
        .await?;

        if !forbidden_hits.is_empty() {
            return Err(RlsError::RoleVerificationFailed {
                role: session_user,
                reason: format!(
                    "role holds forbidden role membership: {}",
                    forbidden_hits.join(", ")
                ),
            });
        }
    }

    // Check schema CREATE privileges and table ownership in protected schemas.
    if policy.forbid_table_ownership && !policy.protected_schemas.is_empty() {
        let writable_schemas: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT n.nspname::text
            FROM pg_catalog.pg_namespace n
            WHERE n.nspname = ANY($1)
              AND (
                  pg_catalog.has_schema_privilege(session_user, n.oid, 'CREATE')
                  OR pg_catalog.has_schema_privilege(current_user, n.oid, 'CREATE')
              )
            ORDER BY n.nspname
            "#,
        )
        .bind(&policy.protected_schemas)
        .fetch_all(&mut *conn)
        .await?;

        if !writable_schemas.is_empty() {
            return Err(RlsError::RoleVerificationFailed {
                role: session_user,
                reason: format!(
                    "runtime role holds CREATE privilege on protected schema(s): {}",
                    writable_schemas.join(", ")
                ),
            });
        }

        let owned_or_inherited: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT DISTINCT (n.nspname || '.' || c.relname || ' (owner=' || owner_r.rolname || ')')::text
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            JOIN pg_catalog.pg_roles owner_r ON owner_r.oid = c.relowner
            WHERE n.nspname = ANY($1)
              AND c.relkind IN ('r', 'p')
              AND (
                  pg_catalog.pg_has_role(session_user, owner_r.oid, 'MEMBER')
                  OR pg_catalog.pg_has_role(current_user, owner_r.oid, 'MEMBER')
              )
            ORDER BY 1
            "#,
        )
        .bind(&policy.protected_schemas)
        .fetch_all(&mut *conn)
        .await?;

        if !owned_or_inherited.is_empty() {
            return Err(RlsError::RoleVerificationFailed {
                role: session_user,
                reason: format!(
                    "runtime role owns or inherits ownership of table(s): {}",
                    owned_or_inherited.join(", ")
                ),
            });
        }
    }

    Ok(RuntimeRoleReport {
        session_user,
        current_user,
        is_superuser: false,
        can_bypass_rls: false,
    })
}

/// Resets `app.tenant_id` cleanly at pool boundaries WITHOUT calling `DISCARD ALL`
/// (preserving SQLx prepared statement caches while guaranteeing zero stale GUC carryover).
///
/// Returns `Ok(true)` if the connection is clean and safe to reuse, or `Ok(false)` if
/// session role drift was detected and SQLx should discard the physical connection.
pub async fn sanitize_connection_boundary(conn: &mut PgConnection) -> Result<bool, RlsError> {
    let row = sqlx::query(
        r#"
        SELECT
            (session_user = current_user) AS role_clean,
            pg_catalog.set_config($1, '', false) AS cleared_tenant
        "#,
    )
    .bind(TENANT_ID_GUC)
    .fetch_one(&mut *conn)
    .await?;

    let role_clean: bool = row.try_get("role_clean")?;
    let cleared: String = row.try_get("cleared_tenant")?;
    Ok(role_clean && cleared.is_empty())
}
