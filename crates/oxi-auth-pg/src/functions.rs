//! Functions that work with the rights of the migrator: who may call them, and under which path.

use oxi_auth_core::AuthResult;
use sqlx::{PgConnection, Row};

use crate::db::map_pg_err;
use crate::rls::{IsolationRule, SchemaName, quoted};
use crate::schema::Function;
use crate::verify::Finding;

struct Observed {
    name: String,
    /// With its arguments, as `REVOKE` and `GRANT` want it.
    signature: String,
    secdef: bool,
    trigger: bool,
    search_path: Option<String>,
    comment: Option<String>,
    everybody: bool,
    tenant: bool,
    identity: bool,
}

/// Every function of the schema (`SECURITY DEFINER` and ordinary/trigger helpers).
async fn observe(
    conn: &mut PgConnection,
    schema: &SchemaName,
    rule: &IsolationRule,
) -> AuthResult<Vec<Observed>> {
    let rows = sqlx::query(
        r#"
        SELECT
            p.proname::text AS name,
            format('%I.%I(%s)', n.nspname, p.proname,
                   pg_get_function_identity_arguments(p.oid)) AS signature,
            p.prosecdef AS secdef,
            p.prorettype = 'pg_catalog.trigger'::regtype AS trigger,
            (SELECT substr(c, length('search_path=') + 1) FROM unnest(p.proconfig) c
             WHERE c LIKE 'search\_path=%') AS search_path,
            obj_description(p.oid, 'pg_proc') AS comment,
            EXISTS (SELECT FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
                    WHERE a.grantee = 0) AS everybody,
            has_function_privilege(t.oid, p.oid, 'EXECUTE') AS tenant,
            has_function_privilege(i.oid, p.oid, 'EXECUTE') AS identity
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        JOIN pg_catalog.pg_roles t ON t.rolname = $2
        JOIN pg_catalog.pg_roles i ON i.rolname = $3
        WHERE n.nspname = $1 AND p.prokind = 'f'
        ORDER BY p.oid
        "#,
    )
    .bind(schema.as_str())
    .bind(rule.tenant_role())
    .bind(rule.identity_role())
    .fetch_all(conn)
    .await
    .map_err(map_pg_err)?;
    rows.iter()
        .map(|row| {
            Ok(Observed {
                name: row.try_get("name")?,
                signature: row.try_get("signature")?,
                secdef: row.try_get("secdef")?,
                trigger: row.try_get("trigger")?,
                search_path: row.try_get("search_path")?,
                comment: row.try_get("comment")?,
                everybody: row.try_get("everybody")?,
                tenant: row.try_get("tenant")?,
                identity: row.try_get("identity")?,
            })
        })
        .collect::<Result<_, sqlx::Error>>()
        .map_err(map_pg_err)
}

pub(crate) async fn inspect_functions(
    conn: &mut PgConnection,
    schema: &SchemaName,
    rule: &IsolationRule,
    functions: &[Function],
    database_is_newer: bool,
) -> AuthResult<Vec<Finding>> {
    let observed = observe(conn, schema, rule).await?;
    let mut findings = Vec::new();
    let mut found = |name: &str, problem: String| {
        findings.push(Finding {
            object: name.to_owned(),
            problem,
        });
    };
    for function in functions {
        if observed
            .iter()
            .all(|have| !have.secdef || have.name != function.name)
        {
            found(function.name, "the function is missing".to_owned());
        }
    }
    for have in &observed {
        if !have.secdef {
            if !names_its_path(have.search_path.as_deref(), schema) {
                found(
                    &have.name,
                    format!("its search path must be {}", schema.search_path()),
                );
            }
            if have.everybody {
                found(&have.name, "everybody may call it".to_owned());
            }
            if have.trigger {
                for (role, held) in [
                    (rule.tenant_role(), have.tenant),
                    (rule.identity_role(), have.identity),
                ] {
                    if held {
                        found(&have.name, format!("role '{role}' must not have EXECUTE"));
                    }
                }
            }
            continue;
        }
        let Some(function) = functions.iter().find(|known| known.name == have.name) else {
            if !database_is_newer {
                let problem = "the function works with the rights of the migrator and is not in \
                               the registry (src/schema.rs)";
                found(&have.name, problem.to_owned());
            }
            continue;
        };
        if !names_its_path(have.search_path.as_deref(), schema) {
            found(
                &have.name,
                format!("its search path must be {}", schema.search_path()),
            );
        }
        if function.tenant && have.comment != Some(tenant_mark(rule)) {
            found(
                &have.name,
                format!("it must read the organization from {}", rule.setting()),
            );
        }
        if have.everybody {
            found(&have.name, "everybody may call it".to_owned());
        }
        for (role, expected, held, may_open_later) in [
            (rule.tenant_role(), function.tenant, have.tenant, false),
            (rule.identity_role(), function.identity, have.identity, true),
        ] {
            if expected && !held {
                found(&have.name, format!("role '{role}' lacks EXECUTE"));
            } else if held && !expected && !(database_is_newer && may_open_later) {
                found(&have.name, format!("role '{role}' must not have EXECUTE"));
            }
        }
    }
    Ok(findings)
}

/// Tells a function for the tenant mode where the current organization stands, see [`Function`]. An
/// ordinary owner may not store a setting of its own in a function, and only the owner comments it.
fn tenant_mark(rule: &IsolationRule) -> String {
    format!("reads {}", rule.setting())
}

/// The schema of the module first and temporary tables last, whoever calls. PostgreSQL searches
/// temporary tables before everything else unless they are named.
fn names_its_path(have: Option<&str>, schema: &SchemaName) -> bool {
    // Names have no quotes, commas, or spaces of their own: `SchemaName` does not let them in.
    let plain = |path: &str| path.replace(['"', ' '], "");
    have.is_some_and(|have| plain(have) == plain(&schema.search_path()))
}

/// Statements that give the calls of every known function back to whom they belong. A wrong path or
/// an unknown function is not repaired: that takes a migration.
pub(crate) async fn repair_functions(
    conn: &mut PgConnection,
    schema: &SchemaName,
    rule: &IsolationRule,
    functions: &[Function],
) -> AuthResult<Vec<String>> {
    let (tenant, identity) = (quoted(rule.tenant_role()), quoted(rule.identity_role()));
    let mut statements = Vec::new();
    for have in observe(conn, schema, rule).await? {
        let signature = &have.signature;
        if !have.secdef {
            if have.trigger {
                statements.push(format!(
                    "REVOKE ALL ON FUNCTION {signature} FROM PUBLIC, {tenant}, {identity}"
                ));
            } else {
                statements.push(format!("REVOKE ALL ON FUNCTION {signature} FROM PUBLIC"));
            }
            continue;
        }
        let Some(function) = functions.iter().find(|known| known.name == have.name) else {
            continue;
        };
        statements.push(format!(
            "REVOKE ALL ON FUNCTION {signature} FROM PUBLIC, {tenant}, {identity}"
        ));
        if function.tenant {
            // The name of a setting has no quotes: `IsolationRule` does not let them in.
            statements.push(format!(
                "COMMENT ON FUNCTION {signature} IS '{}'",
                tenant_mark(rule)
            ));
        }
        for (open, role) in [(function.tenant, &tenant), (function.identity, &identity)] {
            if open {
                statements.push(format!("GRANT EXECUTE ON FUNCTION {signature} TO {role}"));
            }
        }
    }
    Ok(statements)
}
