//! Compares the database with what the module expects. The migration repairs what it finds, the
//! server refuses to start.

use std::collections::BTreeMap;
use std::fmt;

use oxi_auth_core::{AuthError, AuthResult};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};

use crate::db::map_pg_err;
use crate::functions::inspect_functions;
use crate::migrate::Release;
use crate::rls::{IsolationRule, SchemaName};
use crate::schema::{MIGRATION_JOURNAL, Rights, Rows, Scope, Table};

/// Something in the database differs from the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    pub object: String,
    pub problem: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.object, self.problem)
    }
}

/// Turn findings into the error a person reads.
pub(crate) fn refuse(schema: &SchemaName, findings: &[Finding]) -> AuthResult<()> {
    if findings.is_empty() {
        return Ok(());
    }
    let list: Vec<String> = findings.iter().map(ToString::to_string).collect();
    Err(AuthError::InvalidConfig(format!(
        "schema '{}' is not ready, run the module migration (oxi-auth-server migrate, or \
         oxi_auth_pg::migrate): {}",
        schema.as_str(),
        list.join("; ")
    )))
}

/// What the journal says about this release.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct JournalState {
    pub findings: Vec<Finding>,
    /// The journal knows migrations this release does not: a newer release was here.
    pub database_is_newer: bool,
}

pub(crate) async fn read_journal(
    conn: &mut PgConnection,
    schema: &SchemaName,
    release: Release<'_>,
) -> AuthResult<JournalState> {
    let readable: Option<bool> = sqlx::query_scalar(
        r#"
        SELECT has_schema_privilege(n.oid, 'USAGE') AND has_table_privilege(c.oid, 'SELECT')
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relname = $2
        "#,
    )
    .bind(schema.as_str())
    .bind(MIGRATION_JOURNAL)
    .fetch_optional(&mut *conn)
    .await
    .map_err(map_pg_err)?;
    let finding = |problem: String| Finding {
        object: MIGRATION_JOURNAL.to_owned(),
        problem,
    };
    if readable != Some(true) {
        let problem = if readable.is_none() {
            "no migration has been applied"
        } else {
            "the identity role cannot read it"
        };
        return Ok(JournalState {
            findings: vec![finding(problem.to_owned())],
            database_is_newer: false,
        });
    }

    let rows: Vec<(i64, Vec<u8>)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT version, checksum FROM {}",
        schema.table(MIGRATION_JOURNAL)
    )))
    .fetch_all(conn)
    .await
    .map_err(map_pg_err)?;
    let applied: BTreeMap<i64, Vec<u8>> = rows.into_iter().collect();
    let mut findings = Vec::new();
    for migration in release.migrations {
        match applied.get(&migration.version) {
            None => findings.push(finding(format!(
                "migration {} is not applied",
                migration.version
            ))),
            Some(checksum) if checksum.as_slice() != &*migration.checksum => {
                findings.push(finding(format!(
                    "migration {} was changed after it had been applied",
                    migration.version
                )));
            }
            Some(_) => {}
        }
    }
    let database_is_newer = applied
        .keys()
        .any(|version| release.migrations.iter().all(|m| m.version != *version));
    Ok(JournalState {
        findings,
        database_is_newer,
    })
}

/// Both roles exist and can do nothing beyond this schema.
pub(crate) async fn verify_roles(
    conn: &mut PgConnection,
    schema: &SchemaName,
    rule: &IsolationRule,
) -> AuthResult<()> {
    for (role, other) in [
        (rule.tenant_role(), rule.identity_role()),
        (rule.identity_role(), rule.tenant_role()),
    ] {
        let problems: Option<Vec<String>> = sqlx::query_scalar(
            r#"
            SELECT array_remove(ARRAY[
                CASE WHEN r.rolcanlogin THEN 'it can log in' END,
                CASE WHEN r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
                    THEN 'it is SUPERUSER, BYPASSRLS, or CREATEROLE' END,
                CASE WHEN EXISTS (
                    SELECT FROM pg_catalog.pg_roles p
                    WHERE p.oid <> r.oid AND (p.rolsuper OR p.rolbypassrls OR p.rolcreaterole)
                      AND pg_has_role(r.oid, p.oid, 'MEMBER')
                ) THEN 'it is a member of a SUPERUSER, BYPASSRLS, or CREATEROLE role' END,
                CASE WHEN pg_has_role(r.oid, o.oid, 'MEMBER')
                    THEN 'it is a member of the other role of the rule' END,
                CASE WHEN EXISTS (
                    SELECT FROM pg_catalog.pg_namespace n WHERE n.nspname = $3
                      AND (pg_has_role(r.oid, n.nspowner, 'MEMBER')
                           OR has_schema_privilege(r.oid, n.oid, 'CREATE'))
                ) THEN 'it owns the schema or may create objects in it' END,
                CASE WHEN EXISTS (
                    SELECT FROM pg_catalog.pg_class c
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = $3 AND pg_has_role(r.oid, c.relowner, 'MEMBER')
                ) THEN 'it owns a table of the module' END,
                CASE WHEN EXISTS (
                    SELECT FROM pg_catalog.pg_class j
                    JOIN pg_catalog.pg_namespace n ON n.oid = j.relnamespace
                    WHERE j.relname = $4 AND n.nspname <> $3
                      AND has_schema_privilege(r.oid, n.oid, 'USAGE')
                ) THEN 'it already belongs to another schema of the module' END
            ], NULL)
            FROM pg_catalog.pg_roles r
            LEFT JOIN pg_catalog.pg_roles o ON o.rolname = $2
            WHERE r.rolname = $1
            "#,
        )
        .bind(role)
        .bind(other)
        .bind(schema.as_str())
        .bind(MIGRATION_JOURNAL)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_pg_err)?;
        match problems {
            None => {
                return Err(AuthError::InvalidConfig(format!(
                    "database role '{role}' does not exist; oxi-auth-server migrate \
                     --print-roles prints the statements that create it"
                )));
            }
            Some(problems) if !problems.is_empty() => {
                return Err(AuthError::InvalidConfig(format!(
                    "database role '{role}' is not safe: {}",
                    problems.join("; ")
                )));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// The login of this connection sees nothing by itself, can switch to `own`, and cannot reach
/// `foreign`, the role that has a separate login.
pub(crate) async fn verify_login(
    conn: &mut PgConnection,
    schema: &SchemaName,
    own: &[&str],
    foreign: Option<&str>,
) -> AuthResult<String> {
    let row = sqlx::query(
        r#"
        SELECT l.rolname::text AS login, array_remove(ARRAY[
            CASE WHEN l.rolsuper OR l.rolbypassrls OR l.rolcreaterole
                THEN 'it is SUPERUSER, BYPASSRLS, or CREATEROLE' END,
            CASE WHEN EXISTS (
                SELECT FROM pg_catalog.pg_roles p
                WHERE p.oid <> l.oid AND (p.rolsuper OR p.rolbypassrls OR p.rolcreaterole)
                  AND pg_has_role(l.oid, p.oid, 'MEMBER')
            ) THEN 'it is a member of a SUPERUSER, BYPASSRLS, or CREATEROLE role' END,
            CASE WHEN EXISTS (
                SELECT FROM pg_catalog.pg_namespace n
                WHERE n.nspname = $1 AND pg_has_role(l.oid, n.nspowner, 'MEMBER')
            ) OR EXISTS (
                SELECT FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = $1 AND pg_has_role(l.oid, c.relowner, 'MEMBER')
            ) THEN 'it owns the schema or a table of the module' END,
            CASE WHEN EXISTS (
                SELECT FROM pg_catalog.pg_namespace n
                WHERE n.nspname = $1 AND has_schema_privilege(l.oid, n.oid, 'USAGE, CREATE')
            ) THEN 'it reaches the module without switching the role; grant the role WITH INHERIT FALSE' END,
            CASE WHEN EXISTS (
                SELECT FROM unnest($2::text[]) AS own (role)
                WHERE NOT pg_has_role(l.oid, own.role, 'SET')
            ) THEN 'it cannot switch to its role; grant the role WITH SET TRUE' END,
            CASE WHEN EXISTS (
                SELECT FROM unnest($2::text[]) AS own (role)
                WHERE pg_has_role(l.oid, own.role, 'MEMBER WITH ADMIN OPTION')
            ) THEN 'it may hand its role to others; grant the role WITH ADMIN FALSE' END,
            CASE WHEN $3::text IS NOT NULL AND pg_has_role(l.oid, $3::text, 'MEMBER')
                THEN 'it is a member of the role that has a separate login' END
        ], NULL) AS problems
        FROM pg_catalog.pg_roles l
        WHERE l.rolname = session_user
        "#,
    )
    .bind(schema.as_str())
    .bind(own)
    .bind(foreign)
    .fetch_one(conn)
    .await
    .map_err(map_pg_err)?;
    let login: String = row.try_get("login").map_err(map_pg_err)?;
    let problems: Vec<String> = row.try_get("problems").map_err(map_pg_err)?;
    if problems.is_empty() {
        return Ok(login);
    }
    Err(AuthError::InvalidConfig(format!(
        "database login '{login}' is not safe: {}",
        problems.join("; ")
    )))
}

/// Rights a role really has on a table, whoever granted them.
struct Held {
    /// On the whole table.
    table: Vec<String>,
    /// On the table or at least one of its columns.
    any: Vec<String>,
    /// Columns the role may read and update, also by a right on the whole table.
    select: Vec<String>,
    update: Vec<String>,
}

impl Held {
    fn columns(&self, privilege: &str) -> &[String] {
        match privilege {
            "SELECT" => &self.select,
            "UPDATE" => &self.update,
            _ => &[],
        }
    }
}

struct Observed {
    owner: String,
    /// The table this one is a partition of.
    part_of: Option<String>,
    /// Row rules are on, for everybody but the owner at least.
    restricted: bool,
    /// Row rules are on for the owner too.
    protected: bool,
    columns: Vec<String>,
    public_any: Vec<String>,
    tenant: Held,
    identity: Held,
    policies: Vec<ObservedPolicy>,
}

struct ObservedPolicy {
    name: String,
    /// Permissive, for every command, without a separate `WITH CHECK`.
    plain: bool,
    roles: Vec<String>,
    /// Mark left by the migration.
    mark: Option<String>,
    digest: String,
}

/// Mark the migration leaves on a rule: a digest of the rule as PostgreSQL prints it, and the text
/// it was made from. The first part notices `ALTER POLICY ... USING (true)`, the second a changed
/// configuration.
pub(crate) fn policy_mark(digest: &str, using: &str) -> String {
    format!("oxi-auth {digest} {using}")
}

/// Compare rights and row rules with the registry.
///
/// With `database_is_newer` only what no later release may break is checked: a newer release can
/// have more tables, wider rights, and other rules.
pub(crate) async fn inspect_access(
    conn: &mut PgConnection,
    schema: &SchemaName,
    rule: &IsolationRule,
    release: Release<'_>,
    database_is_newer: bool,
) -> AuthResult<Vec<Finding>> {
    let mut findings = Vec::new();
    if !schema_is_open(conn, schema, rule).await? {
        findings.push(Finding {
            object: format!("schema {}", schema.as_str()),
            problem: "both roles need USAGE on it and must not have CREATE, and PUBLIC must have \
                      no rights on it"
                .to_owned(),
        });
    }

    let mut observed = observe_tables(conn, schema, rule).await?;
    let journal = Table::JOURNAL;
    for table in release.tables.iter().chain(std::iter::once(&journal)) {
        let problems = match observed.remove(table.name) {
            None => vec!["the table is missing".to_owned()],
            Some(found) => table_problems(table, &found, rule, database_is_newer),
        };
        findings.extend(problems.into_iter().map(|problem| Finding {
            object: table.name.to_owned(),
            problem,
        }));
    }
    for (name, found) in observed {
        let known = |parent: &String| release.tables.iter().any(|table| table.name == parent);
        let problem = match found.part_of.filter(known) {
            // A newer release adds months too, and row rules do not hold inside a partition.
            Some(parent) => {
                let mut open: Vec<String> = [
                    (rule.tenant_role(), &found.tenant.any),
                    (rule.identity_role(), &found.identity.any),
                ]
                .into_iter()
                .filter(|(_, held)| !held.is_empty())
                .map(|(role, held)| format!("role '{role}' must not have {}", held.join(", ")))
                .collect();
                if !found.public_any.is_empty() {
                    open.push(format!(
                        "PUBLIC must not have {}",
                        found.public_any.join(", ")
                    ));
                }
                if open.is_empty() {
                    continue;
                }
                format!("{}: it is reached only through {parent}", open.join("; "))
            }
            None if database_is_newer => continue,
            None => "the table is not in the registry (src/schema.rs)".to_owned(),
        };
        findings.push(Finding {
            object: name,
            problem,
        });
    }
    findings
        .extend(inspect_functions(conn, schema, rule, release.functions, database_is_newer).await?);
    Ok(findings)
}

fn table_problems(
    table: &Table,
    found: &Observed,
    rule: &IsolationRule,
    database_is_newer: bool,
) -> Vec<String> {
    let mut problems = Vec::new();
    for (role, rights, columns, held) in [
        (
            rule.tenant_role(),
            table.tenant,
            table.columns,
            &found.tenant,
        ),
        (rule.identity_role(), table.identity, None, &found.identity),
    ] {
        let scopes = rights.scopes(columns);
        for (privilege, scope) in scopes {
            let whole = held.table.iter().any(|have| have == privilege);
            let missing = match scope {
                Scope::Closed => continue,
                Scope::Table if whole => continue,
                Scope::Table => privilege.to_owned(),
                Scope::Columns(expected) => {
                    let have = held.columns(privilege);
                    let lost = outside(expected, have);
                    let more = have
                        .iter()
                        .filter(|name| !expected.contains(&name.as_str()));
                    // A newer release may open columns, but not those this one keeps secret.
                    let secret = |name: &&String| {
                        privilege == "SELECT"
                            && columns.is_some_and(|c| c.hidden.contains(&name.as_str()))
                    };
                    let excess: Vec<&str> = more
                        .filter(|name| !database_is_newer || secret(name))
                        .map(String::as_str)
                        .collect();
                    if !excess.is_empty() {
                        problems.push(format!(
                            "role '{role}' must not have {privilege} ({})",
                            excess.join(", ")
                        ));
                    }
                    if lost.is_empty() {
                        continue;
                    }
                    format!("{privilege} ({})", lost.join(", "))
                }
            };
            problems.push(format!("role '{role}' lacks {missing}"));
        }
        let excess: Vec<&str> = held
            .any
            .iter()
            .map(String::as_str)
            .filter(|have| {
                scopes
                    .iter()
                    .all(|(privilege, scope)| privilege != have || *scope == Scope::Closed)
            })
            .filter(|have| {
                !database_is_newer
                    || (rights == Rights::None && role == rule.tenant_role())
                    || (table.append_only && *have != "SELECT")
            })
            .collect();
        if !excess.is_empty() {
            problems.push(format!("role '{role}' must not have {}", excess.join(", ")));
        }
    }
    if !found.public_any.is_empty() {
        problems.push(format!(
            "PUBLIC must not have {}",
            found.public_any.join(", ")
        ));
    }
    if let Some(columns) = table.columns.filter(|_| !database_is_newer) {
        let undecided: Vec<&str> = found
            .columns
            .iter()
            .map(String::as_str)
            .filter(|name| !columns.visible.contains(name) && !columns.hidden.contains(name))
            .collect();
        if !undecided.is_empty() {
            problems.push(format!(
                "columns neither visible nor hidden in the registry (src/schema.rs): {}",
                undecided.join(", ")
            ));
        }
    }
    if let Some(columns) = table.columns {
        let gone = outside(columns.hidden, &found.columns);
        if !gone.is_empty() {
            problems.push(format!("hidden columns are missing: {}", gone.join(", ")));
        }
    }
    if table.rows == Rows::Release {
        if found.restricted {
            problems.push("row level security is on, and the table would look empty".to_owned());
        }
        return problems;
    }

    if !found.protected {
        problems.push("ENABLE and FORCE ROW LEVEL SECURITY are not both on".to_owned());
    }
    let expected = rule.policies(table, &found.owner);
    for policy in &expected {
        let present = found.policies.iter().any(|have| {
            have.roles.contains(&policy.role)
                && (database_is_newer
                    || (have.name == policy.name
                        && have.plain
                        && have.roles.len() == 1
                        && have.mark.as_ref() == Some(&policy_mark(&have.digest, &policy.using))))
        });
        if !present {
            problems.push(format!(
                "the row rule of role '{}' is missing or was changed",
                policy.role
            ));
        }
    }
    let foreign: Vec<&str> = found
        .policies
        .iter()
        .filter(|have| {
            have.roles.iter().any(|role| role == "public")
                || (!database_is_newer && expected.iter().all(|policy| have.name != policy.name))
        })
        .map(|have| have.name.as_str())
        .collect();
    if !foreign.is_empty() {
        problems.push(format!("unexpected row rules: {}", foreign.join(", ")));
    }
    problems
}

/// Names from `expected` that `have` does not contain.
fn outside(expected: &[&'static str], have: &[String]) -> Vec<&'static str> {
    expected
        .iter()
        .copied()
        .filter(|name| !have.iter().any(|have| have == name))
        .collect()
}

async fn schema_is_open(
    conn: &mut PgConnection,
    schema: &SchemaName,
    rule: &IsolationRule,
) -> AuthResult<bool> {
    let open: Option<bool> = sqlx::query_scalar(
        r#"
        SELECT bool_and(
            has_schema_privilege(r.oid, n.oid, 'USAGE')
            AND NOT has_schema_privilege(r.oid, n.oid, 'CREATE')
            AND NOT has_schema_privilege('public', n.oid, 'USAGE')
            AND NOT has_schema_privilege('public', n.oid, 'CREATE')
        )
        FROM pg_catalog.pg_namespace n
        CROSS JOIN pg_catalog.pg_roles r
        WHERE n.nspname = $1 AND r.rolname = ANY($2)
        "#,
    )
    .bind(schema.as_str())
    .bind([rule.tenant_role(), rule.identity_role()])
    .fetch_one(conn)
    .await
    .map_err(map_pg_err)?;
    Ok(open == Some(true))
}

async fn observe_tables(
    conn: &mut PgConnection,
    schema: &SchemaName,
    rule: &IsolationRule,
) -> AuthResult<BTreeMap<String, Observed>> {
    // Views count too: they read with the rights of their owner.
    let rows = sqlx::query(
        r#"
        SELECT
            c.relname::text AS name,
            pg_get_userbyid(c.relowner)::text AS owner,
            CASE WHEN c.relispartition THEN
                (SELECT r.relname::text FROM pg_catalog.pg_class r
                 WHERE r.oid = pg_partition_root(c.oid)) END AS part_of,
            c.relrowsecurity AS restricted,
            c.relrowsecurity AND c.relforcerowsecurity AS protected,
            ARRAY(SELECT a.attname::text FROM pg_catalog.pg_attribute a
                  WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped) AS columns,
            ARRAY(SELECT p FROM unnest($4::text[]) p
                  WHERE has_table_privilege('public', c.oid, p)
                     OR p = ANY($5) AND has_any_column_privilege('public', c.oid, p)) AS public_any,
            ARRAY(SELECT p FROM unnest($4::text[]) p
                  WHERE has_table_privilege(t.oid, c.oid, p)) AS tenant_table,
            ARRAY(SELECT p FROM unnest($4::text[]) p
                  WHERE has_table_privilege(t.oid, c.oid, p)
                     OR p = ANY($5) AND has_any_column_privilege(t.oid, c.oid, p)) AS tenant_any,
            ARRAY(SELECT a.attname::text FROM pg_catalog.pg_attribute a
                  WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                    AND has_column_privilege(t.oid, c.oid, a.attnum, 'SELECT')) AS tenant_select,
            ARRAY(SELECT a.attname::text FROM pg_catalog.pg_attribute a
                  WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                    AND has_column_privilege(t.oid, c.oid, a.attnum, 'UPDATE')) AS tenant_update,
            ARRAY(SELECT p FROM unnest($4::text[]) p
                  WHERE has_table_privilege(i.oid, c.oid, p)) AS identity_table,
            ARRAY(SELECT p FROM unnest($4::text[]) p
                  WHERE has_table_privilege(i.oid, c.oid, p)
                     OR p = ANY($5) AND has_any_column_privilege(i.oid, c.oid, p)) AS identity_any,
            ARRAY(SELECT a.attname::text FROM pg_catalog.pg_attribute a
                  WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                    AND has_column_privilege(i.oid, c.oid, a.attnum, 'SELECT')) AS identity_select,
            ARRAY(SELECT a.attname::text FROM pg_catalog.pg_attribute a
                  WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
                    AND has_column_privilege(i.oid, c.oid, a.attnum, 'UPDATE')) AS identity_update
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_catalog.pg_roles t ON t.rolname = $2
        JOIN pg_catalog.pg_roles i ON i.rolname = $3
        WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
        "#,
    )
    .bind(schema.as_str())
    .bind(rule.tenant_role())
    .bind(rule.identity_role())
    .bind([
        "SELECT",
        "INSERT",
        "UPDATE",
        "DELETE",
        "TRUNCATE",
        "REFERENCES",
        "TRIGGER",
        "MAINTAIN",
    ])
    .bind(["SELECT", "INSERT", "UPDATE", "REFERENCES"])
    .fetch_all(&mut *conn)
    .await
    .map_err(map_pg_err)?;
    let mut tables = BTreeMap::new();
    for row in rows {
        tables.insert(
            row.try_get("name").map_err(map_pg_err)?,
            decode_table(&row).map_err(map_pg_err)?,
        );
    }

    let rows = sqlx::query(
        r#"
        SELECT
            c.relname::text AS table_name,
            p.polname::text AS name,
            p.polpermissive AND p.polcmd = '*' AND p.polwithcheck IS NULL AS plain,
            ARRAY(SELECT CASE WHEN r = 0 THEN 'public' ELSE pg_get_userbyid(r)::text END
                  FROM unnest(p.polroles) r) AS roles,
            obj_description(p.oid, 'pg_policy') AS mark,
            encode(sha256(convert_to(COALESCE(pg_get_expr(p.polqual, p.polrelid), ''), 'UTF8')),
                   'hex') AS digest
        FROM pg_catalog.pg_policy p
        JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1
        "#,
    )
    .bind(schema.as_str())
    .fetch_all(conn)
    .await
    .map_err(map_pg_err)?;
    for row in rows {
        let table: String = row.try_get("table_name").map_err(map_pg_err)?;
        if let Some(observed) = tables.get_mut(&table) {
            observed
                .policies
                .push(decode_policy(&row).map_err(map_pg_err)?);
        }
    }
    Ok(tables)
}

fn decode_table(row: &PgRow) -> Result<Observed, sqlx::Error> {
    Ok(Observed {
        owner: row.try_get("owner")?,
        part_of: row.try_get("part_of")?,
        restricted: row.try_get("restricted")?,
        protected: row.try_get("protected")?,
        columns: row.try_get("columns")?,
        public_any: row.try_get("public_any")?,
        tenant: Held {
            table: row.try_get("tenant_table")?,
            any: row.try_get("tenant_any")?,
            select: row.try_get("tenant_select")?,
            update: row.try_get("tenant_update")?,
        },
        identity: Held {
            table: row.try_get("identity_table")?,
            any: row.try_get("identity_any")?,
            select: row.try_get("identity_select")?,
            update: row.try_get("identity_update")?,
        },
        policies: Vec::new(),
    })
}

fn decode_policy(row: &PgRow) -> Result<ObservedPolicy, sqlx::Error> {
    Ok(ObservedPolicy {
        name: row.try_get("name")?,
        plain: row.try_get("plain")?,
        roles: row.try_get("roles")?,
        mark: row.try_get("mark")?,
        digest: row.try_get("digest")?,
    })
}
