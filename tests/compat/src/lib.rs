//! What the previous release relies on in the database, and what a migration took away from it.
//!
//! [`read`] turns the schema into facts, [`breaking`] compares the facts before and after a
//! migration. A fact that disappeared or a rule that became stricter breaks the release that is
//! still running, unless a migration names the object: `-- oxi-auth:expand-contract person.nickname`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use sqlx::{AssertSqlSafe, PgConnection, Row};

/// Mark of a migration that removes something the previous release no longer uses.
pub const MARK: &str = "-- oxi-auth:expand-contract";

/// Facts about one schema.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Contract {
    /// The previous release needs them: losing one breaks it.
    promises: BTreeSet<Fact>,
    /// The previous release has to obey them: a new one on an old table breaks it.
    demands: BTreeSet<Fact>,
    /// Rows of every table. A migration never deletes them.
    rows: BTreeMap<String, i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Fact {
    table: String,
    /// `table` or `table.part`: what a mark names.
    object: String,
    text: String,
}

/// Something that breaks the previous release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breaking {
    pub object: String,
    pub reason: String,
}

impl fmt::Display for Breaking {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.object, self.reason)
    }
}

/// Facts as rows: kind (`promise`, `demand`, or `both`), table, object, text.
const FACTS: &str = r#"
WITH module_table AS (
    SELECT c.oid, c.relname::text AS name, c.relrowsecurity, c.relforcerowsecurity
    FROM pg_catalog.pg_class c
    WHERE c.relnamespace = $1::text::regnamespace AND c.relkind IN ('r', 'p')
), module_column AS (
    SELECT t.name AS table_name, t.name || '.' || a.attname AS object, a.*,
           a.attnotnull AND NOT a.atthasdef AND a.attidentity = '' AS required
    FROM module_table t JOIN pg_catalog.pg_attribute a ON a.attrelid = t.oid
    WHERE a.attnum > 0 AND NOT a.attisdropped
), module_role AS (
    SELECT oid, rolname::text AS name FROM pg_catalog.pg_roles WHERE rolname = ANY($2)
)
SELECT 'promise' AS kind, table_name, object,
       'has type ' || format_type(atttypid, atttypmod) AS text
FROM module_column
UNION ALL SELECT 'promise', table_name, object, 'is never null' FROM module_column WHERE attnotnull
UNION ALL SELECT 'promise', table_name, object, 'may be left out' FROM module_column WHERE NOT required
UNION ALL SELECT 'demand', table_name, object, 'has to be given' FROM module_column WHERE required
UNION ALL
SELECT 'promise', name, name, 'has ENABLE and FORCE ROW LEVEL SECURITY'
FROM module_table WHERE relrowsecurity AND relforcerowsecurity
UNION ALL
SELECT CASE WHEN p.polpermissive THEN 'promise' ELSE 'both' END, t.name, t.name || '.' || p.polname,
       concat_ws(' ', 'row rule', p.polcmd::text,
                 ARRAY(SELECT CASE WHEN r = 0 THEN 'public' ELSE pg_get_userbyid(r)::text END
                       FROM unnest(p.polroles) r)::text,
                 pg_get_expr(p.polqual, p.polrelid), pg_get_expr(p.polwithcheck, p.polrelid))
FROM module_table t JOIN pg_catalog.pg_policy p ON p.polrelid = t.oid
UNION ALL
SELECT 'both', t.name, t.name || '.' || k.conname, pg_get_constraintdef(k.oid)
FROM module_table t JOIN pg_catalog.pg_constraint k ON k.conrelid = t.oid
WHERE k.contype IN ('c', 'f', 'p', 'u', 'x')
UNION ALL
SELECT CASE WHEN i.indisunique THEN 'both' ELSE 'promise' END, t.name,
       t.name || '.' || x.relname, pg_get_indexdef(i.indexrelid)
FROM module_table t
JOIN pg_catalog.pg_index i ON i.indrelid = t.oid
JOIN pg_catalog.pg_class x ON x.oid = i.indexrelid
UNION ALL
SELECT 'both', t.name, t.name || '.' || g.tgname, pg_get_triggerdef(g.oid)
FROM module_table t JOIN pg_catalog.pg_trigger g ON g.tgrelid = t.oid WHERE NOT g.tgisinternal
UNION ALL
SELECT 'promise', t.name, t.name, r.name || ' may ' || p
FROM module_table t CROSS JOIN module_role r
CROSS JOIN unnest(ARRAY['INSERT', 'DELETE']) p
WHERE has_table_privilege(r.oid, t.oid, p)
UNION ALL
SELECT 'promise', c.table_name, c.object, r.name || ' may ' || p
FROM module_column c CROSS JOIN module_role r CROSS JOIN unnest(ARRAY['SELECT', 'UPDATE']) p
WHERE has_column_privilege(r.oid, c.attrelid, c.attnum, p)
UNION ALL
SELECT 'promise', '', f.proname || '(' || pg_get_function_identity_arguments(f.oid) || ')',
       'returns ' || pg_get_function_result(f.oid)
FROM pg_catalog.pg_proc f WHERE f.pronamespace = $1::text::regnamespace
"#;

/// Read the facts about `schema`. `roles` are the two roles of the module.
pub async fn read(
    conn: &mut PgConnection,
    schema: &str,
    roles: &[&str],
) -> Result<Contract, sqlx::Error> {
    let mut contract = Contract::default();
    let facts = sqlx::query(FACTS)
        .bind(schema)
        .bind(roles)
        .fetch_all(&mut *conn)
        .await?;
    for row in facts {
        let kind: String = row.try_get("kind")?;
        let fact = Fact {
            table: row.try_get("table_name")?,
            object: row.try_get("object")?,
            text: row.try_get("text")?,
        };
        if kind != "promise" {
            contract.demands.insert(fact.clone());
        }
        if kind != "demand" {
            contract.promises.insert(fact);
        }
    }
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT relname::text FROM pg_catalog.pg_class
         WHERE relnamespace = $1::text::regnamespace AND relkind IN ('r', 'p')",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?;
    for table in tables {
        let rows = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT count(*) FROM \"{schema}\".\"{table}\""
        )))
        .fetch_one(&mut *conn)
        .await?;
        contract.rows.insert(table, rows);
    }
    Ok(contract)
}

/// Compare the schema before and after a migration. `marks` are the objects its files name after
/// [`MARK`]: a table, or a part of one like `person.nickname`. A mark that covers nothing is an
/// error too, so none stays behind for the next change.
#[must_use]
pub fn breaking(before: &Contract, after: &Contract, marks: &[String]) -> Vec<Breaking> {
    let mut found = Vec::new();
    for table in before.rows.keys().filter(|t| !after.rows.contains_key(*t)) {
        found.push(Breaking {
            object: table.clone(),
            reason: "the table is gone".to_owned(),
        });
    }
    let kept = |table: &str| table.is_empty() || after.rows.contains_key(table);
    for lost in before.promises.difference(&after.promises) {
        if kept(&lost.table) {
            found.push(Breaking {
                object: lost.object.clone(),
                reason: format!("no longer true: {}", lost.text),
            });
        }
    }
    for new in after.demands.difference(&before.demands) {
        if before.rows.contains_key(&new.table) {
            found.push(Breaking {
                object: new.object.clone(),
                reason: format!("new demand: {}", new.text),
            });
        }
    }
    for (table, rows) in &before.rows {
        if let Some(left) = after.rows.get(table).filter(|left| *left < rows) {
            found.push(Breaking {
                object: table.clone(),
                reason: format!("rows were deleted: {rows} before, {left} after"),
            });
        }
    }

    let covers = |mark: &String, object: &str| {
        object == mark
            || object
                .strip_prefix(mark.as_str())
                .is_some_and(|rest| rest.starts_with('.'))
    };
    let unused: Vec<Breaking> = marks
        .iter()
        .filter(|mark| !found.iter().any(|breaking| covers(mark, &breaking.object)))
        .map(|mark| Breaking {
            object: mark.clone(),
            reason: format!("the mark `{MARK} {mark}` covers nothing"),
        })
        .collect();
    found.retain(|breaking| !marks.iter().any(|mark| covers(mark, &breaking.object)));
    found.extend(unused);
    found
}

/// Objects a migration file names after [`MARK`], one mark per line.
#[must_use]
pub fn marks(sql: &str) -> Vec<String> {
    sql.lines()
        .filter_map(|line| line.trim().strip_prefix(MARK))
        .map(|object| object.trim().to_owned())
        .collect()
}
