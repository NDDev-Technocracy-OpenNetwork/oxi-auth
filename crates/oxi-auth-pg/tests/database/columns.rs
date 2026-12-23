//! Rights on single columns, hidden columns, and row rules for a table without `tenant_id`, on
//! small tables of their own.

use sqlx::PgPool;
use uuid::Uuid;

use super::releases::{LATER, Next, access};
use super::support::{Database, Target, code, run};
use crate::db::{AuthTx, Tenant};
use crate::{AuthDb, DEFAULT_LOCK_WAIT, Rights, Table};

const TABLES_SQL: &str = "
    CREATE TABLE t_person (id uuid PRIMARY KEY, name text NOT NULL);
    CREATE TABLE t_member (
        id uuid PRIMARY KEY, tenant_id uuid NOT NULL, person_id uuid NOT NULL REFERENCES t_person,
        status text NOT NULL DEFAULT 'active', note text
    );
    CREATE TABLE t_pin (
        id uuid PRIMARY KEY, tenant_id uuid NOT NULL, label text NOT NULL, pin_hash text NOT NULL,
        UNIQUE (tenant_id, label)
    );";

const PERSON: Table = Table::new("t_person", Rights::Read, Rights::Edit).related(
    "EXISTS (SELECT FROM t_member m WHERE m.person_id = t_person.id \
     AND m.status <> 'ended' AND m.tenant_id = {tenant})",
);
const MEMBER: Table = Table::new(
    "t_member",
    Rights::Change(&["status", "note"]),
    Rights::Edit,
);
const PIN: Table = Table::new("t_pin", Rights::Edit, Rights::Edit)
    .hiding(&["pin_hash"], &["id", "tenant_id", "label"]);

fn release() -> Next {
    let mut release = Next::with(&[(LATER, TABLES_SQL)]);
    release.tables.extend([PERSON, MEMBER, PIN]);
    release
}

/// The release after it: a visible column, a hidden one, and one more a tenant may change.
fn next_release() -> Next {
    let mut next = Next::with(&[
        (LATER, TABLES_SQL),
        (
            LATER + 1,
            "ALTER TABLE t_pin ADD COLUMN color text, ADD COLUMN pepper text;
             ALTER TABLE t_member ADD COLUMN remark text;",
        ),
    ]);
    next.tables.extend([
        PERSON,
        Table::new(
            "t_member",
            Rights::Change(&["status", "note", "remark"]),
            Rights::Edit,
        ),
        Table::new("t_pin", Rights::Edit, Rights::Edit).hiding(
            &["pin_hash", "pepper"],
            &["id", "tenant_id", "label", "color"],
        ),
    ]);
    next
}

struct Site {
    target: Target,
    db: AuthDb,
    superuser: PgPool,
    /// Two organizations with one person each, and a person of both.
    a: Uuid,
    b: Uuid,
    database: Database,
}

impl Site {
    async fn start(target: Target) -> Self {
        let database = Database::create().await;
        release()
            .migrate(&database, &target, DEFAULT_LOCK_WAIT)
            .await
            .unwrap();
        let superuser = database.superuser().await;
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        run(
            &superuser,
            format!(
                "SET search_path = auth_reader;
                 INSERT INTO t_person VALUES
                     ('00000000-0000-0000-0000-000000000001', 'in a'),
                     ('00000000-0000-0000-0000-000000000002', 'in b'),
                     ('00000000-0000-0000-0000-000000000003', 'in both');
                 INSERT INTO t_member (id, tenant_id, person_id) VALUES
                     (uuidv7(), '{a}', '00000000-0000-0000-0000-000000000001'),
                     (uuidv7(), '{b}', '00000000-0000-0000-0000-000000000002'),
                     (uuidv7(), '{a}', '00000000-0000-0000-0000-000000000003'),
                     (uuidv7(), '{b}', '00000000-0000-0000-0000-000000000003');"
            ),
        )
        .await;
        let db = database.connect(&target).await.unwrap().db().clone();
        db.verify_release(release().release()).await.unwrap();
        Self {
            database,
            target,
            db,
            superuser,
            a,
            b,
        }
    }
}

async fn names(tx: &mut AuthTx<'_, Tenant>) -> Vec<String> {
    sqlx::query_scalar("SELECT name FROM t_person ORDER BY name")
        .fetch_all(tx.conn())
        .await
        .unwrap()
}

/// Every statement is refused, each in its own transaction.
async fn refused(site: &Site, statements: &[&'static str]) {
    for sql in statements {
        let mut tx = site.db.tenant_write(site.a).await.unwrap();
        let result = sqlx::raw_sql(*sql).execute(tx.conn()).await;
        assert_eq!(code(result), "42501", "{sql}");
    }
}

#[tokio::test]
async fn tenant_changes_only_the_named_columns_and_adds_nobody() {
    let site = Site::start(Target::reader()).await;
    refused(
        &site,
        &[
            "INSERT INTO t_member (id, tenant_id, person_id) VALUES (uuidv7(),
             NULLIF(current_setting('app.tenant_id'), '')::uuid,
             '00000000-0000-0000-0000-000000000002')",
            "UPDATE t_member SET person_id = '00000000-0000-0000-0000-000000000002'",
            "UPDATE t_member SET status = 'x', tenant_id = uuidv7()",
            "DELETE FROM t_member",
            "UPDATE t_person SET name = 'x'",
        ],
    )
    .await;

    let mut tx = site.db.tenant_write(site.a).await.unwrap();
    // A row can be locked with a right on one column.
    let locked = sqlx::query("SELECT status FROM t_member FOR UPDATE")
        .fetch_all(tx.conn())
        .await
        .unwrap();
    assert_eq!(locked.len(), 2);
    assert_eq!(names(&mut tx).await, ["in a", "in both"]);
    let ended = sqlx::query("UPDATE t_member SET status = 'ended', note = 'left'")
        .execute(tx.conn())
        .await
        .unwrap();
    assert_eq!(ended.rows_affected(), 2);
    assert!(
        names(&mut tx).await.is_empty(),
        "names outlive a membership"
    );
    tx.commit().await.unwrap();

    let mut tx = site.db.tenant_read(site.b).await.unwrap();
    assert_eq!(names(&mut tx).await, ["in b", "in both"]);
}

#[tokio::test]
async fn tenant_writes_a_secret_and_never_reads_it() {
    let site = Site::start(Target::reader()).await;
    let mut tx = site.db.tenant_write(site.a).await.unwrap();
    for hash in ["first", "second"] {
        sqlx::query(
            "INSERT INTO t_pin (id, tenant_id, label, pin_hash) VALUES (uuidv7(), $1, 'desk', $2)
             ON CONFLICT (tenant_id, label) DO UPDATE SET pin_hash = $2",
        )
        .bind(site.a)
        .bind(hash)
        .execute(tx.conn())
        .await
        .unwrap();
    }
    let labels: Vec<String> = sqlx::query_scalar("SELECT label FROM t_pin")
        .fetch_all(tx.conn())
        .await
        .unwrap();
    assert_eq!(labels, ["desk"]);
    tx.commit().await.unwrap();

    refused(
        &site,
        &[
            "SELECT pin_hash FROM t_pin",
            "SELECT t_pin FROM t_pin",
            "SELECT label FROM t_pin WHERE pin_hash = 'second'",
            "SELECT label FROM t_pin ORDER BY pin_hash",
            "UPDATE t_pin SET label = pin_hash",
            "UPDATE t_pin SET pin_hash = 'x' RETURNING pin_hash",
            "INSERT INTO t_pin SELECT uuidv7(), tenant_id, 'copy', 'x' FROM t_pin
             ON CONFLICT (tenant_id, label) DO UPDATE SET pin_hash = EXCLUDED.pin_hash",
        ],
    )
    .await;

    let mut tx = site.db.identity_read().await.unwrap();
    let hash: String = sqlx::query_scalar("SELECT pin_hash FROM t_pin")
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(hash, "second");
}

#[tokio::test]
async fn condition_of_the_project_also_narrows_related_rows() {
    let mut target = Target::reader();
    target.rule = target
        .rule
        .with_condition("(SELECT current_setting('app.session', true) = 'open')")
        .unwrap();
    let site = Site::start(target).await;
    let mut tx = site.db.tenant_read(site.a).await.unwrap();
    assert!(names(&mut tx).await.is_empty());
    sqlx::raw_sql("SET LOCAL app.session = 'open'")
        .execute(tx.conn())
        .await
        .unwrap();
    assert_eq!(names(&mut tx).await, ["in a", "in both"]);
}

#[tokio::test]
async fn every_deviation_of_a_column_is_named_and_repaired() {
    let site = Site::start(Target::reader()).await;
    let release = release();
    let good = access(&site.superuser).await;
    for (damage, problem) in [
        (
            "GRANT SELECT (pin_hash) ON t_pin TO auth_reader_tenant",
            "t_pin: role 'auth_reader_tenant' must not have SELECT (pin_hash)",
        ),
        (
            "GRANT SELECT ON t_pin TO auth_reader_tenant",
            "must not have SELECT (pin_hash)",
        ),
        (
            "GRANT SELECT (pin_hash) ON t_pin TO PUBLIC",
            "must not have SELECT (pin_hash)",
        ),
        (
            "REVOKE SELECT (label) ON t_pin FROM auth_reader_tenant",
            "lacks SELECT (label)",
        ),
        (
            "GRANT UPDATE (person_id) ON t_member TO auth_reader_tenant",
            "t_member: role 'auth_reader_tenant' must not have UPDATE (person_id)",
        ),
        (
            "GRANT UPDATE ON t_member TO auth_reader_tenant",
            "must not have UPDATE (id, tenant_id, person_id)",
        ),
        (
            "GRANT INSERT ON t_member TO auth_reader_tenant",
            "must not have INSERT",
        ),
        (
            "GRANT INSERT (person_id) ON t_member TO auth_reader_tenant",
            "must not have INSERT",
        ),
        (
            "REVOKE UPDATE (note) ON t_member FROM auth_reader_tenant",
            "lacks UPDATE (note)",
        ),
        (
            "GRANT UPDATE (name) ON t_person TO auth_reader_tenant",
            "t_person: role 'auth_reader_tenant' must not have UPDATE",
        ),
        (
            "ALTER POLICY tenant_isolation ON t_person USING (true)",
            "t_person: the row rule",
        ),
        (
            "REVOKE UPDATE (pin_hash), UPDATE ON t_pin FROM auth_reader_identity",
            "lacks UPDATE",
        ),
    ] {
        run(
            &site.superuser,
            format!("SET search_path = auth_reader; {damage}"),
        )
        .await;
        let err = site
            .db
            .verify_release(release.release())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains(problem), "{damage}: {err}");
        release
            .migrate(&site.database, &site.target, DEFAULT_LOCK_WAIT)
            .await
            .unwrap();
        site.db.verify_release(release.release()).await.unwrap();
        assert_eq!(access(&site.superuser).await, good, "{damage}");
    }

    // Nobody decided who reads the new column.
    run(
        &site.superuser,
        "ALTER TABLE auth_reader.t_pin ADD COLUMN color text",
    )
    .await;
    let undecided = release
        .migrate(&site.database, &site.target, DEFAULT_LOCK_WAIT)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        undecided.contains("neither visible nor hidden") && undecided.contains("color"),
        "{undecided}"
    );
}

#[tokio::test]
async fn older_release_tolerates_new_columns_but_not_an_opened_secret() {
    let site = Site::start(Target::reader()).await;
    let (old, next) = (release(), next_release());
    next.migrate(&site.database, &site.target, DEFAULT_LOCK_WAIT)
        .await
        .unwrap();
    let newer = access(&site.superuser).await;
    site.db.verify_release(old.release()).await.unwrap();
    site.db.verify_release(next.release()).await.unwrap();
    let report = old
        .migrate(&site.database, &site.target, DEFAULT_LOCK_WAIT)
        .await
        .unwrap();
    assert!(
        report.database_is_newer && report.applied.is_empty(),
        "{report:?}"
    );
    assert_eq!(access(&site.superuser).await, newer);

    // A secret only the newer release knows about: that release refuses, the older cannot tell.
    let grant = async |column: &str| {
        run(
            &site.superuser,
            format!("GRANT SELECT ({column}) ON auth_reader.t_pin TO auth_reader_tenant"),
        )
        .await;
    };
    grant("pepper").await;
    site.db.verify_release(old.release()).await.unwrap();
    let err = site
        .db
        .verify_release(next.release())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("SELECT (pepper)"), "{err}");
    grant("pin_hash").await;
    let err = site
        .db
        .verify_release(old.release())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("SELECT (pin_hash)"), "{err}");

    // What the older release needs stays required.
    run(
        &site.superuser,
        "REVOKE SELECT (pin_hash) ON auth_reader.t_pin FROM auth_reader_tenant;
         REVOKE UPDATE (note) ON auth_reader.t_member FROM auth_reader_tenant",
    )
    .await;
    let err = site
        .db
        .verify_release(old.release())
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("lacks UPDATE (note)"), "{err}");
}

/// The lists of the real registry make sense: no column is in both, and nothing is hidden in a
/// table the tenant mode cannot reach at all.
#[test]
fn column_lists_are_consistent() {
    for table in crate::TABLES {
        if let Some(columns) = table.columns {
            assert_ne!(table.tenant, Rights::None, "{}", table.name);
            assert!(!columns.hidden.is_empty(), "{}", table.name);
            for hidden in columns.hidden {
                assert!(!columns.visible.contains(hidden), "{}.{hidden}", table.name);
            }
        }
    }
}
