//! Rights and row rules follow the registry, and every deviation stops the start.

use chrono::Utc;
use oxi_auth_core::AuthError;
use oxi_auth_core::keys::{KeyDomain, KeyState};
use oxi_auth_core::ports::{KeyMetadataStore, SigningKeyMetadata};

use super::support::{
    Database, MIGRATOR, READER_APP, READER_APP_IDENTITY, Target, code, run, tenant,
};
use crate::{Rights, TABLES, migrate};

/// Damage, the object the refusal has to name, and whether `migrate` repairs it.
const DAMAGE: &[(&str, &str, bool)] = &[
    (
        "ALTER TABLE place DISABLE ROW LEVEL SECURITY",
        "place",
        true,
    ),
    (
        "ALTER TABLE passkey NO FORCE ROW LEVEL SECURITY",
        "passkey",
        true,
    ),
    (
        "DROP POLICY tenant_isolation ON membership",
        "membership",
        true,
    ),
    (
        "ALTER POLICY tenant_isolation ON place USING (true)",
        "place",
        true,
    ),
    (
        "ALTER POLICY tenant_isolation ON place TO PUBLIC",
        "place",
        true,
    ),
    (
        "ALTER POLICY tenant_isolation ON place WITH CHECK (true)",
        "place",
        true,
    ),
    (
        "CREATE POLICY extra ON place TO auth_reader_tenant USING (true)",
        "place",
        true,
    ),
    (
        "GRANT UPDATE ON audit_log TO auth_reader_tenant",
        "audit_log",
        true,
    ),
    (
        "GRANT UPDATE (action) ON audit_log TO auth_reader_tenant",
        "audit_log",
        true,
    ),
    (
        "GRANT DELETE ON consent_entry TO PUBLIC",
        "consent_entry",
        true,
    ),
    (
        "GRANT TRUNCATE ON place TO auth_reader_tenant",
        "place",
        true,
    ),
    (
        "GRANT SELECT ON signing_keys TO auth_reader_tenant",
        "signing_keys",
        true,
    ),
    (
        "GRANT DELETE ON _oxi_auth_migrations TO auth_reader_tenant",
        "_oxi_auth_migrations",
        true,
    ),
    (
        "REVOKE SELECT ON _oxi_auth_migrations FROM auth_reader_identity",
        "_oxi_auth_migrations",
        true,
    ),
    (
        "REVOKE INSERT ON place FROM auth_reader_identity",
        "place",
        true,
    ),
    (
        "REVOKE USAGE ON SCHEMA auth_reader FROM auth_reader_tenant",
        "schema auth_reader",
        true,
    ),
    (
        "CREATE TABLE forgotten (tenant_id uuid)",
        "forgotten",
        false,
    ),
    ("CREATE VIEW peek AS SELECT id FROM place", "peek", false),
    ("DROP TABLE totp_pending", "totp_pending", false),
    (
        "DELETE FROM _oxi_auth_migrations",
        "_oxi_auth_migrations",
        false,
    ),
    (
        "UPDATE _oxi_auth_migrations SET checksum = 'x'",
        "_oxi_auth_migrations",
        false,
    ),
];

#[tokio::test]
async fn every_deviation_is_named_and_stops_the_start() {
    let target = Target::reader();
    let mut cases = tokio::task::JoinSet::new();
    for (damage, object, repaired) in DAMAGE {
        let target = target.clone();
        cases.spawn(async move {
            let database = Database::with(&target).await;
            database.connect(&target).await.unwrap().close().await;
            let superuser = database.superuser().await;
            run(
                &superuser,
                format!("SET search_path = auth_reader; {damage}"),
            )
            .await;
            superuser.close().await;

            let err = database.connect(&target).await.unwrap_err().to_string();
            assert!(err.contains(&format!("{object}: ")), "{damage}: {err}");
            assert!(err.contains("oxi-auth-server migrate"), "{damage}: {err}");

            let again = migrate(
                &database.options(MIGRATOR),
                &target.schema,
                &target.rule,
                &target.catalog,
                crate::DEFAULT_LOCK_WAIT,
            )
            .await;
            assert_eq!(again.is_ok(), *repaired, "{damage}: {again:?}");
            assert_eq!(
                database.connect(&target).await.is_ok(),
                *repaired,
                "{damage}"
            );
        });
        // Each case is a database with several pools; the server is shared with other tests.
        if cases.len() >= 6 {
            cases.join_next().await.unwrap().unwrap();
        }
    }
    while let Some(case) = cases.join_next().await {
        case.unwrap();
    }
}

#[tokio::test]
async fn changed_rule_waits_for_the_migration() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let mut changed = target.clone();
    changed.rule = changed.rule.with_setting("app.site_id").unwrap();
    let err = database.connect(&changed).await.unwrap_err().to_string();
    assert!(err.contains("place: the row rule"), "{err}");
    database.migrate(&changed).await;
    database.connect(&changed).await.unwrap();
    assert!(database.connect(&target).await.is_err());
}

#[tokio::test]
async fn ledgers_and_the_journal_are_append_only_for_both_roles() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let ledgers: Vec<&str> = TABLES
        .iter()
        .filter(|table| table.append_only)
        .map(|table| table.name)
        .collect();
    assert_eq!(
        ledgers,
        [
            "consent_document",
            "consent_version",
            "consent_text",
            "consent_entry",
            "audit_log",
            "erasure_person",
            "delegation",
            "delegation_end",
            "subject_receipt",
            "access_key_end",
            "operator_key_end"
        ]
    );
    for (login, role) in [
        (READER_APP, "auth_reader_tenant"),
        (READER_APP_IDENTITY, "auth_reader_identity"),
    ] {
        let pool = database.pool(login, 1).await;
        run(
            &pool,
            format!("SET ROLE {role}; SET search_path = auth_reader"),
        )
        .await;
        for table in ledgers.iter().copied().chain(["_oxi_auth_migrations"]) {
            let column = match table {
                "_oxi_auth_migrations" => "description",
                "operator_key_end" => "reason",
                "consent_version" | "consent_text" | "consent_entry" => "document_id",
                "erasure_person" => "person_id",
                _ => "tenant_id",
            };
            for sql in [
                format!("UPDATE {table} SET {column} = {column}"),
                format!("DELETE FROM {table}"),
                format!("TRUNCATE {table}"),
            ] {
                let result = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
                    .execute(&pool)
                    .await;
                assert_eq!(code(result), "42501", "{role}: {sql}");
            }
        }
    }
}

#[tokio::test]
async fn signing_keys_have_one_active_key_and_belong_to_the_identity_mode() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let insert = "INSERT INTO signing_keys (kid, domain, public_x_b64, state, set_generation)
                  VALUES ($1, $2, 'x', $3, 1)";
    let mut tx = store.db().identity_write().await.unwrap();
    for (kid, domain, state) in [
        ("a1", "access", "active"),
        ("a2", "access", "staged"),
        ("a3", "access", "retired"),
        ("a4", "access", "retired"),
        ("i1", "id", "active"),
    ] {
        sqlx::query(insert)
            .bind(kid)
            .bind(domain)
            .bind(state)
            .execute(tx.conn())
            .await
            .unwrap();
    }
    let second = sqlx::query("UPDATE signing_keys SET state = 'active' WHERE kid = 'a2'")
        .execute(tx.conn())
        .await;
    assert_eq!(code(second), "23505");
    tx.rollback().await.unwrap();

    let id = tenant(&store).await;
    let mut tx = store.db().tenant_read(id).await.unwrap();
    let read = sqlx::query("SELECT kid FROM signing_keys")
        .fetch_all(tx.conn())
        .await;
    assert_eq!(code(read), "42501");
}

#[tokio::test]
async fn known_key_never_changes_its_public_half() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store = database.connect(&target).await.unwrap();
    let key = |public: &str, set_generation| SigningKeyMetadata {
        kid: "k-test-1".to_owned(),
        domain: KeyDomain::AccessJwt,
        public_x_b64: public.repeat(43),
        state: KeyState::Active,
        set_generation,
        created_at: Utc::now(),
        promoted_at: Some(Utc::now()),
        retired_at: None,
        revoked_at: None,
    };
    store.upsert_key_metadata(key("A", 1)).await.unwrap();
    let conflict = store.upsert_key_metadata(key("B", 2)).await;
    assert!(
        matches!(conflict, Err(AuthError::KeyRotationMismatch(_))),
        "{conflict:?}"
    );
}

/// Erasure walks the registry, so a table with data of a person must be marked there.
#[tokio::test]
async fn every_table_that_points_at_a_person_is_marked_personal() {
    let database = Database::with(&Target::reader()).await;
    let pointing: Vec<String> = sqlx::query_scalar(
        r#"
        WITH RECURSIVE personal AS (
            SELECT DISTINCT attrelid AS table_id FROM pg_attribute a
            JOIN pg_class c ON c.oid = a.attrelid
            WHERE c.relnamespace = 'auth_reader'::regnamespace AND c.relkind IN ('r', 'p')
              AND NOT c.relispartition
              AND (a.attname ~ '(person_id|actor_id|on_behalf_of|subject_pseudonym|email_hash)$'
                   -- An event names the person inside its body.
                   OR c.relname IN ('person', 'event_outbox'))
            UNION
            SELECT f.conrelid FROM pg_constraint f JOIN personal p ON p.table_id = f.confrelid
            WHERE f.contype = 'f'
        )
        SELECT c.relname::text FROM personal p JOIN pg_class c ON c.oid = p.table_id ORDER BY 1
        "#,
    )
    .fetch_all(&database.superuser().await)
    .await
    .unwrap();
    let mut marked: Vec<&str> = TABLES
        .iter()
        .filter(|table| table.personal)
        .map(|table| table.name)
        .collect();
    marked.sort_unstable();
    assert_eq!(pointing, marked);
}

/// The organization reads and adds or reaches nothing, and sign-in reads and adds.
#[test]
fn ledger_rights_never_include_a_change() {
    for table in TABLES.iter().filter(|table| table.append_only) {
        let name = table.name;
        assert!(
            matches!(table.tenant, Rights::None | Rights::Append),
            "{name}: {:?}",
            table.tenant
        );
        // Work is handed over and accepted inside one organization. The identity mode only looks
        // for what to end, and has nothing to do with receipts. `access_key_end` and
        // `operator_key_end` allow append in identity mode so post-restore recovery can revoke all
        // pre-backup access keys without ever updating or deleting rows.
        let identity = match name {
            "delegation" => Rights::Read,
            "subject_receipt" => Rights::None,
            _ => Rights::Append,
        };
        assert_eq!(table.identity, identity, "{name}");
    }
}

/// What a sign-in is proved with is written by the tenant mode and never read by it.
#[tokio::test]
async fn secrets_are_hidden_from_the_tenant_mode() {
    let database = Database::with(&Target::reader()).await;
    let readable: Vec<(String, String)> = sqlx::query_as(
        r#"
        SELECT c.relname::text, a.attname::text
        FROM pg_attribute a
        JOIN pg_class c ON c.oid = a.attrelid
        WHERE c.relnamespace = 'auth_reader'::regnamespace AND c.relkind = 'r' AND a.attnum > 0
          AND a.attname ~ '(hash|secret|salt|seed|token)'
          -- How long a token of a service lives.
          AND a.attname <> 'token_secs'
          AND has_column_privilege('auth_reader_tenant', c.oid, a.attnum, 'SELECT')
        ORDER BY 1, 2
        "#,
    )
    .fetch_all(&database.superuser().await)
    .await
    .unwrap();
    assert!(readable.is_empty(), "the tenant mode reads {readable:?}");
}
