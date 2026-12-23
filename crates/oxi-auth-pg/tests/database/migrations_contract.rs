//! Pre-release contract audit of migrations, function security, privilege boundaries, and foreign
//! key indexing against live PostgreSQL 19 `pg_catalog` and `information_schema`.

use std::collections::{BTreeMap, BTreeSet};

use sqlx::{PgPool, Row};

use super::support::{Database, READER_APP, READER_APP_IDENTITY, Target, run};
use crate::{FUNCTIONS, Rights, Rows, TABLES};

/// Foreign keys that intentionally omit a full non-partial covering index.
///
/// Every entry is verified to exist (no stale entries) and must never carry `ON DELETE CASCADE` or
/// `ON UPDATE CASCADE`. Any new unindexed foreign key fails the contract until indexed or justified
/// here.
const DOCUMENTED_UNINDEXED_FKS: &[(&str, &str, &str)] = &[
    (
        "session",
        "session_place",
        "place(tenant_id, id) is immutable and never deleted; session is never queried by place_id, avoiding write amplification on sign-in",
    ),
    (
        "consent_entry",
        "consent_entry_document_id_fkey",
        "consent_document is append-only (never updated or deleted); entries are queried by dossier_id",
    ),
    (
        "consent_entry",
        "consent_entry_document_id_version_language_digest_fkey",
        "consent_text is trigger-enforced immutable (never updated or deleted)",
    ),
    (
        "consent_pending",
        "consent_pending_document_id_version_language_digest_fkey",
        "consent_text is trigger-enforced immutable (never updated or deleted)",
    ),
    (
        "role_assignment",
        "assignment_role",
        "active rows covered by partial index assignment_of_role (WHERE revoked_at IS NULL); role is soft-retired and never deleted",
    ),
    (
        "role_assignment",
        "assignment_place",
        "active rows covered by partial index assignment_at_place (WHERE revoked_at IS NULL); place is never deleted",
    ),
    (
        "role_assignment",
        "assignment_member",
        "active rows covered by partial index assignment_of_member (WHERE revoked_at IS NULL); membership is never deleted",
    ),
    (
        "role_assignment",
        "assignment_service",
        "active rows covered by partial index assignment_of_service (WHERE revoked_at IS NULL AND service_client_id IS NOT NULL); service_client is never deleted",
    ),
    (
        "role_assignment",
        "assignment_author",
        "audit metadata column granted_by; membership is never deleted and assignments are not queried by granted_by",
    ),
    (
        "personal_permission",
        "personal_member",
        "active rows covered by partial index personal_of_member (WHERE revoked_at IS NULL); membership is never deleted",
    ),
    (
        "personal_permission",
        "personal_place",
        "active rows covered by partial index personal_at_place (WHERE revoked_at IS NULL); place is never deleted",
    ),
    (
        "personal_permission",
        "personal_author",
        "audit metadata column granted_by; membership is never deleted and grants are not queried by granted_by",
    ),
    (
        "invitation",
        "invitation_role",
        "open invitations covered by partial index invitation_with_role (WHERE email IS NOT NULL); role is never deleted",
    ),
    (
        "invitation",
        "invitation_accepted_by_fkey",
        "audit metadata column accepted_by; person is never deleted and invitations are not queried by accepted_by",
    ),
    (
        "delegation_subject",
        "subject_head",
        "leading id is PRIMARY KEY (1:1 row); parent delegation is an append-only ledger",
    ),
    (
        "delegation_subject",
        "subject_last_state",
        "leading id is PRIMARY KEY (1:1 row); parent subject_receipt is an append-only ledger",
    ),
    (
        "delegation",
        "delegation_subject_row",
        "subject_id is globally unique UUID indexed by delegation_generation (subject_id, generation); delegation_subject is never deleted",
    ),
    (
        "delegation",
        "delegation_delegator",
        "active delegations are indexed via delegation_subject.subject_of_delegator; delegation is an append-only ledger and membership is never deleted",
    ),
    (
        "delegation",
        "delegation_agent",
        "active delegations are indexed via delegation_subject.subject_of_agent; delegation is an append-only ledger and agent is never deleted",
    ),
    (
        "delegation",
        "delegation_starts",
        "leading subject_id is indexed by delegation_generation; parent subject_receipt is an append-only ledger",
    ),
    (
        "delegation_end",
        "end_delegation",
        "delegation_id is PRIMARY KEY (1:1 row); parent delegation is an append-only ledger",
    ),
    (
        "access_key",
        "key_author",
        "audit metadata column issued_by; membership is never deleted and keys are not queried by issued_by",
    ),
    (
        "access_key_end",
        "key_end_key",
        "leading key_id is indexed by PRIMARY KEY (key_id, reason, works_until); parent access_key is never deleted",
    ),
    (
        "delegation_end",
        "end_next",
        "parent delegation is an append-only ledger; delegation_end is never queried by replaced_by",
    ),
    (
        "subject_receipt",
        "receipt_subject",
        "leading subject_id is indexed by PRIMARY KEY (subject_id, number); delegation_subject is never deleted",
    ),
    (
        "subject_receipt",
        "receipt_follows",
        "leading subject_id is indexed by PRIMARY KEY (subject_id, number); parent subject_receipt is an append-only ledger",
    ),
    (
        "subject_receipt",
        "receipt_delegation",
        "parent delegation is an append-only ledger; receipts are queried by (subject_id, number/command)",
    ),
    (
        "one_time_values",
        "one_time_values_tenant_id_fkey",
        "high-churn ephemeral queue queried by (kind, id_hash), person_id, or expires_at; tenant_access is never deleted",
    ),
    (
        "one_time_codes",
        "one_time_codes_tenant_id_fkey",
        "high-churn ephemeral queue queried by id_hash, person_id, or expires_at; tenant_access is never deleted",
    ),
    (
        "exchanged_session",
        "exchanged_session_tenant_id_fkey",
        "migration-only ledger queried by fingerprint, person_id, session_id, or old_expires_at; tenant_access is never deleted",
    ),
];

/// Owned test harness keeping `database` last so pools close before the test DB is dropped.
struct CatalogHarness {
    target: Target,
    superuser: PgPool,
    database: Database,
}

impl CatalogHarness {
    async fn migrated() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let superuser = database.superuser().await;
        Self {
            target,
            superuser,
            database,
        }
    }

    async fn close(self) {
        self.superuser.close().await;
        drop(self.database);
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CatalogSnapshot {
    migrations: Vec<(i64, Vec<u8>)>,
    relations: Vec<(String, String, bool, bool)>,
    policies: Vec<(String, String, Vec<String>, String)>,
    functions: Vec<(String, bool, Vec<String>, Option<String>)>,
    indexes: Vec<(String, String, bool)>,
    table_grants: Vec<(String, String, String)>,
    column_grants: Vec<(String, String, String, String)>,
}

async fn snapshot_catalog(pool: &PgPool, schema: &str) -> CatalogSnapshot {
    let migrations: Vec<(i64, Vec<u8>)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT version, checksum FROM {schema}._oxi_auth_migrations ORDER BY version"
    )))
    .fetch_all(pool)
    .await
    .unwrap();

    let relations: Vec<(String, String, bool, bool)> = sqlx::query_as(
        r#"
        SELECT c.relname::text, c.relkind::text, c.relrowsecurity, c.relforcerowsecurity
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
        ORDER BY 1
        "#,
    )
    .bind(schema)
    .fetch_all(pool)
    .await
    .unwrap();

    let policies: Vec<(String, String, Vec<String>, String)> = sqlx::query_as(
        r#"
        SELECT c.relname::text, p.polname::text,
               ARRAY(SELECT CASE WHEN r = 0 THEN 'public' ELSE pg_get_userbyid(r)::text END
                     FROM unnest(p.polroles) r ORDER BY 1),
               COALESCE(pg_get_expr(p.polqual, p.polrelid), '')
        FROM pg_catalog.pg_policy p
        JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1
        ORDER BY 1, 2
        "#,
    )
    .bind(schema)
    .fetch_all(pool)
    .await
    .unwrap();

    let functions: Vec<(String, bool, Vec<String>, Option<String>)> = sqlx::query_as(
        r#"
        SELECT format('%I(%s)', p.proname, pg_get_function_identity_arguments(p.oid)),
               p.prosecdef,
               COALESCE(p.proconfig, ARRAY[]::text[]),
               obj_description(p.oid, 'pg_proc')
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = $1
        ORDER BY 1
        "#,
    )
    .bind(schema)
    .fetch_all(pool)
    .await
    .unwrap();

    let indexes: Vec<(String, String, bool)> = sqlx::query_as(
        r#"
        SELECT t.relname::text, ix.relname::text, i.indisvalid AND i.indisready
        FROM pg_catalog.pg_index i
        JOIN pg_catalog.pg_class t ON t.oid = i.indrelid
        JOIN pg_catalog.pg_class ix ON ix.oid = i.indexrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = $1
        ORDER BY 1, 2
        "#,
    )
    .bind(schema)
    .fetch_all(pool)
    .await
    .unwrap();

    let table_grants: Vec<(String, String, String)> = sqlx::query_as(
        r#"
        SELECT grantee::text, table_name::text, privilege_type::text
        FROM information_schema.role_table_grants
        WHERE table_schema = $1
        ORDER BY 1, 2, 3
        "#,
    )
    .bind(schema)
    .fetch_all(pool)
    .await
    .unwrap();

    let column_grants: Vec<(String, String, String, String)> = sqlx::query_as(
        r#"
        SELECT grantee::text, table_name::text, column_name::text, privilege_type::text
        FROM information_schema.role_column_grants
        WHERE table_schema = $1
        ORDER BY 1, 2, 3, 4
        "#,
    )
    .bind(schema)
    .fetch_all(pool)
    .await
    .unwrap();

    CatalogSnapshot {
        migrations,
        relations,
        policies,
        functions,
        indexes,
        table_grants,
        column_grants,
    }
}

/// 1) Re-running the migrator on an already-migrated schema applies zero migrations and leaves the
/// entire live catalog identical.
#[tokio::test]
async fn migrator_rerun_is_idempotent() {
    let target = Target::reader();
    let database = Database::create().await;

    let first = database.migrate(&target).await;
    assert!(
        !first.applied.is_empty(),
        "initial migration must apply schema files"
    );
    assert!(!first.database_is_newer);
    assert!(first.unmentioned_permissions.is_empty());

    let superuser = database.superuser().await;
    let before = snapshot_catalog(&superuser, target.schema.as_str()).await;

    let second = database.migrate(&target).await;
    assert!(
        second.applied.is_empty(),
        "second migrate must not reapply migrations: {:?}",
        second.applied
    );
    assert!(!second.database_is_newer);
    assert!(second.unmentioned_permissions.is_empty());

    let third = database.migrate(&target).await;
    assert!(third.applied.is_empty());
    assert!(!third.database_is_newer);

    let after = snapshot_catalog(&superuser, target.schema.as_str()).await;
    assert_eq!(before, after, "idempotent rerun must not mutate catalog");

    database.connect(&target).await.unwrap().close().await;
    superuser.close().await;
}

/// 2) Every `SECURITY DEFINER` function (and every module function in `pg_proc`) explicitly pins
/// `search_path = <schema>, pg_temp`, revokes `PUBLIC EXECUTE`, and grants `EXECUTE` strictly per
/// `FUNCTIONS`.
#[tokio::test]
async fn every_module_function_pins_search_path_and_denies_public_execute() {
    let harness = CatalogHarness::migrated().await;
    let schema = harness.target.schema.as_str();
    let tenant_role = harness.target.rule.tenant_role();
    let identity_role = harness.target.rule.identity_role();

    let rows = sqlx::query(
        r#"
        SELECT
            p.proname::text AS name,
            format('%I(%s)', p.proname, pg_get_function_identity_arguments(p.oid)) AS signature,
            p.prosecdef AS secdef,
            COALESCE(p.proconfig, ARRAY[]::text[]) AS proconfig,
            obj_description(p.oid, 'pg_proc') AS comment,
            EXISTS (
                SELECT FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
                WHERE a.grantee = 0
            ) AS acl_has_public,
            has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec,
            has_function_privilege($2, p.oid, 'EXECUTE') AS tenant_exec,
            has_function_privilege($3, p.oid, 'EXECUTE') AS identity_exec,
            has_function_privilege($4, p.oid, 'EXECUTE') AS app_login_exec,
            has_function_privilege($5, p.oid, 'EXECUTE') AS identity_login_exec
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        WHERE n.nspname = $1
        ORDER BY p.proname, p.oid
        "#,
    )
    .bind(schema)
    .bind(tenant_role)
    .bind(identity_role)
    .bind(READER_APP)
    .bind(READER_APP_IDENTITY)
    .fetch_all(&harness.superuser)
    .await
    .unwrap();

    assert!(
        !rows.is_empty(),
        "module schema must contain registered functions"
    );

    let expected_path = format!("{schema},pg_temp");
    let mut seen_secdef = BTreeSet::new();
    let mut seen_all = BTreeSet::new();

    for row in &rows {
        let name: String = row.get("name");
        seen_all.insert(name.clone());
        let signature: String = row.get("signature");
        let secdef: bool = row.get("secdef");
        let proconfig: Vec<String> = row.get("proconfig");
        let comment: Option<String> = row.get("comment");
        let acl_has_public: bool = row.get("acl_has_public");
        let public_exec: bool = row.get("public_exec");
        let tenant_exec: bool = row.get("tenant_exec");
        let identity_exec: bool = row.get("identity_exec");
        let app_login_exec: bool = row.get("app_login_exec");
        let identity_login_exec: bool = row.get("identity_login_exec");

        let search_path = proconfig
            .iter()
            .find_map(|entry| entry.strip_prefix("search_path="))
            .map(|value| value.replace(['"', ' '], ""));
        assert_eq!(
            search_path.as_deref(),
            Some(expected_path.as_str()),
            "function {signature} (secdef={secdef}) must explicitly set search_path={schema}, pg_temp; proconfig={proconfig:?}"
        );

        assert!(
            !acl_has_public && !public_exec,
            "function {signature} (secdef={secdef}) must not grant EXECUTE to PUBLIC"
        );
        assert!(
            !app_login_exec && !identity_login_exec,
            "function {signature} must not be directly executable by raw logins without SET ROLE"
        );

        if secdef {
            assert!(
                seen_secdef.insert(name.clone()),
                "duplicate SECURITY DEFINER function name {name}"
            );
            let spec = FUNCTIONS
                .iter()
                .find(|registered| registered.name == name)
                .unwrap_or_else(|| {
                    panic!(
                        "SECURITY DEFINER function {signature} is missing from schema::FUNCTIONS"
                    )
                });
            assert_eq!(
                tenant_exec, spec.tenant,
                "SECURITY DEFINER function {signature} tenant EXECUTE mismatch"
            );
            assert_eq!(
                identity_exec, spec.identity,
                "SECURITY DEFINER function {signature} identity EXECUTE mismatch"
            );
            if spec.tenant {
                let expected_comment = format!("reads {}", harness.target.rule.setting());
                assert_eq!(
                    comment.as_deref(),
                    Some(expected_comment.as_str()),
                    "tenant-callable SECURITY DEFINER function {signature} must record setting comment"
                );
            }
        } else {
            assert!(
                !tenant_exec && !identity_exec,
                "non-SECURITY DEFINER trigger/helper function {signature} must not grant EXECUTE to working roles"
            );
        }
    }

    let registered_secdef: BTreeSet<String> = FUNCTIONS
        .iter()
        .map(|function| function.name.to_owned())
        .collect();
    assert_eq!(
        seen_secdef, registered_secdef,
        "live SECURITY DEFINER functions must match schema::FUNCTIONS exactly"
    );
    for required_fn in [
        "audit_rotate",
        "hold_people",
        "rollback_imported_people",
        "oxi_auth_forbid_append_only_mutation",
        "oxi_auth_forbid_recreating_erased_person",
    ] {
        assert!(
            seen_all.contains(required_fn),
            "expected module function {required_fn} to be present and audited in pg_proc"
        );
    }

    // Confirm trigger-enforced immutability on consent tables still fires even with PUBLIC EXECUTE
    // revoked on `oxi_auth_forbid_append_only_mutation`.
    run(
        &harness.superuser,
        format!(
            "SET search_path = {schema};
             INSERT INTO consent_document (id, code)
             VALUES ('00000000-0000-0000-0000-000000000010', 'tos');
             INSERT INTO consent_version (document_id, number, label, in_force_from, accept_again)
             VALUES ('00000000-0000-0000-0000-000000000010', 1, 'v1', now(), false);"
        ),
    )
    .await;
    let blocked = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "DELETE FROM {schema}.consent_version WHERE document_id = '00000000-0000-0000-0000-000000000010'"
    )))
    .execute(&harness.superuser)
    .await;
    let err = blocked.unwrap_err().to_string();
    assert!(
        err.contains("forbids UPDATE or DELETE"),
        "append-only trigger must still fire after revoking PUBLIC EXECUTE: {err}"
    );

    harness.close().await;
}

/// 3) Neither `auth_tenant` nor `PUBLIC` (nor raw logins) have any privilege leaks on secret
/// tables, hidden columns, sequences, or schema, and startup/migration verification catches and
/// repairs `PUBLIC` drift even on tables where both working roles hold the same privilege.
#[tokio::test]
async fn secret_tables_and_columns_have_zero_leaks_to_tenant_or_public() {
    let harness = CatalogHarness::migrated().await;
    let schema = harness.target.schema.as_str();
    let tenant_role = harness.target.rule.tenant_role();
    let identity_role = harness.target.rule.identity_role();

    // Schema privileges: PUBLIC must have neither USAGE nor CREATE; working roles USAGE only.
    let (pub_usage, pub_create, tenant_create, identity_create): (bool, bool, bool, bool) =
        sqlx::query_as(
            r#"
            SELECT
                has_schema_privilege('public', n.oid, 'USAGE'),
                has_schema_privilege('public', n.oid, 'CREATE'),
                has_schema_privilege($2, n.oid, 'CREATE'),
                has_schema_privilege($3, n.oid, 'CREATE')
            FROM pg_catalog.pg_namespace n
            WHERE n.nspname = $1
            "#,
        )
        .bind(schema)
        .bind(tenant_role)
        .bind(identity_role)
        .fetch_one(&harness.superuser)
        .await
        .unwrap();
    assert!(
        !pub_usage && !pub_create,
        "PUBLIC must not hold USAGE or CREATE on module schema"
    );
    assert!(
        !tenant_create && !identity_create,
        "working roles must not hold CREATE on module schema"
    );

    // Sequences (e.g. event_outbox identity sequence): PUBLIC and raw logins must have zero rights.
    let leaky_sequences: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT c.relname::text
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relkind = 'S'
          AND (
              has_sequence_privilege('public', c.oid, 'USAGE')
              OR has_sequence_privilege('public', c.oid, 'SELECT')
              OR has_sequence_privilege('public', c.oid, 'UPDATE')
              OR has_sequence_privilege($2, c.oid, 'USAGE')
              OR has_sequence_privilege($3, c.oid, 'USAGE')
          )
        ORDER BY 1
        "#,
    )
    .bind(schema)
    .bind(READER_APP)
    .bind(READER_APP_IDENTITY)
    .fetch_all(&harness.superuser)
    .await
    .unwrap();
    assert!(
        leaky_sequences.is_empty(),
        "PUBLIC or raw logins hold sequence privileges: {leaky_sequences:?}"
    );

    // PUBLIC must hold zero table/column grants across the entire schema (via both pg_catalog and
    // information_schema).
    let public_rel_privs: Vec<(String, String)> = sqlx::query_as(
        r#"
        SELECT c.relname::text, p
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN unnest(ARRAY[
            'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN'
        ]) AS p
        WHERE n.nspname = $1 AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND (
              has_table_privilege('public', c.oid, p)
              OR (p IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES')
                  AND has_any_column_privilege('public', c.oid, p))
          )
        ORDER BY 1, 2
        "#,
    )
    .bind(schema)
    .fetch_all(&harness.superuser)
    .await
    .unwrap();
    assert!(
        public_rel_privs.is_empty(),
        "PUBLIC holds relation/column privileges in module schema: {public_rel_privs:?}"
    );

    let public_info_grants: Vec<(String, String)> = sqlx::query_as(
        r#"
        SELECT table_name::text, privilege_type::text
        FROM information_schema.role_table_grants
        WHERE table_schema = $1 AND upper(grantee) = 'PUBLIC'
        UNION
        SELECT table_name::text || '.' || column_name::text, privilege_type::text
        FROM information_schema.role_column_grants
        WHERE table_schema = $1 AND upper(grantee) = 'PUBLIC'
        ORDER BY 1, 2
        "#,
    )
    .bind(schema)
    .fetch_all(&harness.superuser)
    .await
    .unwrap();
    assert!(
        public_info_grants.is_empty(),
        "information_schema reports PUBLIC grants: {public_info_grants:?}"
    );

    // Every secret / Rights::None table must grant zero privileges to tenant role and raw logins.
    let closed_tables: Vec<&str> = TABLES
        .iter()
        .filter(|table| table.tenant == Rights::None)
        .map(|table| table.name)
        .chain(["_oxi_auth_migrations"])
        .collect();
    for required_secret_table in [
        "password_credential",
        "screen_pin",
        "totp_active",
        "totp_pending",
        "passkey",
        "signing_keys",
        "contact",
        "external_identity",
        "person_merge",
        "role_template",
        "operator_key",
        "operator_key_end",
        "one_time_values",
        "one_time_codes",
        "used_once",
        "attempt_counts",
        "security_letter",
        "consent_dossier",
        "consent_pending",
        "erasure_base",
        "erasure_step",
        "erasure_recovery",
        "erasure_request",
        "erasure_hold",
        "erasure_book",
        "erasure_step_run",
        "erasure_person",
        "imported_person",
        "exchanged_session",
    ] {
        assert!(
            closed_tables.contains(&required_secret_table),
            "secret table '{required_secret_table}' must be Rights::None for tenant role"
        );
    }

    let closed_leaks: Vec<(String, String, String)> = sqlx::query_as(
        r#"
        SELECT r.role_name, c.relname::text, p
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        CROSS JOIN unnest($2::text[]) AS r (role_name)
        CROSS JOIN unnest(ARRAY[
            'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER', 'MAINTAIN'
        ]) AS p
        WHERE n.nspname = $1 AND c.relname = ANY($3::text[])
          AND (
              has_table_privilege(r.role_name, c.oid, p)
              OR (p IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES')
                  AND has_any_column_privilege(r.role_name, c.oid, p))
          )
        ORDER BY 1, 2, 3
        "#,
    )
    .bind(schema)
    .bind([tenant_role, "public", READER_APP, READER_APP_IDENTITY])
    .bind(&closed_tables)
    .fetch_all(&harness.superuser)
    .await
    .unwrap();
    assert!(
        closed_leaks.is_empty(),
        "closed/secret tables leaked privileges: {closed_leaks:?}"
    );

    // Every hidden column in TABLES must have zero SELECT for tenant role (and zero UPDATE/INSERT
    // on session refresh/binding secrets), verified through both pg_catalog and information_schema.
    let mut expected_hidden: BTreeSet<(String, String)> = BTreeSet::new();
    for table in TABLES {
        if let Some(columns) = table.columns {
            for &col in columns.hidden {
                expected_hidden.insert((table.name.to_owned(), col.to_owned()));
            }
        }
    }
    for required_hidden in [
        ("session", "refresh_salt"),
        ("session", "sender_binding_hash"),
        ("session", "refresh_counter"),
        ("session", "refresh_retries"),
        ("session", "rotated_at"),
        ("invitation", "token_hash"),
        ("trusted_computer", "token_hash"),
        ("access_key", "digest"),
        ("person", "merged_into"),
    ] {
        assert!(
            expected_hidden.contains(&(required_hidden.0.to_owned(), required_hidden.1.to_owned())),
            "secret column {}.{} must be listed as hidden in schema::TABLES",
            required_hidden.0,
            required_hidden.1
        );
    }

    for (table, column) in &expected_hidden {
        let can_select: bool = sqlx::query_scalar(
            r#"
            SELECT has_column_privilege($2, c.oid, $3, 'SELECT')
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = $1 AND c.relname = $4
            "#,
        )
        .bind(schema)
        .bind(tenant_role)
        .bind(column)
        .bind(table)
        .fetch_one(&harness.superuser)
        .await
        .unwrap();
        assert!(
            !can_select,
            "tenant role must not SELECT hidden column {table}.{column}"
        );

        let info_select: i64 = sqlx::query_scalar(
            r#"
            SELECT count(*)
            FROM information_schema.role_column_grants
            WHERE table_schema = $1 AND table_name = $2 AND column_name = $3
              AND grantee = $4 AND privilege_type = 'SELECT'
            "#,
        )
        .bind(schema)
        .bind(table)
        .bind(column)
        .bind(tenant_role)
        .fetch_one(&harness.superuser)
        .await
        .unwrap();
        assert_eq!(
            info_select, 0,
            "information_schema reports SELECT on hidden column {table}.{column} for {tenant_role}"
        );
    }

    // Session refresh secrets must not be writable by the tenant role either.
    for col in [
        "refresh_salt",
        "sender_binding_hash",
        "dpop_jkt",
        "refresh_counter",
        "refresh_retries",
        "rotated_at",
    ] {
        let can_write: bool = sqlx::query_scalar(
            r#"
            SELECT has_column_privilege($2, c.oid, $3, 'INSERT')
                OR has_column_privilege($2, c.oid, $3, 'UPDATE')
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = $1 AND c.relname = 'session'
            "#,
        )
        .bind(schema)
        .bind(tenant_role)
        .bind(col)
        .fetch_one(&harness.superuser)
        .await
        .unwrap();
        assert!(
            !can_write,
            "tenant role must not INSERT or UPDATE session.{col}"
        );
    }

    // Pattern guard: no column matching secret naming patterns may be SELECT-able by tenant/PUBLIC.
    // `service_client.token_secs` is an integer lifetime setting, not a secret token value.
    let secret_pattern_leaks: Vec<(String, String)> = sqlx::query_as(
        r#"
        SELECT c.relname::text, a.attname::text
        FROM pg_catalog.pg_attribute a
        JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped
          AND a.attname ~ '(hash|secret|salt|seed|token|password|pin)'
          AND NOT (c.relname = 'service_client' AND a.attname = 'token_secs')
          AND (
              has_column_privilege($2, c.oid, a.attnum, 'SELECT')
              OR has_column_privilege('public', c.oid, a.attnum, 'SELECT')
          )
        ORDER BY 1, 2
        "#,
    )
    .bind(schema)
    .bind(tenant_role)
    .fetch_all(&harness.superuser)
    .await
    .unwrap();
    assert!(
        secret_pattern_leaks.is_empty(),
        "secret-named columns are readable by tenant or PUBLIC: {secret_pattern_leaks:?}"
    );

    // Every non-Release table must enforce ENABLE + FORCE ROW LEVEL SECURITY, and no RLS policy
    // anywhere in the schema may target PUBLIC.
    let unprotected: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT c.relname::text
        FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND c.relkind IN ('r', 'p') AND NOT c.relispartition
          AND c.relname = ANY($2::text[])
          AND NOT (c.relrowsecurity AND c.relforcerowsecurity)
        ORDER BY 1
        "#,
    )
    .bind(schema)
    .bind(
        TABLES
            .iter()
            .filter(|table| table.rows != Rows::Release)
            .map(|table| table.name)
            .collect::<Vec<_>>(),
    )
    .fetch_all(&harness.superuser)
    .await
    .unwrap();
    assert!(
        unprotected.is_empty(),
        "tables missing ENABLE + FORCE RLS: {unprotected:?}"
    );

    let public_policies: Vec<(String, String)> = sqlx::query_as(
        r#"
        SELECT c.relname::text, p.polname::text
        FROM pg_catalog.pg_policy p
        JOIN pg_catalog.pg_class c ON c.oid = p.polrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = $1 AND 0 = ANY(p.polroles)
        ORDER BY 1, 2
        "#,
    )
    .bind(schema)
    .fetch_all(&harness.superuser)
    .await
    .unwrap();
    assert!(
        public_policies.is_empty(),
        "RLS policies must never apply to PUBLIC: {public_policies:?}"
    );

    // Startup verification and migrator repair must detect PUBLIC privilege drift even on tables
    // where both tenant and identity roles already hold the exact same privilege.
    let db = harness.database.connect(&harness.target).await.unwrap();
    for (damage, expected_object) in [
        (
            format!("GRANT SELECT ON {schema}.place TO PUBLIC"),
            "place: PUBLIC must not have SELECT".to_owned(),
        ),
        (
            format!("GRANT SELECT, INSERT ON {schema}.audit_log TO PUBLIC"),
            "audit_log: PUBLIC must not have SELECT, INSERT".to_owned(),
        ),
        (
            format!("GRANT SELECT (id, person_id) ON {schema}.session TO PUBLIC"),
            "session: PUBLIC must not have SELECT".to_owned(),
        ),
        (
            format!("GRANT USAGE ON SCHEMA {schema} TO PUBLIC"),
            "is not safe".to_owned(),
        ),
    ] {
        run(&harness.superuser, &damage).await;
        let err = db
            .verify_readiness()
            .await
            .expect_err(&format!("verify must refuse after: {damage}"))
            .to_string();
        assert!(
            err.contains(&expected_object),
            "{damage}: expected error naming '{expected_object}', got: {err}"
        );
        harness.database.migrate(&harness.target).await;
        db.verify_readiness()
            .await
            .unwrap_or_else(|e| panic!("migrate must repair '{damage}': {e}"));
        let pub_schema_open: bool = sqlx::query_scalar(
            r#"
            SELECT has_schema_privilege('public', n.oid, 'USAGE')
                OR has_schema_privilege('public', n.oid, 'CREATE')
            FROM pg_catalog.pg_namespace n
            WHERE n.nspname = $1
            "#,
        )
        .bind(schema)
        .fetch_one(&harness.superuser)
        .await
        .unwrap();
        assert!(
            !pub_schema_open,
            "migrate must revoke PUBLIC schema privileges after '{damage}'"
        );
    }
    db.close().await;

    harness.close().await;
}

/// 4) Every foreign key in the schema is either covered by a valid leading-column B-tree index
/// (full, or partial exclusively on `IS NOT NULL` of FK columns) or explicitly justified in
/// `DOCUMENTED_UNINDEXED_FKS`. Any `ON DELETE CASCADE` or `ON UPDATE CASCADE` foreign key MUST be
/// covered by an index with zero exceptions.
#[tokio::test]
async fn foreign_keys_are_indexed_or_explicitly_documented() {
    let harness = CatalogHarness::migrated().await;
    let schema = harness.target.schema.as_str();

    // Load all foreign key constraints in the schema.
    let fk_rows = sqlx::query(
        r#"
        SELECT
            c.conname::text AS constraint_name,
            rel.relname::text AS table_name,
            parent.relname::text AS parent_table,
            c.conkey AS conkey,
            ARRAY(
                SELECT a.attname::text
                FROM unnest(c.conkey) WITH ORDINALITY AS k(attnum, ord)
                JOIN pg_catalog.pg_attribute a
                  ON a.attrelid = c.conrelid AND a.attnum = k.attnum
                ORDER BY k.ord
            ) AS fk_columns,
            c.confdeltype::text AS on_delete,
            c.confupdtype::text AS on_update
        FROM pg_catalog.pg_constraint c
        JOIN pg_catalog.pg_class rel ON rel.oid = c.conrelid
        JOIN pg_catalog.pg_class parent ON parent.oid = c.confrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = rel.relnamespace
        WHERE n.nspname = $1 AND c.contype = 'f'
        ORDER BY rel.relname, c.conname
        "#,
    )
    .bind(schema)
    .fetch_all(&harness.superuser)
    .await
    .unwrap();
    assert!(!fk_rows.is_empty(), "schema must contain foreign keys");

    // Load all valid, ready B-tree indexes in the schema with their leading key columns and
    // predicate (if partial).
    let idx_rows = sqlx::query(
        r#"
        SELECT
            t.relname::text AS table_name,
            ix.relname::text AS index_name,
            ARRAY(
                SELECT k
                FROM unnest(i.indkey::int2[]) WITH ORDINALITY AS u(k, ord)
                WHERE u.ord <= i.indnkeyatts
                ORDER BY u.ord
            ) AS key_attnums,
            pg_get_expr(i.indpred, i.indrelid) AS predicate
        FROM pg_catalog.pg_index i
        JOIN pg_catalog.pg_class t ON t.oid = i.indrelid
        JOIN pg_catalog.pg_class ix ON ix.oid = i.indexrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
        JOIN pg_catalog.pg_am am ON am.oid = ix.relam
        WHERE n.nspname = $1
          AND i.indisvalid AND i.indisready
          AND am.amname = 'btree'
        ORDER BY t.relname, ix.relname
        "#,
    )
    .bind(schema)
    .fetch_all(&harness.superuser)
    .await
    .unwrap();

    #[derive(Debug)]
    struct IndexInfo {
        key_attnums: Vec<i16>,
        predicate: Option<String>,
    }

    let mut indexes_by_table: BTreeMap<String, Vec<IndexInfo>> = BTreeMap::new();
    for row in idx_rows {
        let table: String = row.get("table_name");
        let key_attnums: Vec<i16> = row.get("key_attnums");
        let predicate: Option<String> = row.get("predicate");
        indexes_by_table.entry(table).or_default().push(IndexInfo {
            key_attnums,
            predicate,
        });
    }

    let documented: BTreeMap<(&str, &str), &str> = DOCUMENTED_UNINDEXED_FKS
        .iter()
        .map(|&(table, constraint, reason)| ((table, constraint), reason))
        .collect();
    assert_eq!(
        documented.len(),
        DOCUMENTED_UNINDEXED_FKS.len(),
        "duplicate entries in DOCUMENTED_UNINDEXED_FKS"
    );

    let mut covered_fks: BTreeSet<(String, String)> = BTreeSet::new();
    let mut unindexed_undocumented = Vec::new();
    let mut unindexed_cascades = Vec::new();
    let mut matched_documented: BTreeSet<(String, String)> = BTreeSet::new();

    for row in &fk_rows {
        let constraint: String = row.get("constraint_name");
        let table: String = row.get("table_name");
        let parent: String = row.get("parent_table");
        let conkey: Vec<i16> = row.get("conkey");
        let fk_columns: Vec<String> = row.get("fk_columns");
        let on_delete: String = row.get("on_delete");
        let on_update: String = row.get("on_update");

        let fk_set: BTreeSet<i16> = conkey.iter().copied().collect();
        let covered = indexes_by_table
            .get(&table)
            .into_iter()
            .flatten()
            .any(|idx| {
                if idx.key_attnums.len() < conkey.len() {
                    return false;
                }
                let leading: BTreeSet<i16> =
                    idx.key_attnums[..conkey.len()].iter().copied().collect();
                if leading != fk_set {
                    return false;
                }
                match &idx.predicate {
                    None => true,
                    // A partial predicate requiring only `<fk_col> IS NOT NULL` is still usable for
                    // strict equality lookups on non-NULL foreign keys.
                    Some(pred) => is_fk_not_null_predicate(pred, &fk_columns),
                }
            });

        if covered {
            covered_fks.insert((table.clone(), constraint.clone()));
            continue;
        }

        if on_delete == "c" || on_update == "c" {
            unindexed_cascades.push(format!(
                "{table}.{constraint} ({}) -> {parent} (on_delete={on_delete}, on_update={on_update})",
                fk_columns.join(", ")
            ));
        }

        if documented.contains_key(&(table.as_str(), constraint.as_str())) {
            matched_documented.insert((table, constraint));
        } else {
            unindexed_undocumented.push(format!(
                "{table}.{constraint} ({}) -> {parent}",
                fk_columns.join(", ")
            ));
        }
    }

    assert!(
        unindexed_cascades.is_empty(),
        "CASCADE foreign keys MUST be covered by a valid leading index: {unindexed_cascades:#?}"
    );
    assert!(
        unindexed_undocumented.is_empty(),
        "unindexed foreign keys missing from DOCUMENTED_UNINDEXED_FKS: {unindexed_undocumented:#?}"
    );

    // Ensure every entry in DOCUMENTED_UNINDEXED_FKS corresponds to a live unindexed FK so the
    // allowlist never drifts out of date.
    let stale: Vec<(&str, &str)> = documented
        .keys()
        .copied()
        .filter(|&(t, c)| !matched_documented.contains(&(t.to_owned(), c.to_owned())))
        .collect();
    assert!(
        stale.is_empty(),
        "stale entries in DOCUMENTED_UNINDEXED_FKS (already indexed or removed): {stale:?}"
    );

    // Explicit sanity assertion that critical hot-path FKs are genuinely indexed (never silently
    // moved into the allowlist).
    for (table, constraint) in [
        ("place", "place_parent"),
        ("contact", "contact_person_id_fkey"),
        ("membership", "membership_person_id_fkey"),
        ("password_credential", "password_credential_person_id_fkey"),
        ("external_identity", "external_identity_person_id_fkey"),
        ("passkey", "passkey_person_id_fkey"),
        ("totp_active", "totp_active_person_id_fkey"),
        ("totp_pending", "totp_pending_person_id_fkey"),
        ("session", "session_membership"),
        ("invitation", "invitation_place"),
        ("invitation", "invitation_author"),
        ("one_time_values", "one_time_values_person_id_fkey"),
        ("one_time_codes", "one_time_codes_person_id_fkey"),
        ("security_letter", "security_letter_person_id_fkey"),
        ("security_letter", "security_letter_tenant_id_place_id_fkey"),
        (
            "erasure_request",
            "erasure_request_restart_recovery_id_fkey",
        ),
        ("erasure_hold", "erasure_hold_erasure_id_fkey"),
        ("erasure_book", "erasure_book_erasure_id_fkey"),
        ("erasure_step_run", "erasure_step_run_erasure_id_fkey"),
        ("erasure_step_run", "erasure_step_run_step_name_fkey"),
        ("erasure_person", "erasure_person_erasure_id_fkey"),
        ("service_client", "service_client_tenant_id_fkey"),
        ("access_key", "key_agent"),
        ("access_key", "key_service"),
        ("operator_key_end", "operator_key_end_key_id_fkey"),
        ("person_merge", "person_merge_kept_id_fkey"),
        ("person_merge", "person_merge_gone_id_fkey"),
        ("screen_pin", "screen_pin_person_id_fkey"),
        ("trusted_network", "trusted_network_tenant_id_fkey"),
        ("trusted_computer", "trusted_computer_tenant_id_fkey"),
    ] {
        assert!(
            covered_fks.contains(&(table.to_owned(), constraint.to_owned())),
            "hot-path foreign key {table}.{constraint} must be covered by a valid index"
        );
    }

    harness.close().await;
}

/// Returns true iff every `AND`-conjunct of a PostgreSQL `pg_get_expr(indpred, ...)` predicate is
/// simply `(<col> IS NOT NULL)` where `<col>` is one of the foreign key's own columns.
fn is_fk_not_null_predicate(predicate: &str, fk_columns: &[String]) -> bool {
    let trimmed = predicate.trim();
    if trimmed.is_empty() {
        return false;
    }
    trimmed.split(" AND ").all(|clause| {
        let clause = clause
            .trim()
            .trim_start_matches('(')
            .trim_end_matches(')')
            .trim();
        let Some(col) = clause.strip_suffix(" IS NOT NULL") else {
            return false;
        };
        let col = col.trim().trim_matches('"');
        fk_columns.iter().any(|fk_col| fk_col == col)
    })
}
