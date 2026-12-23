//! Generic query-plan audit on 200,000 people, 300,000 contacts, 260,000 memberships, and 5,000
//! organizations.
//!
//! Run explicitly:
//! `cargo test --locked -p oxi-auth-pg --lib -- database_tests::scale --ignored --nocapture`

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, Utc};
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::clock::{Clock, OsEntropy};
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::delegation::{
    Asker, CommandKey, DelegationOrder, ResultCommand, StateKey, SubjectName,
};
use oxi_auth_core::external::{ExternalAccount, ExternalProfile, ExternalVisit, PersonHere};
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::invitation::NewInvitation;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::one_time::{CodeChannel, CodePurpose, OneTimeCode, OneTimeValue, ReplayGuard};
use oxi_auth_core::people::{NewContact, NewMembership, NewPerson, PersonNow};
use oxi_auth_core::ports::{
    Actor, AgentStore, AttemptStore, AuditStore, ByServer, ContactStore, CredentialStore,
    DelegationStore, FactorStore, InvitationStore, MembershipStore, NewAgent, NewAssignment,
    OneTimeStore, PeopleStore, PlaceSpec, PlaceStore, RoleHolder, RoleStore, SessionStore,
};
use oxi_auth_core::rate_limit::{CountKey, Limit};
use oxi_auth_core::refresh::{RefreshLimits, RefreshRow, RefreshToken};
use oxi_auth_core::rights::{
    Confirmation, ConfirmationRule, Performer, PermissionCatalog, PermissionSpec, Scope,
};
use oxi_auth_core::secret::{SealingKeyRing, SecretString};
use oxi_auth_core::session::{NewSession, RefreshAttempt, RefreshOutcome};
use oxi_auth_core::sign_in::TrustedPlaces;
use oxi_auth_core::totp::{PendingTotpEnrollment, TotpAlgorithm, TotpSecret};
use sqlx::{PgPool, Row};
use tokio::time::sleep;
use uuid::Uuid;

use super::support::{
    Database, PROJECT_APP, READER_APP, READER_APP_IDENTITY, Target, member, run, tenant,
};
use crate::store::{hold_people_here, hold_person_here, require};
use crate::{AuthDb, PgAuthStore};

const CASES_WRITE: &str = "cases.write";
const SITE: &str = "https://target.example";
/// PostgreSQL flushes per-backend pgstat counters at most once per second.
const STAT_FLUSH_WAIT: Duration = Duration::from_millis(1_150);

struct FixedClock(DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct TableStat {
    seq_scan: i64,
    seq_tup_read: i64,
    idx_scan: i64,
    idx_tup_fetch: i64,
}

impl TableStat {
    fn delta(after: Self, before: Self) -> Self {
        Self {
            seq_scan: after.seq_scan - before.seq_scan,
            seq_tup_read: after.seq_tup_read - before.seq_tup_read,
            idx_scan: after.idx_scan - before.idx_scan,
            idx_tup_fetch: after.idx_tup_fetch - before.idx_tup_fetch,
        }
    }

    fn is_zero(self) -> bool {
        self.seq_scan == 0
            && self.seq_tup_read == 0
            && self.idx_scan == 0
            && self.idx_tup_fetch == 0
    }
}

async fn read_stats(superuser: &PgPool) -> BTreeMap<String, TableStat> {
    sqlx::query("SELECT pg_stat_clear_snapshot()")
        .execute(superuser)
        .await
        .unwrap();
    let rows = sqlx::query(
        r#"
        SELECT relname,
               COALESCE(seq_scan, 0) AS seq_scan,
               COALESCE(seq_tup_read, 0) AS seq_tup_read,
               COALESCE(idx_scan, 0) AS idx_scan,
               COALESCE(idx_tup_fetch, 0) AS idx_tup_fetch
        FROM pg_stat_user_tables
        WHERE schemaname = 'auth_reader'
        ORDER BY relname
        "#,
    )
    .fetch_all(superuser)
    .await
    .unwrap();
    rows.into_iter()
        .map(|row| {
            let name: String = row.get("relname");
            let stat = TableStat {
                seq_scan: row.get("seq_scan"),
                seq_tup_read: row.get("seq_tup_read"),
                idx_scan: row.get("idx_scan"),
                idx_tup_fetch: row.get("idx_tup_fetch"),
            };
            (name, stat)
        })
        .collect()
}

fn diff_stats(
    before: &BTreeMap<String, TableStat>,
    after: &BTreeMap<String, TableStat>,
) -> BTreeMap<String, TableStat> {
    let mut diff = BTreeMap::new();
    for (name, after_stat) in after {
        let before_stat = before.get(name).copied().unwrap_or_default();
        let delta = TableStat::delta(*after_stat, before_stat);
        if !delta.is_zero() {
            diff.insert(name.clone(), delta);
        }
    }
    diff
}

struct Finding {
    op: &'static str,
    table: String,
    delta: TableStat,
}

/// Call `op(0)` to populate prepared-statement generic plan cache, wait for pgstat flush, snapshot,
/// call `op(1)` (measured), wait for pgstat flush, snapshot, and check for Seq Scans or bloated
/// index fetches.
async fn measure(
    op_name: &'static str,
    superuser: &PgPool,
    max_idx_fetch: i64,
    findings: &mut Vec<Finding>,
    mut op: impl AsyncFnMut(u8),
) {
    // Warm-up prepares the statement in sqlx and primes PostgreSQL generic plan.
    op(0).await;
    sleep(STAT_FLUSH_WAIT).await;
    let before = read_stats(superuser).await;

    let started = Instant::now();
    op(1).await;
    let elapsed = started.elapsed();

    sleep(STAT_FLUSH_WAIT).await;
    let after = read_stats(superuser).await;
    let deltas = diff_stats(&before, &after);

    let summary: Vec<String> = deltas
        .iter()
        .map(|(tbl, d)| {
            format!(
                "{tbl}(seq:{}/{}, idx:{}/{})",
                d.seq_scan, d.seq_tup_read, d.idx_scan, d.idx_tup_fetch
            )
        })
        .collect();
    println!(
        "{op_name:<34} {:>7.2}ms | {}",
        elapsed.as_secs_f64() * 1000.0,
        if summary.is_empty() {
            "(no table stats)".to_owned()
        } else {
            summary.join(", ")
        }
    );

    for (table, delta) in deltas {
        // Tiny reference tables (`permission_catalog`, `permission_release`, `audit_policy`,
        // `signing_keys`, `event_courier`) naturally fit on 1 page and are scanned directly.
        let tiny_meta = matches!(
            table.as_str(),
            "_oxi_auth_migrations"
                | "permission_catalog"
                | "permission_release"
                | "audit_policy"
                | "signing_keys"
                | "event_courier"
                | "audit_log_rest"
        );
        if !tiny_meta && (delta.seq_tup_read > 0 || delta.idx_tup_fetch > max_idx_fetch) {
            findings.push(Finding {
                op: op_name,
                table,
                delta,
            });
        }
    }
}

/// Bulk-load 200,000 people, 300,000 contacts, 260,000 memberships, 5,000 organizations, plus
/// realistic sessions, factors, roles, delegations, invitations, one-time state, and audit rows.
async fn bulk_load(superuser: &PgPool) {
    let started = Instant::now();
    let sql = r#"
SET session_replication_role = replica;
SET search_path = auth_reader;

-- 4,998 background organizations (target_tenant + other_tenant bring the total to 5,000).
INSERT INTO tenant_access (tenant_id, allow_self_signup)
SELECT ('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid, FALSE
FROM generate_series(1, 4998) AS i;

-- Root place + 2 branches per organization (~15,000 places).
INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name, status)
SELECT ('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       NULL, '{}'::uuid[], 'org', 'Org ' || i, 'active'
FROM generate_series(1, 4998) AS i;

INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name, status)
SELECT ('01900001-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ARRAY[('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid],
       'branch', 'Branch A', 'active'
FROM generate_series(1, 4998) AS i;

INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name, status)
SELECT ('01900002-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ARRAY[('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid],
       'branch', 'Branch B', 'active'
FROM generate_series(1, 4998) AS i;

-- Owner role + Worker role per organization (9,996 roles).
INSERT INTO role (id, tenant_id, name, is_owner, permissions)
SELECT ('01901000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       'Owner', TRUE, '{}'::text[]
FROM generate_series(1, 4998) AS i;

INSERT INTO role (id, tenant_id, name, is_owner, permissions)
SELECT ('01901001-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       'Worker', FALSE, ARRAY['cases.write']
FROM generate_series(1, 4998) AS i;

-- 199,794 background people (plus 206 target/other people = 200,000 total).
-- Last 1,000 are merged into earlier people to populate `person_merged_into`.
INSERT INTO person (id, status, display_name, merged_into)
SELECT ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       CASE WHEN i > 198794 THEN 'merged' ELSE 'active' END,
       'Person ' || i,
       CASE WHEN i > 198794
            THEN ('01910000-0000-7000-8000-' || lpad(to_hex(i - 1000), 12, '0'))::uuid
            ELSE NULL END
FROM generate_series(1, 199794) AS i;

-- 300,000 contacts: 199,794 verified emails + 100,000 verified phones (+ 206 target/other).
INSERT INTO contact (id, person_id, kind, entered, value_key, verified_at, is_primary, use)
SELECT ('01920000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       'email', 'u' || i || '@bulk.example', 'u' || i || '@bulk.example',
       NOW(), TRUE, 'sign_in'
FROM generate_series(1, 199794) AS i;

INSERT INTO contact (id, person_id, kind, entered, value_key, verified_at, is_primary, use)
SELECT ('01920001-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       'phone', '+7701' || lpad(i::text, 7, '0'), '+7701' || lpad(i::text, 7, '0'),
       NOW(), TRUE, 'sign_in'
FROM generate_series(1, 100000) AS i;

-- 260,000 memberships: 199,794 primary + 60,000 secondary (+ 206 target/other = 260,000).
INSERT INTO membership (id, tenant_id, person_id, status)
SELECT ('01930000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       'active'
FROM generate_series(1, 199794) AS i;

INSERT INTO membership (id, tenant_id, person_id, status)
SELECT ('01930001-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex((i % 4998) + 1), 12, '0'))::uuid,
       ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       'active'
FROM generate_series(1, 60000) AS i;

-- 199,794 passwords, 50,000 external identities, 50,000 TOTP, 50,000 passkeys.
INSERT INTO password_credential (person_id, hash)
SELECT ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       '$argon2id$v=19$m=19456,t=2,p=1$bulk$bulk'
FROM generate_series(1, 199794) AS i;

INSERT INTO external_identity (id, person_id, provider_kind, issuer, subject)
SELECT ('01940000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       'google', 'https://accounts.google.com', 'bulk-sub-' || i
FROM generate_series(1, 50000) AS i;

INSERT INTO totp_active (person_id, credential_version, algorithm, encrypted_seed, recovery_code_hashes)
SELECT ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       1, 'SHA1', '{}'::jsonb, '[]'::jsonb
FROM generate_series(1, 50000) AS i;

INSERT INTO passkey (id, person_id, rp_id, credential_id, credential, label)
SELECT ('01950000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       'bulk.example', 'cred-' || i, '{}'::jsonb, 'Key'
FROM generate_series(1, 50000) AS i;

-- 100,000 sessions: 80,000 live + 20,000 expired.
INSERT INTO session (
    id, tenant_id, place_id, membership_id, person_id, origin, platform, client_id,
    person_epoch, membership_epoch, methods, authenticated_at, confirmed_at,
    refresh_salt, rotated_at, created_at, last_seen_at, idle_expires_at, expires_at
)
SELECT ('01960000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01930000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       'https://bulk.example', 'browser', 'web', 1, 1, ARRAY['pwd'],
       NOW() - interval '1 day', NOW() - interval '1 day',
       decode('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex'),
       NOW() - interval '1 hour', NOW() - interval '1 day', NOW() - interval '5 minutes',
       CASE WHEN i <= 80000 THEN NOW() + interval '7 days' ELSE NOW() - interval '1 hour' END,
       CASE WHEN i <= 80000 THEN NOW() + interval '30 days' ELSE NOW() - interval '1 hour' END
FROM generate_series(1, 100000) AS i;

-- 9,996 service clients (2 per org).
INSERT INTO service_client (id, tenant_id, client_id, name)
SELECT ('01970000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       'svc-' || i, 'Service ' || i
FROM generate_series(1, 9996) AS i;

-- Role assignments: 4,998 owners + 95,000 members + 4,998 services; 20,000 personal permissions.
INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, is_owner, place_id)
SELECT ('01980000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01930000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01901000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       TRUE,
       ('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid
FROM generate_series(1, 4998) AS i;

INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, is_owner, place_id)
SELECT ('01980001-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01930000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01901001-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       FALSE,
       ('01900001-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid
FROM generate_series(4999, 99998) AS i;

INSERT INTO role_assignment (id, tenant_id, service_client_id, role_id, is_owner, place_id)
SELECT ('01980002-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01970000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01901001-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       FALSE,
       ('01900001-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid
FROM generate_series(1, 4998) AS i;

INSERT INTO personal_permission (id, tenant_id, membership_id, permission, effect, place_id)
SELECT ('01980003-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01930000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       'cases.write', 'add',
       ('01900001-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid
FROM generate_series(1, 20000) AS i;

-- 9,996 agents, 19,992 active delegations + subjects + receipts.
INSERT INTO agent (id, tenant_id, name, status)
SELECT ('01990000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       'Agent ' || i, 'active'
FROM generate_series(1, 9996) AS i;

INSERT INTO delegation_subject (
    id, tenant_id, place_id, kind, key, last_generation,
    active_delegation_id, active_membership_id, active_agent_id,
    accepted_number, accepted_state
)
SELECT ('01990001-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01900001-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       'case', 'case-' || i, 1,
       ('01990002-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01930000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01990000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       1, decode('101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f', 'hex')
FROM generate_series(1, 19992) AS i;

INSERT INTO delegation (
    id, tenant_id, subject_id, generation, delegator_membership_id, agent_id,
    permissions, issued_at, expires_at
)
SELECT ('01990002-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01990001-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       1,
       ('01930000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01990000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ARRAY['cases.write'], NOW() - interval '1 hour', NOW() + interval '1 day'
FROM generate_series(1, 19992) AS i;

-- 10,000 historical ended delegations so `delegation_end` is exercised via index at scale.
INSERT INTO delegation (
    id, tenant_id, subject_id, generation, delegator_membership_id, agent_id,
    permissions, issued_at, expires_at
)
SELECT ('01990003-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01990001-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       2,
       ('01930000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01990000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ARRAY['cases.write'], NOW() - interval '2 hours', NOW() + interval '1 day'
FROM generate_series(1, 10000) AS i;

INSERT INTO delegation_end (delegation_id, tenant_id, ended_at, reason)
SELECT ('01990003-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       NOW() - interval '1 hour', 'revoked'
FROM generate_series(1, 10000) AS i;

INSERT INTO subject_receipt (
    subject_id, number, tenant_id, command, result, actor_kind, actor_id,
    delegation_id, on_behalf_of, accepted_at
)
SELECT ('01990001-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       1,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       decode(lpad(to_hex(i), 64, '0'), 'hex'),
       decode('101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f', 'hex'),
       'agent',
       ('01990000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01990002-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01910000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       NOW() - interval '30 minutes'
FROM generate_series(1, 19992) AS i;

-- 20,000 invitations: 10,000 open + 10,000 expired with non-null email.
INSERT INTO invitation (
    id, tenant_id, place_id, email, locale, role_id, token_hash, invited_by, expires_at
)
SELECT ('019a0000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01900001-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       'inv' || i || '@bulk.example', 'en',
       ('01901001-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       'inv-tok-' || i,
       ('01930000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       CASE WHEN i <= 10000 THEN NOW() + interval '7 days' ELSE NOW() - interval '1 hour' END
FROM generate_series(1, 20000) AS i;

-- 20,000 one_time_values, 20,000 one_time_codes, 20,000 attempt_counts, 20,000 used_once.
INSERT INTO one_time_values (kind, id_hash, tenant_id, person_id, payload, expires_at)
SELECT 'bulk', 'otv-' || i,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       '{"v":1}'::jsonb,
       CASE WHEN i <= 10000 THEN NOW() + interval '1 hour' ELSE NOW() - interval '1 hour' END
FROM generate_series(1, 20000) AS i;

INSERT INTO one_time_codes (
    id_hash, tenant_id, person_id, channel, purpose, target_hash, code_hash, attempts_left, expires_at
)
SELECT 'otc-' || i,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       'email', 'low_assurance_login', 'tgt-' || i, 'hash-' || i, 5,
       CASE WHEN i <= 10000 THEN NOW() + interval '1 hour' ELSE NOW() - interval '1 hour' END
FROM generate_series(1, 20000) AS i;

INSERT INTO attempt_counts (name, used, ends_at)
SELECT 'att-' || i, 1,
       CASE WHEN i <= 10000 THEN NOW() + interval '1 hour' ELSE NOW() - interval '1 hour' END
FROM generate_series(1, 20000) AS i;

INSERT INTO used_once (guard, digest, expires_at)
SELECT 'sender_proof', 'dig-' || i,
       CASE WHEN i <= 10000 THEN NOW() + interval '1 hour' ELSE NOW() - interval '1 hour' END
FROM generate_series(1, 20000) AS i;

-- 50,000 audit_log rows in the current month across 4,998 organizations.
INSERT INTO audit_log (id, tenant_id, at, action, result, actor_kind, actor_id, place_id)
SELECT ('019b0000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900000-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid,
       NOW() - ((i % 3600) * interval '1 second'),
       'auth.login_succeeded', 'done', 'person',
       ('01910000-0000-7000-8000-' || lpad(to_hex(i), 12, '0'))::uuid,
       ('01900001-0000-7000-8000-' || lpad(to_hex(((i - 1) % 4998) + 1), 12, '0'))::uuid
FROM generate_series(1, 50000) AS i;

SET session_replication_role = origin;
"#;
    run(superuser, sql).await;
    run(superuser, "VACUUM ANALYZE").await;
    let size_mb: f64 =
        sqlx::query_scalar("SELECT pg_database_size(current_database())::float8 / (1024 * 1024)")
            .fetch_one(superuser)
            .await
            .unwrap();
    let counts: (i64, i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT (SELECT count(*) FROM auth_reader.person),
               (SELECT count(*) FROM auth_reader.contact),
               (SELECT count(*) FROM auth_reader.membership),
               (SELECT count(*) FROM auth_reader.tenant_access)
        "#,
    )
    .fetch_one(superuser)
    .await
    .unwrap();
    println!(
        "bulk load + VACUUM ANALYZE done in {:.2}s | db size: {size_mb:.1} MB | \
         people={} contacts={} memberships={} orgs={}",
        started.elapsed().as_secs_f64(),
        counts.0,
        counts.1,
        counts.2,
        counts.3
    );
}

#[tokio::test]
#[ignore = "loads 200,000 people and verifies generic query plans"]
async fn generic_plans_at_200k_people_have_no_table_scans_or_cross_tenant_reads() {
    let mut target = Target::reader();
    let cases_write = PermissionSpec {
        code: CASES_WRITE.to_owned(),
        scope: Scope::Place,
        implies: Vec::new(),
        confirmation: ConfirmationRule::NotNeeded,
        performers: vec![Performer::Person, Performer::Agent, Performer::Service],
    };
    target.catalog = Arc::new(PermissionCatalog::of_project(vec![cases_write], vec![]).unwrap());

    let database = Database::with(&target).await;
    let superuser = database.superuser().await;

    // Seed target_tenant + other_tenant with realistic people, roles, factors, places, agents,
    // delegations, invitations, and a merged person BEFORE switching to force_generic_plan.
    let setup_store = database.connect(&target).await.unwrap();
    let target_org = tenant(&setup_store).await;
    let other_org = tenant(&setup_store).await;
    let now = Utc::now();

    let branch_a = Uuid::now_v7();
    let branch_b = Uuid::now_v7();
    let room_a = Uuid::now_v7();
    let mut extra_places = vec![
        PlaceSpec {
            id: branch_a,
            parent_id: target_org,
            kind: "branch".to_owned(),
            name: "Main Branch".to_owned(),
        },
        PlaceSpec {
            id: branch_b,
            parent_id: target_org,
            kind: "branch".to_owned(),
            name: "Suspend Branch".to_owned(),
        },
        PlaceSpec {
            id: room_a,
            parent_id: branch_a,
            kind: "room".to_owned(),
            name: "Room 1".to_owned(),
        },
    ];
    for idx in 0..200 {
        extra_places.push(PlaceSpec {
            id: Uuid::now_v7(),
            parent_id: branch_a,
            kind: "room".to_owned(),
            name: format!("Extra {idx}"),
        });
    }
    setup_store
        .put_places(ByServer, target_org, extra_places, now)
        .await
        .unwrap();

    let alice = member(&setup_store, target_org, "alice-target").await;
    let alice_email: Contact = Email::parse("alice-target@example.org").unwrap().into();
    setup_store
        .set_password(
            alice.person_id,
            SecretString::new("$argon2id$v=19$m=19456,t=2,p=1$alice$hash".to_owned()),
            false,
            &Occasion::at(now),
        )
        .await
        .unwrap();
    let bob = member(&setup_store, target_org, "bob-target").await;
    let bob_old = member(&setup_store, target_org, "bob-old-target").await;
    let suspend_me_0 = member(&setup_store, target_org, "suspend0-target").await;
    let suspend_me_1 = member(&setup_store, target_org, "suspend1-target").await;
    let stranger = member(&setup_store, other_org, "stranger-other").await;
    let mut target_extra_people = Vec::new();
    for idx in 0..200 {
        let m = setup_store
            .create_member(
                NewPerson {
                    contacts: vec![NewContact::imported(
                        Email::parse(&format!("extra-{idx}@target.example"))
                            .unwrap()
                            .into(),
                        now,
                    )],
                    ..NewPerson::default()
                },
                NewMembership {
                    tenant_id: target_org,
                    requires_second_factor: false,
                    role: None,
                },
                now,
            )
            .await
            .unwrap();
        target_extra_people.push(m);
    }

    // Merge bob_old into bob so hold_person_here exercises merge chains too.
    run(
        &superuser,
        format!(
            "UPDATE auth_reader.person SET status = 'merged', merged_into = '{kept}'
             WHERE id = '{gone}';
             UPDATE auth_reader.membership SET status = 'ended', ended_at = NOW()
             WHERE tenant_id = '{org}' AND person_id = '{gone}';",
            kept = bob.person_id,
            gone = bob_old.person_id,
            org = target_org,
        ),
    )
    .await;

    // External account, active TOTP, passkey for alice.
    let ext_account = ExternalAccount {
        provider_kind: OAuthProviderKind::Google,
        issuer: "https://accounts.google.com".to_owned(),
        subject: "alice-target-sub".to_owned(),
    };
    setup_store
        .link_external(
            PersonHere {
                person_id: alice.person_id,
                tenant_id: target_org,
                session: None,
            },
            &ext_account,
            &Occasion::at(now),
        )
        .await
        .unwrap();
    let ring = SealingKeyRing::generate("k1").unwrap();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    let enrollment_id = Uuid::now_v7();
    setup_store
        .stage_pending_totp(PendingTotpEnrollment {
            enrollment_id,
            person_id: alice.person_id,
            next_credential_version: 1,
            algorithm: TotpAlgorithm::Sha1,
            encrypted_seed: secret
                .seal_at_rest(&ring, "pg-test-realm", alice.person_id, 1)
                .unwrap(),
            recovery_code_hashes: vec!["h1".to_owned()],
            created_at: now,
            expires_at: now + TimeDelta::minutes(10),
        })
        .await
        .unwrap();
    setup_store
        .confirm_pending_totp(alice.person_id, enrollment_id, 1, &Occasion::at(now))
        .await
        .unwrap();
    setup_store
        .add_passkey(
            PasskeyRecord {
                id: Uuid::now_v7(),
                person_id: alice.person_id,
                rp_id: "target.example".to_owned(),
                credential_id: "alice-cred".to_owned(),
                credential_json: serde_json::json!({}),
                sign_count: 0,
                backup_eligible: false,
                backup_state: false,
                label: "Laptop".to_owned(),
                created_at: now,
                last_used_at: None,
                revoked_at: None,
            },
            &Occasion::at(now),
        )
        .await
        .unwrap();

    // Custom role, service client, agents, invitations, and active delegations in target_org.
    let actor = Actor {
        person_id: alice.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let worker_role = setup_store
        .create_role(
            target_org,
            actor,
            "Worker".to_owned(),
            vec![CASES_WRITE.to_owned()],
        )
        .await
        .unwrap();
    let target_svc_id = Uuid::now_v7();
    run(
        &superuser,
        format!(
            "INSERT INTO auth_reader.service_client (id, tenant_id, client_id, name)
             VALUES ('{target_svc_id}', '{target_org}', 'target-svc', 'Target Service')"
        ),
    )
    .await;
    setup_store
        .assign_role(
            target_org,
            actor,
            NewAssignment {
                holder: RoleHolder::Service("target-svc".to_owned()),
                role_id: worker_role,
                place_id: branch_a,
                expires_at: None,
            },
        )
        .await
        .unwrap();

    let agent_work = Uuid::now_v7();
    let agent_disable_0 = Uuid::now_v7();
    let agent_disable_1 = Uuid::now_v7();
    let alice_asker = Asker::Person {
        person: alice.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    };
    for (id, name) in [
        (agent_work, "Worker Agent"),
        (agent_disable_0, "Disable 0"),
        (agent_disable_1, "Disable 1"),
    ] {
        setup_store
            .add_agent(
                target_org,
                NewAgent {
                    id,
                    name: name.to_owned(),
                },
                alice_asker.clone(),
            )
            .await
            .unwrap();
    }
    let subject_a = SubjectName {
        place: room_a,
        kind: "case".to_owned(),
        id: "target-case-1".to_owned(),
    };
    let del_a = setup_store
        .delegate(
            target_org,
            DelegationOrder {
                id: Uuid::now_v7(),
                subject: subject_a.clone(),
                delegator: alice.person_id,
                confirmation: Confirmation::Fresh,
                session: None,
                agent: agent_work,
                permissions: BTreeSet::from([CASES_WRITE.to_owned()]),
                expires_at: now + TimeDelta::days(1),
            },
        )
        .await
        .unwrap()
        .value;
    let subject_b = SubjectName {
        place: branch_b,
        kind: "case".to_owned(),
        id: "suspend-case-1".to_owned(),
    };
    setup_store
        .delegate(
            target_org,
            DelegationOrder {
                id: Uuid::now_v7(),
                subject: subject_b,
                delegator: alice.person_id,
                confirmation: Confirmation::Fresh,
                session: None,
                agent: agent_disable_0,
                permissions: BTreeSet::from([CASES_WRITE.to_owned()]),
                expires_at: now + TimeDelta::days(1),
            },
        )
        .await
        .unwrap();
    setup_store
        .invite(
            ByServer,
            NewInvitation {
                id: Uuid::now_v7(),
                tenant_id: target_org,
                place_id: branch_a,
                email: Email::parse("open-invite@target.example").unwrap(),
                locale: Some("en".to_owned()),
                role_id: worker_role,
                requires_second_factor: false,
                token_hash: "open-target-tok".to_owned(),
                invited_by: alice.membership_id,
                expires_at: now + TimeDelta::days(7),
            },
            now,
        )
        .await
        .unwrap();

    // Close setup pools before loading & switching database default plan_cache_mode.
    setup_store.close().await;

    bulk_load(&superuser).await;

    // Force generic plans on EVERY new connection to this database!
    run(
        &superuser,
        format!(
            "ALTER DATABASE {} SET plan_cache_mode = force_generic_plan",
            database.name()
        ),
    )
    .await;

    // Open fresh pools after ALTER DATABASE so every connection inherits force_generic_plan.
    let store = PgAuthStore::new(
        AuthDb::connect(
            target.schema.clone(),
            target.rule.clone(),
            database.separate(READER_APP, 2, READER_APP_IDENTITY, 2),
            Arc::clone(&target.catalog),
        )
        .await
        .unwrap(),
    );
    let project = database.pool(PROJECT_APP, 2).await;
    let shared_store = database.connect_shared(&target, &project).await;

    // Prove plan_cache_mode really is force_generic_plan on the pooled connections.
    let mode: String = sqlx::query_scalar("SHOW plan_cache_mode")
        .fetch_one(&project)
        .await
        .unwrap();
    assert_eq!(mode, "force_generic_plan");

    let refresh_keys = SealingKeyRing::generate("r1").unwrap();
    let alice_live = store
        .find_member(target_org, alice.person_id)
        .await
        .unwrap()
        .unwrap();
    let mk_session = |at: DateTime<Utc>| {
        let refresh = RefreshRow::open(Uuid::now_v7(), SITE.to_owned(), &OsEntropy, at).unwrap();
        let token = refresh.issue(&refresh_keys).unwrap();
        let id = refresh.stored().session_id;
        let new = NewSession {
            tenant_id: target_org,
            place_id: room_a,
            membership_id: alice_live.membership_id,
            person_id: alice_live.person_id,
            refresh,
            client_id: "web".to_owned(),
            client: ClientKind::Browser,
            person_epoch: alice_live.person_epoch,
            membership_epoch: alice_live.session_epoch,
            methods: vec!["pwd".to_owned(), "totp".to_owned()],
            device_name: None,
            sender_binding_hash: None,
            dpop_jkt: None,
            new_device: None,
            now: at,
            idle_ttl: TimeDelta::days(7),
            lifetime: TimeDelta::days(30),
        };
        (id, new, token)
    };
    let (live_sid, live_new, _) = mk_session(now);
    store.open_session(live_new).await.unwrap();
    let (_, ref_new_0, ref_tok_0) = mk_session(now);
    let (_, ref_new_1, ref_tok_1) = mk_session(now);
    store.open_session(ref_new_0).await.unwrap();
    store.open_session(ref_new_1).await.unwrap();
    let (revoke_sid_0, r0, _) = mk_session(now);
    let (revoke_sid_1, r1, _) = mk_session(now);
    store.open_session(r0).await.unwrap();
    store.open_session(r1).await.unwrap();

    // Seed one_time value & code for read/try benchmarks.
    store
        .put_value(
            OneTimeValue {
                kind: "scale_read",
                id_hash: "scale-otv-read".to_owned(),
                tenant_id: target_org,
                person_id: Some(alice.person_id),
                payload: serde_json::json!({"ok": true}),
                expires_at: now + TimeDelta::hours(1),
            },
            now,
        )
        .await
        .unwrap();
    store
        .put_code(
            OneTimeCode {
                id_hash: "scale-otc-try".to_owned(),
                tenant_id: target_org,
                person_id: Some(alice.person_id),
                channel: CodeChannel::Email,
                purpose: CodePurpose::SignIn,
                claim: None,
                target_hash: "t".to_owned(),
                code_hash: "c".to_owned(),
                attempts_left: 5,
                expires_at: now + TimeDelta::hours(1),
            },
            now,
        )
        .await
        .unwrap();

    // Let setup stats flush before measuring the first query.
    sleep(STAT_FLUSH_WAIT).await;
    println!("\n=== Generic-plan pg_stat_user_tables audit (200k people, 5k orgs) ===");
    let mut findings = Vec::new();

    // 1. Sign-in & contacts & people
    measure(
        "find_for_password",
        &superuser,
        50,
        &mut findings,
        async |_| {
            let s = store
                .find_for_password(target_org, &alice_email)
                .await
                .unwrap();
            assert!(s.is_some());
        },
    )
    .await;

    measure(
        "find_by_contact",
        &superuser,
        50,
        &mut findings,
        async |_| {
            let c = store.find_by_contact(&alice_email).await.unwrap();
            assert!(c.is_some());
        },
    )
    .await;

    measure(
        "find_member_by_contact",
        &superuser,
        50,
        &mut findings,
        async |_| {
            let m = store
                .find_member_by_contact(target_org, &alice_email)
                .await
                .unwrap();
            assert!(m.is_some());
        },
    )
    .await;

    measure("find_member", &superuser, 50, &mut findings, async |_| {
        let m = store
            .find_member(target_org, alice.person_id)
            .await
            .unwrap();
        assert!(m.is_some());
    })
    .await;

    measure(
        "members_page(20)",
        &superuser,
        200,
        &mut findings,
        async |_| {
            let page = store.members_page(target_org, None, 20).await.unwrap();
            assert_eq!(page.len(), 20);
        },
    )
    .await;

    measure(
        "memberships_of",
        &superuser,
        50,
        &mut findings,
        async |_| {
            let list = store.memberships_of(alice.person_id).await.unwrap();
            assert_eq!(list.len(), 1);
        },
    )
    .await;

    measure("account_name", &superuser, 50, &mut findings, async |_| {
        let name = store.account_name(alice.person_id).await.unwrap();
        assert!(name.is_some());
    })
    .await;

    measure("ways_of", &superuser, 50, &mut findings, async |_| {
        let f = store.ways_of(target_org, alice.person_id).await.unwrap();
        assert!(f.unwrap().totp);
    })
    .await;

    measure(
        "get_active_totp",
        &superuser,
        50,
        &mut findings,
        async |_| {
            let t = store.get_active_totp(alice.person_id).await.unwrap();
            assert!(t.is_some());
        },
    )
    .await;

    measure("list_passkeys", &superuser, 50, &mut findings, async |_| {
        let p = store.list_passkeys(alice.person_id).await.unwrap();
        assert_eq!(p.len(), 1);
    })
    .await;

    measure(
        "sign_in_externally",
        &superuser,
        50,
        &mut findings,
        async |_| {
            let visit = ExternalVisit {
                tenant_id: target_org,
                account: ext_account.clone(),
                invitation: None,
                is_new_person: false,
                profile: ExternalProfile::default(),
            };
            let res = store.sign_in_externally(&visit, now).await.unwrap();
            assert_eq!(res.member.person_id, alice.person_id);
        },
    )
    .await;

    // 2. Sessions
    measure("open_session", &superuser, 100, &mut findings, async |_| {
        let (_, new_sess, _) = mk_session(now);
        store.open_session(new_sess).await.unwrap();
    })
    .await;

    measure("check_session", &superuser, 50, &mut findings, async |_| {
        let live = store
            .check_session(target_org, live_sid, now + TimeDelta::seconds(5))
            .await
            .unwrap();
        assert!(live.is_some());
    })
    .await;

    measure(
        "refresh_session",
        &superuser,
        50,
        &mut findings,
        async |round| {
            let tok = if round == 0 { &ref_tok_0 } else { &ref_tok_1 };
            let attempt = RefreshAttempt {
                token: RefreshToken::parse(tok).unwrap(),
                origin: SITE.to_owned(),
                sender_binding_hash: None,
                unlock: None,
                dpop_jkt: None,
                keys: refresh_keys.clone(),
                limits: RefreshLimits::default(),
                idle_ttl: TimeDelta::days(7),
                clock: Arc::new(FixedClock(now + TimeDelta::seconds(30))),
                client_address: None,
                trusted_computer_hash: None,
                trusted_places: TrustedPlaces::default(),
            };
            match store.refresh_session(attempt).await.unwrap() {
                RefreshOutcome::Renewed(_) => {}
                other => panic!("unexpected refresh outcome: {other:?}"),
            }
        },
    )
    .await;

    measure(
        "revoke_session",
        &superuser,
        50,
        &mut findings,
        async |round| {
            let sid = if round == 0 {
                revoke_sid_0
            } else {
                revoke_sid_1
            };
            assert!(
                store
                    .revoke_session(target_org, Some(alice.person_id), sid, "test", now)
                    .await
                    .unwrap()
            );
        },
    )
    .await;

    let bob_signout_0 = target_extra_people[0].person_id;
    let bob_signout_1 = target_extra_people[1].person_id;
    measure(
        "revoke_sessions_of",
        &superuser,
        50,
        &mut findings,
        async |round| {
            let pid = if round == 0 {
                bob_signout_0
            } else {
                bob_signout_1
            };
            let _ = store.revoke_sessions_of(pid, "test", now).await.unwrap();
        },
    )
    .await;

    // 3. Rights, places, invitations
    measure("rights_of", &superuser, 25, &mut findings, async |_| {
        let held = store
            .rights_of(target_org, alice.person_id, vec![room_a], now)
            .await
            .unwrap();
        assert!(held.membership_id.is_some());
    })
    .await;

    measure(
        "require(in_tenant)",
        &superuser,
        25,
        &mut findings,
        async |_| {
            let mut tx = project.begin().await.unwrap();
            shared_store
                .db()
                .in_tenant(&mut tx, target_org, async |module| {
                    require(
                        module,
                        alice.person_id,
                        CASES_WRITE,
                        room_a,
                        Confirmation::Absent,
                    )
                    .await
                })
                .await
                .unwrap();
            tx.commit().await.unwrap();
        },
    )
    .await;

    measure(
        "rights_of_service",
        &superuser,
        25,
        &mut findings,
        async |_| {
            let held = store
                .rights_of_service(target_org, "target-svc", vec![room_a], now)
                .await
                .unwrap();
            assert_eq!(held.rows.person_id, target_svc_id);
        },
    )
    .await;

    measure("roles_of", &superuser, 50, &mut findings, async |_| {
        let roles = store.roles_of(target_org).await.unwrap();
        assert!(roles.len() >= 2);
    })
    .await;

    measure("places_of", &superuser, 250, &mut findings, async |_| {
        let places = store.places_of(target_org).await.unwrap();
        assert!(places.len() >= 200);
    })
    .await;

    let assign_m0 = target_extra_people[2].membership_id;
    let assign_m1 = target_extra_people[3].membership_id;
    measure(
        "assign_role",
        &superuser,
        200,
        &mut findings,
        async |round| {
            let mid = if round == 0 { assign_m0 } else { assign_m1 };
            store
                .assign_role(
                    target_org,
                    actor,
                    NewAssignment {
                        holder: RoleHolder::Member(mid),
                        role_id: worker_role,
                        place_id: branch_a,
                        expires_at: None,
                    },
                )
                .await
                .unwrap();
        },
    )
    .await;

    measure(
        "suspend_member",
        &superuser,
        200,
        &mut findings,
        async |round| {
            let mid = if round == 0 {
                suspend_me_0.membership_id
            } else {
                suspend_me_1.membership_id
            };
            store
                .suspend_member(ByServer, target_org, mid, now)
                .await
                .unwrap();
        },
    )
    .await;

    let suspend_branch_2 = Uuid::now_v7();
    store
        .put_places(
            ByServer,
            target_org,
            vec![PlaceSpec {
                id: suspend_branch_2,
                parent_id: target_org,
                kind: "branch".to_owned(),
                name: "Suspend Branch 2".to_owned(),
            }],
            now,
        )
        .await
        .unwrap();
    measure(
        "suspend_place",
        &superuser,
        200,
        &mut findings,
        async |round| {
            let pid = if round == 0 {
                branch_b
            } else {
                suspend_branch_2
            };
            store
                .suspend_place(ByServer, target_org, pid, now)
                .await
                .unwrap();
        },
    )
    .await;

    measure(
        "open_invitations",
        &superuser,
        100,
        &mut findings,
        async |_| {
            let open = store.open_invitations(target_org, now).await.unwrap();
            assert_eq!(open.len(), 1);
        },
    )
    .await;

    measure(
        "forget_expired_invitations",
        &superuser,
        1_200,
        &mut findings,
        async |_| {
            let forgotten = store.forget_expired_invitations(now).await.unwrap();
            assert_eq!(forgotten, 500);
        },
    )
    .await;

    // 4. Delegations & agents
    let subject_new_0 = SubjectName {
        place: room_a,
        kind: "case".to_owned(),
        id: "scale-del-0".to_owned(),
    };
    let subject_new_1 = SubjectName {
        place: room_a,
        kind: "case".to_owned(),
        id: "scale-del-1".to_owned(),
    };
    measure("delegate", &superuser, 200, &mut findings, async |round| {
        let subj = if round == 0 {
            subject_new_0.clone()
        } else {
            subject_new_1.clone()
        };
        store
            .delegate(
                target_org,
                DelegationOrder {
                    id: Uuid::now_v7(),
                    subject: subj,
                    delegator: alice.person_id,
                    confirmation: Confirmation::Fresh,
                    session: None,
                    agent: agent_work,
                    permissions: BTreeSet::from([CASES_WRITE.to_owned()]),
                    expires_at: now + TimeDelta::days(1),
                },
            )
            .await
            .unwrap();
    })
    .await;

    let agent_asker = Asker::Agent {
        agent: agent_work,
        delegation: del_a.id,
        generation: del_a.generation,
    };
    measure(
        "may_work(agent)",
        &superuser,
        100,
        &mut findings,
        async |_| {
            store
                .may_work(
                    target_org,
                    subject_a.clone(),
                    CASES_WRITE,
                    agent_asker.clone(),
                )
                .await
                .unwrap();
        },
    )
    .await;

    let parent_state = Mutex::new(None);
    measure(
        "accept_result(agent)",
        &superuser,
        100,
        &mut findings,
        async |round| {
            let parent = *parent_state.lock().unwrap();
            let mut cmd_bytes = [0u8; 32];
            cmd_bytes[0] = round + 1;
            let mut res_bytes = [0u8; 32];
            res_bytes[0] = round + 10;
            let accepted = store
                .accept_result(
                    target_org,
                    subject_a.clone(),
                    CASES_WRITE,
                    ResultCommand {
                        key: CommandKey::from(cmd_bytes),
                        parent,
                        result: StateKey::from(res_bytes),
                    },
                    agent_asker.clone(),
                )
                .await
                .unwrap();
            *parent_state.lock().unwrap() = Some(accepted.value.accepted());
        },
    )
    .await;

    measure(
        "receipts_after",
        &superuser,
        100,
        &mut findings,
        async |_| {
            let page = store
                .receipts_after(target_org, subject_a.clone(), None, 20, alice_asker.clone())
                .await
                .unwrap();
            assert!(!page.receipts.is_empty());
        },
    )
    .await;

    measure(
        "disable_agent",
        &superuser,
        200,
        &mut findings,
        async |round| {
            let aid = if round == 0 {
                agent_disable_0
            } else {
                agent_disable_1
            };
            store
                .disable_agent(target_org, aid, alice_asker.clone())
                .await
                .unwrap();
        },
    )
    .await;

    // 5. hold_person_here & hold_people_here
    measure(
        "hold_person_here(active)",
        &superuser,
        15,
        &mut findings,
        async |_| {
            let mut tx = project.begin().await.unwrap();
            let res = shared_store
                .db()
                .in_tenant(&mut tx, target_org, async |module| {
                    hold_person_here(module, alice.person_id).await
                })
                .await
                .unwrap();
            assert_eq!(res, PersonNow::Same { blocked: false });
            tx.commit().await.unwrap();
        },
    )
    .await;

    measure(
        "hold_person_here(merged)",
        &superuser,
        15,
        &mut findings,
        async |_| {
            let mut tx = project.begin().await.unwrap();
            let res = shared_store
                .db()
                .in_tenant(&mut tx, target_org, async |module| {
                    hold_person_here(module, bob_old.person_id).await
                })
                .await
                .unwrap();
            assert_eq!(
                res,
                PersonNow::Merged {
                    into: bob.person_id,
                    blocked: false
                }
            );
            tx.commit().await.unwrap();
        },
    )
    .await;

    measure(
        "hold_person_here(stranger)",
        &superuser,
        15,
        &mut findings,
        async |_| {
            let mut tx = project.begin().await.unwrap();
            let res = shared_store
                .db()
                .in_tenant(&mut tx, target_org, async |module| {
                    hold_person_here(module, stranger.person_id).await
                })
                .await;
            assert!(res.is_err());
            tx.commit().await.unwrap();
        },
    )
    .await;

    let batch: Vec<Uuid> = vec![
        alice.person_id,
        bob.person_id,
        bob_old.person_id,
        stranger.person_id,
        target_extra_people[4].person_id,
        target_extra_people[5].person_id,
        target_extra_people[6].person_id,
        Uuid::now_v7(),
    ];
    measure(
        "hold_people_here(8)",
        &superuser,
        40,
        &mut findings,
        async |_| {
            let mut tx = project.begin().await.unwrap();
            let held = shared_store
                .db()
                .in_tenant(&mut tx, target_org, async |module| {
                    hold_people_here(module, &batch).await
                })
                .await
                .unwrap();
            assert_eq!(held.len(), 6);
            tx.commit().await.unwrap();
        },
    )
    .await;

    // 6. One-time, attempt counts, and audit log
    measure(
        "one_time.put_value",
        &superuser,
        50,
        &mut findings,
        async |round| {
            store
                .put_value(
                    OneTimeValue {
                        kind: "scale",
                        id_hash: format!("scale-otv-put-{round}"),
                        tenant_id: target_org,
                        person_id: Some(alice.person_id),
                        payload: serde_json::json!({"r": round}),
                        expires_at: now + TimeDelta::hours(1),
                    },
                    now,
                )
                .await
                .unwrap();
        },
    )
    .await;

    measure(
        "one_time.read_value",
        &superuser,
        50,
        &mut findings,
        async |_| {
            assert!(
                store
                    .read_value("scale_read", "scale-otv-read", now)
                    .await
                    .unwrap()
                    .is_some()
            );
        },
    )
    .await;

    measure(
        "one_time.put_code",
        &superuser,
        50,
        &mut findings,
        async |round| {
            store
                .put_code(
                    OneTimeCode {
                        id_hash: format!("scale-otc-put-{round}"),
                        tenant_id: target_org,
                        person_id: Some(alice.person_id),
                        channel: CodeChannel::Email,
                        purpose: CodePurpose::SignIn,
                        claim: None,
                        target_hash: "t".to_owned(),
                        code_hash: "c".to_owned(),
                        attempts_left: 5,
                        expires_at: now + TimeDelta::hours(1),
                    },
                    now,
                )
                .await
                .unwrap();
        },
    )
    .await;

    measure(
        "one_time.try_code",
        &superuser,
        50,
        &mut findings,
        async |_| {
            assert!(
                store
                    .try_code(
                        "scale-otc-try",
                        CodeChannel::Email,
                        CodePurpose::SignIn,
                        now
                    )
                    .await
                    .unwrap()
                    .is_some()
            );
        },
    )
    .await;

    measure(
        "one_time.use_once",
        &superuser,
        50,
        &mut findings,
        async |round| {
            assert!(
                store
                    .use_once(ReplayGuard::SenderProof, &format!("scale-dig-{round}"), 300)
                    .await
                    .unwrap()
            );
        },
    )
    .await;

    measure(
        "attempt.take",
        &superuser,
        50,
        &mut findings,
        async |round| {
            let name = format!("scale-key-{round}");
            let key = CountKey::recent(&name);
            let _ = store
                .take(
                    key,
                    Limit {
                        max: 10,
                        window_secs: Some(60),
                    },
                )
                .await
                .unwrap();
        },
    )
    .await;

    measure(
        "audit.read_audit(place)",
        &superuser,
        200,
        &mut findings,
        async |_| {
            let mut query = AuditQuery::new(AuditAbout::Everything, 20);
            query.places = Some(vec![room_a]);
            let _ = store.read_audit(target_org, query).await.unwrap();
        },
    )
    .await;

    // Also run EXPLAIN (ANALYZE, BUFFERS) on any flagged findings? For now report all findings.
    if !findings.is_empty() {
        println!("\n!!! SCALE FINDINGS ({}) !!!", findings.len());
        for f in &findings {
            println!(
                "  op={:<32} table={:<24} seq_scan={} seq_tup_read={} idx_scan={} idx_tup_fetch={}",
                f.op,
                f.table,
                f.delta.seq_scan,
                f.delta.seq_tup_read,
                f.delta.idx_scan,
                f.delta.idx_tup_fetch
            );
        }
        panic!(
            "{} generic-plan scale finding(s) at 200k people (see stdout above)",
            findings.len()
        );
    }

    store.close().await;
    shared_store.close().await;
}
