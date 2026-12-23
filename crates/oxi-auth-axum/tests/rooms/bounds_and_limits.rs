//! End-to-end bounds, pagination, array/string size, and resource-DoS audit matrix.

use std::collections::{BTreeSet, VecDeque};
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::{Body, Bytes};
use axum::http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HOST, ORIGIN,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, Request, StatusCode};
use chrono::Duration;
use futures_core::Stream;
use http_body_util::BodyExt;
use oxi_auth_axum::{APPLE_FORM_RETURN_PATH, MAX_AUTH_BODY_BYTES};
use oxi_auth_core::AuthError;
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::audit::{
    ActionCode, AuditAbout, AuditActor, AuditCursor, AuditEntry, AuditQuery, AuditResult,
};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::consent::{
    Code, Demand, DocumentKey, Language, NewVersion, Text, TextDigest, TextLink, VersionLabel,
    Weight, WhoseWord, WithdrawalRule,
};
use oxi_auth_core::contact::Email;
use oxi_auth_core::delegation::{Asker, SubjectName};
use oxi_auth_core::dto::{AuditEntryView, AuditPageResponse};
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::ports::{
    AccessKeyStore, Actor, AgentStore, AuditStore, ConsentPolicy, ConsentStore, ContactStore,
    DelegationStore, FactorStore, KeyActor, MembershipStore, NewAgent, NewKeyRequest, NewService,
    OutboxStore, Representation, RoleChange, RoleStore, ServiceStore,
};
use oxi_auth_core::rights::Confirmation;
use serde_json::json;
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{
    ALICE, PASSWORD, RP_ID, TestEnv, enrolled_owner, send_get, send_json, sign_in,
};

/// Minimal streaming body without `Content-Length` to verify chunked body-limit enforcement.
struct ChunkedBody(VecDeque<Bytes>);

impl Stream for ChunkedBody {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.0.pop_front().map(Ok))
    }
}

fn hex_key(index: u32) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&index.to_be_bytes());
    bytes[4] = 0xAB;
    bytes
}

fn hex_string(index: u32) -> String {
    hex::encode(hex_key(index))
}

async fn get_raw(app: &axum::Router, bearer: &str, uri: &str) -> (StatusCode, HeaderMap, String) {
    let mut req = Request::get(uri);
    if !bearer.is_empty() {
        req = req.header(AUTHORIZATION, bearer);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::empty()).expect("request"))
        .await
        .expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        headers,
        String::from_utf8(bytes.to_vec()).expect("utf8"),
    )
}

#[tokio::test]
async fn audit_list_and_export_pagination_bounds_and_overflow_edges() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("audit-bounds-org").await;
    let alice = env.alice(tenant).await;
    let bearer = sign_in(&env.app, tenant, ALICE, PASSWORD).await.bearer;
    let auth = [(AUTHORIZATION.as_str(), bearer.as_str())];

    let total = 510usize;
    let base = env.clock.now() - Duration::hours(1);
    let mut tx = env.pg.db().tenant_write(tenant).await.unwrap();
    for idx in 0..total {
        let entry = AuditEntry::new(
            tenant,
            ActionCode::of_project("bounds.audit_row").unwrap(),
            AuditResult::Done,
            AuditActor::Person {
                person: alice.person_id,
            },
            base - Duration::milliseconds(i64::try_from(idx).unwrap()),
        );
        oxi_auth_pg::store::record_audit_entry(&mut tx, &entry)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    // GET /v1/auth/audit: 1 -> 1, 500 -> 500, 501 -> 500, u16::MAX -> 500.
    for (limit, expected_len) in [("1", 1usize), ("500", 500), ("501", 500), ("65535", 500)] {
        let path = format!("/v1/auth/audit?action=bounds.audit_row&limit={limit}");
        let (st, _, raw) = send_get(&env.app, &path, &auth).await;
        assert_eq!(st, StatusCode::OK, "limit={limit}: {raw}");
        let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
        assert_eq!(page.entries.len(), expected_len, "limit={limit}");
        assert!(page.next_cursor.is_some(), "limit={limit}");
    }

    // Zero, overflowing, negative, and non-numeric limits MUST return 400 (never 500 or panic).
    for bad_limit in [
        "0",
        "-1",
        "-9223372036854775808",
        "65536",
        "4294967295",
        "9223372036854775807",
        "99999999999999999999999999",
        "notanumber",
    ] {
        let path = format!("/v1/auth/audit?action=bounds.audit_row&limit={bad_limit}");
        let (st, _, body) = send_get(&env.app, &path, &auth).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "limit={bad_limit}: {body}");
    }

    // Oversized cursor, action, subject_kind, subject_id MUST return 400.
    let huge_cursor = format!("1.{}", "a".repeat(2_000));
    assert!(AuditCursor::decode(&huge_cursor).is_err());
    for path in [
        format!("/v1/auth/audit?cursor={huge_cursor}"),
        format!("/v1/auth/audit?action=cases.{}", "a".repeat(200)),
        format!(
            "/v1/auth/audit?subject_kind={}&subject_id=1",
            "a".repeat(65)
        ),
        format!(
            "/v1/auth/audit?subject_kind=case&subject_id={}",
            "a".repeat(129)
        ),
    ] {
        let (st, _, body) = send_get(&env.app, &path, &auth).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_request")),
            "{path}: {body}"
        );
    }

    // Direct AuditStore::read_audit bounds (0 -> 1, u16::MAX -> 500).
    let zero_rows = env
        .pg
        .read_audit(tenant, AuditQuery::new(AuditAbout::Everything, 0))
        .await
        .unwrap();
    assert_eq!(zero_rows.len(), 1);
    let max_rows = env
        .pg
        .read_audit(tenant, AuditQuery::new(AuditAbout::Everything, u16::MAX))
        .await
        .unwrap();
    assert_eq!(max_rows.len(), 500);

    // GET /v1/auth/audit/export: limit=0 -> 400, 1 -> 1, 500 -> 500, 501 -> 501, u32::MAX -> all.
    let (st, _, body) = send_get(
        &env.app,
        "/v1/auth/audit/export?action=bounds.audit_row&limit=0",
        &auth,
    )
    .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_request")),
        "{body}"
    );
    for (limit, expected_lines) in [
        ("1", 1usize),
        ("500", 500),
        ("501", 501),
        ("4294967295", total),
    ] {
        let path = format!("/v1/auth/audit/export?action=bounds.audit_row&limit={limit}");
        let (st, _, ndjson) = get_raw(&env.app, &bearer, &path).await;
        assert_eq!(st, StatusCode::OK, "export limit={limit}: {ndjson}");
        let lines: Vec<AuditEntryView> = ndjson
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), expected_lines, "export limit={limit}");
    }
    for bad_limit in [
        "-1",
        "4294967296",
        "9223372036854775807",
        "99999999999999999999999999",
    ] {
        let path = format!("/v1/auth/audit/export?action=bounds.audit_row&limit={bad_limit}");
        let (st, _, body) = send_get(&env.app, &path, &auth).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "export limit={bad_limit}: {body}"
        );
    }
}

#[tokio::test]
async fn work_receipts_pagination_overflow_and_delegation_bounds() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("work-bounds-org").await;
    let branch = env.place(tenant, tenant, "branch").await;
    let alice = env.alice(tenant).await;
    let bearer = sign_in(&env.app, tenant, ALICE, PASSWORD).await.bearer;
    let auth = [(AUTHORIZATION.as_str(), bearer.as_str())];

    // 1. Subject with 0 receipts: negative / zero / i64::MIN after_number MUST return 400 (NEVER panic on 0 - i64::MIN!).
    let valid_state = hex_string(1);
    for bad_after in ["0", "-1", "-9223372036854775808"] {
        let path = format!(
            "/v1/auth/work/receipts?place_id={branch}&kind=trial&id=empty-run&after_number={bad_after}&after_state={valid_state}"
        );
        let (st, _, body) = send_get(&env.app, &path, &auth).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "after_number={bad_after}: {body}"
        );
    }
    // i64::MAX must safely return 409 chain_differs (zero overflow), i64::MAX + 1 returns 400.
    let (st, _, body) = send_get(
        &env.app,
        &format!(
            "/v1/auth/work/receipts?place_id={branch}&kind=trial&id=empty-run&after_number=9223372036854775807&after_state={valid_state}"
        ),
        &auth,
    )
    .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::CONFLICT, &json!("chain_differs")),
        "{body}"
    );
    let (st, _, body) = send_get(
        &env.app,
        &format!(
            "/v1/auth/work/receipts?place_id={branch}&kind=trial&id=empty-run&after_number=9223372036854775808&after_state={valid_state}"
        ),
        &auth,
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    // 2. POST /v1/auth/work/results with parent.number <= 0 (0, -1, i64::MIN) MUST return 400.
    for bad_parent in [0_i64, -1, i64::MIN] {
        let (st, _, body) = send_json(
            &env.app,
            "POST",
            "/v1/auth/work/results",
            &auth,
            json!({
                "subject": { "place_id": branch, "kind": "trial", "id": "empty-run" },
                "permission": "resources:write",
                "command": hex_string(999),
                "parent": { "number": bad_parent, "state": valid_state },
                "result": hex_string(1000)
            }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "parent.number={bad_parent}: {body}"
        );
    }

    // 3. Seed 505 chained receipts via tenant-mode SQL and verify HTTP + PG store caps.
    let total_receipts = 505_u32;
    let subject_id = Uuid::now_v7();
    let now = env.clock.now();
    env.execute_as_tenant(
        tenant,
        sqlx::query(
            "INSERT INTO delegation_subject (id, tenant_id, place_id, kind, key)
             VALUES ($1, $2, $3, 'trial', 'run-bounds')",
        )
        .bind(subject_id)
        .bind(tenant)
        .bind(branch),
    )
    .await
    .unwrap();
    let numbers: Vec<i64> = (1..=total_receipts).map(i64::from).collect();
    let commands: Vec<Vec<u8>> = (1..=total_receipts)
        .map(|num| hex_key(num + 10_000).to_vec())
        .collect();
    let parent_numbers: Vec<Option<i64>> = (1..=total_receipts)
        .map(|num| (num > 1).then(|| i64::from(num - 1)))
        .collect();
    let parent_states: Vec<Option<Vec<u8>>> = (1..=total_receipts)
        .map(|num| (num > 1).then(|| hex_key(num - 1).to_vec()))
        .collect();
    let results: Vec<Vec<u8>> = (1..=total_receipts)
        .map(|num| hex_key(num).to_vec())
        .collect();
    env.execute_as_tenant(
        tenant,
        sqlx::query(
            "INSERT INTO subject_receipt (
                subject_id, number, tenant_id, command, parent_number, parent_state,
                result, actor_kind, actor_id, accepted_at
             )
             SELECT $1, r.num, $2, r.cmd, r.pnum, r.pstate, r.res, 'person', $3, $4
             FROM unnest($5::bigint[], $6::bytea[], $7::bigint[], $8::bytea[], $9::bytea[])
                  AS r (num, cmd, pnum, pstate, res)",
        )
        .bind(subject_id)
        .bind(tenant)
        .bind(alice.person_id)
        .bind(now)
        .bind(numbers)
        .bind(commands)
        .bind(parent_numbers)
        .bind(parent_states)
        .bind(results),
    )
    .await
    .unwrap();
    env.execute_as_tenant(
        tenant,
        sqlx::query(
            "UPDATE delegation_subject SET accepted_number = $3, accepted_state = $4
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant)
        .bind(subject_id)
        .bind(i64::from(total_receipts))
        .bind(hex_key(total_receipts).as_slice()),
    )
    .await
    .unwrap();

    for (limit, expected) in [
        ("0", 1usize),
        ("1", 1),
        ("500", 500),
        ("501", 500),
        ("65535", 500),
    ] {
        let path = format!(
            "/v1/auth/work/receipts?place_id={branch}&kind=trial&id=run-bounds&limit={limit}"
        );
        let (st, _, body) = send_get(&env.app, &path, &auth).await;
        assert_eq!(st, StatusCode::OK, "limit={limit}: {body}");
        assert_eq!(
            body["receipts"].as_array().unwrap().len(),
            expected,
            "limit={limit}"
        );
    }
    for bad_limit in ["-1", "65536", "4294967295", "9223372036854775807"] {
        let path = format!(
            "/v1/auth/work/receipts?place_id={branch}&kind=trial&id=run-bounds&limit={bad_limit}"
        );
        let (st, _, body) = send_get(&env.app, &path, &auth).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "limit={bad_limit}: {body}");
    }

    // Direct PG DelegationStore::receipts_after MUST also cap at 500 (not 65535!).
    let subject = SubjectName {
        place: branch,
        kind: "trial".to_owned(),
        id: "run-bounds".to_owned(),
    };
    let page = env
        .pg
        .receipts_after(tenant, subject, None, u16::MAX, Asker::System)
        .await
        .unwrap();
    assert_eq!(page.receipts.len(), 500);

    // 4. Delegation permissions bounds: empty, > 512 distinct items (5_000), oversized single item.
    let agent_id = Uuid::now_v7();
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        &format!("/v1/auth/agents/{agent_id}"),
        &auth,
        json!({ "name": "Bounded Agent" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");

    // Bad agent names: empty, 101 chars, control char -> 400.
    for bad_name in ["", "   ", &"a".repeat(101), "bad\nname"] {
        let (st, _, body) = send_json(
            &env.app,
            "POST",
            &format!("/v1/auth/agents/{}", Uuid::now_v7()),
            &auth,
            json!({ "name": bad_name }),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "agent name: {body}");
    }

    let huge_perms: Vec<String> = (0..5_000).map(|i| format!("p{i}")).collect();
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/work/delegations",
        &auth,
        json!({
            "id": Uuid::now_v7(),
            "subject": { "place_id": branch, "kind": "trial", "id": "run-bounds" },
            "agent_id": agent_id,
            "permissions": huge_perms,
            "expires_at": "2099-01-01T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_request")),
        "{body}"
    );
    assert!(
        body.to_string().len() < 512,
        "error response must not echo 5000 permissions: {}",
        body.to_string().len()
    );

    // Oversized single permission string (2 KB) -> 400 without reflecting the 2 KB value.
    let giant_perm = "x".repeat(2_000);
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/work/delegations",
        &auth,
        json!({
            "id": Uuid::now_v7(),
            "subject": { "place_id": branch, "kind": "trial", "id": "run-bounds" },
            "agent_id": agent_id,
            "permissions": [giant_perm],
            "expires_at": "2099-01-01T00:00:00Z"
        }),
    )
    .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_request")),
        "{body}"
    );
    assert!(
        body.to_string().len() < 512,
        "error response must not echo giant permission string"
    );
}

#[tokio::test]
async fn oauth_start_and_client_credentials_scope_and_identifier_bounds() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("oauth-bounds-org").await;

    // 1. POST /v1/auth/oauth/start with empty, 65 (>64), 6_000 duplicate allowed scopes,
    //    10_000 short scopes, and oversized single scope MUST return 400 without giant echoes.
    for scopes in [
        Vec::<String>::new(),
        vec!["openid".to_owned(); 65],
        vec!["openid".to_owned(); 6_000],
        vec!["a".to_owned(); 10_000],
        vec!["x".repeat(2_000)],
    ] {
        let count = scopes.len();
        let (st, _, body) = send_json(
            &env.app,
            "POST",
            "/v1/auth/oauth/start",
            &[],
            json!({
                "tenant_id": tenant,
                "provider_id": "ext_oidc",
                "redirect_uri": "https://app.example.test/cb",
                "scopes": scopes
            }),
        )
        .await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("oauth_error")),
            "oauth/start scopes.len={count}: {body}"
        );
        assert!(
            body.to_string().len() < 512,
            "oauth/start error must not echo giant scope (len={})",
            body.to_string().len()
        );
    }

    // 2. POST /v1/auth/oauth/token (service access key): seed a valid service & key.
    let service_id = Uuid::now_v7();
    env.pg
        .add_service(
            tenant,
            KeyActor::System,
            NewService {
                id: service_id,
                client_id: "bounds-svc".to_owned(),
                name: "Bounds Service".to_owned(),
                audiences: BTreeSet::from(["oxi-api".to_owned()]),
            },
            &env.clock,
        )
        .await
        .unwrap();
    let issued = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Service {
                    organization: tenant,
                    service: service_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let bearer = format!("Bearer {}", issued.key.text.expose_secret());

    // Oversized or control-char audience -> 400 invalid_request without echoing the input.
    for audience in ["a".repeat(300), "oxi-api\r\nbad".to_owned()] {
        let (st, _, body) = send_json(
            &env.app,
            "POST",
            "/v1/auth/oauth/token",
            &[("authorization", bearer.as_str())],
            json!({ "audience": audience }),
        )
        .await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_request")),
            "oauth/token invalid audience: {body}"
        );
        assert!(
            body.to_string().len() < 512,
            "oauth/token error must not echo giant audience"
        );
    }

    // Disallowed audience -> 403 token_refused.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/oauth/token",
        &[("authorization", bearer.as_str())],
        json!({ "audience": "other-api" }),
    )
    .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("token_refused")),
        "{body}"
    );
}

#[derive(Clone)]
struct SingleDocPolicy;

impl ConsentPolicy for SingleDocPolicy {
    async fn demands(&self, _: Option<Uuid>, _: Uuid) -> oxi_auth_core::AuthResult<Vec<Demand>> {
        Ok(vec![Demand {
            document: DocumentKey {
                organization: None,
                code: Code::new("privacy_policy").unwrap(),
            },
            weight: Weight::Mandatory,
            whose: WhoseWord::Anyone,
        }])
    }

    async fn withdrawal_rule(
        &self,
        _: Uuid,
        _: &DocumentKey,
    ) -> oxi_auth_core::AuthResult<WithdrawalRule> {
        Ok(WithdrawalRule::Mandatory)
    }

    async fn representation(
        &self,
        _: Uuid,
        _: Uuid,
    ) -> oxi_auth_core::AuthResult<Option<Representation>> {
        Ok(None)
    }

    fn early_consents_wait(&self) -> Duration {
        Duration::hours(1)
    }
}

#[tokio::test]
async fn login_passkey_contacts_and_consents_field_and_cardinality_bounds() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("fields-bounds-org").await;
    let alice = env.alice(tenant).await;
    let doc_key = DocumentKey {
        organization: None,
        code: Code::new("privacy_policy").unwrap(),
    };
    env.pg
        .publish_document(
            doc_key,
            NewVersion {
                label: VersionLabel::new("v1").unwrap(),
                in_force_from: env.clock.now() - Duration::days(1),
                accept_again: true,
                lasts_days: None,
                texts: vec![Text {
                    language: Language::new("en").unwrap(),
                    digest: TextDigest::of(b"policy"),
                    link: TextLink::new("https://example.org/en").unwrap(),
                }],
            },
        )
        .await
        .unwrap();
    let app = env.app_with(|b| b.consent_policy(SingleDocPolicy));
    let bearer = sign_in(&app, tenant, ALICE, PASSWORD).await.bearer;
    let auth = [(AUTHORIZATION.as_str(), bearer.as_str())];

    // 1. Login: oversized/control-char client_id and nonce -> 400 invalid_request.
    for (field, bad) in [
        ("client_id", "c".repeat(129)),
        ("client_id", "web\nclient".to_owned()),
        ("nonce", "n".repeat(257)),
        ("nonce", "   ".to_owned()),
        ("nonce", "bad\rnonce".to_owned()),
    ] {
        let mut payload = json!({
            "tenant_id": tenant,
            "identifier": ALICE,
            "password": PASSWORD,
            "issue_id_token": true
        });
        payload[field] = json!(bad);
        let (st, _, body) = send_json(&app, "POST", "/v1/auth/login", &[], payload).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_request")),
            "login bad {field}: {body}"
        );
    }

    // Oversized password (>1024 bytes) -> 400 invalid_password_input before Argon2id/PG;
    // oversized identifier (>1024 bytes) -> 401 (no panic/500).
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant,
            "identifier": ALICE,
            "password": "p".repeat(10_000)
        }),
    )
    .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_password_input")),
        "{body}"
    );

    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant,
            "identifier": format!("{}@example.com", "a".repeat(10_000)),
            "password": PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    // 2. Passkey register start/finish: oversized username/display_name/label and >64 passkeys cap.
    for payload in [
        json!({ "username": "u".repeat(257) }),
        json!({ "username": "bad\nuser" }),
        json!({ "display_name": "d".repeat(257) }),
        json!({ "display_name": "bad\0name" }),
    ] {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/passkeys/register/start",
            &auth,
            payload,
        )
        .await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_request")),
            "passkey start: {body}"
        );
        assert_eq!(body["message"], "invalid request");
    }

    for bad_label in ["", "   ", &"k".repeat(101), "bad\nlabel"] {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/passkeys/register/finish",
            &auth,
            json!({
                "challenge_id": "pk_reg_fake",
                "label": bad_label,
                "credential": {}
            }),
        )
        .await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_request")),
            "passkey finish label={bad_label:?}: {body}"
        );
        assert_eq!(body["message"], "invalid request");
    }

    // Fill an MFA-enrolled user up to 64 active passkeys; the 65th add_passkey and register/start
    // MUST return Conflict (409) under a genuine fresh MFA session.
    let bob = enrolled_owner(&env, tenant, "bob-pk@example.test", PASSWORD).await;
    let bob_auth = [(AUTHORIZATION.as_str(), bob.bearer.as_str())];
    let now = env.clock.now();
    let occasion = Occasion::at(now);
    for idx in 0..64u32 {
        env.pg
            .add_passkey(
                PasskeyRecord {
                    id: Uuid::now_v7(),
                    person_id: bob.person_id,
                    rp_id: RP_ID.to_owned(),
                    credential_id: format!("cred-{idx}"),
                    credential_json: json!({}),
                    sign_count: 0,
                    backup_eligible: false,
                    backup_state: false,
                    label: format!("Key {idx}"),
                    created_at: now,
                    last_used_at: None,
                    revoked_at: None,
                },
                &occasion,
            )
            .await
            .unwrap();
    }
    let extra_passkey = env
        .pg
        .add_passkey(
            PasskeyRecord {
                id: Uuid::now_v7(),
                person_id: bob.person_id,
                rp_id: RP_ID.to_owned(),
                credential_id: "cred-64".to_owned(),
                credential_json: json!({}),
                sign_count: 0,
                backup_eligible: false,
                backup_state: false,
                label: "Key 64".to_owned(),
                created_at: now,
                last_used_at: None,
                revoked_at: None,
            },
            &occasion,
        )
        .await;
    assert!(
        matches!(extra_passkey, Err(AuthError::Conflict(_))),
        "65th passkey must be rejected: {extra_passkey:?}"
    );
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/passkeys/register/start",
        &bob_auth,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");

    // 3. Contacts cardinality cap: Alice already has 1 contact (ALICE). Adding 49 more succeeds (total 50);
    //    the 51st contact MUST be rejected with Conflict (409), while re-adding an existing one is idempotent.
    for idx in 1..50u32 {
        let email = Email::parse(&format!("extra{idx}@example.test")).unwrap();
        env.pg
            .add_contact(alice.person_id, &email.into(), now)
            .await
            .unwrap();
    }
    // Idempotent re-add of existing contact still works at the cap.
    let existing = Email::parse("extra1@example.test").unwrap();
    env.pg
        .add_contact(alice.person_id, &existing.into(), now)
        .await
        .unwrap();
    // 51st distinct contact via HTTP MUST return 409 Conflict.
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/contacts/email",
        &auth,
        json!({ "email": "extra50@example.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "51st contact: {body}");

    // Oversized email -> 400 contact_too_long.
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/contacts/email",
        &auth,
        json!({ "email": format!("{}@example.test", "a".repeat(300)) }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");

    // 4. Consents edge versions (0, -1, i64::MIN, i64::MAX), oversized code/language/method, oversized secret.
    for bad_ver in [0_i64, -1, i64::MIN, i64::MAX] {
        let (st, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/consents/accept",
            &auth,
            json!({
                "request": Uuid::new_v4(),
                "code": "privacy_policy",
                "of_organization": false,
                "version": bad_ver,
                "language": "en",
                "method": "checkbox_web"
            }),
        )
        .await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::NOT_FOUND, &json!("consent_no_such_version")),
            "version={bad_ver}: {body}"
        );
    }
    for (field, val) in [
        ("code", "a".repeat(65)),
        ("method", "m".repeat(65)),
        ("language", "en-".to_owned() + &"a".repeat(40)),
    ] {
        let mut req = json!({
            "request": Uuid::new_v4(),
            "code": "privacy_policy",
            "of_organization": false,
            "version": 1,
            "language": "en",
            "method": "checkbox_web"
        });
        req[field] = json!(val);
        let (st, _, body) = send_json(&app, "POST", "/v1/auth/consents/accept", &auth, req).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_request")),
            "consent {field}: {body}"
        );
    }
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/consents/claim",
        &auth,
        json!({ "secret": "A".repeat(10_000) }),
    )
    .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::NOT_FOUND, &json!("consent_nothing_pending")),
        "{body}"
    );
}

#[tokio::test]
async fn pg_store_pagination_and_role_array_bounds() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("store-bounds-org").await;
    let alice = env.alice(tenant).await;
    let now = env.clock.now();

    // 1. Seed 505 members in one identity statement and verify members_page clamps to 1..=500.
    env.execute_as_identity(
        sqlx::query(
            "WITH people AS (
                INSERT INTO person (id, status_changed_at, created_at, updated_at)
                SELECT uuidv7(), $2, $2, $2 FROM generate_series(1, 505)
                RETURNING id
             )
             INSERT INTO membership (id, tenant_id, person_id, status_changed_at, created_at, updated_at)
             SELECT uuidv7(), $1, id, $2, $2, $2 FROM people",
        )
        .bind(tenant)
        .bind(now),
    )
    .await
    .unwrap();

    assert_eq!(env.pg.members_page(tenant, None, 0).await.unwrap().len(), 1);
    assert_eq!(env.pg.members_page(tenant, None, 1).await.unwrap().len(), 1);
    assert_eq!(
        env.pg.members_page(tenant, None, 500).await.unwrap().len(),
        500
    );
    assert_eq!(
        env.pg.members_page(tenant, None, 501).await.unwrap().len(),
        500
    );
    assert_eq!(
        env.pg
            .members_page(tenant, None, u16::MAX)
            .await
            .unwrap()
            .len(),
        500
    );

    // 2. Seed 1_005 outbox events in one identity statement and verify waiting_events clamps to 1..=1_000.
    env.execute_as_identity(
        sqlx::query(
            "INSERT INTO event_outbox (id, tenant_id, event, body, at)
             SELECT uuidv7(), $1, 'delegation_revoked', '{}'::jsonb, $2
             FROM generate_series(1, 1005)",
        )
        .bind(tenant)
        .bind(now),
    )
    .await
    .unwrap();

    assert_eq!(env.pg.waiting_events(0).await.unwrap().len(), 1);
    assert_eq!(env.pg.waiting_events(1).await.unwrap().len(), 1);
    assert_eq!(env.pg.waiting_events(1_000).await.unwrap().len(), 1_000);
    assert_eq!(env.pg.waiting_events(1_001).await.unwrap().len(), 1_000);
    assert_eq!(env.pg.waiting_events(u16::MAX).await.unwrap().len(), 1_000);

    // 3. RoleStore::create_role and edit_role reject >512 permissions (e.g. 10_000 duplicates) with InvalidConfig.
    let actor = Actor {
        person_id: alice.person_id,
        confirmation: Confirmation::Fresh,
        session: None,
    }
    .into();
    let giant_perms = vec!["resources:read".to_owned(); 10_000];
    let created = env
        .pg
        .create_role(tenant, actor, "TooBig".to_owned(), giant_perms.clone())
        .await;
    assert!(
        matches!(created, Err(AuthError::InvalidConfig(_))),
        "create_role with 10_000 perms must fail fast: {created:?}"
    );
    let role_id = env
        .pg
        .create_role(
            tenant,
            actor,
            "NormalRole".to_owned(),
            vec!["resources:read".to_owned()],
        )
        .await
        .unwrap();
    let edited = env
        .pg
        .edit_role(
            tenant,
            actor,
            role_id,
            RoleChange {
                name: None,
                add: giant_perms,
                remove: Vec::new(),
            },
        )
        .await;
    assert!(
        matches!(edited, Err(AuthError::InvalidConfig(_))),
        "edit_role with 10_000 perms must fail fast: {edited:?}"
    );

    // 4. AgentStore::add_agent rejects control characters in name cleanly.
    let bad_agent = env
        .pg
        .add_agent(
            tenant,
            NewAgent {
                id: Uuid::now_v7(),
                name: "Agent\tBad".to_owned(),
            },
            Asker::System,
        )
        .await;
    assert!(
        matches!(bad_agent, Err(AuthError::InvalidConfig(_))),
        "control char in agent name must be rejected: {bad_agent:?}"
    );
}

#[tokio::test]
async fn body_limit_64kib_enforced_across_all_endpoints_content_length_and_chunked() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("body-limit-org").await;
    env.alice(tenant).await;
    let bearer = sign_in(&env.app, tenant, ALICE, PASSWORD).await.bearer;
    let svc_id = Uuid::now_v7();
    env.pg
        .add_service(
            tenant,
            KeyActor::System,
            NewService {
                id: svc_id,
                client_id: "body-limit-svc".to_owned(),
                name: "Body Limit Service".to_owned(),
                audiences: BTreeSet::from(["oxi-api".to_owned()]),
            },
            &env.clock,
        )
        .await
        .unwrap();
    let svc_key_bearer = format!(
        "Bearer {}",
        env.pg
            .issue_access_key(
                NewKeyRequest {
                    holder: Holder::Service {
                        organization: tenant,
                        service: svc_id,
                    },
                    expires_at: None,
                    by: KeyActor::System,
                },
                &env.clock,
            )
            .await
            .unwrap()
            .key
            .text
            .expose_secret()
    );

    // 64 KiB + 1 byte JSON payload and form payload.
    let over_json = format!("{{\"pad\":\"{}\"}}", "x".repeat(MAX_AUTH_BODY_BYTES));
    assert!(over_json.len() > MAX_AUTH_BODY_BYTES);
    let over_form = format!("state={}", "x".repeat(MAX_AUTH_BODY_BYTES));
    assert!(over_form.len() > MAX_AUTH_BODY_BYTES);

    let agent_path = format!("/v1/auth/agents/{}", Uuid::now_v7());
    let revoke_path = format!("/v1/auth/work/delegations/{}/revoke", Uuid::now_v7());
    let json_endpoints: &[(&str, &str, Option<&str>)] = &[
        ("POST", "/v1/auth/login", None),
        ("POST", "/v1/auth/refresh", None),
        ("POST", "/v1/auth/logout", Some(bearer.as_str())),
        ("POST", "/v1/auth/email-otp/start", None),
        ("POST", "/v1/auth/email-otp/verify", None),
        ("POST", "/v1/auth/recovery/password", None),
        ("POST", "/v1/auth/contacts/email", Some(bearer.as_str())),
        ("POST", "/v1/auth/consents/accept", Some(bearer.as_str())),
        ("POST", "/v1/auth/consents/withdraw", Some(bearer.as_str())),
        ("POST", "/v1/auth/consents/early", None),
        ("POST", "/v1/auth/consents/claim", Some(bearer.as_str())),
        ("POST", "/v1/auth/oauth/start", None),
        ("POST", "/v1/auth/oauth/callback", None),
        ("POST", "/v1/auth/oauth/telegram", None),
        (
            "POST",
            "/v1/auth/oauth/token",
            Some(svc_key_bearer.as_str()),
        ),
        (
            "POST",
            "/v1/auth/passkeys/register/start",
            Some(bearer.as_str()),
        ),
        (
            "POST",
            "/v1/auth/passkeys/register/finish",
            Some(bearer.as_str()),
        ),
        ("POST", "/v1/auth/passkeys/auth/start", None),
        ("POST", "/v1/auth/passkeys/auth/finish", None),
        ("POST", "/v1/auth/mfa/complete", None),
        ("POST", "/v1/auth/totp/confirm", Some(bearer.as_str())),
        ("POST", "/v1/auth/totp/verify", Some(bearer.as_str())),
        ("POST", "/v1/auth/totp/recovery", Some(bearer.as_str())),
        ("POST", "/v1/auth/work/delegations", Some(bearer.as_str())),
        ("POST", revoke_path.as_str(), Some(bearer.as_str())),
        ("POST", "/v1/auth/work/results", Some(bearer.as_str())),
        ("POST", "/v1/auth/work/check", Some(bearer.as_str())),
        ("POST", agent_path.as_str(), Some(bearer.as_str())),
        ("POST", "/v1/auth/privacy/erasure", Some(bearer.as_str())),
    ];

    for &(method, uri, auth_header) in json_endpoints {
        // A) Explicit Content-Length > 64 KiB -> 413 Payload Too Large + strict security headers.
        let mut req_cl = Request::builder()
            .method(method)
            .uri(uri)
            .header(CONTENT_TYPE, "application/json")
            .header(CONTENT_LENGTH, over_json.len());
        if let Some(hdr) = auth_header {
            req_cl = req_cl.header(AUTHORIZATION, hdr);
        }
        let resp = env
            .app
            .clone()
            .oneshot(req_cl.body(Body::from(over_json.clone())).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "Content-Length > 64 KiB on {method} {uri}"
        );
        assert_eq!(resp.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(resp.headers()[X_FRAME_OPTIONS], "DENY");
        assert_eq!(resp.headers()[CACHE_CONTROL], "no-store");

        // B) Chunked streaming body WITHOUT Content-Length (> 64 KiB) -> 413 Payload Too Large!
        let mid = over_json.len() / 2;
        let chunks = VecDeque::from([
            Bytes::copy_from_slice(&over_json.as_bytes()[..mid]),
            Bytes::copy_from_slice(&over_json.as_bytes()[mid..]),
        ]);
        let mut req_chunked = Request::builder()
            .method(method)
            .uri(uri)
            .header(CONTENT_TYPE, "application/json");
        if let Some(hdr) = auth_header {
            req_chunked = req_chunked.header(AUTHORIZATION, hdr);
        }
        let resp = env
            .app
            .clone()
            .oneshot(
                req_chunked
                    .body(Body::from_stream(ChunkedBody(chunks)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "Chunked > 64 KiB on {method} {uri}"
        );
        assert_eq!(resp.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    // C) Cross-site Apple form_post: BOTH Content-Length AND chunked > 64 KiB MUST return 413!
    let req_form_cl = Request::builder()
        .method("POST")
        .uri(APPLE_FORM_RETURN_PATH)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(CONTENT_LENGTH, over_form.len())
        .header(HOST, "auth.example.test")
        .header(ORIGIN, "https://appleid.apple.com")
        .header("sec-fetch-site", "cross-site")
        .body(Body::from(over_form.clone()))
        .unwrap();
    let resp = env.app.clone().oneshot(req_form_cl).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(resp.headers()[X_CONTENT_TYPE_OPTIONS], "nosniff");

    let mid = over_form.len() / 2;
    let form_chunks = VecDeque::from([
        Bytes::copy_from_slice(&over_form.as_bytes()[..mid]),
        Bytes::copy_from_slice(&over_form.as_bytes()[mid..]),
    ]);
    let req_form_chunked = Request::builder()
        .method("POST")
        .uri(APPLE_FORM_RETURN_PATH)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(HOST, "auth.example.test")
        .header(ORIGIN, "https://appleid.apple.com")
        .header("sec-fetch-site", "cross-site")
        .body(Body::from_stream(ChunkedBody(form_chunks)))
        .unwrap();
    let resp = env.app.clone().oneshot(req_form_chunked).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "Chunked > 64 KiB on form_post must return 413"
    );

    // D) Standalone health route also rejects > 64 KiB Content-Length body with 413.
    let req_health = Request::builder()
        .method("GET")
        .uri("/healthz")
        .header(CONTENT_LENGTH, over_json.len())
        .body(Body::from(over_json))
        .unwrap();
    let resp = env.app.clone().oneshot(req_health).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}
