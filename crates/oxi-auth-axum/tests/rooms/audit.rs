//! Reading and exporting the tenant audit log (`GET /v1/auth/audit`, `GET /v1/auth/audit/export`).

use std::collections::BTreeSet;

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE};
use axum::http::{HeaderMap, Request, StatusCode};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::audit::{
    ActionCode, AuditActor, AuditCode, AuditEntry, AuditResult, AuditSubject, AuthAuditAction,
    Detail,
};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::dto::{AuditEntryView, AuditPageResponse};
use oxi_auth_core::people::{Member, StartingRole};
use oxi_auth_core::ports::{
    AccessKeyStore, AuditStore, ByServer, KeyActor, MembershipStore, NewKeyRequest, NewService,
    PlaceStore, ScreenPinStore, ServiceStore, SessionStore,
};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, send_get, send_json, sign_in};

const BOB: &str = "bob@example.test";
const CAROL: &str = "carol@example.test";
const DAVE: &str = "dave@example.test";

/// Organization with root -> branch_a -> desk_a1 and branch_b.
struct Org {
    env: TestEnv,
    tenant: Uuid,
    branch_a: Uuid,
    desk_a1: Uuid,
    branch_b: Uuid,
    alice: Member,
    bob: Member,
    alice_bearer: String,
    bob_bearer: String,
}

impl Org {
    async fn open() -> Self {
        let env = TestEnv::start().await;
        let tenant = env.tenant("audit-org").await;
        let branch_a = env.place(tenant, tenant, "branch").await;
        let desk_a1 = env.place(tenant, branch_a, "desk").await;
        let branch_b = env.place(tenant, tenant, "branch").await;
        let alice = env.alice(tenant).await;
        let bob = env.member(tenant, BOB, Some(PASSWORD), None, false).await;
        env.give(&bob, &["auth.journal.view"], branch_a).await;
        let alice_bearer = sign_in(&env.app, tenant, ALICE, PASSWORD).await.bearer;
        let bob_bearer = sign_in(&env.app, tenant, BOB, PASSWORD).await.bearer;
        Self {
            env,
            tenant,
            branch_a,
            desk_a1,
            branch_b,
            alice,
            bob,
            alice_bearer,
            bob_bearer,
        }
    }

    async fn get_json(&self, bearer: &str, path: &str) -> (StatusCode, Value) {
        let headers = if bearer.is_empty() {
            vec![]
        } else {
            vec![(AUTHORIZATION.as_str(), bearer)]
        };
        let (st, _, body) = send_get(&self.env.app, path, &headers).await;
        (st, body)
    }

    async fn get_raw(&self, bearer: &str, path: &str) -> (StatusCode, HeaderMap, String) {
        let mut req = Request::get(path);
        if !bearer.is_empty() {
            req = req.header(AUTHORIZATION, bearer);
        }
        let resp = self
            .env
            .app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, headers, String::from_utf8(bytes.to_vec()).unwrap())
    }

    async fn record(&self, entry: AuditEntry) {
        self.env.pg.record(entry).await.unwrap();
    }
}

fn parse_ndjson(body: &str) -> Vec<AuditEntryView> {
    body.lines()
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_str::<AuditEntryView>(line).unwrap())
        .collect()
}

fn rfc3339(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Micros, true)
}

#[tokio::test]
async fn owner_and_branch_auditor_see_only_their_visible_places_and_placeless_rules() {
    let org = Org::open().await;
    let base = org.env.clock.now();
    let at = |mins: i64| base - Duration::minutes(mins);
    let agent = Uuid::now_v7();
    let delegation = Uuid::now_v7();
    let case_77 = AuditSubject::new("case", "77").unwrap();
    let key_id = Uuid::now_v7();

    let e_operator = AuditEntry::new(
        org.tenant,
        ActionCode::from(AuthAuditAction::OperatorKeyIssued),
        AuditResult::Done,
        AuditActor::System,
        at(60),
    )
    .with_detail(AuditCode::try_from("key").unwrap(), Detail::Id(key_id))
    .unwrap();
    let e_placeless = AuditEntry::new(
        org.tenant,
        ActionCode::of_project("staff.blocked").unwrap(),
        AuditResult::Done,
        AuditActor::Person {
            person: org.alice.person_id,
        },
        at(50),
    )
    .done_to(org.bob.person_id);
    let e_root = AuditEntry::new(
        org.tenant,
        ActionCode::of_project("org.updated").unwrap(),
        AuditResult::Done,
        AuditActor::Person {
            person: org.alice.person_id,
        },
        at(40),
    )
    .at_place(org.tenant);
    let e_branch_a = AuditEntry::new(
        org.tenant,
        ActionCode::of_project("cases.opened").unwrap(),
        AuditResult::Done,
        AuditActor::Person {
            person: org.bob.person_id,
        },
        at(30),
    )
    .at_place(org.branch_a)
    .with_subject(case_77.clone());
    let e_desk_a1 = AuditEntry::new(
        org.tenant,
        ActionCode::of_project("cases.solved").unwrap(),
        AuditResult::Done,
        AuditActor::Agent {
            agent,
            delegator: org.bob.person_id,
            delegation,
        },
        at(20),
    )
    .at_place(org.desk_a1);
    let e_branch_b = AuditEntry::new(
        org.tenant,
        ActionCode::of_project("cases.printed").unwrap(),
        AuditResult::Done,
        AuditActor::Person {
            person: org.alice.person_id,
        },
        at(10),
    )
    .at_place(org.branch_b)
    .with_subject(case_77);

    let seeded = [
        e_operator.clone(),
        e_placeless.clone(),
        e_root.clone(),
        e_branch_a.clone(),
        e_desk_a1.clone(),
        e_branch_b.clone(),
    ];
    for entry in &seeded {
        org.record(entry.clone()).await;
    }

    // Owner sees every place plus placeless entries.
    let (st, raw) = org
        .get_json(&org.alice_bearer, "/v1/auth/audit?limit=200")
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    let seen_ids: BTreeSet<Uuid> = page.entries.iter().map(|e| e.id).collect();
    for entry in &seeded {
        assert!(
            seen_ids.contains(&entry.id),
            "owner missing {}",
            entry.action
        );
    }

    // Filters: action (including Operator key lifecycle), subject, actor, on_behalf_of, target, time, place.
    let (st, raw) = org
        .get_json(
            &org.alice_bearer,
            "/v1/auth/audit?action=auth.operator_key_issued",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].id, e_operator.id);
    assert_eq!(page.entries[0].actor_kind, "system");
    assert_eq!(page.entries[0].details["key"], json!(key_id));

    let (st, raw) = org
        .get_json(
            &org.alice_bearer,
            "/v1/auth/audit?subject_kind=case&subject_id=77",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(
        page.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![e_branch_b.id, e_branch_a.id]
    );

    let (st, raw) = org
        .get_json(
            &org.alice_bearer,
            &format!("/v1/auth/audit?on_behalf_of={}", org.bob.person_id),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(
        page.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![e_desk_a1.id]
    );

    let (st, raw) = org
        .get_json(
            &org.alice_bearer,
            &format!("/v1/auth/audit?target_id={}", org.bob.person_id),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(
        page.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![e_placeless.id]
    );

    let (st, raw) = org
        .get_json(
            &org.alice_bearer,
            &format!(
                "/v1/auth/audit?since={}&until={}",
                rfc3339(at(45)),
                rfc3339(at(15))
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(
        page.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![e_desk_a1.id, e_branch_a.id, e_root.id]
    );

    let (st, raw) = org
        .get_json(
            &org.alice_bearer,
            &format!("/v1/auth/audit?place_id={}", org.branch_a),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(
        page.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![e_branch_a.id]
    );

    // Cursor pagination walks every entry in strict order without gaps or duplicates.
    let mut walked = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let path = match &cursor {
            Some(c) => format!(
                "/v1/auth/audit?since={}&until={}&limit=2&cursor={c}",
                rfc3339(at(65)),
                rfc3339(at(5))
            ),
            None => format!(
                "/v1/auth/audit?since={}&until={}&limit=2",
                rfc3339(at(65)),
                rfc3339(at(5))
            ),
        };
        let (st, raw) = org.get_json(&org.alice_bearer, &path).await;
        assert_eq!(st, StatusCode::OK, "{raw}");
        let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
        walked.extend(page.entries.into_iter().map(|e| e.id));
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    let expected_desc: Vec<Uuid> = seeded.iter().rev().map(|e| e.id).collect();
    assert_eq!(walked, expected_desc);

    // Branch auditor Bob (auth.journal.view on branch_a -> inherits to desk_a1):
    // sees ONLY branch_a and desk_a1, NEVER placeless, NEVER root, NEVER branch_b.
    let (st, raw) = org.get_json(&org.bob_bearer, "/v1/auth/audit").await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(
        page.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![e_desk_a1.id, e_branch_a.id]
    );

    // Subject query is also restricted to Bob's visible places.
    let (st, raw) = org
        .get_json(
            &org.bob_bearer,
            "/v1/auth/audit?subject_kind=case&subject_id=77",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(
        page.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![e_branch_a.id]
    );

    // Asking directly for desk_a1 works; asking for branch_b or root is refused and audited.
    let (st, raw) = org
        .get_json(
            &org.bob_bearer,
            &format!("/v1/auth/audit?place_id={}", org.desk_a1),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(
        page.entries.iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![e_desk_a1.id]
    );

    for forbidden_place in [org.branch_b, org.tenant] {
        let (st, body) = org
            .get_json(
                &org.bob_bearer,
                &format!("/v1/auth/audit?place_id={forbidden_place}"),
            )
            .await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("permission_missing")),
            "{body}"
        );
    }
    org.env.pg.settle_refusals().await;
    let (st, raw) = org
        .get_json(
            &org.alice_bearer,
            &format!(
                "/v1/auth/audit?actor_id={}&action=auth.access_denied",
                org.bob.person_id
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let refusals: AuditPageResponse = serde_json::from_value(raw).unwrap();
    let refused_places: BTreeSet<Option<Uuid>> =
        refusals.entries.iter().map(|e| e.place_id).collect();
    assert!(refused_places.contains(&Some(org.branch_b)));
    assert!(refused_places.contains(&Some(org.tenant)));
}

#[tokio::test]
async fn root_auditor_with_denied_or_closed_branch_sees_placeless_but_not_closed_branch() {
    let org = Org::open().await;
    let carol = org
        .env
        .member(org.tenant, CAROL, Some(PASSWORD), None, false)
        .await;
    org.env
        .give(&carol, &["auth.journal.view"], org.tenant)
        .await;
    let deny = sqlx::query(
        "INSERT INTO personal_permission
             (id, tenant_id, membership_id, permission, effect, place_id)
         VALUES (uuidv7(), $1, $2, 'auth.journal.view', 'deny', $3)",
    )
    .bind(org.tenant)
    .bind(carol.membership_id)
    .bind(org.branch_b);
    org.env.execute_as_tenant(org.tenant, deny).await.unwrap();
    let carol_bearer = sign_in(&org.env.app, org.tenant, CAROL, PASSWORD)
        .await
        .bearer;

    let now = org.env.clock.now();
    let make = |action: &str, mins: i64, place: Option<Uuid>| {
        let mut entry = AuditEntry::new(
            org.tenant,
            ActionCode::of_project(action).unwrap(),
            AuditResult::Done,
            AuditActor::Person {
                person: org.alice.person_id,
            },
            now - Duration::minutes(mins),
        );
        if let Some(p) = place {
            entry = entry.at_place(p);
        }
        entry
    };
    let e_placeless = make("cases.placeless", 40, None);
    let e_root = make("cases.root", 30, Some(org.tenant));
    let e_branch_a = make("cases.branch_a", 20, Some(org.branch_a));
    let e_branch_b = make("cases.branch_b", 10, Some(org.branch_b));
    for entry in [&e_placeless, &e_root, &e_branch_a, &e_branch_b] {
        org.record(entry.clone()).await;
    }

    // Carol holds auth.journal.view at root -> sees placeless, root, branch_a, NEVER branch_b.
    let (st, raw) = org
        .get_json(
            &carol_bearer,
            &format!(
                "/v1/auth/audit?since={}",
                rfc3339(now - Duration::minutes(45))
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    let seen: BTreeSet<Uuid> = page.entries.iter().map(|e| e.id).collect();
    assert!(seen.contains(&e_placeless.id));
    assert!(seen.contains(&e_root.id));
    assert!(seen.contains(&e_branch_a.id));
    assert!(!seen.contains(&e_branch_b.id));

    // Export applies the exact same visibility scope.
    let (st, _, ndjson) = org
        .get_raw(
            &carol_bearer,
            &format!(
                "/v1/auth/audit/export?since={}",
                rfc3339(now - Duration::minutes(45))
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{ndjson}");
    let exported: BTreeSet<Uuid> = parse_ndjson(&ndjson).into_iter().map(|e| e.id).collect();
    assert!(exported.contains(&e_placeless.id));
    assert!(exported.contains(&e_root.id));
    assert!(exported.contains(&e_branch_a.id));
    assert!(!exported.contains(&e_branch_b.id));

    // Explicitly requesting the denied branch is refused.
    let (st, body) = org
        .get_json(
            &carol_bearer,
            &format!("/v1/auth/audit?place_id={}", org.branch_b),
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("permission_missing")),
        "{body}"
    );

    // When branch_a is suspended, Rights::places_with excludes it (and desk_a1 below it),
    // while root, branch_b, and placeless entries remain visible to the owner.
    org.env
        .pg
        .suspend_place(ByServer, org.tenant, org.branch_a, org.env.clock.now())
        .await
        .unwrap();
    let (st, raw) = org
        .get_json(
            &org.alice_bearer,
            &format!(
                "/v1/auth/audit?since={}",
                rfc3339(now - Duration::minutes(45))
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    let seen: BTreeSet<Uuid> = page.entries.iter().map(|e| e.id).collect();
    assert!(seen.contains(&e_placeless.id));
    assert!(seen.contains(&e_root.id));
    assert!(seen.contains(&e_branch_b.id));
    assert!(!seen.contains(&e_branch_a.id));

    let (st, body) = org
        .get_json(
            &org.alice_bearer,
            &format!("/v1/auth/audit?place_id={}", org.branch_a),
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
}

#[tokio::test]
async fn unauthorized_service_locked_and_other_tenant_are_refused() {
    let org = Org::open().await;
    let dave = org
        .env
        .member(org.tenant, DAVE, Some(PASSWORD), None, false)
        .await;
    let dave_bearer = sign_in(&org.env.app, org.tenant, DAVE, PASSWORD)
        .await
        .bearer;

    // Unauthenticated.
    for path in ["/v1/auth/audit", "/v1/auth/audit/export"] {
        let (st, body) = org.get_json("", path).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("missing_credentials")),
            "{path}: {body}"
        );
    }

    // Member without auth.journal.view anywhere -> 403 + refusal recorded in audit_log.
    for path in ["/v1/auth/audit", "/v1/auth/audit/export"] {
        let (st, body) = org.get_json(&dave_bearer, path).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("permission_missing")),
            "{path}: {body}"
        );
    }
    org.env.pg.settle_refusals().await;
    let (st, raw) = org
        .get_json(
            &org.alice_bearer,
            &format!(
                "/v1/auth/audit?actor_id={}&action=auth.access_denied",
                dave.person_id
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let refusals: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert_eq!(refusals.entries.len(), 2);
    assert!(
        refusals
            .entries
            .iter()
            .all(|e| e.permission.as_deref() == Some("auth.journal.view")
                && e.reason.as_deref() == Some("not_granted"))
    );

    // Service principal cannot read or export the audit log even if given a role with the code.
    let service_id = Uuid::now_v7();
    org.env
        .pg
        .add_service(
            org.tenant,
            KeyActor::System,
            NewService {
                id: service_id,
                client_id: "audit-svc".to_owned(),
                name: "Service".to_owned(),
                audiences: BTreeSet::from(["oxi-api".to_owned()]),
            },
            &org.env.clock,
        )
        .await
        .unwrap();
    let svc_key = org
        .env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Service {
                    organization: org.tenant,
                    service: service_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &org.env.clock,
        )
        .await
        .unwrap();
    let role = org.env.role(org.tenant, &["auth.journal.view"]).await;
    let assign = sqlx::query(
        "INSERT INTO role_assignment (id, tenant_id, service_client_id, role_id, place_id)
         VALUES (uuidv7(), $1, $2, $3, $1)",
    )
    .bind(org.tenant)
    .bind(service_id)
    .bind(role);
    org.env.execute_as_tenant(org.tenant, assign).await.unwrap();
    let svc_key_bearer = format!("Bearer {}", svc_key.key.text.expose_secret());
    let (st, _, token) = send_json(
        &org.env.app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), svc_key_bearer.as_str())],
        json!({ "audience": "oxi-api" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{token}");
    let svc_bearer = format!("Bearer {}", token["access_token"].as_str().unwrap());
    for path in ["/v1/auth/audit", "/v1/auth/audit/export"] {
        let (st, body) = org.get_json(&svc_bearer, path).await;
        assert_eq!(
            (st, &body["error"]),
            (
                StatusCode::FORBIDDEN,
                &json!("interactive_principal_required")
            ),
            "{path}: {body}"
        );
    }

    // Locked screen cannot read or export the audit log.
    let locked_bob = sign_in(&org.env.app, org.tenant, BOB, PASSWORD).await;
    let sid = Uuid::parse_str(&locked_bob.session_id).unwrap();
    org.env
        .pg
        .set_pin(org.bob.person_id, "pin-hash", org.env.clock.now())
        .await
        .unwrap();
    assert!(
        org.env
            .pg
            .lock_screen(org.tenant, org.bob.person_id, sid, org.env.clock.now())
            .await
            .unwrap()
    );
    for path in ["/v1/auth/audit", "/v1/auth/audit/export"] {
        let (st, body) = org.get_json(&locked_bob.bearer, path).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::LOCKED, &json!("session_locked")),
            "{path}: {body}"
        );
    }

    // Another organization's owner sees nothing from this organization and gets 404 for its place.
    let other_tenant = org.env.tenant("other-org").await;
    org.env
        .member(
            other_tenant,
            "eve@example.test",
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let eve_bearer = sign_in(&org.env.app, other_tenant, "eve@example.test", PASSWORD)
        .await
        .bearer;
    let marker = AuditEntry::new(
        org.tenant,
        ActionCode::of_project("cases.secret_marker").unwrap(),
        AuditResult::Done,
        AuditActor::Person {
            person: org.alice.person_id,
        },
        org.env.clock.now(),
    )
    .at_place(org.branch_a);
    org.record(marker).await;

    let (st, raw) = org
        .get_json(&eve_bearer, "/v1/auth/audit?action=cases.secret_marker")
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert!(page.entries.is_empty());

    let (st, body) = org
        .get_json(
            &eve_bearer,
            &format!("/v1/auth/audit?place_id={}", org.branch_a),
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::NOT_FOUND, &json!("not_found")),
        "{body}"
    );
}

#[tokio::test]
async fn invalid_query_parameters_return_bad_request() {
    let org = Org::open().await;
    let some_id = Uuid::now_v7();
    let now = org.env.clock.now();
    let later = rfc3339(now + Duration::minutes(5));
    let earlier = rfc3339(now - Duration::minutes(5));

    for path in [
        "/v1/auth/audit?subject_kind=case".to_owned(),
        "/v1/auth/audit?subject_id=77".to_owned(),
        format!("/v1/auth/audit?actor_id={some_id}&target_id={some_id}"),
        format!("/v1/auth/audit?subject_kind=case&subject_id=77&on_behalf_of={some_id}"),
        "/v1/auth/audit?action=BadAction".to_owned(),
        "/v1/auth/audit?action=nodot".to_owned(),
        "/v1/auth/audit?cursor=not-a-cursor".to_owned(),
        format!("/v1/auth/audit?since={later}&until={earlier}"),
        "/v1/auth/audit?limit=0".to_owned(),
        "/v1/auth/audit/export?limit=0".to_owned(),
    ] {
        let (st, body) = org.get_json(&org.alice_bearer, &path).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_request")),
            "{path}: {body}"
        );
    }
}

#[tokio::test]
async fn chunked_export_streams_multiple_pages_resumes_by_cursor_and_scopes_to_caller() {
    let org = Org::open().await;
    let total = 620usize;
    let base = org.env.clock.now() - Duration::hours(1);
    let mut expected_all = Vec::with_capacity(total);
    let mut expected_branch_a = Vec::new();

    let mut tx = org.env.pg.db().tenant_write(org.tenant).await.unwrap();
    for idx in 0..total {
        // Groups of 5 share identical timestamps to exercise strict (at, id) tie-breaking across
        // the 500-row chunk boundary.
        let at = base - Duration::seconds(i64::try_from(idx / 5).unwrap());
        let mut entry = AuditEntry::new(
            org.tenant,
            ActionCode::of_project("cases.exported").unwrap(),
            AuditResult::Done,
            AuditActor::Person {
                person: org.alice.person_id,
            },
            at,
        );
        match idx % 3 {
            0 => {
                entry = entry.at_place(org.branch_a);
                expected_branch_a.push((entry.at(), entry.id));
            }
            1 => {
                entry = entry.at_place(org.branch_b);
            }
            _ => {}
        }
        expected_all.push((entry.at(), entry.id));
        oxi_auth_pg::store::record_audit_entry(&mut tx, &entry)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    expected_all.sort_unstable();
    expected_all.reverse();
    expected_branch_a.sort_unstable();
    expected_branch_a.reverse();

    // Full multi-chunk streaming export (>500 rows) for the owner.
    let (st, headers, body) = org
        .get_raw(
            &org.alice_bearer,
            "/v1/auth/audit/export?action=cases.exported",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(headers[CONTENT_TYPE], "application/x-ndjson; charset=utf-8");
    assert_eq!(
        headers[CONTENT_DISPOSITION],
        "attachment; filename=\"audit-log.ndjson\""
    );
    assert_eq!(headers[CACHE_CONTROL], "no-store");

    let exported = parse_ndjson(&body);
    assert_eq!(exported.len(), total);
    let got_all: Vec<_> = exported.iter().map(|e| (e.at, e.id)).collect();
    assert_eq!(got_all, expected_all);

    // Resume from the 500th exported line's cursor -> exact remaining 120 rows.
    let resume_cursor = &exported[499].cursor;
    let (st, _, rest_body) = org
        .get_raw(
            &org.alice_bearer,
            &format!("/v1/auth/audit/export?action=cases.exported&cursor={resume_cursor}"),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{rest_body}");
    let rest = parse_ndjson(&rest_body);
    assert_eq!(rest.len(), total - 500);
    let got_rest: Vec<_> = rest.iter().map(|e| (e.at, e.id)).collect();
    assert_eq!(got_rest, expected_all[500..]);

    // Capped export respects total limit cleanly.
    let (st, _, capped_body) = org
        .get_raw(
            &org.alice_bearer,
            "/v1/auth/audit/export?action=cases.exported&limit=37",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{capped_body}");
    let capped = parse_ndjson(&capped_body);
    assert_eq!(capped.len(), 37);
    let got_capped: Vec<_> = capped.iter().map(|e| (e.at, e.id)).collect();
    assert_eq!(got_capped, expected_all[..37]);

    // Branch auditor Bob exports ONLY branch_a's entries (no branch_b, no placeless).
    let (st, _, bob_body) = org
        .get_raw(
            &org.bob_bearer,
            "/v1/auth/audit/export?action=cases.exported",
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{bob_body}");
    let bob_exported = parse_ndjson(&bob_body);
    let got_bob: Vec<_> = bob_exported.iter().map(|e| (e.at, e.id)).collect();
    assert_eq!(got_bob, expected_branch_a);
    assert!(
        bob_exported
            .iter()
            .all(|e| e.place_id == Some(org.branch_a))
    );
}

#[tokio::test]
async fn erasing_a_person_does_not_break_reading_or_exporting_the_audit_log() {
    let org = Org::open().await;
    let acted = AuditEntry::new(
        org.tenant,
        ActionCode::of_project("cases.opened").unwrap(),
        AuditResult::Done,
        AuditActor::Person {
            person: org.bob.person_id,
        },
        org.env.clock.now(),
    )
    .at_place(org.branch_a);
    let targeted = AuditEntry::new(
        org.tenant,
        ActionCode::of_project("staff.reviewed").unwrap(),
        AuditResult::Done,
        AuditActor::Person {
            person: org.alice.person_id,
        },
        org.env.clock.now(),
    )
    .done_to(org.bob.person_id);
    org.record(acted.clone()).await;
    org.record(targeted.clone()).await;

    // Request erasure over HTTP, end membership, and scrub person PII + contacts.
    let (st, _, erasure) = send_json(
        &org.env.app,
        "POST",
        "/v1/auth/privacy/erasure",
        &[(AUTHORIZATION.as_str(), org.bob_bearer.as_str())],
        json!({ "jurisdiction": "kz_law_94v_art18" }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{erasure}");
    org.env
        .pg
        .end_member(
            ByServer,
            org.tenant,
            org.bob.membership_id,
            org.env.clock.now(),
        )
        .await
        .unwrap();
    org.env
        .execute_as_identity(
            sqlx::query("DELETE FROM contact WHERE person_id = $1").bind(org.bob.person_id),
        )
        .await
        .unwrap();
    org.env
        .execute_as_identity(
            sqlx::query("UPDATE person SET status = 'erased', display_name = NULL WHERE id = $1")
                .bind(org.bob.person_id),
        )
        .await
        .unwrap();

    // Reading and exporting entries referencing the erased person still work cleanly with zero PII.
    let (st, raw) = org
        .get_json(
            &org.alice_bearer,
            &format!("/v1/auth/audit?actor_id={}", org.bob.person_id),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let by_bob: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert!(by_bob.entries.iter().any(|e| e.id == acted.id));

    let (st, raw) = org
        .get_json(
            &org.alice_bearer,
            &format!("/v1/auth/audit?target_id={}", org.bob.person_id),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{raw}");
    let to_bob: AuditPageResponse = serde_json::from_value(raw).unwrap();
    assert!(to_bob.entries.iter().any(|e| e.id == targeted.id));

    let (st, _, ndjson) = org
        .get_raw(
            &org.alice_bearer,
            &format!("/v1/auth/audit/export?actor_id={}", org.bob.person_id),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{ndjson}");
    assert!(!ndjson.contains(BOB), "erased person's email leaked");
    let exported = parse_ndjson(&ndjson);
    assert!(exported.iter().any(|e| e.id == acted.id));
}
