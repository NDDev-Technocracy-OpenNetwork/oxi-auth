//! Work handed to agents: a manager hands a trial of a case over, a colleague hands it to another
//! agent, and the first agent comes too late.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::TcpStream as StdTcpStream;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration as StdDuration, Instant};

use axum::http::header::AUTHORIZATION;
use axum::http::{Method, StatusCode};
use chrono::{DateTime, Duration, Utc};
use oxi_auth_axum::{OperatorDoor, TENANT_HEADER};
use oxi_auth_core::AuthResult;
use oxi_auth_core::access_key::{Holder, KeyRow, ServiceRow};
use oxi_auth_core::audit::{AuditAbout, AuditQuery, AuditRecord};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::people::Member;
use oxi_auth_core::ports::{
    AccessKeyStore, AuditStore, ByServer, KeyActor, MembershipStore, NewKeyRequest, NewService,
    ScreenPinStore, ServiceStore, SessionStore, StoredService,
};
use oxi_auth_core::rights::auth;
use oxi_auth_pg::PgAuthStore;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, send_get, send_json, sign_in};

const BOB: &str = "bob@example.test";
const WORK: &str = "resources:write";

/// An organization with a branch, its owner Alice, and Bob, who hands out work at the branch.
struct Office {
    env: TestEnv,
    tenant: Uuid,
    branch: Uuid,
    bob: Member,
    alice_bearer: String,
    bob_bearer: String,
    agents: [Uuid; 2],
    agent_keys: [(Uuid, String); 2],
}

fn key(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn state(number: i64, byte: u8) -> Value {
    json!({ "number": number, "state": key(byte) })
}

impl Office {
    async fn open() -> Self {
        let env = TestEnv::start().await;
        let tenant = env.tenant("office").await;
        let branch = env.place(tenant, tenant, "branch").await;
        env.alice(tenant).await;
        let bob = env.member(tenant, BOB, Some(PASSWORD), None, false).await;
        let rights = [WORK, "auth.work.delegate", "auth.receipts.view"];
        env.give(&bob, &rights, branch).await;
        let alice_bearer = sign_in(&env.app, tenant, ALICE, PASSWORD).await.bearer;
        let bob_bearer = sign_in(&env.app, tenant, BOB, PASSWORD).await.bearer;
        let agents = [Uuid::now_v7(), Uuid::now_v7()];
        let mut issued_keys = Vec::with_capacity(2);
        for agent in agents {
            let path = format!("/v1/auth/agents/{agent}");
            let body = json!({ "name": "Reader of cases" });
            let headers = [(AUTHORIZATION.as_str(), alice_bearer.as_str())];
            let (st, _, resp) = send_json(&env.app, "POST", &path, &headers, body).await;
            assert_eq!(st, StatusCode::CREATED, "{resp}");

            let key_path = format!("/v1/auth/agents/{agent}/keys");
            let (st, _, issued) = send_json(&env.app, "POST", &key_path, &headers, json!({})).await;
            assert_eq!(st, StatusCode::CREATED, "{issued}");
            let key_id = Uuid::parse_str(issued["id"].as_str().unwrap()).unwrap();
            let bearer = format!("Bearer {}", issued["key"].as_str().unwrap());
            issued_keys.push((key_id, bearer));
        }
        let agent_keys = [issued_keys[0].clone(), issued_keys[1].clone()];
        Self {
            env,
            tenant,
            branch,
            bob,
            alice_bearer,
            bob_bearer,
            agents,
            agent_keys,
        }
    }

    fn bearer_of(&self, agent: Uuid) -> &str {
        if agent == self.agents[0] {
            &self.agent_keys[0].1
        } else if agent == self.agents[1] {
            &self.agent_keys[1].1
        } else {
            panic!("unknown test agent {agent}");
        }
    }

    async fn post(&self, bearer: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let headers = [(AUTHORIZATION.as_str(), bearer)];
        let (st, _, body) = send_json(&self.env.app, "POST", path, &headers, body).await;
        (st, body)
    }

    async fn put(&self, bearer: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let headers = [(AUTHORIZATION.as_str(), bearer)];
        let (st, _, body) = send_json(&self.env.app, "PUT", path, &headers, body).await;
        (st, body)
    }

    async fn delete(&self, bearer: &str, path: &str) -> (StatusCode, Value) {
        let headers = [(AUTHORIZATION.as_str(), bearer)];
        let (st, _, body) = send_json(&self.env.app, "DELETE", path, &headers, json!({})).await;
        (st, body)
    }

    async fn get(&self, bearer: &str, path: &str) -> (StatusCode, Value) {
        let headers = [(AUTHORIZATION.as_str(), bearer)];
        let (st, _, body) = send_get(&self.env.app, path, &headers).await;
        (st, body)
    }

    fn subject(&self) -> Value {
        json!({ "place_id": self.branch, "kind": "trial", "id": "run-1" })
    }

    fn order(&self, id: Uuid, agent: Uuid) -> Value {
        json!({
            "id": id,
            "subject": self.subject(),
            "agent_id": agent,
            "permissions": [WORK],
            "expires_at": "2099-01-01T00:00:00Z",
        })
    }

    async fn delegate(&self, bearer: &str, order: Value) -> (StatusCode, Value) {
        self.post(bearer, "/v1/auth/work/delegations", order).await
    }

    /// A result: its command, the state it started from, and what it came to.
    fn result(&self, command: u8, parent: Value, result: u8) -> Value {
        json!({
            "subject": self.subject(),
            "permission": WORK,
            "command": key(command),
            "parent": parent,
            "result": key(result),
        })
    }

    fn as_agent(delegation: &Value) -> Value {
        json!({
            "delegation_id": delegation["id"],
            "generation": delegation["generation"],
        })
    }

    async fn agent_brings(
        &self,
        delegation: &Value,
        command: u8,
        parent: Option<(i64, u8)>,
        result: u8,
    ) -> (StatusCode, Value) {
        let agent = Uuid::parse_str(delegation["agent_id"].as_str().unwrap()).unwrap();
        let bearer = self.bearer_of(agent);
        let parent = match parent {
            Some((number, byte)) => state(number, byte),
            None => Value::Null,
        };
        let mut body = self.result(command, parent, result);
        body["as_agent"] = Self::as_agent(delegation);
        self.post(bearer, "/v1/auth/work/results", body).await
    }

    /// The audit log from the first entry to the last, without sign-ins.
    async fn log(&self) -> Vec<AuditRecord> {
        self.env.pg.settle_refusals().await;
        let page = AuditQuery::new(AuditAbout::Everything, 200);
        let mut entries = self.env.pg.read_audit(self.tenant, page).await.unwrap();
        entries.reverse();
        let ours: BTreeSet<&str> = BTreeSet::from([
            "auth.agent_added",
            "auth.agent_disabled",
            "auth.agent_enabled",
            "auth.work_delegated",
            "auth.delegation_revoked",
            "auth.result_accepted",
            "auth.access_denied",
        ]);
        entries.retain(|entry| ours.contains(entry.action.as_str()));
        entries
    }
}

#[tokio::test]
async fn a_colleague_hands_the_work_over_and_the_first_agent_is_too_late() {
    let office = Office::open().await;
    let [first, second] = office.agents;

    let (st, agents) = office
        .get(
            &office.bob_bearer,
            &format!("/v1/auth/agents?place_id={}", office.branch),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{agents}");
    assert_eq!(agents.as_array().unwrap().len(), 2);

    let order = office.order(Uuid::now_v7(), first);
    let (st, one) = office.delegate(&office.bob_bearer, order.clone()).await;
    assert_eq!(st, StatusCode::CREATED, "{one}");
    assert_eq!(one["generation"], 1);
    assert_eq!(one["delegator_person_id"], json!(office.bob.person_id));
    // The answer got lost and the same request comes again.
    let (st, again) = office.delegate(&office.bob_bearer, order).await;
    assert_eq!((st, &again), (StatusCode::OK, &one));

    let (st, receipt) = office.agent_brings(&one, 1, None, 1).await;
    assert_eq!(st, StatusCode::CREATED, "{receipt}");
    assert_eq!(receipt["number"], 1);
    assert_eq!(receipt["actor_kind"], "agent");
    // Exact retry by the agent answers 200 with the same receipt.
    let (st, retry) = office.agent_brings(&one, 1, None, 1).await;
    assert_eq!((st, &retry), (StatusCode::OK, &receipt));

    let order = office.order(Uuid::now_v7(), second);
    let (st, two) = office.delegate(&office.alice_bearer, order).await;
    assert_eq!(st, StatusCode::CREATED, "{two}");
    assert_eq!(two["generation"], 2);
    assert_eq!(two["starts_from"], state(1, 1));

    let (st, late) = office.agent_brings(&one, 2, Some((1, 1)), 2).await;
    assert_eq!(
        (st, &late["error"]),
        (StatusCode::FORBIDDEN, &json!("delegation_inactive")),
        "{late}"
    );

    // Bob corrects the case himself, and the new agent learns that from its refusal.
    let by_hand = office.result(3, state(1, 1), 3);
    let (st, receipt) = office
        .post(&office.bob_bearer, "/v1/auth/work/results", by_hand.clone())
        .await;
    assert_eq!(st, StatusCode::CREATED, "{receipt}");
    assert_eq!(receipt["actor_kind"], "person");
    let (st, again) = office
        .post(&office.bob_bearer, "/v1/auth/work/results", by_hand)
        .await;
    assert_eq!((st, &again), (StatusCode::OK, &receipt));
    let (st, stale) = office.agent_brings(&two, 4, Some((1, 1)), 4).await;
    assert_eq!(
        (st, &stale["error"], &stale["last"]),
        (StatusCode::CONFLICT, &json!("stale_parent"), &state(2, 3)),
        "{stale}"
    );
    let (st, final_receipt) = office.agent_brings(&two, 5, Some((2, 3)), 5).await;
    assert_eq!(st, StatusCode::CREATED, "{final_receipt}");

    // A service of the project catches up from what it has applied.
    let path = format!(
        "/v1/auth/work/receipts?place_id={}&kind=trial&id=run-1&after_number=1&after_state={}",
        office.branch,
        key(1)
    );
    let (st, page) = office.get(&office.bob_bearer, &path).await;
    assert_eq!(st, StatusCode::OK, "{page}");
    assert_eq!(page["receipts"].as_array().unwrap().len(), 2);
    assert_eq!(
        page["receipts"][1]["on_behalf_of"],
        two["delegator_person_id"]
    );
    assert_eq!(page["reached"], state(3, 5));
    assert_eq!(page["last"], page["reached"]);

    let log: Vec<(String, String, String)> = office
        .log()
        .await
        .into_iter()
        .map(|entry| (entry.action, entry.result, entry.actor_kind))
        .collect();
    let expected = [
        ("auth.agent_added", "done", "person"),
        ("auth.agent_added", "done", "person"),
        ("auth.work_delegated", "done", "person"),
        ("auth.result_accepted", "done", "agent"),
        ("auth.work_delegated", "done", "person"),
        ("auth.result_accepted", "refused", "agent"),
        ("auth.result_accepted", "done", "person"),
        ("auth.result_accepted", "failed", "agent"),
        ("auth.result_accepted", "done", "agent"),
    ];
    let expected = expected.map(|(a, r, k)| (a.to_owned(), r.to_owned(), k.to_owned()));
    assert_eq!(log, expected);
}

#[tokio::test]
async fn an_entry_says_who_for_whom_with_what_and_on_what_ground() {
    let office = Office::open().await;
    let order = office.order(Uuid::now_v7(), office.agents[0]);
    let (_, one) = office.delegate(&office.bob_bearer, order).await;
    assert_eq!(
        office.agent_brings(&one, 1, None, 1).await.0,
        StatusCode::CREATED
    );
    // Somebody with a key of the other agent names the delegation they have seen.
    let mut stolen = one.clone();
    stolen["agent_id"] = json!(office.agents[1]);
    let (st, body) = office.agent_brings(&stolen, 2, None, 2).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("delegation_inactive")),
        "{body}"
    );

    let log = office.log().await;
    let find = |action: &str, result: &str| {
        let mut found = log
            .iter()
            .filter(|entry| (entry.action.as_str(), entry.result.as_str()) == (action, result));
        found
            .next()
            .unwrap_or_else(|| panic!("{action} {result}: {log:#?}"))
    };
    let delegation = Some(Uuid::parse_str(one["id"].as_str().unwrap()).unwrap());
    let handed = find("auth.work_delegated", "done");
    assert_eq!(handed.actor_id, Some(office.bob.person_id));
    assert!(handed.session_id.is_some());
    assert_eq!(handed.permission.as_deref(), Some("auth.work.delegate"));
    assert_eq!(handed.basis.as_deref(), Some("role"));
    assert_eq!(handed.place_id, Some(office.branch));
    assert_eq!(handed.subject_kind.as_deref(), Some("trial"));
    assert_eq!(handed.subject_id.as_deref(), Some("run-1"));
    assert_eq!(handed.details["agent"], json!(office.agents[0]));
    assert_eq!(handed.details["permissions"], json!([WORK]));

    let accepted = find("auth.result_accepted", "done");
    assert_eq!(accepted.actor_id, Some(office.agents[0]));
    assert_eq!(accepted.on_behalf_of, Some(office.bob.person_id));
    assert_eq!(accepted.delegation_id, delegation);

    // Bob is not blamed for what a stranger tried in his name.
    let tried = find("auth.result_accepted", "refused");
    assert_eq!(tried.actor_kind, "anonymous");
    assert_eq!(tried.on_behalf_of, None);
    assert_eq!(tried.reason.as_deref(), Some("other_agent"));
    assert_eq!(tried.details["agent"], json!(office.agents[1]));
}

#[tokio::test]
async fn work_of_a_suspended_person_does_not_come_back_with_them() {
    let office = Office::open().await;
    let order = office.order(Uuid::now_v7(), office.agents[0]);
    let (_, one) = office.delegate(&office.bob_bearer, order.clone()).await;
    let (pg, now) = (&office.env.pg, Utc::now());
    let bob = office.bob.membership_id;
    pg.suspend_member(ByServer, office.tenant, bob, now)
        .await
        .unwrap();
    pg.resume_member(ByServer, office.tenant, bob, now)
        .await
        .unwrap();
    let (st, body) = office.agent_brings(&one, 1, None, 1).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("delegation_inactive")),
        "{body}"
    );

    let bearer = sign_in(&office.env.app, office.tenant, BOB, PASSWORD)
        .await
        .bearer;
    let (st, again) = office.delegate(&bearer, order).await;
    assert_eq!(st, StatusCode::OK, "{again}");
    assert_eq!(again["ended"]["reason"], "membership_suspended");
    // New work is handed out as usual.
    let order = office.order(Uuid::now_v7(), office.agents[0]);
    let (st, two) = office.delegate(&bearer, order).await;
    assert_eq!((st, &two["generation"]), (StatusCode::CREATED, &json!(2)));
}

#[tokio::test]
async fn every_refusal_has_its_status_and_its_word() {
    let office = Office::open().await;
    let agent = office.agents[0];
    let bob = office.bob_bearer.as_str();
    let with = |change: &dyn Fn(&mut Value)| {
        let mut order = office.order(Uuid::now_v7(), agent);
        change(&mut order);
        order
    };
    for (order, status, word) in [
        (
            with(&|order| order["permissions"] = json!([WORK, "resources:fly"])),
            StatusCode::BAD_REQUEST,
            "unknown_permissions",
        ),
        (
            with(&|order| order["permissions"] = json!([])),
            StatusCode::BAD_REQUEST,
            "nothing_delegated",
        ),
        (
            with(&|order| order["expires_at"] = json!("2020-01-01T00:00:00Z")),
            StatusCode::BAD_REQUEST,
            "term_in_past",
        ),
        (
            with(&|order| order["agent_id"] = json!(Uuid::now_v7())),
            StatusCode::CONFLICT,
            "agent_unavailable",
        ),
        (
            with(&|order| order["subject"]["place_id"] = json!(office.tenant)),
            StatusCode::FORBIDDEN,
            "permission_missing",
        ),
        (
            with(&|order| order["subject"]["place_id"] = json!(Uuid::now_v7())),
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            with(&|order| order["subject"]["id"] = json!("reader@example.org")),
            StatusCode::BAD_REQUEST,
            "invalid_config",
        ),
    ] {
        let (st, body) = office.delegate(bob, order).await;
        assert_eq!((st, &body["error"]), (status, &json!(word)), "{body}");
    }

    let order = office.order(Uuid::now_v7(), agent);
    let (_, one) = office.delegate(bob, order.clone()).await;
    let mut other = order;
    other["permissions"] = json!(["resources:read"]);
    let (st, body) = office.delegate(bob, other).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::CONFLICT, &json!("command_conflict"))
    );

    let results = "/v1/auth/work/results";
    let (st, body) = office
        .post(bob, results, office.result(1, state(7, 7), 1))
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::CONFLICT, &json!("stale_parent"))
    );
    assert_eq!(body.get("last"), None, "nothing is accepted yet");
    office
        .post(bob, results, office.result(1, Value::Null, 1))
        .await;
    let (_, body) = office
        .post(bob, results, office.result(2, Value::Null, 1))
        .await;
    assert_eq!(body["last"], state(1, 1));
    let mut short = office.result(3, state(1, 1), 1);
    short["result"] = json!("abc");
    let (st, body) = office.post(bob, results, short).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_key"))
    );
    assert_eq!(body["message"], "invalid key");

    let revoke = format!(
        "/v1/auth/work/delegations/{}/revoke",
        one["id"].as_str().unwrap()
    );
    let body = |generation: i64| json!({ "subject": office.subject(), "generation": generation });
    let (st, answer) = office.post(bob, &revoke, body(2)).await;
    assert_eq!(
        (st, &answer["error"]),
        (StatusCode::NOT_FOUND, &json!("delegation_not_found"))
    );
    for changed in [true, false] {
        let (st, answer) = office.post(bob, &revoke, body(1)).await;
        assert_eq!((st, &answer["changed"]), (StatusCode::OK, &json!(changed)));
    }

    let check = json!({ "subject": office.subject(), "permission": WORK });
    let (st, _) = office.post(bob, "/v1/auth/work/check", check.clone()).await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    office.env.take(&office.bob, office.branch).await;
    let (st, answer) = office.post(bob, "/v1/auth/work/check", check).await;
    assert_eq!(
        (st, &answer["error"]),
        (StatusCode::FORBIDDEN, &json!("permission_missing"))
    );
}

#[tokio::test]
async fn agents_are_managed_by_a_person_who_has_just_confirmed_it() {
    let office = Office::open().await;
    let disable = format!("/v1/auth/agents/{}/disable", office.agents[0]);
    let enable = format!("/v1/auth/agents/{}/enable", office.agents[0]);
    let (st, body) = office.post(&office.bob_bearer, &disable, json!({})).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("permission_missing"))
    );
    let (st, body) = office.get(&office.bob_bearer, "/v1/auth/agents").await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("permission_missing"))
    );

    let order = office.order(Uuid::now_v7(), office.agents[0]);
    let (_, one) = office.delegate(&office.bob_bearer, order).await;
    office.env.clock.advance(Duration::minutes(6));
    let (st, body) = office.post(&office.alice_bearer, &disable, json!({})).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("step_up_required"))
    );
    let alice = sign_in(&office.env.app, office.tenant, ALICE, PASSWORD)
        .await
        .bearer;
    for changed in [true, false] {
        let (st, body) = office.post(&alice, &disable, json!({})).await;
        assert_eq!((st, &body["changed"]), (StatusCode::OK, &json!(changed)));
    }
    let (st, body) = office.agent_brings(&one, 1, None, 1).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "{body}"
    );
    let (st, agents) = office.get(&alice, "/v1/auth/agents").await;
    assert_eq!(st, StatusCode::OK);
    let working: Vec<&Value> = agents
        .as_array()
        .unwrap()
        .iter()
        .filter(|agent| agent["active"] == true)
        .collect();
    assert_eq!(working.len(), 1);
    let (st, body) = office.post(&alice, &enable, json!({})).await;
    assert_eq!((st, &body["changed"]), (StatusCode::OK, &json!(true)));
    let (st, late) = office.agent_brings(&one, 1, None, 1).await;
    assert_eq!(
        (st, &late["error"]),
        (StatusCode::FORBIDDEN, &json!("delegation_inactive")),
        "what has ended stays ended: {late}"
    );
}

#[tokio::test]
async fn a_service_brings_results_with_its_role_and_manages_nothing() {
    let office = Office::open().await;
    let service = Uuid::now_v7();
    let service_path = format!("/v1/auth/services/{service}");
    let (st, body) = office
        .put(
            &office.alice_bearer,
            &service_path,
            json!({
                "client_id": "acme-worker",
                "name": "Worker",
                "audiences": ["oxi-api"],
            }),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let (st, issued) = office
        .post(
            &office.alice_bearer,
            &format!("{service_path}/keys"),
            json!({}),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{issued}");
    let key_id = issued["id"].as_str().unwrap().to_owned();
    let service_key_bearer = format!("Bearer {}", issued["key"].as_str().unwrap());

    let (st, token) = office
        .post(
            &service_key_bearer,
            "/v1/auth/oauth/token",
            json!({ "audience": "oxi-api" }),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{token}");
    let jwt_bearer = format!("Bearer {}", token["access_token"].as_str().unwrap());

    let results = "/v1/auth/work/results";
    let first = office.result(1, Value::Null, 1);
    for bearer in [&jwt_bearer, &service_key_bearer] {
        let (st, body) = office.post(bearer, results, first.clone()).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("permission_missing")),
            "{body}"
        );
    }

    let role = office
        .env
        .role(
            office.tenant,
            &[WORK, auth::AGENTS_MANAGE, auth::RECEIPTS_VIEW],
        )
        .await;
    let assign = sqlx::query(
        "INSERT INTO role_assignment (id, tenant_id, service_client_id, role_id, place_id)
         VALUES (uuidv7(), $1, $2, $3, $1)",
    )
    .bind(office.tenant)
    .bind(service)
    .bind(role);
    office
        .env
        .execute_as_tenant(office.tenant, assign)
        .await
        .unwrap();

    // Service JWT submits result 1; direct service key checks work, submits result 2, and reads receipts.
    let (st, receipt) = office.post(&jwt_bearer, results, first).await;
    assert_eq!(st, StatusCode::CREATED, "{receipt}");
    assert_eq!(receipt["actor_kind"], "service");
    assert_eq!(receipt["actor_id"], json!(service));

    let check = json!({ "subject": office.subject(), "permission": WORK });
    for bearer in [&jwt_bearer, &service_key_bearer] {
        let (st, _) = office
            .post(bearer, "/v1/auth/work/check", check.clone())
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
    }

    let second = office.result(2, state(1, 1), 2);
    let (st, receipt2) = office.post(&service_key_bearer, results, second).await;
    assert_eq!(st, StatusCode::CREATED, "{receipt2}");
    assert_eq!(receipt2["actor_kind"], "service");
    assert_eq!(receipt2["actor_id"], json!(service));

    let receipts_path = format!(
        "/v1/auth/work/receipts?place_id={}&kind=trial&id=run-1",
        office.branch
    );
    for bearer in [&jwt_bearer, &service_key_bearer] {
        let (st, page) = office.get(bearer, &receipts_path).await;
        assert_eq!(st, StatusCode::OK, "{page}");
        assert_eq!(page["receipts"].as_array().unwrap().len(), 2);
    }

    // A service cannot pass as_agent.
    let mut bad_result = office.result(3, state(2, 2), 3);
    bad_result["as_agent"] = json!({ "delegation_id": Uuid::now_v7(), "generation": 1 });
    let (st, body) = office.post(&service_key_bearer, results, bad_result).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_request")),
        "{body}"
    );

    // Only people manage agents, delegate work, and revoke delegations, whatever the role says.
    let order = office.order(Uuid::now_v7(), office.agents[0]);
    let (_, active_del) = office.delegate(&office.bob_bearer, order).await;
    let revoke_path = format!(
        "/v1/auth/work/delegations/{}/revoke",
        active_del["id"].as_str().unwrap()
    );
    let revoke_body = json!({ "subject": office.subject(), "generation": 1 });
    for bearer in [&jwt_bearer, &service_key_bearer] {
        let (st, body) = office.get(bearer, "/v1/auth/agents").await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("permission_missing")),
            "{body}"
        );
        let path = format!("/v1/auth/agents/{}", Uuid::now_v7());
        let (st, body) = office
            .post(bearer, &path, json!({ "name": "Its own" }))
            .await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("permission_missing")),
            "{body}"
        );
        let disable = format!("/v1/auth/agents/{}/disable", office.agents[0]);
        let (st, body) = office.post(bearer, &disable, json!({})).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("permission_missing")),
            "{body}"
        );
        let enable = format!("/v1/auth/agents/{}/enable", office.agents[0]);
        let (st, body) = office.post(bearer, &enable, json!({})).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("permission_missing")),
            "{body}"
        );
        let order = office.order(Uuid::now_v7(), office.agents[0]);
        let (st, body) = office.delegate(bearer, order).await;
        assert_eq!(
            (st, &body["error"]),
            (
                StatusCode::FORBIDDEN,
                &json!("interactive_principal_required")
            ),
            "{body}"
        );
        let (st, body) = office.post(bearer, &revoke_path, revoke_body.clone()).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("permission_missing")),
            "{body}"
        );
    }

    // Revoking the service key immediately blocks both the key and its previously issued JWT.
    let (st, _) = office
        .delete(
            &office.alice_bearer,
            &format!("{service_path}/keys/{key_id}"),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    let (st, body) = office
        .post(&service_key_bearer, "/v1/auth/work/check", check.clone())
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "{body}"
    );
    let (st, body) = office.post(&jwt_bearer, "/v1/auth/work/check", check).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("session_revoked")),
        "{body}"
    );
}

#[tokio::test]
async fn another_organization_does_not_see_the_work() {
    let office = Office::open().await;
    let order = office.order(Uuid::now_v7(), office.agents[0]);
    office.delegate(&office.bob_bearer, order).await;
    let other = office.env.tenant("other").await;
    let carol = office
        .env
        .member(
            other,
            "carol@example.test",
            Some(PASSWORD),
            Some(oxi_auth_core::people::StartingRole::OwnerByServer),
            false,
        )
        .await;
    assert_eq!(carol.tenant_id, other);
    let carol = sign_in(&office.env.app, other, "carol@example.test", PASSWORD)
        .await
        .bearer;
    let path = format!(
        "/v1/auth/work/receipts?place_id={}&kind=trial&id=run-1",
        office.branch
    );
    let (st, body) = office.get(&carol, &path).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::NOT_FOUND, &json!("not_found"))
    );
    let (_, agents) = office.get(&carol, "/v1/auth/agents").await;
    assert_eq!(agents, json!([]));
    let disable = format!("/v1/auth/agents/{}/disable", office.agents[0]);
    let (st, _) = office.post(&carol, &disable, json!({})).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_locked_screen_cannot_use_work_or_agent_routes() {
    let office = Office::open().await;
    let bob = sign_in(&office.env.app, office.tenant, BOB, PASSWORD).await;
    let session_id = Uuid::parse_str(&bob.session_id).expect("session id is a plain UUID");
    let now = office.env.clock.now();
    office
        .env
        .pg
        .set_pin(office.bob.person_id, "hash", now)
        .await
        .unwrap();
    let locked = office
        .env
        .pg
        .lock_screen(office.tenant, office.bob.person_id, session_id, now)
        .await
        .unwrap();
    assert!(locked);

    let agent = office.agents[0];
    let receipts = format!(
        "/v1/auth/work/receipts?place_id={}&kind=trial&id=run-1",
        office.branch
    );
    for path in ["/v1/auth/agents", receipts.as_str()] {
        let (st, body) = office.get(&bob.bearer, path).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::LOCKED, &json!("session_locked")),
            "GET {path}: {body}"
        );
    }

    let add_agent = format!("/v1/auth/agents/{}", Uuid::now_v7());
    let disable_agent = format!("/v1/auth/agents/{agent}/disable");
    let enable_agent = format!("/v1/auth/agents/{agent}/enable");
    let revoke = format!("/v1/auth/work/delegations/{}/revoke", Uuid::now_v7());
    for (path, body) in [
        (add_agent.as_str(), json!({ "name": "Locked agent" })),
        (disable_agent.as_str(), json!({})),
        (enable_agent.as_str(), json!({})),
        (
            "/v1/auth/work/delegations",
            office.order(Uuid::now_v7(), agent),
        ),
        (
            revoke.as_str(),
            json!({ "subject": office.subject(), "generation": 1 }),
        ),
        ("/v1/auth/work/results", office.result(1, Value::Null, 1)),
        (
            "/v1/auth/work/check",
            json!({ "subject": office.subject(), "permission": WORK }),
        ),
    ] {
        let (st, answer) = office.post(&bob.bearer, path, body).await;
        assert_eq!(
            (st, &answer["error"]),
            (StatusCode::LOCKED, &json!("session_locked")),
            "POST {path}: {answer}"
        );
    }
}

#[tokio::test]
async fn agent_key_works_only_under_active_delegation_and_stops_on_revocation_or_disable() {
    let office = Office::open().await;
    let [agent_a, agent_b] = office.agents;
    let (key_a_id, key_a) = office.agent_keys[0].clone();
    let (_, key_b) = office.agent_keys[1].clone();
    let other_tenant = office.env.tenant("stranger").await;
    let other_branch = office.env.place(other_tenant, other_tenant, "branch").await;

    let order = office.order(Uuid::now_v7(), agent_a);
    let (st, del_a) = office.delegate(&office.bob_bearer, order).await;
    assert_eq!(st, StatusCode::CREATED, "{del_a}");
    let del_a_id = del_a["id"].as_str().unwrap();

    // 1. Agent key cannot touch management, delegation issuance, or receipt catch-up routes.
    let (st, body) = office.get(&key_a, "/v1/auth/agents").await;
    assert_eq!(
        (st, &body["error"]),
        (
            StatusCode::FORBIDDEN,
            &json!("interactive_principal_required")
        ),
        "{body}"
    );
    let add_path = format!("/v1/auth/agents/{}", Uuid::now_v7());
    let disable_path = format!("/v1/auth/agents/{agent_b}/disable");
    let enable_path = format!("/v1/auth/agents/{agent_b}/enable");
    for (path, payload) in [
        (add_path.as_str(), json!({ "name": "Rogue" })),
        (disable_path.as_str(), json!({})),
        (enable_path.as_str(), json!({})),
        (
            "/v1/auth/work/delegations",
            office.order(Uuid::now_v7(), agent_b),
        ),
    ] {
        let (st, body) = office.post(&key_a, path, payload).await;
        assert_eq!(
            (st, &body["error"]),
            (
                StatusCode::FORBIDDEN,
                &json!("interactive_principal_required")
            ),
            "POST {path}: {body}"
        );
    }
    let receipts_path = format!(
        "/v1/auth/work/receipts?place_id={}&kind=trial&id=run-1",
        office.branch
    );
    let (st, body) = office.get(&key_a, &receipts_path).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("not_for_agents")),
        "{body}"
    );

    // 2. Work check and result require as_agent and stay strictly inside the delegation.
    let check_no_as_agent = json!({ "subject": office.subject(), "permission": WORK });
    let (st, body) = office
        .post(&key_a, "/v1/auth/work/check", check_no_as_agent)
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("delegation_required")),
        "{body}"
    );
    let (st, body) = office
        .post(
            &key_a,
            "/v1/auth/work/results",
            office.result(1, Value::Null, 1),
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("delegation_required")),
        "{body}"
    );

    let check_ok = json!({
        "subject": office.subject(),
        "permission": WORK,
        "as_agent": Office::as_agent(&del_a),
    });
    let (st, _) = office
        .post(&key_a, "/v1/auth/work/check", check_ok.clone())
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Unpermitted action is refused even under an active delegation.
    let check_unpermitted = json!({
        "subject": office.subject(),
        "permission": "resources:delete",
        "as_agent": Office::as_agent(&del_a),
    });
    let (st, body) = office
        .post(&key_a, "/v1/auth/work/check", check_unpermitted)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // Cross-tenant X-Tenant-Id is rejected with tenant_isolation_violation; foreign place is 404.
    let other_str = other_tenant.to_string();
    let (st, _, body) = send_json(
        &office.env.app,
        "POST",
        "/v1/auth/work/check",
        &[
            (AUTHORIZATION.as_str(), key_a.as_str()),
            (TENANT_HEADER, other_str.as_str()),
        ],
        check_ok.clone(),
    )
    .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("tenant_isolation_violation")),
        "{body}"
    );
    let foreign_check = json!({
        "subject": { "place_id": other_branch, "kind": "trial", "id": "run-1" },
        "permission": WORK,
        "as_agent": Office::as_agent(&del_a),
    });
    let (st, body) = office
        .post(&key_a, "/v1/auth/work/check", foreign_check)
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::NOT_FOUND, &json!("not_found")),
        "{body}"
    );

    // 3. Another agent cannot check, submit, or revoke agent A's delegation.
    let (st, body) = office
        .post(&key_b, "/v1/auth/work/check", check_ok.clone())
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("delegation_inactive")),
        "{body}"
    );
    let revoke_a = format!("/v1/auth/work/delegations/{del_a_id}/revoke");
    let revoke_body = json!({ "subject": office.subject(), "generation": 1 });
    let (st, body) = office.post(&key_b, &revoke_a, revoke_body.clone()).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("not_for_agents")),
        "{body}"
    );

    // Mismatched as_agent on revoke is refused even for the owning agent.
    let mut bad_revoke = revoke_body.clone();
    bad_revoke["as_agent"] = json!({ "delegation_id": Uuid::now_v7(), "generation": 1 });
    let (st, body) = office.post(&key_a, &revoke_a, bad_revoke).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("not_for_agents")),
        "{body}"
    );

    // Agent A can revoke its own active delegation, and afterwards cannot work under it.
    let (st, body) = office.post(&key_a, &revoke_a, revoke_body).await;
    assert_eq!((st, &body["changed"]), (StatusCode::OK, &json!(true)));
    let (st, body) = office.post(&key_a, "/v1/auth/work/check", check_ok).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("delegation_inactive")),
        "{body}"
    );

    // 4. Revoking an agent key immediately stops it across every route.
    let order2 = office.order(Uuid::now_v7(), agent_a);
    let (st, del_a2) = office.delegate(&office.bob_bearer, order2).await;
    assert_eq!(st, StatusCode::CREATED, "{del_a2}");
    let check_a2 = json!({
        "subject": office.subject(),
        "permission": WORK,
        "as_agent": Office::as_agent(&del_a2),
    });
    assert_eq!(
        office
            .post(&key_a, "/v1/auth/work/check", check_a2.clone())
            .await
            .0,
        StatusCode::NO_CONTENT
    );

    let revoke_key_path = format!("/v1/auth/agents/{agent_a}/keys/{key_a_id}");
    let (st, _) = office.delete(&office.alice_bearer, &revoke_key_path).await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, body) = office.post(&key_a, "/v1/auth/work/check", check_a2).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "{body}"
    );
    let (st, body) = office.agent_brings(&del_a2, 1, None, 1).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "{body}"
    );
    let revoke_a2 = format!(
        "/v1/auth/work/delegations/{}/revoke",
        del_a2["id"].as_str().unwrap()
    );
    let (st, body) = office
        .post(
            &key_a,
            &revoke_a2,
            json!({ "subject": office.subject(), "generation": del_a2["generation"] }),
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "{body}"
    );
    let (st, body) = office.get(&key_a, &receipts_path).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "{body}"
    );
    let (st, body) = office.get(&key_a, "/v1/auth/agents").await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "{body}"
    );

    // 5. Disabling agent B immediately rejects its key on all work routes and ends its delegation.
    let order_b = office.order(Uuid::now_v7(), agent_b);
    let (st, del_b) = office.delegate(&office.bob_bearer, order_b).await;
    assert_eq!(st, StatusCode::CREATED, "{del_b}");
    let check_b = json!({
        "subject": office.subject(),
        "permission": WORK,
        "as_agent": Office::as_agent(&del_b),
    });
    assert_eq!(
        office
            .post(&key_b, "/v1/auth/work/check", check_b.clone())
            .await
            .0,
        StatusCode::NO_CONTENT
    );

    let (st, body) = office
        .post(&office.alice_bearer, &disable_path, json!({}))
        .await;
    assert_eq!((st, &body["changed"]), (StatusCode::OK, &json!(true)));
    let (st, body) = office
        .post(&key_b, "/v1/auth/work/check", check_b.clone())
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "{body}"
    );
    let (st, body) = office.agent_brings(&del_b, 2, None, 2).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "{body}"
    );
    let revoke_b = format!(
        "/v1/auth/work/delegations/{}/revoke",
        del_b["id"].as_str().unwrap()
    );
    let (st, body) = office
        .post(
            &key_b,
            &revoke_b,
            json!({ "subject": office.subject(), "generation": del_b["generation"] }),
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "{body}"
    );

    // Re-enabling agent B does NOT revive del_b, while a fresh delegation works immediately.
    let (st, body) = office
        .post(&office.alice_bearer, &enable_path, json!({}))
        .await;
    assert_eq!((st, &body["changed"]), (StatusCode::OK, &json!(true)));
    let (st, body) = office.post(&key_b, "/v1/auth/work/check", check_b).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("delegation_inactive")),
        "{body}"
    );
    let order_b2 = office.order(Uuid::now_v7(), agent_b);
    let (st, del_b2) = office.delegate(&office.bob_bearer, order_b2).await;
    assert_eq!(st, StatusCode::CREATED, "{del_b2}");
    let (st, receipt) = office.agent_brings(&del_b2, 3, None, 3).await;
    assert_eq!(st, StatusCode::CREATED, "{receipt}");
    assert_eq!(receipt["actor_kind"], "agent");
    assert_eq!(receipt["actor_id"], json!(agent_b));
}

#[tokio::test]
async fn slow_body_agent_result_does_not_bypass_key_revocation() {
    let office = Office::open().await;
    let agent = office.agents[0];
    let (key_id, bearer) = office.agent_keys[0].clone();
    let order = office.order(Uuid::now_v7(), agent);
    let (st, del) = office.delegate(&office.bob_bearer, order).await;
    assert_eq!(st, StatusCode::CREATED, "{del}");

    let mut payload = office.result(1, Value::Null, 1);
    payload["as_agent"] = Office::as_agent(&del);
    let body_bytes = payload.to_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let app = office.env.app.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await
            .unwrap();
    });

    // Send only headers first so WorkCaller verifies the key while it is still live.
    let mut stream = StdTcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(StdDuration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "POST /v1/auth/work/results HTTP/1.1\r\nHost: localhost\r\nAuthorization: {bearer}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body_bytes.len()
    )
    .unwrap();
    stream.flush().unwrap();

    // Wait until WorkCaller has verified the key and noted its use.
    let holder = Holder::Agent {
        organization: office.tenant,
        agent,
    };
    let mut verified = false;
    for _ in 0..100 {
        let keys = office.env.pg.keys_of(holder).await.unwrap();
        if keys
            .iter()
            .any(|row| row.id == key_id && row.last_used_at.is_some())
        {
            verified = true;
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(20)).await;
    }
    assert!(verified, "WorkCaller did not verify the agent key in time");

    // Revoke the key before the slow body arrives.
    let (st, _) = office
        .delete(
            &office.alice_bearer,
            &format!("/v1/auth/agents/{agent}/keys/{key_id}"),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Finish sending the body and read the HTTP response.
    let response = tokio::task::spawn_blocking(move || {
        stream.write_all(body_bytes.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        String::from_utf8(raw).unwrap()
    })
    .await
    .unwrap();
    let _ = stop_tx.send(());
    server.await.unwrap();

    assert!(
        response.starts_with("HTTP/1.1 401"),
        "revoked agent key bypassed revocation during slow body: {response}"
    );
    assert!(response.contains("invalid_api_key"), "{response}");

    // No receipt was accepted.
    let receipts_path = format!(
        "/v1/auth/work/receipts?place_id={}&kind=trial&id=run-1",
        office.branch
    );
    let (st, page) = office.get(&office.bob_bearer, &receipts_path).await;
    assert_eq!(st, StatusCode::OK, "{page}");
    assert_eq!(page["receipts"], json!([]));
}

struct WorkDoor {
    socket: PathBuf,
    dir: PathBuf,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl WorkDoor {
    async fn start(env: &TestEnv) -> Self {
        let dir =
            std::env::temp_dir().join(format!("oxi-auth-work-door-{}", Uuid::now_v7().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        }
        let socket = dir.join("door.sock");
        let door = OperatorDoor::new(&socket, &env.state);
        let app = env.app.clone();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = door
                .serve(app, async {
                    let _ = stop_rx.await;
                })
                .await;
        });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }
        Self {
            socket,
            dir,
            stop: Some(stop_tx),
            task: Some(task),
        }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let socket = self.socket.clone();
        let method = method.as_str().to_owned();
        let path = path.to_owned();
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        tokio::task::spawn_blocking(move || {
            let mut stream = StdUnixStream::connect(&socket).unwrap();
            write!(stream, "{method} {path} HTTP/1.0\r\nHost: door\r\n").unwrap();
            if !payload.is_empty() {
                write!(
                    stream,
                    "Content-Type: application/json\r\nContent-Length: {}\r\n",
                    payload.len()
                )
                .unwrap();
            }
            for (name, value) in &headers {
                write!(stream, "{name}: {value}\r\n").unwrap();
            }
            write!(stream, "\r\n").unwrap();
            if !payload.is_empty() {
                stream.write_all(payload.as_bytes()).unwrap();
            }
            stream.flush().unwrap();
            let mut raw = Vec::new();
            stream.read_to_end(&mut raw).unwrap();
            let split = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP response separator");
            let head = std::str::from_utf8(&raw[..split]).unwrap();
            let code: u16 = head
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let body = serde_json::from_slice(&raw[split + 4..]).unwrap_or(Value::Null);
            (StatusCode::from_u16(code).unwrap(), body)
        })
        .await
        .unwrap()
    }

    async fn send_slow(
        &self,
        env: &TestEnv,
        key_id: Uuid,
        req: (Method, &str, Value),
        headers: &[(&str, &str)],
        interrupt: impl std::future::Future<Output = ()>,
    ) -> (StatusCode, Value) {
        let (method, path, body) = req;
        let socket = self.socket.clone();
        let method = method.as_str().to_owned();
        let path = path.to_owned();
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let payload = body.to_string();
        let mut stream = tokio::task::spawn_blocking(move || {
            let mut s = StdUnixStream::connect(&socket).unwrap();
            write!(
                s,
                "{method} {path} HTTP/1.0\r\nHost: door\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
                payload.len()
            )
            .unwrap();
            for (name, value) in &headers {
                write!(s, "{name}: {value}\r\n").unwrap();
            }
            write!(s, "\r\n").unwrap();
            s.flush().unwrap();
            (s, payload)
        })
        .await
        .unwrap();

        let started = Instant::now();
        loop {
            let keys = env.pg.keys_of(Holder::Operator).await.unwrap();
            if keys
                .iter()
                .any(|k| k.id == key_id && k.last_used_at.is_some())
            {
                break;
            }
            assert!(
                started.elapsed() < StdDuration::from_secs(10),
                "KeyCaller did not note Operator key use in time"
            );
            tokio::time::sleep(StdDuration::from_millis(10)).await;
        }

        interrupt.await;

        tokio::task::spawn_blocking(move || {
            stream.0.write_all(stream.1.as_bytes()).unwrap();
            stream.0.flush().unwrap();
            let mut raw = Vec::new();
            stream.0.read_to_end(&mut raw).unwrap();
            let split = raw
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("HTTP response separator");
            let head = std::str::from_utf8(&raw[..split]).unwrap();
            let code: u16 = head
                .lines()
                .next()
                .unwrap()
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse()
                .unwrap();
            let body = serde_json::from_slice(&raw[split + 4..]).unwrap_or(Value::Null);
            (StatusCode::from_u16(code).unwrap(), body)
        })
        .await
        .unwrap()
    }
}

impl Drop for WorkDoor {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = remove_if_exists(&self.socket);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn remove_if_exists(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

#[tokio::test]
async fn operator_through_operator_door_manages_agents_and_work_without_delegating_or_audit() {
    let office = Office::open().await;
    let other_tenant = office.env.tenant("other").await;
    let other_branch = office.env.place(other_tenant, other_tenant, "branch").await;

    let issued_operator = office
        .env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &office.env.clock,
        )
        .await
        .unwrap();
    let operator_bearer = format!("Bearer {}", issued_operator.key.text.expose_secret());
    let tenant_str = office.tenant.to_string();
    let operator_headers = [
        (AUTHORIZATION.as_str(), operator_bearer.as_str()),
        (TENANT_HEADER, tenant_str.as_str()),
    ];
    let door = WorkDoor::start(&office.env).await;

    // Operator key on the public router is refused; agent key through OperatorDoor is refused.
    let (st, body) = office.get(&operator_bearer, "/v1/auth/agents").await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "{body}"
    );
    let (st, body) = door
        .send(
            Method::POST,
            "/v1/auth/work/check",
            &[
                (AUTHORIZATION.as_str(), office.agent_keys[0].1.as_str()),
                (TENANT_HEADER, tenant_str.as_str()),
            ],
            Some(json!({ "subject": office.subject(), "permission": WORK })),
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "{body}"
    );

    // Baseline client audit log before Operator acts.
    let audit_actions = async || -> Vec<String> {
        office.env.pg.settle_refusals().await;
        office
            .env
            .pg
            .read_audit(office.tenant, AuditQuery::new(AuditAbout::Everything, 200))
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.action)
            .collect()
    };
    let baseline = audit_actions().await;

    // 1. Operator lists agents (with and without place_id) and adds an agent.
    let (st, agents) = door
        .send(Method::GET, "/v1/auth/agents", &operator_headers, None)
        .await;
    assert_eq!(st, StatusCode::OK, "{agents}");
    assert_eq!(agents.as_array().unwrap().len(), 2);

    let (st, body) = door
        .send(
            Method::GET,
            &format!("/v1/auth/agents?place_id={other_branch}"),
            &operator_headers,
            None,
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::NOT_FOUND, &json!("not_found")),
        "{body}"
    );

    let repair_agent = Uuid::now_v7();
    let (st, body) = door
        .send(
            Method::POST,
            &format!("/v1/auth/agents/{repair_agent}"),
            &operator_headers,
            Some(json!({ "name": "Operator Repair Agent" })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");

    // 2. Operator CANNOT delegate work to an agent (always requires a human delegator).
    let (st, body) = door
        .send(
            Method::POST,
            "/v1/auth/work/delegations",
            &operator_headers,
            Some(office.order(Uuid::now_v7(), repair_agent)),
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (
            StatusCode::FORBIDDEN,
            &json!("interactive_principal_required")
        ),
        "{body}"
    );

    // 3. Operator checks work, submits a receipt, reads receipts, and still obeys chain integrity and tenant boundaries.
    let (st, _) = door
        .send(
            Method::POST,
            "/v1/auth/work/check",
            &operator_headers,
            Some(json!({ "subject": office.subject(), "permission": WORK })),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, body) = door
        .send(
            Method::POST,
            "/v1/auth/work/check",
            &operator_headers,
            Some(json!({
                "subject": { "place_id": other_branch, "kind": "trial", "id": "run-1" },
                "permission": WORK
            })),
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::NOT_FOUND, &json!("not_found")),
        "{body}"
    );

    // Non-agent callers (Operator, person) cannot send as_agent.
    let mut with_as_agent = office.result(1, Value::Null, 1);
    with_as_agent["as_agent"] = json!({ "delegation_id": Uuid::now_v7(), "generation": 1 });
    let (st, body) = door
        .send(
            Method::POST,
            "/v1/auth/work/results",
            &operator_headers,
            Some(with_as_agent.clone()),
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_request")),
        "{body}"
    );
    let (st, body) = office
        .post(&office.bob_bearer, "/v1/auth/work/results", with_as_agent)
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("invalid_request")),
        "{body}"
    );

    let (st, receipt) = door
        .send(
            Method::POST,
            "/v1/auth/work/results",
            &operator_headers,
            Some(office.result(1, Value::Null, 1)),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{receipt}");
    assert_eq!(receipt["actor_kind"], "operator");
    assert_eq!(receipt["actor_id"], json!(issued_operator.row.id));

    // Even Operator cannot rewrite or skip the receipt chain.
    let (st, stale) = door
        .send(
            Method::POST,
            "/v1/auth/work/results",
            &operator_headers,
            Some(office.result(2, Value::Null, 2)),
        )
        .await;
    assert_eq!(
        (st, &stale["error"], &stale["last"]),
        (StatusCode::CONFLICT, &json!("stale_parent"), &state(1, 1)),
        "{stale}"
    );

    let receipts_path = format!(
        "/v1/auth/work/receipts?place_id={}&kind=trial&id=run-1",
        office.branch
    );
    let (st, page) = door
        .send(Method::GET, &receipts_path, &operator_headers, None)
        .await;
    assert_eq!(st, StatusCode::OK, "{page}");
    assert_eq!(page["receipts"].as_array().unwrap().len(), 1);

    // 4. Zero client audit entries were added by any of Operator's agent/work operations above.
    assert_eq!(audit_actions().await, baseline);

    // 5. Bob delegates to repair_agent; Operator revokes the delegation and disables/enables the agent
    //    without adding any Operator audit rows (only Bob's human delegation appears).
    let order = office.order(Uuid::now_v7(), repair_agent);
    let (st, del) = office.delegate(&office.bob_bearer, order).await;
    assert_eq!(st, StatusCode::CREATED, "{del}");
    let after_bob = audit_actions().await;
    assert_eq!(after_bob.len(), baseline.len() + 1);

    let revoke_path = format!(
        "/v1/auth/work/delegations/{}/revoke",
        del["id"].as_str().unwrap()
    );
    let (st, body) = door
        .send(
            Method::POST,
            &revoke_path,
            &operator_headers,
            Some(json!({ "subject": office.subject(), "generation": del["generation"] })),
        )
        .await;
    assert_eq!((st, &body["changed"]), (StatusCode::OK, &json!(true)));

    let (st, body) = door
        .send(
            Method::POST,
            &format!("/v1/auth/agents/{repair_agent}/disable"),
            &operator_headers,
            Some(json!({})),
        )
        .await;
    assert_eq!((st, &body["changed"]), (StatusCode::OK, &json!(true)));

    let (st, body) = door
        .send(
            Method::POST,
            &format!("/v1/auth/agents/{repair_agent}/enable"),
            &operator_headers,
            Some(json!({})),
        )
        .await;
    assert_eq!((st, &body["changed"]), (StatusCode::OK, &json!(true)));

    assert_eq!(
        audit_actions().await,
        after_bob,
        "Operator work must not appear in client audit_log"
    );
}

/// Signals once when `AuthPrincipal::read` finishes `service_by_client_id` so the slow-body test
/// can revoke the service's key before sending the JSON payload.
struct NotifyFirstServiceLookup {
    inner: PgAuthStore,
    notified: AtomicBool,
    seen: Arc<Notify>,
}

impl ServiceStore for NotifyFirstServiceLookup {
    async fn add_service(
        &self,
        tenant_id: Uuid,
        by: KeyActor,
        service: NewService,
        clock: &dyn Clock,
    ) -> AuthResult<()> {
        self.inner.add_service(tenant_id, by, service, clock).await
    }

    async fn switch_service(
        &self,
        tenant_id: Uuid,
        by: KeyActor,
        service_id: Uuid,
        on: bool,
        clock: &dyn Clock,
    ) -> AuthResult<bool> {
        self.inner
            .switch_service(tenant_id, by, service_id, on, clock)
            .await
    }

    async fn services_of(
        &self,
        tenant_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Vec<StoredService>> {
        self.inner.services_of(tenant_id, now).await
    }

    async fn service_by_id(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<ServiceRow>> {
        self.inner.service_by_id(tenant_id, service_id, now).await
    }

    async fn service_with_key(
        &self,
        tenant_id: Uuid,
        service_id: Uuid,
        key_id: Uuid,
        clock: &dyn Clock,
    ) -> AuthResult<Option<(ServiceRow, KeyRow, DateTime<Utc>)>> {
        self.inner
            .service_with_key(tenant_id, service_id, key_id, clock)
            .await
    }

    async fn service_by_client_id(
        &self,
        tenant_id: Uuid,
        client_id: &str,
        now: DateTime<Utc>,
    ) -> AuthResult<Option<ServiceRow>> {
        let out = self
            .inner
            .service_by_client_id(tenant_id, client_id, now)
            .await?;
        if !self.notified.swap(true, Ordering::SeqCst) {
            self.seen.notify_one();
        }
        Ok(out)
    }
}

#[tokio::test]
async fn slow_body_operator_and_service_jwt_revocations_are_refused_in_work() {
    let office = Office::open().await;
    let tenant_str = office.tenant.to_string();

    // Spare Operator key keeps OperatorDoor open while target keys are revoked.
    let _spare = office
        .env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &office.env.clock,
        )
        .await
        .unwrap();
    let door = WorkDoor::start(&office.env).await;

    // 1a. Operator slow-body POST /v1/auth/work/results (resolve_asker)
    let k1 = office
        .env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &office.env.clock,
        )
        .await
        .unwrap();
    let b1 = format!("Bearer {}", k1.key.text.expose_secret());
    let (st, body) = door
        .send_slow(
            &office.env,
            k1.row.id,
            (
                Method::POST,
                "/v1/auth/work/results",
                office.result(1, Value::Null, 1),
            ),
            &[(AUTHORIZATION.as_str(), &b1), (TENANT_HEADER, &tenant_str)],
            async {
                assert!(
                    office
                        .env
                        .pg
                        .revoke_access_key(
                            Holder::Operator,
                            k1.row.id,
                            KeyActor::System,
                            &office.env.clock,
                        )
                        .await
                        .unwrap()
                );
            },
        )
        .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "revoked Operator key during slow body must not accept result: {body}"
    );

    // 1b. Operator slow-body POST /v1/auth/agents/{id} (asker)
    let k2 = office
        .env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &office.env.clock,
        )
        .await
        .unwrap();
    let b2 = format!("Bearer {}", k2.key.text.expose_secret());
    let blocked_agent = Uuid::now_v7();
    let (st, body) = door
        .send_slow(
            &office.env,
            k2.row.id,
            (
                Method::POST,
                &format!("/v1/auth/agents/{blocked_agent}"),
                json!({ "name": "Blocked Agent" }),
            ),
            &[(AUTHORIZATION.as_str(), &b2), (TENANT_HEADER, &tenant_str)],
            async {
                assert!(
                    office
                        .env
                        .pg
                        .revoke_access_key(
                            Holder::Operator,
                            k2.row.id,
                            KeyActor::System,
                            &office.env.clock,
                        )
                        .await
                        .unwrap()
                );
            },
        )
        .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "revoked Operator key during slow body must not add agent: {body}"
    );

    // 2. Service JWT slow-body POST /v1/auth/work/results (resolve_asker re-checks takes_token)
    let svc_id = Uuid::now_v7();
    office
        .env
        .pg
        .add_service(
            office.tenant,
            KeyActor::System,
            NewService {
                id: svc_id,
                client_id: "worker-svc".to_owned(),
                name: "Worker Svc".to_owned(),
                audiences: BTreeSet::new(),
            },
            &office.env.clock,
        )
        .await
        .unwrap();
    let role = office.env.role(office.tenant, &[WORK]).await;
    let assign = sqlx::query(
        "INSERT INTO role_assignment (id, tenant_id, service_client_id, role_id, place_id)
         VALUES (uuidv7(), $1, $2, $3, $4)",
    )
    .bind(office.tenant)
    .bind(svc_id)
    .bind(role)
    .bind(office.branch);
    office
        .env
        .execute_as_tenant(office.tenant, assign)
        .await
        .unwrap();
    let svc_holder = Holder::Service {
        organization: office.tenant,
        service: svc_id,
    };
    let svc_key = office
        .env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: svc_holder,
                expires_at: None,
                by: KeyActor::System,
            },
            &office.env.clock,
        )
        .await
        .unwrap();
    let svc_key_bearer = format!("Bearer {}", svc_key.key.text.expose_secret());
    let (st, tok_body) = office
        .post(&svc_key_bearer, "/v1/auth/oauth/token", json!({}))
        .await;
    assert_eq!(st, StatusCode::OK, "{tok_body}");
    let svc_jwt = tok_body["access_token"].as_str().unwrap().to_owned();

    let seen = Arc::new(Notify::new());
    let seen_hook = Arc::clone(&seen);
    let racing_app = office.env.app_with(|b| {
        b.services(NotifyFirstServiceLookup {
            inner: office.env.pg.clone(),
            notified: AtomicBool::new(false),
            seen: seen_hook,
        })
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, racing_app)
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await;
    });

    let payload = office.result(1, Value::Null, 1).to_string();
    let payload_len = payload.len();
    let mut stream = tokio::task::spawn_blocking(move || {
        let mut s = StdTcpStream::connect(addr).unwrap();
        write!(
            s,
            "POST /v1/auth/work/results HTTP/1.1\r\n\
             Host: auth\r\n\
             Connection: close\r\n\
             Authorization: Bearer {svc_jwt}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {payload_len}\r\n\
             \r\n"
        )
        .unwrap();
        s.flush().unwrap();
        s
    })
    .await
    .unwrap();

    // Wait until FromRequestParts completed service_by_client_id before sending JSON body.
    tokio::time::timeout(StdDuration::from_secs(10), seen.notified())
        .await
        .expect("AuthPrincipal did not query service_by_client_id in time");

    // Revoke the service's key while the JSON body is still in flight.
    assert!(
        office
            .env
            .pg
            .revoke_access_key(
                svc_holder,
                svc_key.row.id,
                KeyActor::System,
                &office.env.clock,
            )
            .await
            .unwrap()
    );

    let status = tokio::task::spawn_blocking(move || {
        stream.write_all(payload.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let head = std::str::from_utf8(&raw).unwrap();
        let code: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        StatusCode::from_u16(code).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "revoked service JWT during slow body must not accept work result"
    );

    let _ = stop_tx.send(());
    let _ = server.await;
}

#[tokio::test]
async fn agent_key_tenant_mismatch_writes_security_alert_to_audit_log() {
    let office = Office::open().await;
    let other_tenant = office.env.tenant("foreign").await;
    let other_str = other_tenant.to_string();

    let (status, _, body) = send_json(
        &office.env.app,
        "POST",
        "/v1/auth/work/check",
        &[
            (AUTHORIZATION.as_str(), office.agent_keys[0].1.as_str()),
            (TENANT_HEADER, other_str.as_str()),
        ],
        json!({
            "subject": office.subject(),
            "permission": WORK,
            "as_agent": { "delegation_id": Uuid::now_v7(), "generation": 1 }
        }),
    )
    .await;
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("tenant_isolation_violation")),
        "{body}"
    );

    office.env.pg.settle_refusals().await;
    let entries = office
        .env
        .pg
        .read_audit(office.tenant, AuditQuery::new(AuditAbout::Everything, 100))
        .await
        .unwrap();
    assert!(
        entries.iter().any(|entry| {
            entry.action == "auth.access_denied"
                && entry.result == "alert"
                && entry.reason.as_deref() == Some("tenant_isolation_violation")
        }),
        "expected tenant_isolation_violation alert in audit_log: {entries:?}"
    );
}
