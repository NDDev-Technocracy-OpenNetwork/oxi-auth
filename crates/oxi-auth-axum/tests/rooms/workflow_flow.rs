//! End-to-end Acme contract on real PostgreSQL + HTTP:
//! two organizations, `("trial", run_id)` subject, receipts for every manifest-moving command
//! (`Respond`, `Claim`, `Release`, `Score`, `ExportReport`), agent reassignment with immediate fencing,
//! crash recovery between PostgreSQL and workflow (idempotent retry + receipt catch-up), and
//! event outbox delivery.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use oxi_auth_core::AuthError;
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::audit::{AuditAbout, AuditQuery, AuditRecord};
use oxi_auth_core::delegation::{
    AcceptedState, Answered, Asker, CommandKey, Receipt, RejectionAnswer, ResultCommand, StateKey,
    SubjectName,
};
use oxi_auth_core::dto::{ReceiptsResponse, WorkState};
use oxi_auth_core::people::{Member, StartingRole};
use oxi_auth_core::ports::{
    AccessKeyStore, AuditStore, DelegationStore, EventSink, KeyActor, NewKeyRequest, NewService,
    NotTaken, OutgoingEvent, ServiceStore,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, send_get, send_json, sign_in};

const BOB: &str = "bob@example.test";
const CAROL: &str = "carol@example.test";
const WORK: &str = "resources:write";
const RUN_ID: &str = "run-2026-001";

fn sha256_bytes(label: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(label.as_bytes());
    hasher.finalize().into()
}

fn sha256_hex(label: &str) -> String {
    hex::encode(sha256_bytes(label))
}

/// Simulated object store (RustFS) storing manifests by their SHA-256 state digest.
#[derive(Default)]
struct ManifestStore {
    manifests: BTreeMap<String, String>,
}

impl ManifestStore {
    /// Persist and verify a manifest before asking PostgreSQL for a receipt.
    fn put_and_verify(&mut self, command_name: &str, payload: &str) -> ([u8; 32], String) {
        let digest_input = format!("{command_name}:{payload}");
        let bytes = sha256_bytes(&digest_input);
        let hex_key = hex::encode(bytes);
        self.manifests.insert(hex_key.clone(), payload.to_owned());
        assert_eq!(
            self.manifests.get(&hex_key).map(String::as_str),
            Some(payload)
        );
        (bytes, hex_key)
    }
}

/// Simulated Temporal workflow state tracking applied receipts for one trial.
#[derive(Default)]
struct WorkflowTracker {
    applied: Option<WorkState>,
    seen_numbers: Vec<i64>,
}

impl WorkflowTracker {
    fn apply(&mut self, number: i64, state: String) {
        if let Some(prev) = &self.applied {
            assert_eq!(
                number,
                prev.number + 1,
                "receipt chain gap or duplicate: prev={}, got={number}",
                prev.number
            );
        } else {
            assert_eq!(number, 1, "first applied receipt must be #1");
        }
        self.applied = Some(WorkState { number, state });
        self.seen_numbers.push(number);
    }

    fn applied_state(&self) -> Option<AcceptedState> {
        self.applied.as_ref().map(|s| AcceptedState {
            number: s.number,
            state: StateKey::try_from(s.state.as_str()).unwrap(),
        })
    }

    fn applied_json(&self) -> Value {
        match &self.applied {
            Some(s) => json!({ "number": s.number, "state": s.state }),
            None => Value::Null,
        }
    }
}

/// Two-organization Acme fixture. `env` is the last field so its database drops only after
/// everything else.
struct WorkflowLab {
    org_a: Uuid,
    org_b: Uuid,
    case_a: Uuid,
    bob: Member,
    alice_bearer: String,
    bob_bearer: String,
    service_bearer: String,
    carol_bearer: String,
    agent_1: Uuid,
    agent_2: Uuid,
    env: TestEnv,
}

impl WorkflowLab {
    async fn open() -> Self {
        let env = TestEnv::start().await;
        let org_a = env.tenant("acme-org-a").await;
        let org_b = env.tenant("acme-org-b").await;
        let case_a = env.place(org_a, org_a, "case").await;
        let _case_b = env.place(org_b, org_b, "case").await;

        env.alice(org_a).await;
        let bob = env.member(org_a, BOB, Some(PASSWORD), None, false).await;
        env.give(
            &bob,
            &[WORK, "auth.work.delegate", "auth.receipts.view"],
            case_a,
        )
        .await;
        env.member(
            org_b,
            CAROL,
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;

        let alice_bearer = sign_in(&env.app, org_a, ALICE, PASSWORD).await.bearer;
        let bob_bearer = sign_in(&env.app, org_a, BOB, PASSWORD).await.bearer;
        let carol_bearer = sign_in(&env.app, org_b, CAROL, PASSWORD).await.bearer;

        // Register M2M service `acme-workflow` in org_a with work + receipt reading rights.
        let service_id = Uuid::now_v7();
        env.pg
            .add_service(
                org_a,
                KeyActor::System,
                NewService {
                    id: service_id,
                    client_id: "acme-workflow".to_owned(),
                    name: "Acme Temporal Worker".to_owned(),
                    audiences: BTreeSet::from(["oxi-api".to_owned()]),
                },
                &env.clock,
            )
            .await
            .unwrap();
        let svc_key = env
            .pg
            .issue_access_key(
                NewKeyRequest {
                    holder: Holder::Service {
                        organization: org_a,
                        service: service_id,
                    },
                    expires_at: None,
                    by: KeyActor::System,
                },
                &env.clock,
            )
            .await
            .unwrap();
        let svc_role = env.role(org_a, &[WORK, "auth.receipts.view"]).await;
        let assign_svc = sqlx::query(
            "INSERT INTO role_assignment (id, tenant_id, service_client_id, role_id, place_id)
             VALUES (uuidv7(), $1, $2, $3, $1)",
        )
        .bind(org_a)
        .bind(service_id)
        .bind(svc_role);
        env.execute_as_tenant(org_a, assign_svc).await.unwrap();
        let svc_key_bearer = format!("Bearer {}", svc_key.key.text.expose_secret());
        let (st, _, token) = send_json(
            &env.app,
            "POST",
            "/v1/auth/oauth/token",
            &[(AUTHORIZATION.as_str(), svc_key_bearer.as_str())],
            json!({ "audience": "oxi-api" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{token}");
        let service_bearer = format!("Bearer {}", token["access_token"].as_str().unwrap());

        let agent_1 = Uuid::now_v7();
        let agent_2 = Uuid::now_v7();
        for (agent, name) in [(agent_1, "Acme Agent 1"), (agent_2, "Acme Agent 2")] {
            let (st, _, body) = send_json(
                &env.app,
                "POST",
                &format!("/v1/auth/agents/{agent}"),
                &[(AUTHORIZATION.as_str(), alice_bearer.as_str())],
                json!({ "name": name }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{body}");
        }

        Self {
            org_a,
            org_b,
            case_a,
            bob,
            alice_bearer,
            bob_bearer,
            service_bearer,
            carol_bearer,
            agent_1,
            agent_2,
            env,
        }
    }

    fn subject_json(&self) -> Value {
        json!({ "place_id": self.case_a, "kind": "trial", "id": RUN_ID })
    }

    fn subject_name(&self) -> SubjectName {
        SubjectName {
            place: self.case_a,
            kind: "trial".to_owned(),
            id: RUN_ID.to_owned(),
        }
    }

    async fn post(&self, bearer: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let (st, _, body) = send_json(
            &self.env.app,
            "POST",
            path,
            &[(AUTHORIZATION.as_str(), bearer)],
            body,
        )
        .await;
        (st, body)
    }

    async fn get(&self, bearer: &str, path: &str) -> (StatusCode, Value) {
        let (st, _, body) =
            send_get(&self.env.app, path, &[(AUTHORIZATION.as_str(), bearer)]).await;
        (st, body)
    }

    async fn delegate_to(&self, agent: Uuid) -> (StatusCode, Value) {
        self.post(
            &self.bob_bearer,
            "/v1/auth/work/delegations",
            json!({
                "id": Uuid::now_v7(),
                "subject": self.subject_json(),
                "agent_id": agent,
                "permissions": [WORK],
                "expires_at": "2099-01-01T00:00:00Z",
            }),
        )
        .await
    }

    async fn agent_accept(
        &self,
        delegation: &Value,
        command_id: &str,
        parent: Option<AcceptedState>,
        result_bytes: [u8; 32],
    ) -> Result<Answered<Receipt>, AuthError> {
        let id = |field: &str| Uuid::parse_str(delegation[field].as_str().unwrap()).unwrap();
        let by = Asker::Agent {
            agent: id("agent_id"),
            delegation: id("id"),
            generation: delegation["generation"].as_i64().unwrap(),
        };
        let command = ResultCommand {
            key: CommandKey::from(sha256_bytes(command_id)),
            parent,
            result: StateKey::from(result_bytes),
        };
        self.env
            .pg
            .accept_result(self.org_a, self.subject_name(), WORK, command, by)
            .await
    }

    async fn agent_may_work(&self, delegation: &Value) -> Result<(), AuthError> {
        let id = |field: &str| Uuid::parse_str(delegation[field].as_str().unwrap()).unwrap();
        let by = Asker::Agent {
            agent: id("agent_id"),
            delegation: id("id"),
            generation: delegation["generation"].as_i64().unwrap(),
        };
        self.env
            .pg
            .may_work(self.org_a, self.subject_name(), WORK, by)
            .await
    }

    async fn catch_up_workflow(&self, tracker: &mut WorkflowTracker, limit: u16) -> usize {
        let mut applied_now = 0;
        loop {
            let path = match &tracker.applied {
                Some(state) => format!(
                    "/v1/auth/work/receipts?place_id={}&kind=trial&id={RUN_ID}&after_number={}&after_state={}&limit={limit}",
                    self.case_a, state.number, state.state
                ),
                None => format!(
                    "/v1/auth/work/receipts?place_id={}&kind=trial&id={RUN_ID}&limit={limit}",
                    self.case_a
                ),
            };
            let (st, raw) = self.get(&self.service_bearer, &path).await;
            assert_eq!(st, StatusCode::OK, "{raw}");
            let page: ReceiptsResponse = serde_json::from_value(raw).unwrap();
            for receipt in &page.receipts {
                tracker.apply(receipt.number, receipt.result.clone());
                applied_now += 1;
            }
            if page.reached == page.last {
                break;
            }
        }
        applied_now
    }

    async fn work_audit_log(&self) -> Vec<AuditRecord> {
        self.env.pg.settle_refusals().await;
        let mut entries = self
            .env
            .pg
            .read_audit(self.org_a, AuditQuery::new(AuditAbout::Everything, 200))
            .await
            .unwrap();
        entries.reverse();
        entries.retain(|e| {
            matches!(
                e.action.as_str(),
                "auth.work_delegated" | "auth.result_accepted" | "auth.access_denied"
            )
        });
        entries
    }
}

#[tokio::test]
async fn workflow_trial_lifecycle_reassignment_crash_recovery_and_cross_org_isolation() {
    let lab = WorkflowLab::open().await;
    let mut rustfs = ManifestStore::default();
    let mut workflow = WorkflowTracker::default();

    // Manager delegates ("trial", RUN_ID) to agent 1 (generation 1).
    let (st, del_1) = lab.delegate_to(lab.agent_1).await;
    assert_eq!(st, StatusCode::CREATED, "{del_1}");
    assert_eq!(del_1["generation"], 1);
    assert!(del_1["starts_from"].is_null());
    lab.agent_may_work(&del_1).await.unwrap();

    // 1. Command `Respond` by agent 1 -> manifest M1 verified in RustFS -> receipt 1.
    let (m1_bytes, m1_hex) = rustfs.put_and_verify("Respond", "manifest-v1-response");
    let r1 = lab
        .agent_accept(&del_1, "cmd-respond-1", None, m1_bytes)
        .await
        .unwrap();
    assert!(!r1.repeated);
    assert_eq!(r1.value.number, 1);
    workflow.apply(r1.value.number, m1_hex.clone());

    // 2. Command `Claim` by workflow service via HTTP -> manifest M2 -> receipt 2.
    // Simulate crash between PostgreSQL commit and workflow state update: workflow DOES NOT apply
    // receipt 2 yet, so it retries `Claim` with the exact same idempotency key.
    let (_m2_bytes, m2_hex) = rustfs.put_and_verify("Claim", "manifest-v2-claimed");
    let claim_body = json!({
        "subject": lab.subject_json(),
        "permission": WORK,
        "command": sha256_hex("cmd-claim-2"),
        "parent": workflow.applied_json(),
        "result": m2_hex,
    });
    let (st, r2_first) = lab
        .post(
            &lab.service_bearer,
            "/v1/auth/work/results",
            claim_body.clone(),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{r2_first}");
    assert_eq!(r2_first["number"], 2);
    assert_eq!(r2_first["actor_kind"], "service");

    // Activity retry after network drop: exact same command key returns 200 OK with the exact same
    // receipt (no duplication!).
    let (st, r2_retry) = lab
        .post(&lab.service_bearer, "/v1/auth/work/results", claim_body)
        .await;
    assert_eq!(st, StatusCode::OK, "{r2_retry}");
    assert_eq!(r2_retry, r2_first);

    // 3. Command `Release`: workflow is still at M1 (hasn't caught up receipt 2 yet).
    // Submitting from stale parent M1 gets 409 `stale_parent` naming `last = M2`.
    let (_m3_bytes, m3_hex) = rustfs.put_and_verify("Release", "manifest-v3-released");
    let stale_release = json!({
        "subject": lab.subject_json(),
        "permission": WORK,
        "command": sha256_hex("cmd-release-3"),
        "parent": workflow.applied_json(),
        "result": m3_hex,
    });
    let (st, stale_err) = lab
        .post(&lab.bob_bearer, "/v1/auth/work/results", stale_release)
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "{stale_err}");
    assert_eq!(stale_err["error"], "stale_parent");
    assert_eq!(stale_err["last"], json!({ "number": 2, "state": m2_hex }));

    // Workflow catches up missed receipts before issuing `Release`.
    assert_eq!(lab.catch_up_workflow(&mut workflow, 10).await, 1);
    assert_eq!(workflow.applied.as_ref().unwrap().number, 2);

    let release_body = json!({
        "subject": lab.subject_json(),
        "permission": WORK,
        "command": sha256_hex("cmd-release-3"),
        "parent": workflow.applied_json(),
        "result": m3_hex,
    });
    let (st, r3) = lab
        .post(&lab.bob_bearer, "/v1/auth/work/results", release_body)
        .await;
    assert_eq!(st, StatusCode::CREATED, "{r3}");
    assert_eq!(r3["number"], 3);
    assert_eq!(r3["actor_kind"], "person");
    workflow.apply(3, m3_hex.clone());

    // 4. Command `Score` by agent 1 -> receipt 4, manifest M4.
    // Simulate another crash: agent 1 commits receipt 4 in PG, answer lost before workflow sees it.
    let (m4_bytes, m4_hex) = rustfs.put_and_verify("Score", "manifest-v4-scored");
    let r4 = lab
        .agent_accept(&del_1, "cmd-score-4", workflow.applied_state(), m4_bytes)
        .await
        .unwrap();
    assert!(!r4.repeated);
    assert_eq!(r4.value.number, 4);

    // Before reassigning the trial to agent 2, workflow catches up all unapplied receipts (4).
    assert_eq!(lab.catch_up_workflow(&mut workflow, 10).await, 1);
    assert_eq!(workflow.applied.as_ref().unwrap().number, 4);
    assert_eq!(workflow.applied.as_ref().unwrap().state, m4_hex);

    // Manager reassigns ("trial", RUN_ID) to agent 2 (generation 2, starts_from = M4).
    let (st, del_2) = lab.delegate_to(lab.agent_2).await;
    assert_eq!(st, StatusCode::CREATED, "{del_2}");
    assert_eq!(del_2["generation"], 2);
    assert_eq!(
        del_2["starts_from"],
        json!({ "number": 4, "state": m4_hex })
    );

    // Old agent 1 is IMMEDIATELY fenced: `may_work` and any new command fail with DelegationInactive.
    let late_check = lab.agent_may_work(&del_1).await;
    assert!(
        matches!(&late_check, Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive),
        "{late_check:?}"
    );
    let (late_bytes, _) = rustfs.put_and_verify("ExportReport-late", "manifest-late-rogue");
    let late_submit = lab
        .agent_accept(
            &del_1,
            "cmd-late-rogue",
            workflow.applied_state(),
            late_bytes,
        )
        .await;
    assert!(
        matches!(&late_submit, Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive),
        "{late_submit:?}"
    );
    // Replaying an already-accepted command from agent 1 returns the original receipt idempotently
    // without advancing the state chain.
    let replayed_score = lab
        .agent_accept(
            &del_1,
            "cmd-score-4",
            Some(AcceptedState {
                number: 3,
                state: StateKey::try_from(m3_hex.as_str()).unwrap(),
            }),
            m4_bytes,
        )
        .await
        .unwrap();
    assert!(replayed_score.repeated);
    assert_eq!(replayed_score.value.number, 4);

    // 5. Command `ExportReport` by agent 2: stale parent M3 is refused; starting from M4 succeeds (5).
    let (m5_bytes, m5_hex) = rustfs.put_and_verify("ExportReport", "manifest-v5-exported-kz");
    let stale_export = lab
        .agent_accept(
            &del_2,
            "cmd-export-kz-stale",
            Some(AcceptedState {
                number: 3,
                state: StateKey::try_from(m3_hex.as_str()).unwrap(),
            }),
            m5_bytes,
        )
        .await;
    assert!(
        matches!(
            &stale_export,
            Err(AuthError::WorkRefused(r))
                if matches!(r.for_caller(), RejectionAnswer::StaleParent { last: Some(last) } if last.number == 4)
        ),
        "{stale_export:?}"
    );
    let r5 = lab
        .agent_accept(
            &del_2,
            "cmd-export-kz-5",
            workflow.applied_state(),
            m5_bytes,
        )
        .await
        .unwrap();
    assert!(!r5.repeated);
    assert_eq!(r5.value.number, 5);
    assert_eq!(lab.catch_up_workflow(&mut workflow, 10).await, 1);
    assert_eq!(workflow.seen_numbers, vec![1, 2, 3, 4, 5]);

    // Corrupted workflow chain (`after_number=3` with wrong state hash) is caught with `chain_differs`.
    let bad_state = sha256_hex("corrupted-manifest-state");
    let (st, diff_err) = lab
        .get(
            &lab.service_bearer,
            &format!(
                "/v1/auth/work/receipts?place_id={}&kind=trial&id={RUN_ID}&after_number=3&after_state={bad_state}",
                lab.case_a
            ),
        )
        .await;
    assert_eq!(st, StatusCode::CONFLICT, "{diff_err}");
    assert_eq!(diff_err["error"], "chain_differs");
    assert_eq!(diff_err["last"], json!({ "number": 5, "state": m5_hex }));

    // Rebuilding workflow state from scratch in paginated chunks (`limit=2`) yields the exact
    // 5-receipt unbroken hash chain (Respond -> Claim -> Release -> Score -> ExportReport).
    let mut fresh_workflow = WorkflowTracker::default();
    assert_eq!(lab.catch_up_workflow(&mut fresh_workflow, 2).await, 5);
    assert_eq!(fresh_workflow.seen_numbers, vec![1, 2, 3, 4, 5]);
    assert_eq!(fresh_workflow.applied.as_ref().unwrap().state, m5_hex);

    // Cross-organization isolation: Carol (owner of org_b) cannot see or touch anything in org_a.
    let (st, agents) = lab.get(&lab.carol_bearer, "/v1/auth/agents").await;
    assert_eq!((st, agents), (StatusCode::OK, json!([])));
    let (st, _) = lab
        .post(
            &lab.carol_bearer,
            &format!("/v1/auth/agents/{}/disable", lab.agent_2),
            json!({}),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = lab
        .get(
            &lab.carol_bearer,
            &format!(
                "/v1/auth/work/receipts?place_id={}&kind=trial&id={RUN_ID}",
                lab.case_a
            ),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = lab
        .post(
            &lab.carol_bearer,
            "/v1/auth/work/check",
            json!({ "subject": lab.subject_json(), "permission": WORK }),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = lab
        .post(
            &lab.carol_bearer,
            &format!(
                "/v1/auth/work/delegations/{}/revoke",
                del_2["id"].as_str().unwrap()
            ),
            json!({ "subject": lab.subject_json(), "generation": 2 }),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Audit log preserves every delegation, accepted result, and fenced agent refusal.
    let log = lab.work_audit_log().await;
    let accepted_count = log
        .iter()
        .filter(|e| e.action == "auth.result_accepted" && e.result == "done")
        .count();
    let refused_late = log
        .iter()
        .filter(|e| {
            e.action == "auth.result_accepted"
                && e.result == "refused"
                && e.actor_id == Some(lab.agent_1)
        })
        .count();
    assert_eq!(accepted_count, 5, "all 5 manifest commands audited");
    assert_eq!(refused_late, 1, "late agent 1 attempt audited");
    assert!(
        log.iter()
            .filter(|e| e.action == "auth.result_accepted"
                && e.actor_kind == "agent"
                && e.result == "done")
            .all(|e| e.on_behalf_of == Some(lab.bob.person_id))
    );
    assert_ne!(lab.org_a, lab.org_b);
    assert!(!lab.alice_bearer.is_empty());
}

/// Flaky workflow event sink that fails the first delivery attempt and records every accepted
/// event afterwards.
struct FlakyWorkflowSink {
    fail_once: AtomicBool,
    received: Mutex<Vec<OutgoingEvent>>,
}

impl EventSink for FlakyWorkflowSink {
    async fn take(&self, event: &OutgoingEvent) -> Result<(), NotTaken> {
        if self.fail_once.swap(false, Ordering::SeqCst) {
            return Err(NotTaken("temporal_unavailable"));
        }
        self.received.lock().unwrap().push(event.clone());
        Ok(())
    }
}

#[tokio::test]
async fn workflow_courier_delivers_delegation_lifecycle_events_for_workflow_sync() {
    let lab = WorkflowLab::open().await;
    let sink = Arc::new(FlakyWorkflowSink {
        fail_once: AtomicBool::new(true),
        received: Mutex::default(),
    });

    // Delegate to agent 1, accept 1 result, then reassign to agent 2 -> produces 3 ordered events:
    // delegation_issued (gen 1), delegation_replaced (gen 1), delegation_issued (gen 2, starts_from 1).
    let (st, del_1) = lab.delegate_to(lab.agent_1).await;
    assert_eq!(st, StatusCode::CREATED, "{del_1}");
    let m1 = sha256_bytes("event-test-m1");
    lab.agent_accept(&del_1, "cmd-ev-1", None, m1)
        .await
        .unwrap();
    let (st, del_2) = lab.delegate_to(lab.agent_2).await;
    assert_eq!(st, StatusCode::CREATED, "{del_2}");

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let pg = lab.env.pg.clone();
    let sink_task = Arc::clone(&sink);
    let runner = tokio::spawn(async move {
        let stopped = async { drop(stopped.await) };
        pg.run_in_background(sink_task.as_ref(), stopped).await;
    });

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if sink.received.lock().unwrap().len() >= 3 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected 3 delegation events, got {:?}",
            sink.received.lock().unwrap()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    stop.send(()).unwrap();
    runner.await.unwrap();

    let events = sink.received.lock().unwrap().clone();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].event, "delegation_issued");
    assert_eq!(events[0].tenant_id, Some(lab.org_a));
    assert_eq!(events[0].body["generation"], 1);
    assert_eq!(events[0].body["agent"], json!(lab.agent_1));
    assert!(events[0].body["starts_from"].is_null());

    assert_eq!(events[1].event, "delegation_replaced");
    assert_eq!(events[1].body["generation"], 1);
    assert_eq!(events[1].body["by"], del_2["id"]);

    assert_eq!(events[2].event, "delegation_issued");
    assert_eq!(events[2].body["generation"], 2);
    assert_eq!(events[2].body["agent"], json!(lab.agent_2));
    assert_eq!(events[2].body["starts_from"]["number"], 1);
    assert_eq!(events[2].body["starts_from"]["state"], hex::encode(m1));
}
