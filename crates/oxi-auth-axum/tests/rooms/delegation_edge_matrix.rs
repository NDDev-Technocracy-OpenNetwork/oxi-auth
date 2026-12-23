//! Security & edge-case matrix for delegations and agents on real
//! PostgreSQL 19 + Valkey 9:
//! - Concurrent `accept_result` (`tokio::join!`) on the same generation (competing commands &
//!   idempotent retries) and racing against reassignment to a second agent (strictly 1 receipt,
//!   zero 500s, zero double receipts, consistent `starts_from`).
//! - Delegation TTL expiration against PostgreSQL `clock_timestamp()`, explicit revocation,
//!   agent `disable` / `enable` (revoked/ended delegations never resurrect).
//! - Delegator right loss after issuing delegation: `revoke_assignment`, `edit_role`, personal
//!   `Deny`, `suspend_member`, `end_member`, and `block_person` immediately block agent work.
//! - Authorization-first `revoke_delegation` (no unprivileged `200 OK` or `last_generation`
//!   oracle), overflow-safe `catch_up` (`after_number = i64::MIN`), and audited `Asker::Agent`
//!   escalation refusals on `AgentStore`.
//! - Cross-organization isolation (`agent_id`, `delegation_id`, `subject`, `place_id` -> uniform
//!   refusals with zero existence leak), refusal brake bounding `audit_log`, and zero
//!   PII/secret leakage in `audit_log`, `event_outbox`, or HTTP responses.

use std::collections::BTreeSet;
use std::time::Duration as StdDuration;

use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use chrono::{Duration, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::audit::{AuditAbout, AuditQuery, AuditRecord};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::delegation::{
    AcceptedState, Answered, Asker, CommandKey, Receipt, RejectionAnswer, ResultCommand, StateKey,
    SubjectName,
};
use oxi_auth_core::people::{Member, NewMembership, StartingRole};
use oxi_auth_core::ports::{
    AccessKeyStore, Actor, AgentStore, AuditStore, ByServer, DelegationStore, KeyActor,
    MembershipStore, NewAgent, NewAssignment, NewKeyRequest, NewPersonal, NewService, OutboxStore,
    PeopleStore, RoleActor, RoleChange, RoleHolder, RoleStore, ServiceStore,
};
use oxi_auth_core::rights::{Confirmation, PersonalEffect};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, send_get, send_json, sign_in};

const BOB: &str = "secret-pii-bob@example.test";
const EVE: &str = "secret-pii-eve@example.test";
const CAROL: &str = "secret-pii-carol@example.test";
const WORK: &str = "resources:write";

fn hex_key(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn work_state(number: i64, byte: u8) -> Value {
    json!({ "number": number, "state": hex_key(byte) })
}

fn accepted_state(number: i64, byte: u8) -> AcceptedState {
    AcceptedState {
        number,
        state: StateKey::from([byte; 32]),
    }
}

/// Two-organization delegation audit fixture. `env` stays LAST so `TestDatabase` drops only after
/// every other handle.
struct MatrixRig {
    org_a: Uuid,
    org_b: Uuid,
    branch_a: Uuid,
    branch_b: Uuid,
    alice: Member,
    bob: Member,
    eve: Member,
    alice_bearer: String,
    bob_bearer: String,
    eve_bearer: String,
    carol_bearer: String,
    agent_a1: Uuid,
    agent_a2: Uuid,
    agent_b1: Uuid,
    env: TestEnv,
}

impl MatrixRig {
    async fn start() -> Self {
        let env = TestEnv::start().await;
        let org_a = env.tenant("deleg-matrix-a").await;
        let org_b = env.tenant("deleg-matrix-b").await;
        let branch_a = env.place(org_a, org_a, "branch").await;
        let branch_b = env.place(org_b, org_b, "branch").await;

        let alice = env.alice(org_a).await;
        let bob = env.member(org_a, BOB, Some(PASSWORD), None, false).await;
        env.give(
            &bob,
            &[WORK, "auth.work.delegate", "auth.receipts.view"],
            branch_a,
        )
        .await;
        // Eve is an ordinary member of org_a with ZERO permissions at branch_a or root.
        let eve = env.member(org_a, EVE, Some(PASSWORD), None, false).await;
        let _carol = env
            .member(
                org_b,
                CAROL,
                Some(PASSWORD),
                Some(StartingRole::OwnerByServer),
                false,
            )
            .await;

        let alice_bearer = sign_in(&env.app, org_a, ALICE, PASSWORD).await.bearer;
        let bob_bearer = sign_in(&env.app, org_a, BOB, PASSWORD).await.bearer;
        let eve_bearer = sign_in(&env.app, org_a, EVE, PASSWORD).await.bearer;
        let carol_bearer = sign_in(&env.app, org_b, CAROL, PASSWORD).await.bearer;

        let agent_a1 = Uuid::now_v7();
        let agent_a2 = Uuid::now_v7();
        let agent_b1 = Uuid::now_v7();
        for (bearer, agent, name) in [
            (alice_bearer.as_str(), agent_a1, "Sensitive Agent Label A1"),
            (alice_bearer.as_str(), agent_a2, "Sensitive Agent Label A2"),
            (carol_bearer.as_str(), agent_b1, "Sensitive Agent Label B1"),
        ] {
            let (st, _, body) = send_json(
                &env.app,
                "POST",
                &format!("/v1/auth/agents/{agent}"),
                &[(AUTHORIZATION.as_str(), bearer)],
                json!({ "name": name }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "{body}");
        }

        Self {
            org_a,
            org_b,
            branch_a,
            branch_b,
            alice,
            bob,
            eve,
            alice_bearer,
            bob_bearer,
            eve_bearer,
            carol_bearer,
            agent_a1,
            agent_a2,
            agent_b1,
            env,
        }
    }

    fn subject_json(&self, place: Uuid, id: &str) -> Value {
        json!({ "place_id": place, "kind": "trial", "id": id })
    }

    fn subject_name(place: Uuid, id: &str) -> SubjectName {
        SubjectName {
            place,
            kind: "trial".to_owned(),
            id: id.to_owned(),
        }
    }

    async fn post(&self, bearer: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let (st, _, resp) = send_json(
            &self.env.app,
            "POST",
            path,
            &[(AUTHORIZATION.as_str(), bearer)],
            body,
        )
        .await;
        (st, resp)
    }

    async fn get(&self, bearer: &str, path: &str) -> (StatusCode, Value) {
        let (st, _, resp) =
            send_get(&self.env.app, path, &[(AUTHORIZATION.as_str(), bearer)]).await;
        (st, resp)
    }

    async fn delegate_with_expiry(
        &self,
        bearer: &str,
        place: Uuid,
        subject_id: &str,
        agent: Uuid,
        expires_at: &str,
    ) -> (StatusCode, Value) {
        self.post(
            bearer,
            "/v1/auth/work/delegations",
            json!({
                "id": Uuid::now_v7(),
                "subject": self.subject_json(place, subject_id),
                "agent_id": agent,
                "permissions": [WORK],
                "expires_at": expires_at,
            }),
        )
        .await
    }

    async fn delegate_a(&self, bearer: &str, subject_id: &str, agent: Uuid) -> (StatusCode, Value) {
        self.delegate_with_expiry(
            bearer,
            self.branch_a,
            subject_id,
            agent,
            "2099-01-01T00:00:00Z",
        )
        .await
    }

    fn asker_for(delegation: &Value) -> Asker {
        let uuid = |field: &str| Uuid::parse_str(delegation[field].as_str().unwrap()).unwrap();
        Asker::Agent {
            agent: uuid("agent_id"),
            delegation: uuid("id"),
            generation: delegation["generation"].as_i64().unwrap(),
        }
    }

    async fn agent_accept(
        &self,
        subject_id: &str,
        delegation: &Value,
        command: u8,
        parent: Option<AcceptedState>,
        result: u8,
    ) -> Result<Answered<Receipt>, AuthError> {
        let cmd = ResultCommand {
            key: CommandKey::from([command; 32]),
            parent,
            result: StateKey::from([result; 32]),
        };
        self.env
            .pg
            .accept_result(
                self.org_a,
                Self::subject_name(self.branch_a, subject_id),
                WORK,
                cmd,
                Self::asker_for(delegation),
            )
            .await
    }

    async fn agent_may_work(
        &self,
        tenant: Uuid,
        place: Uuid,
        subject_id: &str,
        delegation: &Value,
    ) -> Result<(), AuthError> {
        self.env
            .pg
            .may_work(
                tenant,
                Self::subject_name(place, subject_id),
                WORK,
                Self::asker_for(delegation),
            )
            .await
    }

    fn fresh_alice(&self) -> RoleActor {
        RoleActor::Person(Actor {
            person_id: self.alice.person_id,
            confirmation: Confirmation::Fresh,
            session: None,
        })
    }

    async fn audit_rows(&self, tenant: Uuid) -> Vec<AuditRecord> {
        self.env.pg.settle_refusals().await;
        let mut entries = self
            .env
            .pg
            .read_audit(tenant, AuditQuery::new(AuditAbout::Everything, 500))
            .await
            .unwrap();
        entries.reverse();
        entries
    }

    async fn outbox_rows(&self, tenant: Uuid) -> Vec<(String, Value)> {
        self.env
            .pg
            .waiting_events(500)
            .await
            .unwrap()
            .into_iter()
            .filter(|ev| ev.tenant_id == Some(tenant))
            .map(|ev| (ev.event, ev.body))
            .collect()
    }
}

#[tokio::test]
async fn concurrent_accept_result_same_generation_and_during_reassignment() {
    let rig = MatrixRig::start().await;

    // 1. Same generation, two competing commands from parent = None (`tokio::join!`):
    //    strictly ONE accepted (1), ONE gets `StaleParent { last: Some(1) }`, ZERO 500s.
    let (st, del_1) = rig
        .delegate_a(&rig.bob_bearer, "race-same-gen", rig.agent_a1)
        .await;
    assert_eq!(st, StatusCode::CREATED, "{del_1}");
    let (r1, r2) = tokio::join!(
        rig.agent_accept("race-same-gen", &del_1, 1, None, 11),
        rig.agent_accept("race-same-gen", &del_1, 2, None, 22),
    );
    let (winner, loser) = match (r1, r2) {
        (Ok(ok), Err(err)) | (Err(err), Ok(ok)) => (ok, err),
        other => panic!("expected strictly 1 accepted and 1 stale_parent, got {other:?}"),
    };
    assert!(!winner.repeated);
    assert_eq!(winner.value.number, 1);
    let first_state = winner.value.accepted();
    match loser {
        AuthError::WorkRefused(rej) => {
            assert_eq!(
                rej.for_caller(),
                RejectionAnswer::StaleParent {
                    last: Some(first_state)
                }
            );
        }
        other => panic!("expected StaleParent, got {other:?}"),
    }

    // 2. Same generation, two concurrent IDENTICAL commands (idempotent retry race):
    //    BOTH succeed (one `repeated = false`, one `repeated = true`), exact same receipt 2!
    let (i1, i2) = tokio::join!(
        rig.agent_accept("race-same-gen", &del_1, 3, Some(first_state), 33,),
        rig.agent_accept("race-same-gen", &del_1, 3, Some(first_state), 33,),
    );
    let (a, b) = (i1.unwrap(), i2.unwrap());
    assert_eq!(a.value, b.value);
    assert_eq!(a.value.number, 2);
    assert_ne!(a.repeated, b.repeated, "exactly one fresh + one repeated");

    // Verify receipt chain in PG has strictly 2 receipts (1 and 2).
    let (st, page) = rig
        .get(
            &rig.bob_bearer,
            &format!(
                "/v1/auth/work/receipts?place_id={}&kind=trial&id=race-same-gen",
                rig.branch_a
            ),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{page}");
    assert_eq!(page["receipts"].as_array().unwrap().len(), 2);

    // 3. Concurrent HTTP `POST /v1/auth/work/results` on a BRAND-NEW subject (no row in
    //    `delegation_subject` yet): strictly ONE 201 Created and ONE 409 stale_parent, ZERO 500!
    let body_a = json!({
        "subject": rig.subject_json(rig.branch_a, "race-brand-new"),
        "permission": WORK,
        "command": hex_key(41),
        "parent": Value::Null,
        "result": hex_key(41),
    });
    let body_b = json!({
        "subject": rig.subject_json(rig.branch_a, "race-brand-new"),
        "permission": WORK,
        "command": hex_key(42),
        "parent": Value::Null,
        "result": hex_key(42),
    });
    let (h1, h2) = tokio::join!(
        rig.post(&rig.bob_bearer, "/v1/auth/work/results", body_a),
        rig.post(&rig.bob_bearer, "/v1/auth/work/results", body_b),
    );
    let mut statuses = [h1.0, h2.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::CONFLICT]);
    let conflict_body = if h1.0 == StatusCode::CONFLICT {
        &h1.1
    } else {
        &h2.1
    };
    assert_eq!(conflict_body["error"], "stale_parent");
    assert_eq!(conflict_body["last"]["number"], 1);

    // 4. Concurrent `accept_result` by Agent 1 racing against reassignment to Agent 2 across
    //    several subjects: ZERO 500s, ZERO double receipts, and `starts_from` matches reality!
    for idx in 0u8..6 {
        let subject_id = format!("race-reassign-{idx}");
        let (st, gen1) = rig
            .delegate_a(&rig.bob_bearer, &subject_id, rig.agent_a1)
            .await;
        assert_eq!(st, StatusCode::CREATED, "{gen1}");

        let (agent_res, (reassign_st, gen2)) = tokio::join!(
            rig.agent_accept(&subject_id, &gen1, 50 + idx, None, 60 + idx),
            rig.delegate_a(&rig.alice_bearer, &subject_id, rig.agent_a2),
        );
        assert_eq!(reassign_st, StatusCode::CREATED, "{gen2}");
        assert_eq!(gen2["generation"], 2);

        let next_parent = match agent_res {
            Ok(answered) => {
                // Agent 1 won the subject lock first: gen 2 MUST start from receipt 1!
                assert!(!answered.repeated);
                assert_eq!(answered.value.number, 1);
                assert_eq!(gen2["starts_from"], work_state(1, 60 + idx));
                Some(answered.value.accepted())
            }
            Err(AuthError::WorkRefused(rej)) => {
                // Reassignment won the lock first: Agent 1 got DelegationInactive and gen 2 starts at None!
                assert_eq!(rej.for_caller(), RejectionAnswer::DelegationInactive);
                assert!(gen2["starts_from"].is_null());
                None
            }
            other => panic!("unexpected race outcome on {subject_id}: {other:?}"),
        };

        // After reassignment settles, Agent 1 is ALWAYS fenced, and Agent 2 proceeds cleanly.
        let late = rig
            .agent_accept(&subject_id, &gen1, 80 + idx, next_parent, 90 + idx)
            .await;
        assert!(
            matches!(&late, Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive),
            "late Agent 1 must be fenced: {late:?}"
        );
        let a2_res = rig
            .agent_accept(&subject_id, &gen2, 100 + idx, next_parent, 110 + idx)
            .await
            .unwrap();
        let expected_num = next_parent.map_or(1, |s| s.number + 1);
        assert_eq!(a2_res.value.number, expected_num);
    }
}

#[tokio::test]
async fn delegation_ttl_expiry_revocation_and_agent_disable_enable_lifecycle() {
    let rig = MatrixRig::start().await;
    let subject = "ttl-disable-run";

    // 1. Real PostgreSQL `clock_timestamp()` TTL expiry.
    let expires_soon = (Utc::now() + Duration::milliseconds(1500)).to_rfc3339();
    let (st, gen1) = rig
        .delegate_with_expiry(
            &rig.bob_bearer,
            rig.branch_a,
            subject,
            rig.agent_a1,
            &expires_soon,
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{gen1}");
    rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen1)
        .await
        .unwrap();
    let r1 = rig.agent_accept(subject, &gen1, 1, None, 1).await.unwrap();
    assert_eq!(r1.value.number, 1);

    // Wait past PostgreSQL `clock_timestamp()` expiry.
    tokio::time::sleep(StdDuration::from_millis(1600)).await;
    let expired_check = rig
        .agent_may_work(rig.org_a, rig.branch_a, subject, &gen1)
        .await;
    assert!(
        matches!(&expired_check, Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive),
        "{expired_check:?}"
    );
    let expired_submit = rig
        .agent_accept(subject, &gen1, 2, Some(r1.value.accepted()), 2)
        .await;
    assert!(
        matches!(&expired_submit, Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive),
        "{expired_submit:?}"
    );
    // Idempotent replay of already-accepted command 1 still succeeds after expiry without advancing state.
    let replay = rig.agent_accept(subject, &gen1, 1, None, 1).await.unwrap();
    assert!(replay.repeated);
    assert_eq!(replay.value, r1.value);

    let log = rig.audit_rows(rig.org_a).await;
    assert!(
        log.iter()
            .any(|e| e.reason.as_deref() == Some("delegation_expired")),
        "audit log must record delegation_expired: {log:#?}"
    );

    // 2. Explicit revocation via HTTP.
    let (st, gen2) = rig.delegate_a(&rig.bob_bearer, subject, rig.agent_a1).await;
    assert_eq!(st, StatusCode::CREATED, "{gen2}");
    assert_eq!(gen2["generation"], 2);
    let revoke_path = format!(
        "/v1/auth/work/delegations/{}/revoke",
        gen2["id"].as_str().unwrap()
    );
    let revoke_body =
        json!({ "subject": rig.subject_json(rig.branch_a, subject), "generation": 2 });
    let (st, rev1) = rig
        .post(&rig.bob_bearer, &revoke_path, revoke_body.clone())
        .await;
    assert_eq!((st, &rev1["changed"]), (StatusCode::OK, &json!(true)));
    let (st, rev2) = rig.post(&rig.bob_bearer, &revoke_path, revoke_body).await;
    assert_eq!((st, &rev2["changed"]), (StatusCode::OK, &json!(false)));
    assert!(matches!(
        rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen2).await,
        Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive
    ));

    // 3. Agent disable ends active delegation; delegating to disabled agent fails (409);
    //    re-enabling NEVER resurrects old delegations, while a fresh delegation works.
    let (st, gen3) = rig.delegate_a(&rig.bob_bearer, subject, rig.agent_a1).await;
    assert_eq!(st, StatusCode::CREATED, "{gen3}");
    assert_eq!(gen3["generation"], 3);
    rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen3)
        .await
        .unwrap();

    let (st, dis) = rig
        .post(
            &rig.alice_bearer,
            &format!("/v1/auth/agents/{}/disable", rig.agent_a1),
            json!({}),
        )
        .await;
    assert_eq!((st, &dis["changed"]), (StatusCode::OK, &json!(true)));
    assert!(matches!(
        rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen3).await,
        Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive
    ));

    let (st, blocked_new) = rig.delegate_a(&rig.bob_bearer, subject, rig.agent_a1).await;
    assert_eq!(
        (st, &blocked_new["error"]),
        (StatusCode::CONFLICT, &json!("agent_unavailable"))
    );

    let (st, en) = rig
        .post(
            &rig.alice_bearer,
            &format!("/v1/auth/agents/{}/enable", rig.agent_a1),
            json!({}),
        )
        .await;
    assert_eq!((st, &en["changed"]), (StatusCode::OK, &json!(true)));

    // Old gen 3 MUST NOT resurrect after enable!
    assert!(matches!(
        rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen3).await,
        Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive
    ));
    assert!(matches!(
        rig.agent_accept(subject, &gen3, 10, Some(r1.value.accepted()), 10).await,
        Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive
    ));

    // A brand-new delegation (gen 4) after re-enable succeeds and works cleanly.
    let (st, gen4) = rig.delegate_a(&rig.bob_bearer, subject, rig.agent_a1).await;
    assert_eq!((st, &gen4["generation"]), (StatusCode::CREATED, &json!(4)));
    let r2 = rig
        .agent_accept(subject, &gen4, 11, Some(r1.value.accepted()), 11)
        .await
        .unwrap();
    assert_eq!(r2.value.number, 2);

    // Outbox contains `agent_disabled` and `delegation_revoked` (revoked + agent_disabled).
    let outbox = rig.outbox_rows(rig.org_a).await;
    assert!(outbox.iter().any(|(ev, body)| {
        ev == "agent_disabled"
            && body["agent"] == json!(rig.agent_a1)
            && body["times_disabled"] == 1
    }));
    assert!(outbox.iter().any(|(ev, body)| {
        ev == "delegation_revoked"
            && body["delegation"] == gen2["id"]
            && body["reason"] == "revoked"
    }));
    assert!(outbox.iter().any(|(ev, body)| {
        ev == "delegation_revoked"
            && body["delegation"] == gen3["id"]
            && body["reason"] == "agent_disabled"
    }));
}

#[tokio::test]
async fn delegator_right_loss_immediately_blocks_agent_work() {
    let rig = MatrixRig::start().await;
    let alice = rig.fresh_alice();
    let subject = "right-loss-run";

    // Give a dedicated custom role to Bob (remove default role first via `take`).
    rig.env.take(&rig.bob, rig.branch_a).await;
    let custom_role = rig
        .env
        .pg
        .create_role(
            rig.org_a,
            alice,
            "Trial Operator".to_owned(),
            vec![
                WORK.to_owned(),
                "auth.work.delegate".to_owned(),
                "auth.receipts.view".to_owned(),
            ],
        )
        .await
        .unwrap();
    let assignment_id = rig
        .env
        .pg
        .assign_role(
            rig.org_a,
            alice,
            NewAssignment {
                holder: RoleHolder::Member(rig.bob.membership_id),
                role_id: custom_role,
                place_id: rig.branch_a,
                expires_at: None,
            },
        )
        .await
        .unwrap();

    // Delegate while Bob holds `WORK`.
    let (st, gen1) = rig.delegate_a(&rig.bob_bearer, subject, rig.agent_a1).await;
    assert_eq!(st, StatusCode::CREATED, "{gen1}");
    rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen1)
        .await
        .unwrap();

    // 1. Removing `WORK` from Bob's role (`edit_role`) IMMEDIATELY blocks Agent 1.
    rig.env
        .pg
        .edit_role(
            rig.org_a,
            alice,
            custom_role,
            RoleChange {
                name: None,
                add: vec![],
                remove: vec![WORK.to_owned()],
            },
        )
        .await
        .unwrap();
    let res = rig.agent_accept(subject, &gen1, 1, None, 1).await;
    assert!(
        matches!(&res, Err(AuthError::WorkRefused(r)) if matches!(r.for_caller(), RejectionAnswer::AccessDenied { .. })),
        "edit_role removing WORK must immediately block agent: {res:?}"
    );

    // Restore `WORK` -> Agent 1 works again.
    rig.env
        .pg
        .edit_role(
            rig.org_a,
            alice,
            custom_role,
            RoleChange {
                name: None,
                add: vec![WORK.to_owned()],
                remove: vec![],
            },
        )
        .await
        .unwrap();
    rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen1)
        .await
        .unwrap();

    // 2. Adding a personal `Deny` on `WORK` for Bob IMMEDIATELY blocks Agent 1.
    let deny_id = rig
        .env
        .pg
        .set_personal(
            rig.org_a,
            alice,
            NewPersonal {
                membership_id: rig.bob.membership_id,
                permission: WORK.to_owned(),
                effect: PersonalEffect::Deny,
                place_id: rig.branch_a,
                expires_at: None,
                reason: Some("temporary hold".to_owned()),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen1).await,
        Err(AuthError::WorkRefused(r)) if matches!(r.for_caller(), RejectionAnswer::AccessDenied { .. })
    ));
    rig.env
        .pg
        .lift_personal(rig.org_a, alice, deny_id)
        .await
        .unwrap();
    rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen1)
        .await
        .unwrap();

    // 3. Revoking Bob's role assignment IMMEDIATELY blocks Agent 1.
    rig.env
        .pg
        .revoke_assignment(rig.org_a, alice, assignment_id)
        .await
        .unwrap();
    assert!(matches!(
        rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen1).await,
        Err(AuthError::WorkRefused(r)) if matches!(r.for_caller(), RejectionAnswer::AccessDenied { .. })
    ));
    assert!(matches!(
        rig.agent_accept(subject, &gen1, 2, None, 2).await,
        Err(AuthError::WorkRefused(r)) if matches!(r.for_caller(), RejectionAnswer::AccessDenied { .. })
    ));

    // Re-assign role for the destructive membership/person lifecycle checks.
    rig.env
        .pg
        .assign_role(
            rig.org_a,
            alice,
            NewAssignment {
                holder: RoleHolder::Member(rig.bob.membership_id),
                role_id: custom_role,
                place_id: rig.branch_a,
                expires_at: None,
            },
        )
        .await
        .unwrap();

    // 4. Suspending Bob permanently ends active delegation (never resurrects after resume).
    let (st, gen2) = rig.delegate_a(&rig.bob_bearer, subject, rig.agent_a1).await;
    assert_eq!(st, StatusCode::CREATED, "{gen2}");
    let now = rig.env.clock.now();
    rig.env
        .pg
        .suspend_member(ByServer, rig.org_a, rig.bob.membership_id, now)
        .await
        .unwrap();
    assert!(matches!(
        rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen2).await,
        Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive
    ));
    rig.env
        .pg
        .resume_member(ByServer, rig.org_a, rig.bob.membership_id, now)
        .await
        .unwrap();
    assert!(matches!(
        rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen2).await,
        Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive
    ));

    // 5. Ending Bob's membership permanently ends active delegation & strips roles (never resurrects on re-add).
    let bob_bearer2 = sign_in(&rig.env.app, rig.org_a, BOB, PASSWORD).await.bearer;
    let (st, gen3) = rig.delegate_a(&bob_bearer2, subject, rig.agent_a1).await;
    assert_eq!(st, StatusCode::CREATED, "{gen3}");
    rig.env
        .pg
        .end_member(ByServer, rig.org_a, rig.bob.membership_id, now)
        .await
        .unwrap();
    assert!(matches!(
        rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen3).await,
        Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive
    ));
    let rejoined = rig
        .env
        .pg
        .add_member(
            rig.bob.person_id,
            NewMembership {
                tenant_id: rig.org_a,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    rig.env
        .pg
        .assign_role(
            rig.org_a,
            alice,
            NewAssignment {
                holder: RoleHolder::Member(rejoined.membership_id),
                role_id: custom_role,
                place_id: rig.branch_a,
                expires_at: None,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen3).await,
        Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive
    ));

    // 6. Blocking Bob's person permanently ends active delegation across orgs (never resurrects on unblock).
    let bob_bearer3 = sign_in(&rig.env.app, rig.org_a, BOB, PASSWORD).await.bearer;
    let (st, gen4) = rig.delegate_a(&bob_bearer3, subject, rig.agent_a1).await;
    assert_eq!(st, StatusCode::CREATED, "{gen4}");
    rig.env
        .pg
        .block_person(rig.bob.person_id, now)
        .await
        .unwrap();
    assert!(matches!(
        rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen4).await,
        Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive
    ));
    rig.env
        .pg
        .unblock_person(rig.bob.person_id, now)
        .await
        .unwrap();
    assert!(matches!(
        rig.agent_may_work(rig.org_a, rig.branch_a, subject, &gen4).await,
        Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive
    ));
}

#[tokio::test]
async fn revoke_authorization_oracle_catch_up_overflow_and_agent_escalation_audit() {
    let rig = MatrixRig::start().await;
    let subject = "authz-oracle-run";

    // Issue gen 1 to Agent 1, then replace with gen 2 to Agent 2.
    let (st, gen1) = rig.delegate_a(&rig.bob_bearer, subject, rig.agent_a1).await;
    assert_eq!(st, StatusCode::CREATED, "{gen1}");
    let gen1_id = gen1["id"].as_str().unwrap();
    let (st, gen2) = rig
        .delegate_a(&rig.alice_bearer, subject, rig.agent_a2)
        .await;
    assert_eq!(st, StatusCode::CREATED, "{gen2}");
    let gen2_id = gen2["id"].as_str().unwrap();

    // BUG 1 (Authorization bypass & generation/existence oracle in `revoke`):
    // Unprivileged Eve (ZERO permissions, NOT delegator) MUST get 403 `permission_missing` in EVERY
    // case — NEVER 200 OK { changed: false } and NEVER 404 leaking `last_generation` or active UUID!
    let random_del = Uuid::now_v7().to_string();
    for (del_id, generation, label) in [
        (gen1_id, 1i64, "replaced gen 1 real id"),
        (random_del.as_str(), 1, "replaced gen 1 random id"),
        (gen2_id, 2, "active gen 2 real id"),
        (random_del.as_str(), 2, "active gen 2 random id"),
        (random_del.as_str(), 99, "out-of-range generation"),
    ] {
        let (st, body) = rig
            .post(
                &rig.eve_bearer,
                &format!("/v1/auth/work/delegations/{del_id}/revoke"),
                json!({
                    "subject": rig.subject_json(rig.branch_a, subject),
                    "generation": generation,
                }),
            )
            .await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("permission_missing")),
            "unprivileged Eve on {label} must get 403 permission_missing: {body}"
        );
    }

    // Also on a subject whose delegation has ended (`active = None`), Eve MUST get 403, NOT 200 OK!
    let ended_subj = "ended-oracle-run";
    let (st, ended_del) = rig
        .delegate_a(&rig.bob_bearer, ended_subj, rig.agent_a1)
        .await;
    assert_eq!(st, StatusCode::CREATED, "{ended_del}");
    let ended_id = ended_del["id"].as_str().unwrap();
    let (st, rev) = rig
        .post(
            &rig.bob_bearer,
            &format!("/v1/auth/work/delegations/{ended_id}/revoke"),
            json!({ "subject": rig.subject_json(rig.branch_a, ended_subj), "generation": 1 }),
        )
        .await;
    assert_eq!((st, &rev["changed"]), (StatusCode::OK, &json!(true)));
    for (del_id, label) in [
        (ended_id, "ended real id"),
        (random_del.as_str(), "ended random id"),
    ] {
        let (st, body) = rig
            .post(
                &rig.eve_bearer,
                &format!("/v1/auth/work/delegations/{del_id}/revoke"),
                json!({ "subject": rig.subject_json(rig.branch_a, ended_subj), "generation": 1 }),
            )
            .await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::FORBIDDEN, &json!("permission_missing")),
            "unprivileged Eve on {label} must get 403 permission_missing: {body}"
        );
    }

    // Unauthorized Agent 2 trying to revoke Agent 1's already-ended delegation -> NotForAgents (NOT AlreadyEnded!).
    let agent2_revoke = rig
        .env
        .pg
        .revoke_delegation(
            rig.org_a,
            MatrixRig::subject_name(rig.branch_a, ended_subj),
            Uuid::parse_str(ended_id).unwrap(),
            1,
            MatrixRig::asker_for(&gen2),
        )
        .await;
    assert!(
        matches!(&agent2_revoke, Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::NotForAgents),
        "unauthorized agent revoking another agent's ended delegation must get NotForAgents: {agent2_revoke:?}"
    );

    // Authorized Bob passing a NONEXISTENT random UUID for generation 1 (when gen 2 is active)
    // MUST get 404 `delegation_not_found`, NOT a bogus 200 OK { changed: false }!
    let (st, bogus) = rig
        .post(
            &rig.bob_bearer,
            &format!("/v1/auth/work/delegations/{random_del}/revoke"),
            json!({ "subject": rig.subject_json(rig.branch_a, subject), "generation": 1 }),
        )
        .await;
    assert_eq!(
        (st, &bogus["error"]),
        (StatusCode::NOT_FOUND, &json!("delegation_not_found")),
        "bogus UUID on older generation must return 404: {bogus}"
    );

    // Original delegator Bob STILL revokes his own delegation (and retries idempotently) even
    // AFTER losing `auth.work.delegate`, while failing to revoke Alice's delegation (gen 2)!
    let own_subj = "delegator-own-revoke";
    let (st, bob_del) = rig
        .delegate_a(&rig.bob_bearer, own_subj, rig.agent_a1)
        .await;
    assert_eq!(st, StatusCode::CREATED, "{bob_del}");
    let bob_del_id = bob_del["id"].as_str().unwrap();
    rig.env.take(&rig.bob, rig.branch_a).await;
    let bob_revoke_path = format!("/v1/auth/work/delegations/{bob_del_id}/revoke");
    let bob_revoke_body =
        json!({ "subject": rig.subject_json(rig.branch_a, own_subj), "generation": 1 });
    let (st, r1) = rig
        .post(&rig.bob_bearer, &bob_revoke_path, bob_revoke_body.clone())
        .await;
    assert_eq!((st, &r1["changed"]), (StatusCode::OK, &json!(true)));
    let (st, r2) = rig
        .post(&rig.bob_bearer, &bob_revoke_path, bob_revoke_body)
        .await;
    assert_eq!((st, &r2["changed"]), (StatusCode::OK, &json!(false)));
    let (st, other_rev) = rig
        .post(
            &rig.bob_bearer,
            &format!("/v1/auth/work/delegations/{gen2_id}/revoke"),
            json!({ "subject": rig.subject_json(rig.branch_a, subject), "generation": 2 }),
        )
        .await;
    assert_eq!(
        (st, &other_rev["error"]),
        (StatusCode::FORBIDDEN, &json!("permission_missing"))
    );

    // BUG 2 (`SubjectRow::catch_up` i64::MIN overflow panic over HTTP):
    // `after_number < 1` (`i64::MIN`, `-1`, `0`) MUST be rejected at the HTTP boundary with
    // 400 `invalid_key` without panicking; for a valid `after_number = 1` on an empty subject,
    // authorized Alice gets 409 `chain_differs` and unprivileged Eve gets 403 `permission_missing`.
    for bad_num in [i64::MIN, -1, 0] {
        let path = format!(
            "/v1/auth/work/receipts?place_id={}&kind=trial&id=empty-catchup&after_number={bad_num}&after_state={}",
            rig.branch_a,
            hex_key(0)
        );
        let (st, body) = rig.get(&rig.alice_bearer, &path).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_key")),
            "after_number={bad_num} must return 400 invalid_key cleanly: {body}"
        );
        let (st, eve_body) = rig.get(&rig.eve_bearer, &path).await;
        assert_eq!(
            (st, &eve_body["error"]),
            (StatusCode::BAD_REQUEST, &json!("invalid_key")),
            "after_number={bad_num} for Eve must return 400 invalid_key before store access: {eve_body}"
        );
    }
    let empty_valid_path = format!(
        "/v1/auth/work/receipts?place_id={}&kind=trial&id=empty-catchup&after_number=1&after_state={}",
        rig.branch_a,
        hex_key(0)
    );
    let (st, body) = rig.get(&rig.alice_bearer, &empty_valid_path).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::CONFLICT, &json!("chain_differs")),
        "after_number=1 on empty subject must return 409 chain_differs: {body}"
    );
    let (st, eve_body) = rig.get(&rig.eve_bearer, &empty_valid_path).await;
    assert_eq!(
        (st, &eve_body["error"]),
        (StatusCode::FORBIDDEN, &json!("permission_missing")),
        "unprivileged Eve on valid after_number=1 must get 403: {eve_body}"
    );

    // BUG 3 (Un-audited `Asker::Agent` privilege escalation on `AgentStore`):
    // Agent attempting `add_agent` / `disable_agent` / `enable_agent` MUST fail with AccessDenied
    // AND record an `auth.access_denied` refusal entry (`reason = "not_for_agents"`) in `audit_log`!
    let agent_asker = MatrixRig::asker_for(&gen2);
    let add_res = rig
        .env
        .pg
        .add_agent(
            rig.org_a,
            NewAgent {
                id: Uuid::now_v7(),
                name: "Rogue Sub-Agent".to_owned(),
            },
            agent_asker.clone(),
        )
        .await;
    assert!(matches!(add_res, Err(AuthError::AccessDenied(_))));
    let dis_res = rig
        .env
        .pg
        .disable_agent(rig.org_a, rig.agent_a1, agent_asker.clone())
        .await;
    assert!(matches!(dis_res, Err(AuthError::AccessDenied(_))));
    let en_res = rig
        .env
        .pg
        .enable_agent(rig.org_a, rig.agent_a1, agent_asker)
        .await;
    assert!(matches!(en_res, Err(AuthError::AccessDenied(_))));

    let log = rig.audit_rows(rig.org_a).await;
    let agent_mgmt_refusals: Vec<&AuditRecord> = log
        .iter()
        .filter(|e| {
            e.action == "auth.access_denied"
                && e.result == "refused"
                && e.permission.as_deref() == Some("auth.agents.manage")
                && e.reason.as_deref() == Some("not_for_agents")
                && e.actor_id == Some(rig.agent_a2)
        })
        .collect();
    assert_eq!(
        agent_mgmt_refusals.len(),
        3,
        "all 3 agent management escalation attempts must be audited: {log:#?}"
    );
}

#[tokio::test]
async fn cross_org_isolation_refusal_brake_and_zero_pii_leakage() {
    let rig = MatrixRig::start().await;
    let (st, del_a) = rig
        .delegate_a(&rig.bob_bearer, "isolated-run", rig.agent_a1)
        .await;
    assert_eq!(st, StatusCode::CREATED, "{del_a}");
    let del_a_id = del_a["id"].as_str().unwrap();
    let r1 = rig
        .agent_accept("isolated-run", &del_a, 1, None, 1)
        .await
        .unwrap();
    assert_eq!(r1.value.number, 1);

    // Also issue a service & access key in org_a to ensure its secret never leaks anywhere.
    let svc_id = Uuid::now_v7();
    rig.env
        .pg
        .add_service(
            rig.org_a,
            KeyActor::System,
            NewService {
                id: svc_id,
                client_id: "audit-probe-svc".to_owned(),
                name: "Audit Probe Service".to_owned(),
                audiences: BTreeSet::from(["oxi-api".to_owned()]),
            },
            &rig.env.clock,
        )
        .await
        .unwrap();
    let svc_key = rig
        .env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Service {
                    organization: rig.org_a,
                    service: svc_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &rig.env.clock,
        )
        .await
        .unwrap();
    let svc_secret_plain = svc_key.key.text.expose_secret().to_owned();

    // 1. Cross-organization uniform refusal: Carol (owner of org_b) gets IDENTICAL status & error
    //    code whether probing real org_a IDs or nonexistent random UUIDs!
    let ghost = Uuid::now_v7();
    let mut http_responses = Vec::new();

    // Disable & enable agent: foreign agent_a1 == ghost.
    for op in ["disable", "enable"] {
        let (st_f, body_f) = rig
            .post(
                &rig.carol_bearer,
                &format!("/v1/auth/agents/{}/{op}", rig.agent_a1),
                json!({}),
            )
            .await;
        let (st_g, body_g) = rig
            .post(
                &rig.carol_bearer,
                &format!("/v1/auth/agents/{ghost}/{op}"),
                json!({}),
            )
            .await;
        assert_eq!((st_f, &body_f), (st_g, &body_g));
        assert_eq!(st_f, StatusCode::NOT_FOUND);
        http_responses.push(body_f);
    }

    // Delegate on Carol's own branch_b using foreign agent_a1 == ghost -> identical 409 agent_unavailable.
    let (st_f, body_f) = rig
        .delegate_with_expiry(
            &rig.carol_bearer,
            rig.branch_b,
            "carol-run",
            rig.agent_a1,
            "2099-01-01T00:00:00Z",
        )
        .await;
    let (st_g, body_g) = rig
        .delegate_with_expiry(
            &rig.carol_bearer,
            rig.branch_b,
            "carol-run",
            ghost,
            "2099-01-01T00:00:00Z",
        )
        .await;
    assert_eq!((st_f, &body_f), (st_g, &body_g));
    assert_eq!(
        (st_f, &body_f["error"]),
        (StatusCode::CONFLICT, &json!("agent_unavailable"))
    );
    http_responses.push(body_f);

    // Foreign place_id (`branch_a`) == ghost across agents?place_id, delegate, revoke, results, check, receipts.
    let (st_f, body_f) = rig
        .get(
            &rig.carol_bearer,
            &format!("/v1/auth/agents?place_id={}", rig.branch_a),
        )
        .await;
    let (st_g, body_g) = rig
        .get(
            &rig.carol_bearer,
            &format!("/v1/auth/agents?place_id={ghost}"),
        )
        .await;
    assert_eq!((st_f, &body_f), (st_g, &body_g));
    assert_eq!(
        (st_f, &body_f["error"]),
        (StatusCode::NOT_FOUND, &json!("not_found"))
    );
    http_responses.push(body_f);

    for (path, make_body) in [
        (
            "/v1/auth/work/check".to_owned(),
            Box::new(|p: Uuid| {
                json!({
                    "subject": { "place_id": p, "kind": "trial", "id": "isolated-run" },
                    "permission": WORK,
                })
            }) as Box<dyn Fn(Uuid) -> Value>,
        ),
        (
            "/v1/auth/work/results".to_owned(),
            Box::new(|p: Uuid| {
                json!({
                    "subject": { "place_id": p, "kind": "trial", "id": "isolated-run" },
                    "permission": WORK,
                    "command": hex_key(77),
                    "parent": Value::Null,
                    "result": hex_key(77),
                })
            }),
        ),
        (
            format!("/v1/auth/work/delegations/{del_a_id}/revoke"),
            Box::new(|p: Uuid| {
                json!({
                    "subject": { "place_id": p, "kind": "trial", "id": "isolated-run" },
                    "generation": 1,
                })
            }),
        ),
    ] {
        let (st_f, body_f) = rig
            .post(&rig.carol_bearer, &path, make_body(rig.branch_a))
            .await;
        let (st_g, body_g) = rig.post(&rig.carol_bearer, &path, make_body(ghost)).await;
        assert_eq!((st_f, &body_f), (st_g, &body_g), "path={path}");
        assert_eq!(st_f, StatusCode::NOT_FOUND, "path={path}");
        http_responses.push(body_f);
    }

    // Revoking foreign `del_a_id` on Carol's own `branch_b` == revoking ghost -> identical 404.
    let (st_f, body_f) = rig
        .post(
            &rig.carol_bearer,
            &format!("/v1/auth/work/delegations/{del_a_id}/revoke"),
            json!({ "subject": rig.subject_json(rig.branch_b, "isolated-run"), "generation": 1 }),
        )
        .await;
    let (st_g, body_g) = rig
        .post(
            &rig.carol_bearer,
            &format!("/v1/auth/work/delegations/{ghost}/revoke"),
            json!({ "subject": rig.subject_json(rig.branch_b, "isolated-run"), "generation": 1 }),
        )
        .await;
    assert_eq!((st_f, &body_f), (st_g, &body_g));
    assert_eq!(
        (st_f, &body_f["error"]),
        (StatusCode::NOT_FOUND, &json!("delegation_not_found"))
    );
    http_responses.push(body_f);

    // Foreign Agent 1 from org_a calling `may_work` / `accept_result` inside org_b -> DelegationInactive.
    let cross_agent = rig
        .agent_may_work(rig.org_b, rig.branch_b, "isolated-run", &del_a)
        .await;
    assert!(
        matches!(&cross_agent, Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive),
        "{cross_agent:?}"
    );

    // 2. Refusal brake: flooding >20 refusals within a minute writes strictly 20 entries
    //    per caller and holds back the rest for summary accounting.
    let check_body = json!({
        "subject": rig.subject_json(rig.branch_a, "isolated-run"),
        "permission": WORK,
    });
    for _ in 0..35 {
        let (st, resp) = rig
            .post(&rig.eve_bearer, "/v1/auth/work/check", check_body.clone())
            .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{resp}");
    }
    // Also flood 30 refusals from a revoked delegation of agent_a1.
    let (st, _) = rig
        .post(
            &rig.bob_bearer,
            &format!("/v1/auth/work/delegations/{del_a_id}/revoke"),
            json!({ "subject": rig.subject_json(rig.branch_a, "isolated-run"), "generation": 1 }),
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    for step in 0u8..30 {
        let res = rig
            .agent_accept(
                "isolated-run",
                &del_a,
                150 + step,
                Some(accepted_state(1, 1)),
                150 + step,
            )
            .await;
        assert!(res.is_err());
    }

    let log_a = rig.audit_rows(rig.org_a).await;
    let eve_refusals = log_a
        .iter()
        .filter(|e| e.actor_id == Some(rig.eve.person_id) && e.action == "auth.access_denied")
        .count();
    let agent_refusals = log_a
        .iter()
        .filter(|e| {
            e.actor_id == Some(rig.agent_a1)
                && e.action == "auth.result_accepted"
                && e.result == "refused"
        })
        .count();
    assert_eq!(
        eve_refusals, 20,
        "refusal brake must cap individual refusal rows at 20/min for Eve"
    );
    assert_eq!(
        agent_refusals, 20,
        "refusal brake must cap individual refusal rows at 20/min for Agent 1"
    );

    // 3. Zero PII / secret leakage in `audit_log`, `event_outbox`, and HTTP responses!
    let forbidden_strings = [
        ALICE,
        BOB,
        EVE,
        CAROL,
        PASSWORD,
        svc_secret_plain.as_str(),
        "Sensitive Agent Label",
    ];
    let log_b = rig.audit_rows(rig.org_b).await;
    for entry in log_a.iter().chain(log_b.iter()) {
        let serialized = format!("{entry:?}");
        for secret in forbidden_strings {
            assert!(
                !serialized.contains(secret),
                "audit_log entry leaked forbidden string {secret:?}: {serialized}"
            );
        }
    }
    let outbox_a = rig.outbox_rows(rig.org_a).await;
    let outbox_b = rig.outbox_rows(rig.org_b).await;
    for (ev, body) in outbox_a.iter().chain(outbox_b.iter()) {
        let serialized = format!("{ev}:{body}");
        for secret in forbidden_strings {
            assert!(
                !serialized.contains(secret),
                "event_outbox row leaked forbidden string {secret:?}: {serialized}"
            );
        }
    }
    for resp in &http_responses {
        let serialized = resp.to_string();
        for secret in forbidden_strings {
            assert!(
                !serialized.contains(secret),
                "HTTP refusal response leaked forbidden string {secret:?}: {serialized}"
            );
        }
    }
    assert_ne!(rig.agent_b1, Uuid::nil());
}
