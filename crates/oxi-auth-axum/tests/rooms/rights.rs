//! Checking rights: `POST /v1/auth/can` and `GET /v1/auth/rights`.

use std::collections::BTreeSet;

use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, RETRY_AFTER};
use axum::http::{Method, StatusCode};
use chrono::Duration;
use oxi_auth_axum::{AuthPrincipal, TENANT_HEADER, check_can};
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::audit::{ActionCode, AuditAbout, AuditQuery, AuthAuditAction};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::delegation::Asker;
use oxi_auth_core::dto::{CanQuestion, CanRequest, MAX_CAN_QUESTIONS};
use oxi_auth_core::ports::{
    AccessKeyStore, Actor, AgentStore, AuditStore, KeyActor, ManagementStore, NewAgent,
    NewKeyRequest, NewService, ScreenPinStore, ServiceStore, SessionStore,
};
use oxi_auth_core::principal::{InteractiveUser, OperatorPrincipal, Principal};
use oxi_auth_core::rights::Confirmation;
use serde_json::json;
use uuid::Uuid;

use crate::support::{
    ALICE, OpenDoor, PASSWORD, SlowDoorRequest, TestEnv, send_get, send_json, sign_in,
};

/// Add a service, issue a live key, and exchange it for a short access token.
/// Returns `(service_id, key_id, service_key_bearer, service_jwt_bearer)`.
async fn service_credentials(
    env: &TestEnv,
    tenant_id: Uuid,
    client_id: &str,
) -> (Uuid, Uuid, String, String) {
    let service_id = Uuid::now_v7();
    env.pg
        .add_service(
            tenant_id,
            KeyActor::System,
            NewService {
                id: service_id,
                client_id: client_id.to_owned(),
                name: format!("Service {client_id}"),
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
                    organization: tenant_id,
                    service: service_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let key_bearer = format!("Bearer {}", issued.key.text.expose_secret());
    let jwt_bearer = exchange_service_token(env, &key_bearer).await;
    (service_id, issued.row.id, key_bearer, jwt_bearer)
}

async fn exchange_service_token(env: &TestEnv, key_bearer: &str) -> String {
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), key_bearer)],
        json!({ "audience": "oxi-api" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "service token failed: {body}");
    format!("Bearer {}", body["access_token"].as_str().unwrap())
}

async fn service_bearer(env: &TestEnv, tenant_id: Uuid, client_id: &str) -> String {
    service_credentials(env, tenant_id, client_id).await.3
}

#[tokio::test]
async fn service_checks_rights_via_can_endpoint() {
    let env = TestEnv::start().await;
    let (a, b) = (env.tenant("a").await, env.tenant("b").await);
    let branch = env.place(a, a, "branch").await;
    env.alice(a).await;
    let bob = env
        .member(a, "bob@example.test", Some(PASSWORD), None, false)
        .await;
    env.member(b, "eve@example.test", Some(PASSWORD), None, false)
        .await;

    let (svc_id, _, svc_key_bearer, svc_bearer) = service_credentials(&env, a, "checker-svc").await;
    let svc_header = (AUTHORIZATION.as_str(), svc_bearer.as_str());

    // Without `auth.rights.ask`, a service cannot call `/v1/auth/can` at all.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[svc_header],
        json!({ "questions": [] }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "permission_missing");

    // Owner creates roles and grants `auth.rights.ask` to the service and branch rights to Bob.
    let alice = sign_in(&env.app, a, ALICE, PASSWORD).await;
    let alice_header = (AUTHORIZATION.as_str(), alice.bearer.as_str());

    let (st, _, checker_role) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[alice_header],
        json!({ "name": "Rights Checker", "permissions": ["auth.rights.ask"] }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{checker_role}");
    let checker_role_id = checker_role["id"].as_str().unwrap();

    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[alice_header],
        json!({
            "service_client_id": "checker-svc",
            "role_id": checker_role_id,
            "place_id": a
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");

    let (st, _, editor_role) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[alice_header],
        json!({
            "name": "Branch Manager",
            "permissions": ["resources:write", "auth.roles.assign"]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{editor_role}");
    let editor_role_id = editor_role["id"].as_str().unwrap();

    let (st, _, bob_assignment) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[alice_header],
        json!({
            "membership_id": bob.membership_id,
            "role_id": editor_role_id,
            "place_id": branch
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{bob_assignment}");
    let bob_assignment_id = bob_assignment["id"].as_str().unwrap().to_owned();

    // Service omitting `subject_token` -> 400 missing_subject_token.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[svc_header],
        json!({
            "questions": [{ "permission": "resources:read", "place_id": branch }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "missing_subject_token");

    // 0 questions or > 50 questions -> 400 invalid_questions.
    let bob_session = sign_in(&env.app, a, "bob@example.test", PASSWORD).await;
    let bob_raw = bob_session.bearer.strip_prefix("Bearer ").unwrap();

    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[svc_header],
        json!({ "subject_token": bob_raw, "questions": [] }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_questions");

    let too_many: Vec<_> = (0..=MAX_CAN_QUESTIONS)
        .map(|_| json!({ "permission": "resources:read", "place_id": branch }))
        .collect();
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[svc_header],
        json!({ "subject_token": bob_raw, "questions": too_many }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_questions");

    // Even an owner cannot pass `subject_token`: `auth.rights.ask` is for services only.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[alice_header],
        json!({
            "subject_token": bob_raw,
            "questions": [{ "permission": "resources:read", "place_id": branch }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "permission_missing");

    // Batch check for Bob across places, implied permissions, and step-up.
    let (st, headers, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[svc_header],
        json!({
            "subject_token": bob_raw,
            "questions": [
                { "permission": "resources:write", "place_id": branch },
                { "permission": "resources:read", "place_id": branch },
                { "permission": "auth.roles.assign", "place_id": branch },
                { "permission": "resources:read", "place_id": a },
                { "permission": "resources:read", "place_id": b }
            ]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(body["active"], true);
    assert_eq!(body["person_id"], bob.person_id.to_string());
    assert_eq!(body["membership_id"], bob.membership_id.to_string());
    assert_eq!(
        body["answers"],
        json!([
            { "allowed": true },
            { "allowed": true },
            { "allowed": true },
            { "allowed": false, "reason": "permission_missing" },
            { "allowed": false, "reason": "not_found" }
        ])
    );

    // Denied questions asked by a service are attributed to the service (with Bob as target, no
    // subject session), never to Bob as the actor.
    env.pg.settle_refusals().await;
    let access_denied = ActionCode::from(AuthAuditAction::AccessDenied);
    let svc_denied_entries: Vec<_> = env
        .pg
        .read_audit(a, AuditQuery::new(AuditAbout::DoneBy(svc_id), 100))
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| {
            entry.action == access_denied.as_str() && entry.target_id == Some(bob.person_id)
        })
        .collect();
    assert_eq!(
        svc_denied_entries.len(),
        2,
        "expected 2 denied /can questions attributed to service with Bob as target, got {svc_denied_entries:?}"
    );
    assert!(
        svc_denied_entries
            .iter()
            .all(|entry| entry.actor_kind == "service" && entry.session_id.is_none()),
        "service /can denials must carry actor_kind=service and session_id=None: {svc_denied_entries:?}"
    );
    let bob_actor_entries: Vec<_> = env
        .pg
        .read_audit(a, AuditQuery::new(AuditAbout::DoneBy(bob.person_id), 100))
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.action == access_denied.as_str())
        .collect();
    assert!(
        bob_actor_entries.is_empty(),
        "service /can denials must never be attributed to Bob: {bob_actor_entries:?}"
    );

    // After step-up window expires (6 min), confirmation-gated permission asks for step-up.
    // Exchange the service key for a fresh 5-minute JWT since the first one expired too.
    env.clock.advance(Duration::minutes(6));
    let svc_bearer = exchange_service_token(&env, &svc_key_bearer).await;
    let svc_header = (AUTHORIZATION.as_str(), svc_bearer.as_str());
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[svc_header],
        json!({
            "subject_token": bob_raw,
            "questions": [
                { "permission": "resources:read", "place_id": branch },
                { "permission": "auth.roles.assign", "place_id": branch }
            ]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(
        body["answers"],
        json!([
            { "allowed": true },
            { "allowed": false, "reason": "step_up_required" }
        ])
    );

    // Revoking Bob's role takes effect immediately even when checked on a second replica.
    let fresh_alice = sign_in(&env.app, a, ALICE, PASSWORD).await;
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("/v1/auth/roles/assignments/{bob_assignment_id}"),
        &[(AUTHORIZATION.as_str(), fresh_alice.bearer.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    let replica_b = env.second_replica().await.app;
    let (st, _, body) = send_json(
        &replica_b,
        "POST",
        "/v1/auth/can",
        &[svc_header],
        json!({
            "subject_token": bob_raw,
            "questions": [{ "permission": "resources:read", "place_id": branch }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["active"], true);
    assert_eq!(
        body["answers"],
        json!([{ "allowed": false, "reason": "permission_missing" }])
    );

    // Malformed, foreign-tenant, service, locked, logged-out, and expired subject tokens all
    // return identical `{ active: false, answers: [] }`.
    let eve_session = sign_in(&env.app, b, "eve@example.test", PASSWORD).await;
    let eve_raw = eve_session.bearer.strip_prefix("Bearer ").unwrap();
    let svc_raw = svc_bearer.strip_prefix("Bearer ").unwrap();

    // Lock Bob's screen (requires an active screen PIN).
    env.pg
        .set_pin(bob.person_id, "pin-hash", env.clock.now())
        .await
        .unwrap();
    assert!(
        env.pg
            .lock_screen(
                a,
                bob.person_id,
                bob_session.session_id.parse().unwrap(),
                env.clock.now()
            )
            .await
            .unwrap()
    );

    // Locked interactive user calling `/v1/auth/can` directly receives 423 session_locked.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[(AUTHORIZATION.as_str(), bob_session.bearer.as_str())],
        json!({
            "questions": [{ "permission": "resources:read", "place_id": branch }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::LOCKED, "{body}");
    assert_eq!(body["error"], "session_locked");

    // Open a second Bob session and log it out.
    let bob_logged_out = sign_in(&env.app, a, "bob@example.test", PASSWORD).await;
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/logout",
        &[(AUTHORIZATION.as_str(), bob_logged_out.bearer.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let bob_logged_out_raw = bob_logged_out.bearer.strip_prefix("Bearer ").unwrap();

    // Open a third Bob session that will expire after advancing the clock.
    let bob_expiring = sign_in(&env.app, a, "bob@example.test", PASSWORD).await;
    let bob_expiring_raw = bob_expiring.bearer.strip_prefix("Bearer ").unwrap();

    for token in ["not-a-jwt", eve_raw, svc_raw, bob_raw, bob_logged_out_raw] {
        let (st, _, body) = send_json(
            &env.app,
            "POST",
            "/v1/auth/can",
            &[svc_header],
            json!({
                "subject_token": token,
                "questions": [{ "permission": "resources:read", "place_id": branch }]
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "inactive token check failed: {body}");
        assert_eq!(body, json!({ "active": false, "answers": [] }));
    }

    // Expire Bob's access token (TTL = 15 min) and obtain a fresh service token to ask.
    env.clock.advance(Duration::minutes(20));
    let fresh_svc = service_bearer(&env, a, "checker-svc-2").await;
    let fresh_alice = sign_in(&env.app, a, ALICE, PASSWORD).await;
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[(AUTHORIZATION.as_str(), fresh_alice.bearer.as_str())],
        json!({
            "service_client_id": "checker-svc-2",
            "role_id": checker_role_id,
            "place_id": a
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");

    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[(AUTHORIZATION.as_str(), fresh_svc.as_str())],
        json!({
            "subject_token": bob_expiring_raw,
            "questions": [{ "permission": "resources:read", "place_id": branch }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "active": false, "answers": [] }));
}

#[tokio::test]
async fn interactive_user_checks_own_rights_and_can() {
    let env = TestEnv::start().await;
    let (a, b) = (env.tenant("a").await, env.tenant("b").await);
    let branch = env.place(a, a, "branch").await;
    let closed_branch = env.place(a, a, "branch").await;
    let alice = env.alice(a).await;
    let bob = env
        .member(a, "bob@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&bob, &["resources:write"], branch).await;
    env.give(&bob, &["resources:read"], closed_branch).await;

    env.pg
        .suspend_place_by(
            a,
            Actor {
                person_id: alice.person_id,
                confirmation: Confirmation::Fresh,
                session: None,
            },
            closed_branch,
        )
        .await
        .unwrap();

    let alice_signed = sign_in(&env.app, a, ALICE, PASSWORD).await;
    let bob_signed = sign_in(&env.app, a, "bob@example.test", PASSWORD).await;
    let alice_h = (AUTHORIZATION.as_str(), alice_signed.bearer.as_str());
    let bob_h = (AUTHORIZATION.as_str(), bob_signed.bearer.as_str());

    // Interactive user asks `POST /v1/auth/can` about themselves without `subject_token`.
    let (st, headers, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[bob_h],
        json!({
            "questions": [
                { "permission": "resources:read", "place_id": branch },
                { "permission": "resources:read", "place_id": a },
                { "permission": "resources:read", "place_id": closed_branch }
            ]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(body["active"], true);
    assert_eq!(body["person_id"], bob.person_id.to_string());
    assert_eq!(
        body["answers"],
        json!([
            { "allowed": true },
            { "allowed": false, "reason": "permission_missing" },
            { "allowed": false, "reason": "place_closed" }
        ])
    );

    // Direct embedded `check_can` returns the same result without HTTP overhead.
    let direct = check_can(
        &env.state,
        &AuthPrincipal::from_principal(Principal::Interactive(InteractiveUser {
            person_id: bob.person_id,
            tenant_id: a,
            membership_id: bob.membership_id,
            place_id: a,
            sid: bob_signed.session_id.clone(),
            client_id: "web".to_owned(),
            auth_time: env.clock.now(),
            confirmed_at: env.clock.now(),
            amr: vec!["pwd".to_owned()],
            membership_ver: 1,
            active: true,
            locked: false,
        })),
        &CanRequest {
            subject_token: None,
            questions: vec![CanQuestion {
                permission: "resources:write".to_owned(),
                place_id: branch,
            }],
        },
    )
    .await
    .unwrap();
    assert!(direct.active);
    assert!(direct.answers[0].allowed);

    // `GET /v1/auth/rights` at branch, root (default), suspended branch, and unknown/foreign place.
    let (st, headers, body) = send_get(
        &env.app,
        &format!("/v1/auth/rights?place_id={branch}"),
        &[bob_h],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(body["place_id"], branch.to_string());
    assert_eq!(body["is_owner"], false);
    assert_eq!(body["place_closed"], false);
    let perms: Vec<&str> = body["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(perms.contains(&"resources:read") && perms.contains(&"resources:write"));

    let (st, _, body) = send_get(&env.app, "/v1/auth/rights", &[bob_h]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["place_id"], a.to_string());
    assert_eq!(body["permissions"], json!([]));

    let (st, _, body) = send_get(
        &env.app,
        &format!("/v1/auth/rights?place_id={closed_branch}"),
        &[bob_h],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["place_closed"], true);
    assert_eq!(body["is_owner"], false);
    assert_eq!(body["permissions"], json!([]));

    let (st, _, body) = send_get(
        &env.app,
        &format!("/v1/auth/rights?place_id={branch}"),
        &[alice_h],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["is_owner"], true);
    assert_eq!(body["place_closed"], false);
    assert!(
        body["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "resources:write")
    );

    let (st, _, body) = send_get(
        &env.app,
        &format!("/v1/auth/rights?place_id={closed_branch}"),
        &[alice_h],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["place_closed"], true);
    assert_eq!(body["is_owner"], false);
    assert_eq!(body["permissions"], json!([]));

    for foreign_or_missing in [b, Uuid::now_v7()] {
        let (st, _, body) = send_get(
            &env.app,
            &format!("/v1/auth/rights?place_id={foreign_or_missing}"),
            &[alice_h],
        )
        .await;
        assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body["error"], "not_found");
    }
}

#[tokio::test]
async fn operator_service_key_and_agent_key_on_rights_routes() {
    let env = TestEnv::start().await;
    let (org_a, org_b) = (env.tenant("org-a").await, env.tenant("org-b").await);
    let branch_a = env.place(org_a, org_a, "branch").await;
    let closed_branch = env.place(org_a, org_a, "branch").await;
    let alice = env.alice(org_a).await;
    let bob = env
        .member(org_a, "bob@example.test", Some(PASSWORD), None, false)
        .await;
    env.member(org_b, "eve@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&bob, &["resources:read"], branch_a).await;
    env.give(&bob, &["resources:read"], closed_branch).await;
    env.pg
        .suspend_place_by(
            org_a,
            Actor {
                person_id: alice.person_id,
                confirmation: Confirmation::Fresh,
                session: None,
            },
            closed_branch,
        )
        .await
        .unwrap();

    let alice_signed = sign_in(&env.app, org_a, ALICE, PASSWORD).await;
    let bob_signed = sign_in(&env.app, org_a, "bob@example.test", PASSWORD).await;
    let eve_signed = sign_in(&env.app, org_b, "eve@example.test", PASSWORD).await;
    let alice_h = (AUTHORIZATION.as_str(), alice_signed.bearer.as_str());
    let bob_raw = bob_signed.bearer.strip_prefix("Bearer ").unwrap();
    let eve_raw = eve_signed.bearer.strip_prefix("Bearer ").unwrap();

    // 1. Service API key on /v1/auth/can and /v1/auth/rights.
    let (svc_id, svc_key_id, svc_key_bearer, svc_jwt_bearer) =
        service_credentials(&env, org_a, "key-checker").await;
    let svc_key_h = (AUTHORIZATION.as_str(), svc_key_bearer.as_str());
    let svc_jwt_h = (AUTHORIZATION.as_str(), svc_jwt_bearer.as_str());

    // Without `auth.rights.ask`, service API key is denied on /v1/auth/can.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[svc_key_h],
        json!({
            "subject_token": bob_raw,
            "questions": [{ "permission": "resources:read", "place_id": branch_a }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "permission_missing");

    // Grant `auth.rights.ask` to the service.
    let (st, _, role) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[alice_h],
        json!({ "name": "Key Asker", "permissions": ["auth.rights.ask"] }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{role}");
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[alice_h],
        json!({
            "service_client_id": "key-checker",
            "role_id": role["id"],
            "place_id": org_a
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");

    // Service API key can ask /v1/auth/can directly without exchanging for a JWT.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[svc_key_h],
        json!({
            "subject_token": bob_raw,
            "questions": [
                { "permission": "resources:read", "place_id": branch_a },
                { "permission": "resources:write", "place_id": branch_a }
            ]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["active"], true);
    assert_eq!(
        body["answers"],
        json!([
            { "allowed": true },
            { "allowed": false, "reason": "permission_missing" }
        ])
    );

    // Cross-tenant X-Tenant-Id on /v1/auth/can is rejected for both people and services.
    let org_b_str = org_b.to_string();
    for hdr in [alice_h, svc_key_h, svc_jwt_h] {
        let (st, _, body) = send_json(
            &env.app,
            "POST",
            "/v1/auth/can",
            &[hdr, (TENANT_HEADER, org_b_str.as_str())],
            json!({
                "subject_token": bob_raw,
                "questions": [{ "permission": "resources:read", "place_id": branch_a }]
            }),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "tenant_isolation_violation");
    }

    // Both service API key and service JWT are refused on human-only GET /v1/auth/rights.
    for hdr in [svc_key_h, svc_jwt_h] {
        let (st, _, body) = send_get(&env.app, "/v1/auth/rights", &[hdr]).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "interactive_principal_required");
    }

    // Revoking the service key blocks both the key (401 invalid_api_key) and its JWT (401 session_revoked).
    assert!(
        env.pg
            .revoke_access_key(
                Holder::Service {
                    organization: org_a,
                    service: svc_id,
                },
                svc_key_id,
                KeyActor::System,
                &env.clock,
            )
            .await
            .unwrap()
    );
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[svc_key_h],
        json!({
            "subject_token": bob_raw,
            "questions": [{ "permission": "resources:read", "place_id": branch_a }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_api_key");
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[svc_jwt_h],
        json!({
            "subject_token": bob_raw,
            "questions": [{ "permission": "resources:read", "place_id": branch_a }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "session_revoked");

    // 2. Agent keys are strictly refused on both /v1/auth/can and /v1/auth/rights.
    let agent_id = Uuid::now_v7();
    env.pg
        .add_agent(
            org_a,
            NewAgent {
                id: agent_id,
                name: "Rights Probe Agent".to_owned(),
            },
            Asker::System,
        )
        .await
        .unwrap();
    let agent_key_1 = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Agent {
                    organization: org_a,
                    agent: agent_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let agent_key_2 = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Agent {
                    organization: org_a,
                    agent: agent_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let agent_bearer_1 = format!("Bearer {}", agent_key_1.key.text.expose_secret());
    let agent_bearer_2 = format!("Bearer {}", agent_key_2.key.text.expose_secret());
    let agent_h1 = (AUTHORIZATION.as_str(), agent_bearer_1.as_str());
    let agent_h2 = (AUTHORIZATION.as_str(), agent_bearer_2.as_str());

    for body_req in [
        json!({ "questions": [{ "permission": "resources:read", "place_id": branch_a }] }),
        json!({
            "subject_token": bob_raw,
            "questions": [{ "permission": "resources:read", "place_id": branch_a }]
        }),
    ] {
        let (st, _, body) =
            send_json(&env.app, "POST", "/v1/auth/can", &[agent_h1], body_req).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"], "interactive_principal_required");
    }
    let (st, _, body) = send_get(&env.app, "/v1/auth/rights", &[agent_h1]).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "interactive_principal_required");

    // Revoking key 1 -> 401 invalid_api_key; disabling the agent -> key 2 also 401 invalid_api_key.
    env.pg
        .revoke_access_key(
            Holder::Agent {
                organization: org_a,
                agent: agent_id,
            },
            agent_key_1.row.id,
            KeyActor::System,
            &env.clock,
        )
        .await
        .unwrap();
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[agent_h1],
        json!({
            "subject_token": bob_raw,
            "questions": [{ "permission": "resources:read", "place_id": branch_a }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_api_key");
    let (st, _, body) = send_get(&env.app, "/v1/auth/rights", &[agent_h1]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_api_key");

    env.pg
        .disable_agent(org_a, agent_id, Asker::System)
        .await
        .unwrap();
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[agent_h2],
        json!({
            "subject_token": bob_raw,
            "questions": [{ "permission": "resources:read", "place_id": branch_a }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_api_key");

    // 3. Operator through real OperatorDoor on /v1/auth/can (zero audit) and /v1/auth/rights (403).
    let issued_operator = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let operator_bearer = format!("Bearer {}", issued_operator.key.text.expose_secret());
    let org_a_str = org_a.to_string();
    let operator_headers = [
        (AUTHORIZATION.as_str(), operator_bearer.as_str()),
        (TENANT_HEADER, org_a_str.as_str()),
    ];
    let door = OpenDoor::start(&env, env.app.clone()).await;

    let audit_count = async || -> usize {
        env.pg.settle_refusals().await;
        env.pg
            .read_audit(org_a, AuditQuery::new(AuditAbout::Everything, 500))
            .await
            .unwrap()
            .len()
    };
    let before_audit = audit_count().await;

    // Missing X-Tenant-Id -> 400; unknown org -> 404.
    let (st, body) = door
        .send(
            Method::POST,
            "/v1/auth/can",
            &[(AUTHORIZATION.as_str(), operator_bearer.as_str())],
            Some(json!({
                "subject_token": bob_raw,
                "questions": [{ "permission": "resources:read", "place_id": branch_a }]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_tenant_header");

    let unknown_org = Uuid::now_v7().to_string();
    let (st, body) = door
        .send(
            Method::POST,
            "/v1/auth/can",
            &[
                (AUTHORIZATION.as_str(), operator_bearer.as_str()),
                (TENANT_HEADER, unknown_org.as_str()),
            ],
            Some(json!({
                "subject_token": bob_raw,
                "questions": [{ "permission": "resources:read", "place_id": branch_a }]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");

    // Omitting subject_token -> 400 missing_subject_token.
    let (st, body) = door
        .send(
            Method::POST,
            "/v1/auth/can",
            &operator_headers,
            Some(json!({
                "questions": [{ "permission": "resources:read", "place_id": branch_a }]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "missing_subject_token");

    // Asking about Bob (allowed, missing, closed place, foreign place) -> 200 OK, zero audit rows!
    let (st, body) = door
        .send(
            Method::POST,
            "/v1/auth/can",
            &operator_headers,
            Some(json!({
                "subject_token": bob_raw,
                "questions": [
                    { "permission": "resources:read", "place_id": branch_a },
                    { "permission": "resources:write", "place_id": branch_a },
                    { "permission": "resources:read", "place_id": closed_branch },
                    { "permission": "resources:read", "place_id": org_b }
                ]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["active"], true);
    assert_eq!(body["person_id"], bob.person_id.to_string());
    assert_eq!(
        body["answers"],
        json!([
            { "allowed": true },
            { "allowed": false, "reason": "permission_missing" },
            { "allowed": false, "reason": "place_closed" },
            { "allowed": false, "reason": "not_found" }
        ])
    );

    // Foreign-org subject_token returns `{ active: false, answers: [] }`.
    let (st, body) = door
        .send(
            Method::POST,
            "/v1/auth/can",
            &operator_headers,
            Some(json!({
                "subject_token": eve_raw,
                "questions": [{ "permission": "resources:read", "place_id": branch_a }]
            })),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body, json!({ "active": false, "answers": [] }));

    // Direct embedded `check_can` with `Principal::Operator` also writes nothing to audit_log.
    let direct = check_can(
        &env.state,
        &AuthPrincipal::from_principal(Principal::Operator(OperatorPrincipal {
            key_id: issued_operator.row.id,
            tenant_id: org_a,
        })),
        &CanRequest {
            subject_token: Some(bob_raw.to_owned()),
            questions: vec![
                CanQuestion {
                    permission: "resources:read".to_owned(),
                    place_id: branch_a,
                },
                CanQuestion {
                    permission: "resources:write".to_owned(),
                    place_id: branch_a,
                },
            ],
        },
    )
    .await
    .unwrap();
    assert!(direct.active);
    assert!(direct.answers[0].allowed);
    assert!(!direct.answers[1].allowed);

    // Human-only GET /v1/auth/rights refuses Operator with 403 interactive_principal_required.
    let (st, body) = door
        .send(Method::GET, "/v1/auth/rights", &operator_headers, None)
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "interactive_principal_required");

    // Zero client audit rows written by any Operator call above!
    assert_eq!(
        audit_count().await,
        before_audit,
        "Operator rights queries must write nothing to client audit_log"
    );

    // Live Operator key on the public router is refused with 401 invalid_api_key.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &operator_headers,
        json!({
            "subject_token": bob_raw,
            "questions": [{ "permission": "resources:read", "place_id": branch_a }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_api_key");
    let (st, _, body) = send_get(&env.app, "/v1/auth/rights", &operator_headers).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_api_key");

    door.close().await;
}

/// Revoking an Operator key while `POST /v1/auth/can` is waiting for a slow JSON body must reject
/// the request with `401 invalid_api_key`.
#[tokio::test]
async fn slow_body_operator_can_does_not_bypass_revocation() {
    let env = TestEnv::start().await;
    let org = env.tenant("slow-operator-can").await;
    let branch = env.place(org, org, "branch").await;
    let bob = env
        .member(org, "bob@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&bob, &["resources:read"], branch).await;
    let bob_signed = sign_in(&env.app, org, "bob@example.test", PASSWORD).await;
    let bob_raw = bob_signed.bearer.strip_prefix("Bearer ").unwrap();

    let issued = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Operator,
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let key_id = issued.row.id;
    let bearer = format!("Bearer {}", issued.key.text.expose_secret());
    let org_str = org.to_string();
    let headers = [
        (AUTHORIZATION.as_str(), bearer.as_str()),
        (TENANT_HEADER, org_str.as_str()),
    ];
    let door = OpenDoor::start(&env, env.app.clone()).await;

    let (st, body) = door
        .slow_body_race(
            &env,
            SlowDoorRequest {
                method: Method::POST,
                path: "/v1/auth/can",
                headers: &headers,
                key_id,
                body: json!({
                    "subject_token": bob_raw,
                    "questions": [{ "permission": "resources:read", "place_id": branch }]
                }),
            },
            async {
                assert!(
                    env.pg
                        .revoke_access_key(Holder::Operator, key_id, KeyActor::System, &env.clock)
                        .await
                        .unwrap()
                );
                env.clock.advance(Duration::seconds(2));
            },
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
        "slow-body /v1/auth/can must fail after Operator key revoke: {body}"
    );

    door.close().await;
}

#[tokio::test]
async fn check_can_returns_inactive_for_inactive_interactive_user() {
    let env = TestEnv::start().await;
    let a = env.tenant("a").await;
    let branch = env.place(a, a, "branch").await;
    env.alice(a).await;
    let bob = env
        .member(a, "bob@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&bob, &["resources:write"], branch).await;
    let bob_signed = sign_in(&env.app, a, "bob@example.test", PASSWORD).await;

    let inactive_resp = check_can(
        &env.state,
        &AuthPrincipal::from_principal(Principal::Interactive(InteractiveUser {
            person_id: bob.person_id,
            tenant_id: a,
            membership_id: bob.membership_id,
            place_id: a,
            sid: bob_signed.session_id,
            client_id: "web".to_owned(),
            auth_time: env.clock.now(),
            confirmed_at: env.clock.now(),
            amr: vec!["pwd".to_owned()],
            membership_ver: 1,
            active: false,
            locked: false,
        })),
        &CanRequest {
            subject_token: None,
            questions: vec![CanQuestion {
                permission: "resources:write".to_owned(),
                place_id: branch,
            }],
        },
    )
    .await
    .unwrap();
    assert!(!inactive_resp.active);
    assert_eq!(inactive_resp.person_id, None);
    assert_eq!(inactive_resp.membership_id, None);
    assert!(inactive_resp.answers.is_empty());
}

#[tokio::test]
async fn can_endpoint_is_rate_limited_and_protects_refusals() {
    let env = TestEnv::start().await;
    let a = env.tenant("can-rl").await;
    let branch = env.place(a, a, "branch").await;
    env.alice(a).await;
    env.member(a, "bob@example.test", Some(PASSWORD), None, false)
        .await;

    let alice = sign_in(&env.app, a, ALICE, PASSWORD).await;
    let bob = sign_in(&env.app, a, "bob@example.test", PASSWORD).await;
    let alice_h = (AUTHORIZATION.as_str(), alice.bearer.as_str());
    let bob_h = (AUTHORIZATION.as_str(), bob.bearer.as_str());

    let denied_batch: Vec<_> = (0..MAX_CAN_QUESTIONS)
        .map(|_| json!({ "permission": "resources:write", "place_id": branch }))
        .collect();
    let payload = json!({ "questions": denied_batch });

    let limit =
        oxi_auth_core::rate_limit::RateLimitPolicy::rights_can_interactive_default().max_requests;
    for i in 0..limit {
        let (st, _, body) =
            send_json(&env.app, "POST", "/v1/auth/can", &[bob_h], payload.clone()).await;
        assert_eq!(st, StatusCode::OK, "request {i} failed: {body}");
    }

    // Next request from Bob is rate limited with 429 and Retry-After.
    let (st, headers, body) =
        send_json(&env.app, "POST", "/v1/auth/can", &[bob_h], payload.clone()).await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"], "rate_limited");
    assert!(
        headers.contains_key(RETRY_AFTER),
        "expected Retry-After header on 429 response"
    );

    // Another caller in the same organization is not throttled by Bob's flood.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[alice_h],
        json!({
            "questions": [{ "permission": "resources:write", "place_id": branch }]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["answers"][0]["allowed"], true);

    env.pg.settle_refusals().await;
    assert_eq!(
        env.pg.skipped_refusals(),
        0,
        "Refusals queue must not drop entries during /v1/auth/can flood"
    );
}

/// Service calls to `POST /v1/auth/can` with a user's `subject_token` must attribute denials to
/// `AuditActor::Service` (with the user as `target_id` and no user `session_id`) so a noisy
/// service cannot burn the user's per-caller refusal `Brake` or forge person-actor audit rows.
#[tokio::test]
async fn service_can_denials_attribute_to_service_and_do_not_trip_subject_brake() {
    let env = TestEnv::start().await;
    let a = env.tenant("can-brake-isolation").await;
    let branch = env.place(a, a, "branch").await;
    env.alice(a).await;
    let bob = env
        .member(a, "bob@example.test", Some(PASSWORD), None, false)
        .await;

    let (svc_id, _, _, svc_bearer) = service_credentials(&env, a, "noisy-svc").await;
    let alice = sign_in(&env.app, a, ALICE, PASSWORD).await;
    let alice_h = (AUTHORIZATION.as_str(), alice.bearer.as_str());
    let (st, _, role) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[alice_h],
        json!({ "name": "Ask Only", "permissions": ["auth.rights.ask"] }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{role}");
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[alice_h],
        json!({
            "service_client_id": "noisy-svc",
            "role_id": role["id"].as_str().unwrap(),
            "place_id": a
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");

    let bob_session = sign_in(&env.app, a, "bob@example.test", PASSWORD).await;
    let bob_raw = bob_session.bearer.strip_prefix("Bearer ").unwrap();
    let bob_sid: Uuid = bob_session.session_id.parse().unwrap();

    // Service fires 25 denied questions about Bob (exceeding the per-caller Brake limit of 20/min).
    let questions: Vec<_> = (0..25)
        .map(|_| json!({ "permission": "resources:write", "place_id": branch }))
        .collect();
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[(AUTHORIZATION.as_str(), svc_bearer.as_str())],
        json!({ "subject_token": bob_raw, "questions": questions }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    env.pg.settle_refusals().await;

    let access_denied = ActionCode::from(AuthAuditAction::AccessDenied);
    let svc_rows: Vec<_> = env
        .pg
        .read_audit(a, AuditQuery::new(AuditAbout::DoneBy(svc_id), 100))
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.action == access_denied.as_str())
        .collect();
    // Brake caps individual entries at 20 per minute for the service actor.
    assert_eq!(
        svc_rows.len(),
        20,
        "service denials must hit the service actor's own Brake (20/min), got {}",
        svc_rows.len()
    );
    assert!(svc_rows.iter().all(|e| {
        e.actor_kind == "service"
            && e.actor_id == Some(svc_id)
            && e.session_id.is_none()
            && e.target_id == Some(bob.person_id)
    }));

    // Zero denials attributed to Bob yet.
    let bob_before: Vec<_> = env
        .pg
        .read_audit(a, AuditQuery::new(AuditAbout::DoneBy(bob.person_id), 100))
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.action == access_denied.as_str())
        .collect();
    assert!(
        bob_before.is_empty(),
        "Bob must have zero person-attributed refusals after service queries: {bob_before:?}"
    );

    // Bob's own 5 denied /can calls MUST all be recorded individually (Bob's Brake is intact!).
    let bob_questions: Vec<_> = (0..5)
        .map(|_| json!({ "permission": "resources:write", "place_id": branch }))
        .collect();
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/can",
        &[(AUTHORIZATION.as_str(), bob_session.bearer.as_str())],
        json!({ "questions": bob_questions }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    env.pg.settle_refusals().await;

    let bob_after: Vec<_> = env
        .pg
        .read_audit(a, AuditQuery::new(AuditAbout::DoneBy(bob.person_id), 100))
        .await
        .unwrap()
        .into_iter()
        .filter(|e| e.action == access_denied.as_str())
        .collect();
    assert_eq!(
        bob_after.len(),
        5,
        "Bob's own Brake must not have been consumed by the service's denials"
    );
    assert!(bob_after.iter().all(|e| {
        e.actor_kind == "person"
            && e.actor_id == Some(bob.person_id)
            && e.session_id == Some(bob_sid)
            && e.target_id.is_none()
    }));
}
