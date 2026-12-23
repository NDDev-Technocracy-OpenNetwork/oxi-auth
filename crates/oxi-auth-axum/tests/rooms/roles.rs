//! Managing roles, assignments, and personal permissions over HTTP.

use std::collections::BTreeSet;

use axum::http::header::{AUTHORIZATION, CACHE_CONTROL};
use axum::http::{Method, StatusCode};
use chrono::Duration;
use oxi_auth_axum::TENANT_HEADER;
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::audit::{ActionCode, AuditAbout, AuditQuery, AuthAuditAction};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::delegation::Asker;
use oxi_auth_core::ports::{
    AccessKeyStore, AgentStore, AuditStore, ByServer, KeyActor, NewAgent, NewKeyRequest,
    NewService, PlaceStore, RoleStore, ServiceStore,
};
use serde_json::json;
use uuid::Uuid;

use crate::support::{
    ALICE, OpenDoor, PASSWORD, SlowDoorRequest, TestEnv, send_get, send_json, sign_in,
};

#[tokio::test]
async fn roles_lifecycle_and_audit_redaction_over_http() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let branch = env.place(tenant, tenant, "branch").await;
    env.alice(tenant).await;
    let bob = env
        .member(tenant, "bob@example.test", Some(PASSWORD), None, false)
        .await;

    env.pg
        .add_service(
            tenant,
            KeyActor::System,
            NewService {
                id: Uuid::now_v7(),
                client_id: "sync-svc".to_owned(),
                name: "Sync Service".to_owned(),
                audiences: BTreeSet::from(["oxi-api".to_owned()]),
            },
            &env.clock,
        )
        .await
        .unwrap();

    let alice = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let bob_signed = sign_in(&env.app, tenant, "bob@example.test", PASSWORD).await;
    let alice_h = (AUTHORIZATION.as_str(), alice.bearer.as_str());
    let bob_h = (AUTHORIZATION.as_str(), bob_signed.bearer.as_str());

    // Ordinary member cannot list roles.
    let (st, _, body) = send_get(&env.app, "/v1/auth/roles", &[bob_h]).await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "permission_missing");

    // Owner lists roles and sees the owner role.
    let (st, headers, body) = send_get(&env.app, "/v1/auth/roles", &[alice_h]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert!(
        body["roles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|role| role["is_owner"] == true)
    );

    // Create role.
    let (st, _, created) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[alice_h],
        json!({ "name": "Editor", "permissions": ["resources:read"] }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let role_id = created["id"].as_str().unwrap().to_owned();

    // Edit role (rename + add permission).
    let (st, _, body) = send_json(
        &env.app,
        "PATCH",
        &format!("/v1/auth/roles/{role_id}"),
        &[alice_h],
        json!({ "name": "Senior Editor", "add": ["resources:write"] }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    let (st, _, list) = send_get(&env.app, "/v1/auth/roles", &[alice_h]).await;
    assert_eq!(st, StatusCode::OK);
    let edited = list["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|role| role["id"] == role_id)
        .expect("edited role listed");
    assert_eq!(edited["name"], "Senior Editor");
    assert_eq!(
        edited["permissions"],
        json!(["resources:read", "resources:write"])
    );

    // Invalid holder combinations (neither or both) -> 400.
    for bad in [
        json!({ "role_id": role_id, "place_id": branch }),
        json!({
            "membership_id": bob.membership_id,
            "service_client_id": "sync-svc",
            "role_id": role_id,
            "place_id": branch
        }),
    ] {
        let (st, _, body) = send_json(
            &env.app,
            "POST",
            "/v1/auth/roles/assignments",
            &[alice_h],
            bad,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "invalid_request");
    }

    // Assign role to Bob and to a service client.
    let (st, _, assigned) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[alice_h],
        json!({
            "membership_id": bob.membership_id,
            "role_id": role_id,
            "place_id": branch
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{assigned}");
    let assignment_id = assigned["id"].as_str().unwrap().to_owned();

    // Duplicate assignment at same place -> 409 conflict.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[alice_h],
        json!({
            "membership_id": bob.membership_id,
            "role_id": role_id,
            "place_id": branch
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "conflict");

    // Assign a service role.
    let (st, _, svc_role) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[alice_h],
        json!({ "name": "Service Asker", "permissions": ["auth.rights.ask"] }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{svc_role}");
    let (st, _, svc_assigned) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[alice_h],
        json!({
            "service_client_id": "sync-svc",
            "role_id": svc_role["id"],
            "place_id": tenant
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{svc_assigned}");

    // Retiring a role that is still in use fails with 409 conflict.
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("/v1/auth/roles/{role_id}"),
        &[alice_h],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "conflict");

    // Personal deny with free-text reason, then lift it.
    let secret_reason = "SECRET-HR-NOTE-DO-NOT-LOG";
    let (st, _, personal) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/personal",
        &[alice_h],
        json!({
            "membership_id": bob.membership_id,
            "permission": "resources:write",
            "effect": "deny",
            "place_id": branch,
            "reason": secret_reason
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{personal}");
    let personal_id = personal["id"].as_str().unwrap().to_owned();

    // While denied, Bob does not have `resources:write` at `branch`, though he still has `read`.
    let (st, _, rights) = send_get(
        &env.app,
        &format!("/v1/auth/rights?place_id={branch}"),
        &[bob_h],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(rights["permissions"], json!(["resources:read"]));

    // Lift the personal deny.
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("/v1/auth/roles/personal/{personal_id}"),
        &[alice_h],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    // Revoke Bob's assignment and retire the role.
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("/v1/auth/roles/assignments/{assignment_id}"),
        &[alice_h],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("/v1/auth/roles/{role_id}"),
        &[alice_h],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    let (st, _, list) = send_get(&env.app, "/v1/auth/roles", &[alice_h]).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        !list["roles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|role| role["id"] == role_id)
    );

    // Every action is in the audit log, and neither free-text deny reason nor role names leak.
    env.pg.settle_refusals().await;
    let records = env
        .pg
        .read_audit(tenant, AuditQuery::new(AuditAbout::Everything, 100))
        .await
        .unwrap();
    let actions: BTreeSet<String> = records.iter().map(|entry| entry.action.clone()).collect();
    for expected in [
        AuthAuditAction::RoleCreated,
        AuthAuditAction::RoleEdited,
        AuthAuditAction::RoleAssigned,
        AuthAuditAction::PersonalPermissionSet,
        AuthAuditAction::PersonalPermissionLifted,
        AuthAuditAction::RoleRevoked,
        AuthAuditAction::RoleRetired,
    ] {
        let code = ActionCode::from(expected);
        assert!(
            actions.contains(code.as_str()),
            "missing audit action {code:?} in {actions:?}"
        );
    }
    let dumped = format!("{records:?}");
    for forbidden in [secret_reason, "Senior Editor", "Service Asker"] {
        assert!(
            !dumped.contains(forbidden),
            "audit_log must not contain {forbidden:?}: {dumped}"
        );
    }
}

#[tokio::test]
async fn role_refusals_over_http() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("refusals").await;
    let branch = env.place(tenant, tenant, "branch").await;
    env.alice(tenant).await;
    let carol = env
        .member(tenant, "carol@example.test", Some(PASSWORD), None, false)
        .await;
    let bob = env
        .member(tenant, "bob@example.test", Some(PASSWORD), None, false)
        .await;

    let alice = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let alice_h = (AUTHORIZATION.as_str(), alice.bearer.as_str());

    // Create three roles: Carol's manager role (without `resources:write`), Writer, and Reader.
    let (st, _, carol_role) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[alice_h],
        json!({
            "name": "Branch Lead",
            "permissions": ["auth.roles.edit", "auth.roles.assign", "resources:read"]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{carol_role}");
    let carol_role_id = carol_role["id"].as_str().unwrap().to_owned();

    let (st, _, writer_role) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[alice_h],
        json!({ "name": "Writer", "permissions": ["resources:write"] }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{writer_role}");
    let writer_role_id = writer_role["id"].as_str().unwrap().to_owned();

    let (st, _, reader_role) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[alice_h],
        json!({ "name": "Reader", "permissions": ["resources:read"] }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{reader_role}");
    let reader_role_id = reader_role["id"].as_str().unwrap().to_owned();

    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[alice_h],
        json!({
            "membership_id": carol.membership_id,
            "role_id": carol_role_id,
            "place_id": branch
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");

    let carol_signed = sign_in(&env.app, tenant, "carol@example.test", PASSWORD).await;
    let carol_h = (AUTHORIZATION.as_str(), carol_signed.bearer.as_str());

    // 1. Carol tries to assign more rights than she holds -> 403 exceeds + audit refusal.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[carol_h],
        json!({
            "membership_id": bob.membership_id,
            "role_id": writer_role_id,
            "place_id": branch
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "exceeds");

    // 2. Carol tries to edit a role she holds -> 403 own_role.
    let (st, _, body) = send_json(
        &env.app,
        "PATCH",
        &format!("/v1/auth/roles/{carol_role_id}"),
        &[carol_h],
        json!({ "name": "Renamed Self Role" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "own_role");

    // 3. Carol tries to assign a role to herself -> 403 own_rights.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[carol_h],
        json!({
            "membership_id": carol.membership_id,
            "role_id": reader_role_id,
            "place_id": branch
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "own_rights");

    // 4. Even an owner cannot rename or retire the owner role -> 400 owner_role_has_no_list.
    let (st, _, list) = send_get(&env.app, "/v1/auth/roles", &[alice_h]).await;
    assert_eq!(st, StatusCode::OK);
    let owner_role_id = list["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|role| role["is_owner"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, body) = send_json(
        &env.app,
        "PATCH",
        &format!("/v1/auth/roles/{owner_role_id}"),
        &[alice_h],
        json!({ "name": "Superadmin" }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "owner_role_has_no_list");

    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("/v1/auth/roles/{owner_role_id}"),
        &[alice_h],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "owner_role_has_no_list");

    // 5. After step-up expires, role mutation requires fresh confirmation, while listing still works.
    env.clock.advance(Duration::minutes(6));
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[alice_h],
        json!({ "name": "Stale Attempt", "permissions": ["resources:read"] }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "step_up_required");

    let (st, _, _) = send_get(&env.app, "/v1/auth/roles", &[alice_h]).await;
    assert_eq!(st, StatusCode::OK);

    // Handout refusals were persisted on the separate refusal line.
    env.pg.settle_refusals().await;
    let refused_action = ActionCode::from(AuthAuditAction::RightsChangeRefused);
    let refused = env
        .pg
        .read_audit(
            tenant,
            AuditQuery::new(AuditAbout::DoneBy(carol.person_id), 100),
        )
        .await
        .unwrap();
    let reasons: BTreeSet<&str> = refused
        .iter()
        .filter(|entry| entry.action == refused_action.as_str())
        .filter_map(|entry| entry.reason.as_deref())
        .collect();
    assert!(
        reasons.contains("exceeds")
            && reasons.contains("own_role")
            && reasons.contains("own_rights"),
        "expected handout refusal reasons in audit_log, got {reasons:?}"
    );
}

#[tokio::test]
async fn concurrent_removal_of_last_two_owners_keeps_one() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("owners-race").await;
    let alice = env.alice(tenant).await;
    let bob = env
        .member(tenant, "bob@example.test", Some(PASSWORD), None, false)
        .await;

    let alice_signed = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let alice_h = (AUTHORIZATION.as_str(), alice_signed.bearer.as_str());

    // Find the owner role ID via HTTP and assign permanent ownership to Bob.
    let (st, _, list) = send_get(&env.app, "/v1/auth/roles", &[alice_h]).await;
    assert_eq!(st, StatusCode::OK, "{list}");
    let owner_role_id = list["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|role| role["is_owner"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (st, _, bob_owner) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[alice_h],
        json!({
            "membership_id": bob.membership_id,
            "role_id": owner_role_id,
            "place_id": tenant
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{bob_owner}");
    let bob_owner_assignment = bob_owner["id"].as_str().unwrap().to_owned();

    // Find Alice's owner assignment ID from her held rights.
    let alice_held = env
        .pg
        .rights_of(tenant, alice.person_id, vec![tenant], env.clock.now())
        .await
        .unwrap();
    let alice_owner_assignment = alice_held
        .rows
        .owner_rows(env.clock.now())
        .next()
        .expect("alice owner row")
        .id
        .to_string();

    let bob_signed = sign_in(&env.app, tenant, "bob@example.test", PASSWORD).await;
    let bob_h = (AUTHORIZATION.as_str(), bob_signed.bearer.as_str());

    // Both owners race to revoke each other at the exact same instant.
    let revoke_bob = format!("/v1/auth/roles/assignments/{bob_owner_assignment}");
    let revoke_alice = format!("/v1/auth/roles/assignments/{alice_owner_assignment}");
    let alice_headers = [alice_h];
    let bob_headers = [bob_h];
    let (alice_res, bob_res) = tokio::join!(
        send_json(&env.app, "DELETE", &revoke_bob, &alice_headers, json!({})),
        send_json(&env.app, "DELETE", &revoke_alice, &bob_headers, json!({})),
    );

    let (winner, loser) = match (alice_res.0, bob_res.0) {
        (StatusCode::NO_CONTENT, StatusCode::FORBIDDEN) => (alice_res, bob_res),
        (StatusCode::FORBIDDEN, StatusCode::NO_CONTENT) => (bob_res, alice_res),
        other => panic!("expected one 204 and one 403, got {other:?}"),
    };
    assert_eq!(winner.0, StatusCode::NO_CONTENT);
    assert_eq!(loser.2["error"], "permission_missing");

    // Exactly one of Alice and Bob remains an owner.
    let (_, _, alice_rights) = send_get(&env.app, "/v1/auth/rights", &[alice_h]).await;
    let (_, _, bob_rights) = send_get(&env.app, "/v1/auth/rights", &[bob_h]).await;
    let owners_left =
        usize::from(alice_rights["is_owner"] == true) + usize::from(bob_rights["is_owner"] == true);
    assert_eq!(owners_left, 1, "alice={alice_rights}, bob={bob_rights}");

    // Phase 2: restore both permanent owners, give Carol temporary ownership, and race Carol
    // revoking both permanent owners simultaneously -> one 204 and one 409 `last_owner`.
    let (survivor_h, loser_membership, surviving_assignment) = if alice_rights["is_owner"] == true {
        (alice_h, bob.membership_id, alice_owner_assignment)
    } else {
        (bob_h, alice.membership_id, bob_owner_assignment)
    };
    let (st, _, restored) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[survivor_h],
        json!({
            "membership_id": loser_membership,
            "role_id": owner_role_id,
            "place_id": tenant
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{restored}");
    let restored_assignment = restored["id"].as_str().unwrap().to_owned();

    let carol = env
        .member(tenant, "carol@example.test", Some(PASSWORD), None, false)
        .await;
    let (st, _, temp_owner) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[survivor_h],
        json!({
            "membership_id": carol.membership_id,
            "role_id": owner_role_id,
            "place_id": tenant,
            "expires_at": env.clock.now() + Duration::hours(1)
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{temp_owner}");

    let carol_signed = sign_in(&env.app, tenant, "carol@example.test", PASSWORD).await;
    let carol_headers = [(AUTHORIZATION.as_str(), carol_signed.bearer.as_str())];
    let revoke_first = format!("/v1/auth/roles/assignments/{surviving_assignment}");
    let revoke_second = format!("/v1/auth/roles/assignments/{restored_assignment}");
    let (first_res, second_res) = tokio::join!(
        send_json(&env.app, "DELETE", &revoke_first, &carol_headers, json!({})),
        send_json(
            &env.app,
            "DELETE",
            &revoke_second,
            &carol_headers,
            json!({})
        ),
    );
    let (won, refused) = match (first_res.0, second_res.0) {
        (StatusCode::NO_CONTENT, StatusCode::CONFLICT) => (first_res, second_res),
        (StatusCode::CONFLICT, StatusCode::NO_CONTENT) => (second_res, first_res),
        other => panic!("expected one 204 and one 409 last_owner, got {other:?}"),
    };
    assert_eq!(won.0, StatusCode::NO_CONTENT);
    assert_eq!(refused.2["error"], "last_owner");

    // Exactly one permanent owner remains.
    let (_, _, alice_after) = send_get(&env.app, "/v1/auth/rights", &[alice_h]).await;
    let (_, _, bob_after) = send_get(&env.app, "/v1/auth/rights", &[bob_h]).await;
    let permanent_left =
        usize::from(alice_after["is_owner"] == true) + usize::from(bob_after["is_owner"] == true);
    assert_eq!(permanent_left, 1, "alice={alice_after}, bob={bob_after}");
}

#[tokio::test]
async fn operator_manages_roles_through_operator_door_and_services_and_agents_are_refused() {
    let env = TestEnv::start().await;
    let (org_a, org_b) = (env.tenant("roles-a").await, env.tenant("roles-b").await);
    let branch_a = env.place(org_a, org_a, "branch").await;
    let alice = env.alice(org_a).await;
    let bob = env
        .member(org_a, "bob@example.test", Some(PASSWORD), None, false)
        .await;
    let alice_signed = sign_in(&env.app, org_a, ALICE, PASSWORD).await;
    let alice_h = (AUTHORIZATION.as_str(), alice_signed.bearer.as_str());

    // Prepare a service (with API key + JWT) and an agent (with a live key + a key to revoke).
    let service_id = Uuid::now_v7();
    env.pg
        .add_service(
            org_a,
            KeyActor::System,
            NewService {
                id: service_id,
                client_id: "role-probe-svc".to_owned(),
                name: "Role Probe Service".to_owned(),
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
    let svc_key_bearer = format!("Bearer {}", svc_key.key.text.expose_secret());
    let (st, _, tok) = send_json(
        &env.app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), svc_key_bearer.as_str())],
        json!({ "audience": "oxi-api" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tok}");
    let svc_jwt_bearer = format!("Bearer {}", tok["access_token"].as_str().unwrap());

    let agent_id = Uuid::now_v7();
    env.pg
        .add_agent(
            org_a,
            NewAgent {
                id: agent_id,
                name: "Role Probe Agent".to_owned(),
            },
            Asker::System,
        )
        .await
        .unwrap();
    let agent_key = env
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
    let agent_key_bearer = format!("Bearer {}", agent_key.key.text.expose_secret());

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
    let org_b_str = org_b.to_string();
    let operator_headers = [
        (AUTHORIZATION.as_str(), operator_bearer.as_str()),
        (TENANT_HEADER, org_a_str.as_str()),
    ];

    let sample_id = Uuid::now_v7();
    let role_routes = [
        ("GET", "/v1/auth/roles".to_owned(), json!(null)),
        (
            "POST",
            "/v1/auth/roles/create".to_owned(),
            json!({ "name": "Probe", "permissions": ["resources:read"] }),
        ),
        (
            "PATCH",
            format!("/v1/auth/roles/{sample_id}"),
            json!({ "name": "Probe 2" }),
        ),
        ("DELETE", format!("/v1/auth/roles/{sample_id}"), json!({})),
        (
            "POST",
            "/v1/auth/roles/assignments".to_owned(),
            json!({
                "membership_id": bob.membership_id,
                "role_id": sample_id,
                "place_id": branch_a
            }),
        ),
        (
            "DELETE",
            format!("/v1/auth/roles/assignments/{sample_id}"),
            json!({}),
        ),
        (
            "POST",
            "/v1/auth/roles/personal".to_owned(),
            json!({
                "membership_id": bob.membership_id,
                "permission": "resources:read",
                "effect": "add",
                "place_id": branch_a
            }),
        ),
        (
            "DELETE",
            format!("/v1/auth/roles/personal/{sample_id}"),
            json!({}),
        ),
    ];

    // 1. Services (API key & JWT) and live agents are refused on ALL 8 role routes.
    for bearer in [
        svc_key_bearer.as_str(),
        svc_jwt_bearer.as_str(),
        agent_key_bearer.as_str(),
    ] {
        let headers = [(AUTHORIZATION.as_str(), bearer)];
        for (method, path, payload) in &role_routes {
            let (st, _, body) = if *method == "GET" {
                send_get(&env.app, path, &headers).await
            } else {
                send_json(&env.app, method, path, &headers, payload.clone()).await
            };
            assert_eq!(
                (st, &body["error"]),
                (
                    StatusCode::FORBIDDEN,
                    &json!("interactive_principal_required")
                ),
                "{method} {path}: {body}"
            );
        }
    }

    // 2. Revoked agent key is refused with 401 invalid_api_key on ALL 8 role routes.
    env.pg
        .revoke_access_key(
            Holder::Agent {
                organization: org_a,
                agent: agent_id,
            },
            agent_key.row.id,
            KeyActor::System,
            &env.clock,
        )
        .await
        .unwrap();
    let revoked_agent_headers = [(AUTHORIZATION.as_str(), agent_key_bearer.as_str())];
    for (method, path, payload) in &role_routes {
        let (st, _, body) = if *method == "GET" {
            send_get(&env.app, path, &revoked_agent_headers).await
        } else {
            send_json(
                &env.app,
                method,
                path,
                &revoked_agent_headers,
                payload.clone(),
            )
            .await
        };
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
            "revoked agent {method} {path}: {body}"
        );
    }

    // 3. Cross-tenant X-Tenant-Id from Alice is rejected with 403 tenant_isolation_violation.
    let (st, _, body) = send_get(
        &env.app,
        "/v1/auth/roles",
        &[alice_h, (TENANT_HEADER, org_b_str.as_str())],
    )
    .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("tenant_isolation_violation"))
    );

    // 4. Live Operator key on the public router is refused with 401 invalid_api_key on ALL 8 routes.
    for (method, path, payload) in &role_routes {
        let (st, _, body) = if *method == "GET" {
            send_get(&env.app, path, &operator_headers).await
        } else {
            send_json(&env.app, method, path, &operator_headers, payload.clone()).await
        };
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("invalid_api_key")),
            "public Operator {method} {path}: {body}"
        );
    }

    // 5. Suspend org_a root place: Alice's session fails, while Operator through OperatorDoor manages
    //    every role route, removes the last permanent owner with Warning::NoOwnerLeft, restores a
    //    new permanent owner, and leaves ZERO new rows in org_a's client audit_log.
    env.pg
        .suspend_place(ByServer, org_a, org_a, env.clock.now())
        .await
        .unwrap();
    let (st, _, _) = send_get(&env.app, "/v1/auth/roles", &[alice_h]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let audit_count = async || -> usize {
        env.pg.settle_refusals().await;
        env.pg
            .read_audit(org_a, AuditQuery::new(AuditAbout::Everything, 500))
            .await
            .unwrap()
            .len()
    };
    let before_audit = audit_count().await;

    let door = OpenDoor::start(&env, env.app.clone()).await;

    // GET /v1/auth/roles (root, suspended branch, and foreign place -> 404).
    let (st, list) = door
        .send(Method::GET, "/v1/auth/roles", &operator_headers, None)
        .await;
    assert_eq!(st, StatusCode::OK, "{list}");
    let owner_role_id = list["roles"]
        .as_array()
        .unwrap()
        .iter()
        .find(|role| role["is_owner"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (st, _) = door
        .send(
            Method::GET,
            &format!("/v1/auth/roles?place_id={branch_a}"),
            &operator_headers,
            None,
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let (st, body) = door
        .send(
            Method::GET,
            &format!("/v1/auth/roles?place_id={org_b}"),
            &operator_headers,
            None,
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::NOT_FOUND, &json!("not_found"))
    );

    // Create, edit, assign, set/lift personal, revoke, retire, all while root is suspended.
    let (st, created) = door
        .send(
            Method::POST,
            "/v1/auth/roles/create",
            &operator_headers,
            Some(json!({ "name": "Repair Role", "permissions": ["resources:read"] })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let role_id = created["id"].as_str().unwrap().to_owned();

    let (st, body) = door
        .send(
            Method::PATCH,
            &format!("/v1/auth/roles/{role_id}"),
            &operator_headers,
            Some(json!({ "name": "Repair Role v2", "add": ["resources:write"] })),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    // Owner role still cannot be edited by anyone (DB invariant).
    let (st, body) = door
        .send(
            Method::PATCH,
            &format!("/v1/auth/roles/{owner_role_id}"),
            &operator_headers,
            Some(json!({ "name": "Invalid" })),
        )
        .await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::BAD_REQUEST, &json!("owner_role_has_no_list"))
    );

    let (st, assigned) = door
        .send(
            Method::POST,
            "/v1/auth/roles/assignments",
            &operator_headers,
            Some(json!({
                "membership_id": bob.membership_id,
                "role_id": role_id,
                "place_id": branch_a
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{assigned}");
    let assignment_id = assigned["id"].as_str().unwrap().to_owned();

    let (st, personal) = door
        .send(
            Method::POST,
            "/v1/auth/roles/personal",
            &operator_headers,
            Some(json!({
                "membership_id": bob.membership_id,
                "permission": "resources:write",
                "effect": "deny",
                "place_id": branch_a
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{personal}");
    let personal_id = personal["id"].as_str().unwrap().to_owned();

    let (st, body) = door
        .send(
            Method::DELETE,
            &format!("/v1/auth/roles/personal/{personal_id}"),
            &operator_headers,
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    let (st, body) = door
        .send(
            Method::DELETE,
            &format!("/v1/auth/roles/assignments/{assignment_id}"),
            &operator_headers,
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    let (st, body) = door
        .send(
            Method::DELETE,
            &format!("/v1/auth/roles/{role_id}"),
            &operator_headers,
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    // Removing the last permanent owner succeeds for Operator and returns 200 with Warning::NoOwnerLeft.
    let alice_owner_assignment = env
        .pg
        .rights_of(org_a, alice.person_id, vec![org_a], env.clock.now())
        .await
        .unwrap()
        .rows
        .owner_rows(env.clock.now())
        .next()
        .expect("alice owner row")
        .id;
    let (st, warning) = door
        .send(
            Method::DELETE,
            &format!("/v1/auth/roles/assignments/{alice_owner_assignment}"),
            &operator_headers,
            Some(json!({})),
        )
        .await;
    assert_eq!(st, StatusCode::OK, "{warning}");
    assert_eq!(
        warning,
        json!({ "warning": "no_owner_left", "organization": org_a })
    );

    // Operator restores permanent ownership to Bob even with no owners left and root suspended.
    let (st, bob_owner) = door
        .send(
            Method::POST,
            "/v1/auth/roles/assignments",
            &operator_headers,
            Some(json!({
                "membership_id": bob.membership_id,
                "role_id": owner_role_id,
                "place_id": org_a
            })),
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "{bob_owner}");

    // Zero client audit rows from any of Operator's role work or refusals!
    assert_eq!(
        audit_count().await,
        before_audit,
        "Operator role work must write nothing to client audit_log"
    );

    // Resume org_a and verify Bob is now the active owner while Alice is no longer an owner.
    env.pg
        .resume_place(ByServer, org_a, org_a, env.clock.now())
        .await
        .unwrap();
    let bob_signed = sign_in(&env.app, org_a, "bob@example.test", PASSWORD).await;
    let (st, _, bob_rights) = send_get(
        &env.app,
        "/v1/auth/rights",
        &[(AUTHORIZATION.as_str(), bob_signed.bearer.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bob_rights}");
    assert_eq!(bob_rights["is_owner"], true);

    let alice_again = sign_in(&env.app, org_a, ALICE, PASSWORD).await;
    let (st, _, alice_rights) = send_get(
        &env.app,
        "/v1/auth/rights",
        &[(AUTHORIZATION.as_str(), alice_again.bearer.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{alice_rights}");
    assert_eq!(alice_rights["is_owner"], false);

    door.close().await;
}

/// Revoking an Operator key while `POST /v1/auth/roles/create` is waiting for a slow JSON body must
/// reject the request with `401 invalid_api_key` and create no role.
#[tokio::test]
async fn slow_body_operator_role_create_does_not_bypass_revocation() {
    let env = TestEnv::start().await;
    let org = env.tenant("slow-operator-roles").await;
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
                path: "/v1/auth/roles/create",
                headers: &headers,
                key_id,
                body: json!({ "name": "Ghost Role", "permissions": ["resources:read"] }),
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
        "slow-body role create must fail after Operator key revoke: {body}"
    );

    let roles = env.pg.roles_of(org).await.unwrap();
    assert!(
        !roles.iter().any(|role| role.name == "Ghost Role"),
        "revoked Operator key must not have created a role: {roles:?}"
    );

    door.close().await;
}

#[tokio::test]
async fn role_audit_entries_and_refusals_carry_session_id() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("role-sessions").await;
    let branch = env.place(tenant, tenant, "branch").await;
    let alice_member = env.alice(tenant).await;
    let carol = env
        .member(tenant, "carol@example.test", Some(PASSWORD), None, false)
        .await;
    let bob = env
        .member(tenant, "bob@example.test", Some(PASSWORD), None, false)
        .await;

    let alice = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let alice_sid = Uuid::parse_str(&alice.session_id).expect("alice session uuid");
    let alice_h = (AUTHORIZATION.as_str(), alice.bearer.as_str());

    let (st, _, lead_role) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[alice_h],
        json!({
            "name": "Lead",
            "permissions": ["auth.roles.assign", "resources:read"]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{lead_role}");
    let lead_role_id = lead_role["id"].as_str().unwrap().to_owned();

    let (st, _, writer_role) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[alice_h],
        json!({ "name": "Writer", "permissions": ["resources:write"] }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{writer_role}");
    let writer_role_id = writer_role["id"].as_str().unwrap().to_owned();

    let (st, _, assigned) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[alice_h],
        json!({
            "membership_id": carol.membership_id,
            "role_id": lead_role_id,
            "place_id": branch
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{assigned}");

    let carol_signed = sign_in(&env.app, tenant, "carol@example.test", PASSWORD).await;
    let carol_sid = Uuid::parse_str(&carol_signed.session_id).expect("carol session uuid");
    let carol_h = (AUTHORIZATION.as_str(), carol_signed.bearer.as_str());

    // Handout refusal (`auth.rights_change_refused`) must carry Carol's session_id.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/assignments",
        &[carol_h],
        json!({
            "membership_id": bob.membership_id,
            "role_id": writer_role_id,
            "place_id": branch
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "exceeds");

    // Desk::open denial (`auth.access_denied`) must also carry Carol's session_id.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/roles/create",
        &[carol_h],
        json!({ "name": "Unauthorized", "permissions": ["resources:read"] }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "permission_missing");

    env.pg.settle_refusals().await;

    let alice_entries = env
        .pg
        .read_audit(
            tenant,
            AuditQuery::new(AuditAbout::DoneBy(alice_member.person_id), 100),
        )
        .await
        .unwrap();
    let role_created = ActionCode::from(AuthAuditAction::RoleCreated);
    let role_assigned = ActionCode::from(AuthAuditAction::RoleAssigned);
    let created_entries: Vec<_> = alice_entries
        .iter()
        .filter(|e| e.action == role_created.as_str())
        .collect();
    assert_eq!(created_entries.len(), 2, "{alice_entries:?}");
    assert!(
        created_entries
            .iter()
            .all(|e| e.session_id == Some(alice_sid)),
        "auth.role_created must record Alice's session_id: {created_entries:?}"
    );
    let assigned_entries: Vec<_> = alice_entries
        .iter()
        .filter(|e| e.action == role_assigned.as_str())
        .collect();
    assert_eq!(assigned_entries.len(), 1, "{alice_entries:?}");
    assert_eq!(
        assigned_entries[0].session_id,
        Some(alice_sid),
        "auth.role_assigned must record Alice's session_id: {assigned_entries:?}"
    );

    let carol_entries = env
        .pg
        .read_audit(
            tenant,
            AuditQuery::new(AuditAbout::DoneBy(carol.person_id), 100),
        )
        .await
        .unwrap();
    let refused_action = ActionCode::from(AuthAuditAction::RightsChangeRefused);
    let denied_action = ActionCode::from(AuthAuditAction::AccessDenied);
    let refused_entries: Vec<_> = carol_entries
        .iter()
        .filter(|e| e.action == refused_action.as_str())
        .collect();
    assert_eq!(refused_entries.len(), 1, "{carol_entries:?}");
    assert_eq!(
        refused_entries[0].session_id,
        Some(carol_sid),
        "auth.rights_change_refused must record Carol's session_id: {refused_entries:?}"
    );
    let denied_entries: Vec<_> = carol_entries
        .iter()
        .filter(|e| e.action == denied_action.as_str())
        .collect();
    assert_eq!(denied_entries.len(), 1, "{carol_entries:?}");
    assert_eq!(
        denied_entries[0].session_id,
        Some(carol_sid),
        "Desk::open auth.access_denied must record Carol's session_id: {denied_entries:?}"
    );
}
