//! Organization members, counter onboarding, lifecycle actions, and employee-assisted recovery.

mod hardening;

use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, COOKIE};
use chrono::Duration;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::people::NewMembership;
use oxi_auth_core::ports::{AuditStore, ByServer, ContactStore, MembershipStore, RecoveryStore};
use oxi_auth_core::rights::auth;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::support::{
    ALICE, PASSWORD, TestEnv, code_in, extract_cookie_pair, letter_to, letters_to, send_get,
    send_json, sign_in,
};

const MEMBERS: &str = "/v1/auth/members";
const ONBOARD: &str = "/v1/auth/members/onboard";
const INSPECT: &str = "/v1/auth/invitations/inspect";
const ACCEPT: &str = "/v1/auth/invitations/accept";
const NEW_PASSWORD: &str = "quiet orange river at midnight";

fn invitation_token_in(letter: &Value) -> String {
    let text = letter["text"].as_str().expect("text body");
    text.split("#token=")
        .nth(1)
        .expect("token fragment in invitation link")
        .split_whitespace()
        .next()
        .expect("token value")
        .to_owned()
}

/// Insert an active agent + subject + delegation row for `membership_id` so HTTP lifecycle tests
/// prove delegations end in the same transaction as suspend/end.
async fn create_active_delegation(
    env: &TestEnv,
    tenant_id: Uuid,
    place_id: Uuid,
    membership_id: Uuid,
    key: &str,
) -> (Uuid, Uuid) {
    let agent_id = Uuid::now_v7();
    let subject_id = Uuid::now_v7();
    let delegation_id = Uuid::now_v7();
    let now = env.clock.now();
    let expires = now + Duration::hours(4);

    env.execute_as_tenant(
        tenant_id,
        sqlx::query("INSERT INTO agent (id, tenant_id, name) VALUES ($1, $2, 'assistant')")
            .bind(agent_id)
            .bind(tenant_id),
    )
    .await
    .unwrap();
    env.execute_as_tenant(
        tenant_id,
        sqlx::query(
            "INSERT INTO delegation_subject (id, tenant_id, place_id, kind, key, last_generation)
             VALUES ($1, $2, $3, 'loan', $4, 1)",
        )
        .bind(subject_id)
        .bind(tenant_id)
        .bind(place_id)
        .bind(key),
    )
    .await
    .unwrap();
    env.execute_as_tenant(
        tenant_id,
        sqlx::query(
            "INSERT INTO delegation (id, tenant_id, subject_id, generation,
                                     delegator_membership_id, agent_id, permissions,
                                     issued_at, expires_at)
             VALUES ($1, $2, $3, 1, $4, $5, ARRAY['resources:read'], $6, $7)",
        )
        .bind(delegation_id)
        .bind(tenant_id)
        .bind(subject_id)
        .bind(membership_id)
        .bind(agent_id)
        .bind(now)
        .bind(expires),
    )
    .await
    .unwrap();
    env.execute_as_tenant(
        tenant_id,
        sqlx::query(
            "UPDATE delegation_subject
             SET active_delegation_id = $3, active_membership_id = $4, active_agent_id = $5
             WHERE tenant_id = $1 AND id = $2",
        )
        .bind(tenant_id)
        .bind(subject_id)
        .bind(delegation_id)
        .bind(membership_id)
        .bind(agent_id),
    )
    .await
    .unwrap();
    (subject_id, delegation_id)
}

async fn delegation_state(
    env: &TestEnv,
    tenant_id: Uuid,
    subject_id: Uuid,
    delegation_id: Uuid,
) -> (Option<Uuid>, Option<String>) {
    let mut conn = PgConnection::connect(env.tenant_dsn()).await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query(
        "SELECT set_config('role', 'auth_tenant', true),
                set_config('app.tenant_id', $1, true),
                set_config('search_path', 'auth', true)",
    )
    .bind(tenant_id.to_string())
    .execute(&mut *tx)
    .await
    .unwrap();
    let active: Option<Uuid> =
        sqlx::query_scalar("SELECT active_delegation_id FROM delegation_subject WHERE id = $1")
            .bind(subject_id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    let end_reason: Option<String> =
        sqlx::query_scalar("SELECT reason FROM delegation_end WHERE delegation_id = $1")
            .bind(delegation_id)
            .fetch_optional(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    (active, end_reason)
}

#[tokio::test]
async fn list_members_with_place_and_status_filters_and_member_card() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let branch_a = env.place(tenant, tenant, "branch").await;
    let branch_b = env.place(tenant, tenant, "branch").await;
    env.alice(tenant).await;

    let mgr_a = env
        .member(tenant, "mgr-a@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&mgr_a, &[auth::MEMBERS_VIEW], branch_a).await;

    let staff_a = env
        .member(tenant, "staff-a@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&staff_a, &["resources:read"], branch_a).await;

    let staff_b = env
        .member(tenant, "staff-b@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&staff_b, &["resources:read"], branch_b).await;

    let paused = env
        .member(tenant, "paused@example.test", Some(PASSWORD), None, false)
        .await;
    env.pg
        .suspend_member(ByServer, tenant, paused.membership_id, env.clock.now())
        .await
        .unwrap();

    let former = env
        .member(tenant, "former@example.test", Some(PASSWORD), None, false)
        .await;
    env.pg
        .end_member(ByServer, tenant, former.membership_id, env.clock.now())
        .await
        .unwrap();

    let alice_s = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let mgr_a_s = sign_in(&env.app, tenant, "mgr-a@example.test", PASSWORD).await;
    let as_alice = [(AUTHORIZATION.as_str(), alice_s.bearer.as_str())];
    let as_mgr_a = [(AUTHORIZATION.as_str(), mgr_a_s.bearer.as_str())];

    // Default owner list returns active + suspended (5 members, excluding ended).
    let (st, _, list) = send_get(&env.app, MEMBERS, &as_alice).await;
    assert_eq!(st, StatusCode::OK, "{list}");
    assert_eq!(list["members"].as_array().unwrap().len(), 5);

    // Status filters: active (4), suspended (1), ended (1).
    let (st, _, active) = send_get(&env.app, &format!("{MEMBERS}?status=active"), &as_alice).await;
    assert_eq!(st, StatusCode::OK, "{active}");
    assert_eq!(active["members"].as_array().unwrap().len(), 4);

    let (st, _, suspended) =
        send_get(&env.app, &format!("{MEMBERS}?status=suspended"), &as_alice).await;
    assert_eq!(st, StatusCode::OK, "{suspended}");
    assert_eq!(suspended["members"].as_array().unwrap().len(), 1);
    assert_eq!(
        suspended["members"][0]["membership_id"],
        json!(paused.membership_id)
    );

    let (st, _, ended) = send_get(&env.app, &format!("{MEMBERS}?status=ended"), &as_alice).await;
    assert_eq!(st, StatusCode::OK, "{ended}");
    assert_eq!(ended["members"].as_array().unwrap().len(), 1);
    assert_eq!(
        ended["members"][0]["membership_id"],
        json!(former.membership_id)
    );
    assert!(ended["members"][0].get("display_name").is_none());

    // Place filter: branch_a returns mgr_a + staff_a only.
    let (st, _, at_a) = send_get(
        &env.app,
        &format!("{MEMBERS}?place_id={branch_a}"),
        &as_alice,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{at_a}");
    assert_eq!(at_a["members"].as_array().unwrap().len(), 2);

    // Keyset pagination works cleanly.
    let (st, _, page1) = send_get(&env.app, &format!("{MEMBERS}?limit=2"), &as_alice).await;
    assert_eq!(st, StatusCode::OK, "{page1}");
    assert_eq!(page1["members"].as_array().unwrap().len(), 2);
    let cursor = page1["next_after"].as_str().expect("next_after");
    let (st, _, page2) = send_get(
        &env.app,
        &format!("{MEMBERS}?limit=2&after={cursor}"),
        &as_alice,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{page2}");
    assert_eq!(page2["members"].as_array().unwrap().len(), 2);

    // Branch manager sees only branch_a members and cannot view branch_b member card.
    let (st, _, mgr_list) = send_get(&env.app, MEMBERS, &as_mgr_a).await;
    assert_eq!(st, StatusCode::OK, "{mgr_list}");
    assert_eq!(mgr_list["members"].as_array().unwrap().len(), 2);

    let (st, _, card_a) = send_get(
        &env.app,
        &format!("{MEMBERS}/{}", staff_a.membership_id),
        &as_mgr_a,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{card_a}");
    assert_eq!(card_a["assignments"].as_array().unwrap().len(), 1);
    assert_eq!(card_a["contacts"][0]["value"], "staff-a@example.test");
    assert_eq!(card_a["contacts"][0]["in_full"], true);

    let (st, _, denied_b) = send_get(
        &env.app,
        &format!("{MEMBERS}/{}", staff_b.membership_id),
        &as_mgr_a,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{denied_b}");
    assert_eq!(denied_b["error"], "permission_missing");

    // After step-up window expires, contact values on card are masked.
    env.clock
        .advance(env.state.sign_in_rules().confirmation() + Duration::seconds(5));
    let (st, _, masked_card) = send_get(
        &env.app,
        &format!("{MEMBERS}/{}", staff_a.membership_id),
        &as_mgr_a,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{masked_card}");
    assert_eq!(masked_card["contacts"][0]["in_full"], false);
    assert_ne!(masked_card["contacts"][0]["value"], "staff-a@example.test");

    // Ended member card hides contacts.
    let (st, _, ended_card) = send_get(
        &env.app,
        &format!("{MEMBERS}/{}", former.membership_id),
        &as_alice,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{ended_card}");
    assert!(ended_card.get("contacts").is_none());
}

#[tokio::test]
async fn counter_onboarding_creates_server_draft_respects_rights_and_never_overwrites_verified_email()
 {
    let env = TestEnv::start().await;
    let (acme, theatre) = (env.tenant("acme").await, env.tenant("theatre").await);
    let desk = env.place(acme, acme, "branch").await;
    env.alice(acme).await;

    let clerk = env
        .member(acme, "clerk@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&clerk, &[auth::MEMBERS_INVITE, "resources:read"], desk)
        .await;
    let reader_role = env.role(acme, &["resources:read"]).await;
    let writer_role = env.role(acme, &["resources:write"]).await;

    // A person already verified at Theatre (another org).
    let outsider = env
        .member(
            theatre,
            "outsider@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;

    let clerk_s = sign_in(&env.app, acme, "clerk@example.test", PASSWORD).await;
    let as_clerk = [(AUTHORIZATION.as_str(), clerk_s.bearer.as_str())];

    // Cannot onboard with higher rights than own.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        ONBOARD,
        &as_clerk,
        json!({
            "place_id": desk,
            "email": "too-high@example.test",
            "role_id": writer_role,
            "display_name": "Too High",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "exceeds");

    // Cannot onboard someone already in THIS organization.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        ONBOARD,
        &as_clerk,
        json!({
            "place_id": desk,
            "email": ALICE,
            "display_name": "Hijack Alice",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");

    // Counter onboarding WITH role: pre-fills draft on server, survives restart, finishes on phone.
    let (st, _, onboarded) = send_json(
        &env.app,
        "POST",
        ONBOARD,
        &as_clerk,
        json!({
            "place_id": desk,
            "email": "aigul@example.test",
            "display_name": "Aigul Nur",
            "locale": "kk",
            "role_id": reader_role,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{onboarded}");
    let aigul_token = invitation_token_in(&letter_to(&env, "aigul@example.test").await);

    let restarted = env.second_replica().await;
    let (st, _, inspected) = send_json(
        &restarted.app,
        "POST",
        INSPECT,
        &[],
        json!({ "tenant_id": acme, "token": aigul_token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{inspected}");
    assert_eq!(inspected["display_name"], "Aigul Nur");
    assert_eq!(inspected["locale"], "kk");
    assert_eq!(inspected["role_id"], json!(reader_role));

    let (st, _, accepted) = send_json(
        &restarted.app,
        "POST",
        ACCEPT,
        &[],
        json!({
            "tenant_id": acme,
            "token": aigul_token,
            "password": NEW_PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["role_granted"], json!(true));

    // Counter onboarding WITHOUT role (reader at Northwind desk): survives restart and finishes.
    let (st, _, reader_onboarded) = send_json(
        &env.app,
        "POST",
        ONBOARD,
        &as_clerk,
        json!({
            "place_id": desk,
            "email": "timur@example.test",
            "display_name": "Timur Reader",
            "locale": "ru",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{reader_onboarded}");
    assert!(reader_onboarded.get("role_id").is_none());
    let timur_token = invitation_token_in(&letter_to(&env, "timur@example.test").await);

    let (st, _, inspected) = send_json(
        &restarted.app,
        "POST",
        INSPECT,
        &[],
        json!({ "tenant_id": acme, "token": timur_token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{inspected}");
    assert_eq!(inspected["display_name"], "Timur Reader");
    assert!(inspected.get("role_id").is_none());

    let (st, _, accepted_timur) = send_json(
        &restarted.app,
        "POST",
        ACCEPT,
        &[],
        json!({
            "tenant_id": acme,
            "token": timur_token,
            "password": NEW_PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted_timur}");
    assert_eq!(accepted_timur["role_granted"], json!(false));

    // Onboarding an email already verified at another org does not leak that org or overwrite it.
    let (st, _, external_onboard) = send_json(
        &env.app,
        "POST",
        ONBOARD,
        &as_clerk,
        json!({
            "place_id": desk,
            "email": "outsider@example.test",
            "display_name": "Should Not Overwrite",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{external_onboard}");
    assert!(!external_onboard.to_string().contains(&theatre.to_string()));
    let outsider_token = invitation_token_in(&letter_to(&env, "outsider@example.test").await);

    // Outsider's verified contact and Theatre login remain untouched; unauthenticated accept refuses.
    let (st, _, conflict) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &[],
        json!({
            "tenant_id": acme,
            "token": outsider_token,
            "password": NEW_PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"], "existing_account");
    let contacts = env.pg.contacts_of(outsider.person_id).await.unwrap();
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].contact.entered(), "outsider@example.test");
    sign_in(&env.app, theatre, "outsider@example.test", PASSWORD).await;
}

#[tokio::test]
async fn suspend_resume_and_end_kill_sessions_and_delegations_and_protect_last_owner() {
    let env = TestEnv::start().await;
    let (org_a, org_b) = (env.tenant("org-a").await, env.tenant("org-b").await);
    let alice = env.alice(org_a).await;

    // Bob takes part in BOTH org_a (with resources:write) and org_b.
    let bob = env
        .member(org_a, "bob@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&bob, &["resources:write"], org_a).await;
    env.pg
        .add_member(
            bob.person_id,
            NewMembership {
                tenant_id: org_b,
                requires_second_factor: false,
                role: None,
            },
            env.clock.now(),
        )
        .await
        .unwrap();

    // Manager has auth.members.manage, but NOT resources:write.
    let manager = env
        .member(org_a, "manager@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&manager, &[auth::MEMBERS_MANAGE], org_a).await;

    // Temporary owner (expires in 1 day) cannot remove the last permanent owner Alice.
    let temp_owner = env
        .member(
            org_a,
            "temp-owner@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    env.execute_as_tenant(
        org_a,
        sqlx::query(
            "INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, is_owner, place_id, expires_at)
             SELECT uuidv7(), $1, $2, id, true, $1, $3 FROM role WHERE tenant_id = $1 AND is_owner",
        )
        .bind(org_a)
        .bind(temp_owner.membership_id)
        .bind(env.clock.now() + Duration::days(1)),
    )
    .await
    .unwrap();

    let alice_s = sign_in(&env.app, org_a, ALICE, PASSWORD).await;
    let mgr_s = sign_in(&env.app, org_a, "manager@example.test", PASSWORD).await;
    let temp_s = sign_in(&env.app, org_a, "temp-owner@example.test", PASSWORD).await;
    let as_alice = [(AUTHORIZATION.as_str(), alice_s.bearer.as_str())];
    let as_mgr = [(AUTHORIZATION.as_str(), mgr_s.bearer.as_str())];
    let as_temp = [(AUTHORIZATION.as_str(), temp_s.bearer.as_str())];

    // Last permanent owner cannot be suspended or ended (even by a temporary owner!).
    for action in ["suspend", "end"] {
        let path = format!("{MEMBERS}/{}/{action}", alice.membership_id);
        let (st, _, body) = send_json(&env.app, "POST", &path, &as_temp, Value::Null).await;
        assert_eq!(st, StatusCode::CONFLICT, "{action}: {body}");
        assert_eq!(body["error"], "last_owner");
    }

    // Non-owner manager cannot touch an owner or themselves.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        &format!("{MEMBERS}/{}/suspend", alice.membership_id),
        &as_mgr,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "only_owner");

    let (st, _, body) = send_json(
        &env.app,
        "POST",
        &format!("{MEMBERS}/{}/suspend", manager.membership_id),
        &as_mgr,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "own_rights");

    // Open sessions for Bob in BOTH org_a (keeping refresh cookie) and org_b, plus an agent delegation in org_a.
    let (st, bob_a_hdrs, bob_a_login) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": org_a, "identifier": "bob@example.test", "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let bob_a_bearer = format!("Bearer {}", bob_a_login["access_token"].as_str().unwrap());
    let bob_a_cookie = extract_cookie_pair(&bob_a_hdrs);
    let bob_b = sign_in(&env.app, org_b, "bob@example.test", PASSWORD).await;
    let (subj_1, del_1) =
        create_active_delegation(&env, org_a, org_a, bob.membership_id, "loan-1").await;

    // Manager suspends Bob in org_a.
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        &format!("{MEMBERS}/{}/suspend", bob.membership_id),
        &as_mgr,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Bob's org_a session & refresh die immediately; org_b stays alive; agent delegation ended in same tx.
    let (st, _, _) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bob_a_bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        "/v1/auth/refresh",
        &[(COOKIE.as_str(), &bob_a_cookie)],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bob_b.bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "other organization must stay alive");
    assert_eq!(
        delegation_state(&env, org_a, subj_1, del_1).await,
        (None, Some("membership_suspended".to_owned()))
    );

    // Manager lacks resources:write, so cannot resume Bob (handout rule: returning is a gain).
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        &format!("{MEMBERS}/{}/resume", bob.membership_id),
        &as_mgr,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "exceeds");

    // Owner Alice CAN resume Bob.
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        &format!("{MEMBERS}/{}/resume", bob.membership_id),
        &as_alice,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Bob signs in to org_a again and gets a second agent delegation, then Alice ends Bob's membership.
    let bob_a2 = sign_in(&env.app, org_a, "bob@example.test", PASSWORD).await;
    let (subj_2, del_2) =
        create_active_delegation(&env, org_a, org_a, bob.membership_id, "loan-2").await;

    let (st, _, _) = send_json(
        &env.app,
        "POST",
        &format!("{MEMBERS}/{}/end", bob.membership_id),
        &as_alice,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Bob's org_a session and delegation are dead; org_b session is STILL alive.
    let (st, _, _) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bob_a2.bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _, _) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bob_b.bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "ending in org_a must not touch org_b");
    assert_eq!(
        delegation_state(&env, org_a, subj_2, del_2).await,
        (None, Some("membership_ended".to_owned()))
    );

    // Stale auth is refused with step_up_required for auth.members.manage.
    env.clock
        .advance(env.state.sign_in_rules().confirmation() + Duration::seconds(5));
    let (st, _, stale) = send_json(
        &env.app,
        "POST",
        &format!("{MEMBERS}/{}/suspend", manager.membership_id),
        &as_alice,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{stale}");
    assert_eq!(stale["error"], "step_up_required");

    // Audit log recorded suspend, resume, end, and handout/last-owner refusals as
    // `auth.rights_change_refused` grounded in `auth.members.manage`.
    env.pg.settle_refusals().await;
    let entries = env
        .pg
        .read_audit(org_a, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    let actions: Vec<&str> = entries.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains(&"auth.member_suspended"), "{actions:?}");
    assert!(actions.contains(&"auth.member_resumed"), "{actions:?}");
    assert!(actions.contains(&"auth.member_ended"), "{actions:?}");
    for expected_reason in ["last_owner", "only_owner", "own_rights", "exceeds"] {
        assert!(
            entries.iter().any(|e| {
                e.action == "auth.rights_change_refused"
                    && e.permission.as_deref() == Some(auth::MEMBERS_MANAGE)
                    && e.reason.as_deref() == Some(expected_reason)
            }),
            "missing auth.rights_change_refused with reason {expected_reason}: {entries:?}"
        );
    }
}

#[tokio::test]
async fn employee_lost_email_recovery_and_confirm_recovery() {
    let env = TestEnv::start().await;
    let (acme, theatre) = (env.tenant("acme").await, env.tenant("theatre").await);
    env.alice(acme).await;

    // Bob belongs ONLY to Workspace (with resources:read).
    let bob = env
        .member(acme, "bob@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&bob, &["resources:read"], acme).await;
    let bob_lost_contact = env.pg.contacts_of(bob.person_id).await.unwrap()[0].id;

    // Carol belongs to BOTH Workspace AND Theatre.
    let carol = env
        .member(acme, "carol@example.test", Some(PASSWORD), None, false)
        .await;
    env.pg
        .add_member(
            carol.person_id,
            NewMembership {
                tenant_id: theatre,
                requires_second_factor: false,
                role: None,
            },
            env.clock.now(),
        )
        .await
        .unwrap();
    let carol_lost_contact = env.pg.contacts_of(carol.person_id).await.unwrap()[0].id;

    // Helper 1 has auth.members.recover ONLY (cannot grant Bob's resources:read).
    let weak_helper = env
        .member(acme, "weak@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&weak_helper, &[auth::MEMBERS_RECOVER], acme).await;

    // Helper 2 has auth.members.recover AND resources:read (can grant everything Bob has).
    let helper = env
        .member(acme, "helper@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&helper, &[auth::MEMBERS_RECOVER, "resources:read"], acme)
        .await;

    // Plain member has no recovery permission.
    env.member(acme, "plain@example.test", Some(PASSWORD), None, false)
        .await;

    let alice_s = sign_in(&env.app, acme, ALICE, PASSWORD).await;
    let weak_s = sign_in(&env.app, acme, "weak@example.test", PASSWORD).await;
    let helper_s = sign_in(&env.app, acme, "helper@example.test", PASSWORD).await;
    let plain_s = sign_in(&env.app, acme, "plain@example.test", PASSWORD).await;
    let bob_old_s = sign_in(&env.app, acme, "bob@example.test", PASSWORD).await;

    let as_alice = [(AUTHORIZATION.as_str(), alice_s.bearer.as_str())];
    let as_weak = [(AUTHORIZATION.as_str(), weak_s.bearer.as_str())];
    let as_helper = [(AUTHORIZATION.as_str(), helper_s.bearer.as_str())];
    let as_plain = [(AUTHORIZATION.as_str(), plain_s.bearer.as_str())];

    let bob_recover_path = format!("{MEMBERS}/{}/recover-contact", bob.membership_id);
    let carol_recover_path = format!("{MEMBERS}/{}/recover-contact", carol.membership_id);

    // 1. Plain member lacks auth.members.recover.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        &bob_recover_path,
        &as_plain,
        json!({ "lost_contact_id": bob_lost_contact, "new_email": "bob.new@example.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "permission_missing");

    // 2. Weak helper has auth.members.recover but cannot grant Bob's resources:read -> Rights::may_recover refuses.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        &bob_recover_path,
        &as_weak,
        json!({ "lost_contact_id": bob_lost_contact, "new_email": "bob.new@example.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "exceeds");

    // 3. Carol takes part in TWO organizations: refused with takes_part_elsewhere WITHOUT disclosing Theatre.
    let before_letters = letters_to(&env, "carol.new@example.test").await.len();
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        &carol_recover_path,
        &as_alice,
        json!({ "lost_contact_id": carol_lost_contact, "new_email": "carol.new@example.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "takes_part_elsewhere");
    assert!(!body.to_string().contains(&theatre.to_string()));
    assert!(!body.to_string().to_lowercase().contains("theatre"));
    assert_eq!(
        letters_to(&env, "carol.new@example.test").await.len(),
        before_letters,
        "no code sent when member takes part elsewhere"
    );

    // 4. Stale auth on helper is rejected by RequireFreshAuth.
    env.clock
        .advance(env.state.sign_in_rules().confirmation() + Duration::seconds(5));
    let (st, _, stale) = send_json(
        &env.app,
        "POST",
        &bob_recover_path,
        &as_helper,
        json!({ "lost_contact_id": bob_lost_contact, "new_email": "bob.new@example.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{stale}");
    assert_eq!(stale["error"], "step_up_required");

    // 5. Fresh helper starts lost-email replacement for single-org Bob.
    let helper_fresh = sign_in(&env.app, acme, "helper@example.test", PASSWORD).await;
    let as_helper_fresh = [(AUTHORIZATION.as_str(), helper_fresh.bearer.as_str())];
    let (st, _, started) = send_json(
        &env.app,
        "POST",
        &bob_recover_path,
        &as_helper_fresh,
        json!({ "lost_contact_id": bob_lost_contact, "new_email": "bob.new@example.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let challenge_id = started["challenge_id"].as_str().unwrap().to_owned();
    let code = code_in(&letter_to(&env, "bob.new@example.test").await);
    assert!(
        !started.to_string().contains(&code),
        "employee never sees code"
    );

    // Bob proves the new email and sets a new password.
    let (st, _, verified) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": challenge_id,
            "purpose": "account_recovery",
            "code": code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{verified}");
    let recovery_token = verified["recovery_token"].as_str().unwrap();

    // Old session died as soon as the address was replaced.
    let (st, _, _) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bob_old_s.bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    let (st, _, _) = send_json(
        &env.app,
        "POST",
        "/v1/auth/recovery/password",
        &[],
        json!({ "recovery_token": recovery_token, "new_password": NEW_PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    sign_in(&env.app, acme, "bob.new@example.test", NEW_PASSWORD).await;

    // 6. Confirm password recovery when organization requires confirmation.
    env.pg.ask_for_confirmation(acme, true).await.unwrap();
    let (st, _, otp_start) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({ "tenant_id": acme, "email": "bob.new@example.test", "purpose": "account_recovery" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{otp_start}");
    let reset_code = code_in(&letter_to(&env, "bob.new@example.test").await);
    let (st, _, reset_verified) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": otp_start["challenge_id"],
            "purpose": "account_recovery",
            "code": reset_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{reset_verified}");
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        "/v1/auth/recovery/password",
        &[],
        json!({
            "recovery_token": reset_verified["recovery_token"],
            "new_password": "second quiet orange river at midnight",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    // Bob cannot sign in until an employee confirms recovery.
    let (st, _, pending) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": acme,
            "identifier": "bob.new@example.test",
            "password": "second quiet orange river at midnight",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{pending}");
    assert_eq!(pending["error"], "recovery_pending");

    let confirm_path = format!("{MEMBERS}/{}/confirm-recovery", bob.membership_id);

    // Weak helper cannot confirm recovery for Bob (may_recover refuses).
    let weak_fresh = sign_in(&env.app, acme, "weak@example.test", PASSWORD).await;
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        &confirm_path,
        &[(AUTHORIZATION.as_str(), weak_fresh.bearer.as_str())],
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "exceeds");

    // Authorized fresh helper confirms Bob's recovery -> Bob can sign in again.
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        &confirm_path,
        &as_helper_fresh,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);
    sign_in(
        &env.app,
        acme,
        "bob.new@example.test",
        "second quiet orange river at midnight",
    )
    .await;

    // Audit log recorded contact_replacement_started, contact_replaced, recovery_confirmed, and takes_part_elsewhere refusal.
    env.pg.settle_refusals().await;
    let entries = env
        .pg
        .read_audit(acme, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    let actions: Vec<&str> = entries.iter().map(|e| e.action.as_str()).collect();
    assert!(
        actions.contains(&"auth.contact_replacement_started"),
        "{actions:?}"
    );
    assert!(actions.contains(&"auth.contact_replaced"), "{actions:?}");
    assert!(actions.contains(&"auth.recovery_confirmed"), "{actions:?}");
    assert!(
        entries.iter().any(|e| {
            e.action == "auth.access_denied"
                && e.reason.as_deref() == Some("takes_part_elsewhere")
                && e.target_id == Some(carol.person_id)
        }),
        "{entries:?}"
    );
    assert!(
        entries.iter().any(|e| {
            e.action == "auth.rights_change_refused"
                && e.permission.as_deref() == Some(auth::MEMBERS_RECOVER)
                && e.reason.as_deref() == Some("exceeds")
                && e.actor_id == Some(weak_helper.person_id)
        }),
        "{entries:?}"
    );
    let dumped = format!("{entries:?}");
    assert!(!dumped.contains(&theatre.to_string()));
}
