//! Regression tests for member/recovery hardening.

use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::people::StartingRole;
use oxi_auth_core::ports::{AuditStore, ByServer, ContactStore, MembershipStore, RecoveryStore};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::rights::auth;
use serde_json::json;
use uuid::Uuid;

use super::MEMBERS;
use crate::support::{ALICE, PASSWORD, TestEnv, code_in, letter_to, send_get, send_json, sign_in};

/// `list_members` and `get_member` filter `summary.assignments` strictly to places in
/// the caller's `allowed` set, so a branch A manager never sees `is_owner` at root or roles at
/// branch B.
#[tokio::test]
async fn list_and_card_filter_assignments_to_caller_allowed_places() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let branch_a = env.place(tenant, tenant, "branch").await;
    let branch_b = env.place(tenant, tenant, "branch").await;
    let owner = env.alice(tenant).await;

    // Owner also holds roles at branch A and branch B (in addition to `is_owner` at root).
    env.give(&owner, &["resources:read"], branch_a).await;
    env.give(&owner, &["resources:write"], branch_b).await;

    // Branch A manager can only view members at branch A.
    let mgr_a = env
        .member(tenant, "mgr-a@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&mgr_a, &[auth::MEMBERS_VIEW], branch_a).await;

    let mgr_s = sign_in(&env.app, tenant, "mgr-a@example.test", PASSWORD).await;
    let as_mgr = [(AUTHORIZATION.as_str(), mgr_s.bearer.as_str())];

    // 1. GET /v1/auth/members must hide root `is_owner` and branch B roles.
    let (st, _, list) = send_get(&env.app, MEMBERS, &as_mgr).await;
    assert_eq!(st, StatusCode::OK, "{list}");
    let owner_row = list["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["membership_id"] == owner.membership_id.to_string())
        .expect("owner visible via branch A assignment");
    let list_places: Vec<&str> = owner_row["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["place_id"].as_str())
        .collect();
    assert_eq!(
        list_places,
        vec![branch_a.to_string()],
        "list_members leaked assignments outside allowed places: {owner_row}"
    );
    assert!(
        owner_row["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["is_owner"] == false),
        "branch A manager must not see is_owner: {owner_row}"
    );

    // 2. GET /v1/auth/members/{id} must also hide root `is_owner` and branch B roles.
    let (st, _, card) = send_get(
        &env.app,
        &format!("{MEMBERS}/{}", owner.membership_id),
        &as_mgr,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{card}");
    let card_places: Vec<&str> = card["assignments"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["place_id"].as_str())
        .collect();
    assert_eq!(
        card_places,
        vec![branch_a.to_string()],
        "get_member leaked assignments outside allowed places: {card}"
    );
    assert!(
        card["assignments"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["is_owner"] == false),
        "branch A manager must not see is_owner on card: {card}"
    );
}

/// `replace_contact` for `Helper::Employee` must re-verify inside the transaction that
/// the employee is still active, still holds `auth.members.recover`, and still passes `may_recover`
/// against the target's current rights (closing the 10-minute TOCTOU window).
#[tokio::test]
async fn replace_contact_rechecks_employee_activity_and_may_recover_inside_tx() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;

    let bob = env
        .member(
            tenant,
            "bob-toctou@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    env.give(&bob, &["resources:read"], tenant).await;
    let bob_contact = env.pg.contacts_of(bob.person_id).await.unwrap()[0].id;

    let carol = env
        .member(
            tenant,
            "carol-toctou@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    env.give(&carol, &["resources:read"], tenant).await;
    let carol_contact = env.pg.contacts_of(carol.person_id).await.unwrap()[0].id;

    let first_helper = env
        .member(
            tenant,
            "first_helper@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    env.give(
        &first_helper,
        &[auth::MEMBERS_RECOVER, "resources:read"],
        tenant,
    )
    .await;

    let second_helper = env
        .member(
            tenant,
            "second_helper@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    env.give(
        &second_helper,
        &[auth::MEMBERS_RECOVER, "resources:read"],
        tenant,
    )
    .await;

    // Case A: first_helper starts contact replacement for Bob, then first_helper is suspended before Bob
    // submits the email code.
    let h1_s = sign_in(&env.app, tenant, "first_helper@example.test", PASSWORD).await;
    let as_h1 = [(AUTHORIZATION.as_str(), h1_s.bearer.as_str())];
    let (st, _, started_bob) = send_json(
        &env.app,
        "POST",
        &format!("{MEMBERS}/{}/recover-contact", bob.membership_id),
        &as_h1,
        json!({ "lost_contact_id": bob_contact, "new_email": "bob-new@example.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started_bob}");
    let bob_challenge = started_bob["challenge_id"].as_str().unwrap();
    let bob_code = code_in(&letter_to(&env, "bob-new@example.test").await);

    env.pg
        .suspend_member(
            ByServer,
            tenant,
            first_helper.membership_id,
            env.clock.now(),
        )
        .await
        .unwrap();

    let (st, _, refused_bob) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": bob_challenge,
            "purpose": "account_recovery",
            "code": bob_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{refused_bob}");
    let bob_contacts = env.pg.contacts_of(bob.person_id).await.unwrap();
    assert!(
        bob_contacts
            .iter()
            .all(|c| c.contact.entered() != "bob-new@example.test"),
        "suspended helper's code must not replace contact"
    );

    // Case B: second_helper starts contact replacement for Carol, then Carol is granted `resources:write`
    // (above second_helper's rights) before Carol submits the email code.
    let h2_s = sign_in(&env.app, tenant, "second_helper@example.test", PASSWORD).await;
    let as_h2 = [(AUTHORIZATION.as_str(), h2_s.bearer.as_str())];
    let (st, _, started_carol) = send_json(
        &env.app,
        "POST",
        &format!("{MEMBERS}/{}/recover-contact", carol.membership_id),
        &as_h2,
        json!({ "lost_contact_id": carol_contact, "new_email": "carol-new@example.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started_carol}");
    let carol_challenge = started_carol["challenge_id"].as_str().unwrap();
    let carol_code = code_in(&letter_to(&env, "carol-new@example.test").await);

    env.give(&carol, &["resources:write"], tenant).await;

    let (st, _, refused_carol) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": carol_challenge,
            "purpose": "account_recovery",
            "code": carol_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{refused_carol}");
    assert_eq!(refused_carol["error"], "exceeds", "{refused_carol}");
    let carol_contacts = env.pg.contacts_of(carol.person_id).await.unwrap();
    assert!(
        carol_contacts
            .iter()
            .all(|c| c.contact.entered() != "carol-new@example.test"),
        "promoted target's contact must not be replaced by weaker helper"
    );
}

/// `RecoveryConfirmed` records `session_id`, `place_id`, and `permission` ground
/// in audit_log, and `renew` / `confirm-recovery` enforce rate limits.
#[tokio::test]
async fn recovery_audit_fields_and_rate_limits() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let alice = env.alice(tenant).await;
    let bob = env
        .member(
            tenant,
            "bob-rec-audit@example.test",
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let role = env.role(tenant, &["resources:read"]).await;

    // Trigger recovery_pending_since for Bob and confirm via HTTP.
    env.pg.ask_for_confirmation(tenant, true).await.unwrap();
    let (st, _, sent) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({
            "tenant_id": tenant,
            "email": "bob-rec-audit@example.test",
            "purpose": "account_recovery",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{sent}");
    let ch = sent["challenge_id"].as_str().unwrap();
    let code = code_in(&letter_to(&env, "bob-rec-audit@example.test").await);
    let (st, _, verified) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({ "challenge_id": ch, "purpose": "account_recovery", "code": code }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{verified}");
    let recovery_token = verified["recovery_token"].as_str().unwrap();
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/recovery/password",
        &[],
        json!({
            "recovery_token": recovery_token,
            "new_password": "quiet orange river at midnight",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    let alice_s = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let as_alice = [(AUTHORIZATION.as_str(), alice_s.bearer.as_str())];
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        &format!("{MEMBERS}/{}/confirm-recovery", bob.membership_id),
        &as_alice,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    // Audit entry for auth.recovery_confirmed must carry session_id, place_id, and permission.
    let audit = env
        .pg
        .read_audit(
            tenant,
            AuditQuery::new(AuditAbout::DoneBy(alice.person_id), 50),
        )
        .await
        .unwrap();
    let confirmed = audit
        .iter()
        .find(|e| e.action == "auth.recovery_confirmed")
        .expect("auth.recovery_confirmed audit entry");
    assert!(
        confirmed.session_id.is_some(),
        "RecoveryConfirmed must record session_id: {confirmed:?}"
    );
    assert_eq!(
        confirmed.place_id,
        Some(tenant),
        "RecoveryConfirmed must record place_id: {confirmed:?}"
    );
    assert_eq!(
        confirmed.permission.as_deref(),
        Some(auth::MEMBERS_RECOVER),
        "RecoveryConfirmed must record auth.members.recover ground: {confirmed:?}"
    );

    // Rate limits on renew and confirm-recovery (tight policy of 1 req / 60s).
    let tight =
        env.app_with(|builder| builder.mfa_rate_limit(RateLimitPolicy::new(1, 60).unwrap()));
    let (st, _, created) = send_json(
        &env.app,
        "POST",
        "/v1/auth/invitations",
        &as_alice,
        json!({ "place_id": tenant, "email": "rl-inv@example.test", "role_id": role }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let inv_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();

    let (st1, _, _) = send_json(
        &tight,
        "POST",
        &format!("/v1/auth/invitations/{inv_id}/renew"),
        &as_alice,
        json!({ "expires_in_secs": 3600 }),
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let (st2, _, body2) = send_json(
        &tight,
        "POST",
        &format!("/v1/auth/invitations/{inv_id}/renew"),
        &as_alice,
        json!({ "expires_in_secs": 3600 }),
    )
    .await;
    assert_eq!(st2, StatusCode::TOO_MANY_REQUESTS, "{body2}");

    // Rate limit on confirm-recovery: the earlier confirmation already spent the 1 req / 60s
    // bucket for `alice`, so another call within the window returns 429 Too Many Requests.
    let (st2, _, body2) = send_json(
        &tight,
        "POST",
        &format!("{MEMBERS}/{}/confirm-recovery", bob.membership_id),
        &as_alice,
        json!({}),
    )
    .await;
    assert_eq!(st2, StatusCode::TOO_MANY_REQUESTS, "{body2}");
}
