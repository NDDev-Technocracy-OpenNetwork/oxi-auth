//! Regression tests for invitation hardening.

use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use chrono::Duration;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::Email;
use oxi_auth_core::invitation::{
    CounterDraft, NewInvitation, RegistrationDraft, new_invitation_token,
};
use oxi_auth_core::one_time;
use oxi_auth_core::people::StartingRole;
use oxi_auth_core::ports::{AuditStore, ByServer, InvitationStore, MembershipStore, SessionStore};
use oxi_auth_core::rights::auth;
use oxi_auth_core::sign_in::SignInRules;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{ACCEPT, INSPECT, INVITATIONS, REGISTRATION, STRONG_PASSWORD, invitation_token_in};
use crate::support::{ALICE, PASSWORD, TestEnv, letter_to, send_get, send_json, sign_in};

/// `requires_second_factor` comes from the `invitation` table itself and can never be
/// downgraded to `false` when the `RegistrationDraft` is missing, on renew, or on saving a draft.
#[tokio::test]
async fn requires_second_factor_survives_lost_draft_renew_and_registration_save() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;
    let role = env.role(tenant, &["resources:read"]).await;
    let alice = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let as_alice = [(AUTHORIZATION.as_str(), alice.bearer.as_str())];

    let (st, _, created) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice,
        json!({
            "place_id": tenant,
            "email": "mfa-target@example.test",
            "role_id": role,
            "display_name": "Target User",
            "requires_second_factor": true,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let invitation_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();
    let _first_token = invitation_token_in(&letter_to(&env, "mfa-target@example.test").await);

    // Simulate loss/failure of the RegistrationDraft in one_time_values.
    let _ = one_time::take::<_, RegistrationDraft>(
        &env.pg,
        &invitation_id.to_string(),
        env.clock.now(),
    )
    .await
    .unwrap();

    // Renewing after draft loss must not lose `requires_second_factor`.
    let (st, _, renewed) = send_json(
        &env.app,
        "POST",
        &format!("{INVITATIONS}/{invitation_id}/renew"),
        &as_alice,
        json!({ "expires_in_secs": 3600 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{renewed}");
    let token = invitation_token_in(&letter_to(&env, "mfa-target@example.test").await);

    // Inspecting must still report `requires_second_factor: true`.
    let (st, _, inspected) = send_json(
        &env.app,
        "POST",
        INSPECT,
        &[],
        json!({ "tenant_id": tenant, "token": token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{inspected}");
    assert_eq!(
        inspected["requires_second_factor"], true,
        "inspect must read requires_second_factor from invitation table: {inspected}"
    );

    // Saving registration progress must preserve `requires_second_factor: true`.
    let (st, _, saved) = send_json(
        &env.app,
        "POST",
        REGISTRATION,
        &[],
        json!({
            "tenant_id": tenant,
            "token": token,
            "display_name": "Updated Name",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{saved}");
    assert_eq!(
        saved["requires_second_factor"], true,
        "save_registration must keep requires_second_factor true: {saved}"
    );

    // Even if draft is lost again right before acceptance, accepting enforces 2FA on membership.
    let _ = one_time::take::<_, RegistrationDraft>(
        &env.pg,
        &invitation_id.to_string(),
        env.clock.now(),
    )
    .await
    .unwrap();
    let strong_mfa_app = env.app_with(|builder| {
        builder.sign_in_rules(SignInRules {
            email_code_counts: false,
            ..SignInRules::default()
        })
    });
    let (st, _, accepted) = send_json(
        &strong_mfa_app,
        "POST",
        ACCEPT,
        &[],
        json!({
            "tenant_id": tenant,
            "token": token,
            "password": STRONG_PASSWORD,
            "client": "browser",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{accepted}");
    assert_eq!(
        accepted["mfa_enrollment_required"], true,
        "accept must enforce 2FA from invitation row: {accepted}"
    );
}

/// `renew_invitation_by_actor` must enforce the handing-out rule for the invitation's
/// role (`may_change_member`), not merely `auth.members.invite`/`auth.members.manage`.
#[tokio::test]
async fn renew_enforces_handout_rule_for_higher_role() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;
    let high_role = env
        .role(tenant, &["resources:read", "resources:write"])
        .await;

    let manager = env
        .member(
            tenant,
            "lower-mgr@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    env.give(
        &manager,
        &[auth::MEMBERS_INVITE, auth::MEMBERS_MANAGE, "resources:read"],
        tenant,
    )
    .await;

    let alice_s = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let mgr_s = sign_in(&env.app, tenant, "lower-mgr@example.test", PASSWORD).await;
    let as_alice = [(AUTHORIZATION.as_str(), alice_s.bearer.as_str())];
    let as_mgr = [(AUTHORIZATION.as_str(), mgr_s.bearer.as_str())];

    let (st, _, created) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice,
        json!({
            "place_id": tenant,
            "email": "senior@example.test",
            "role_id": high_role,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let invitation_id = created["id"].as_str().unwrap();
    let original_token = invitation_token_in(&letter_to(&env, "senior@example.test").await);

    // Lower-privileged manager cannot renew an invitation granting `resources:write`.
    let (st, _, refused) = send_json(
        &env.app,
        "POST",
        &format!("{INVITATIONS}/{invitation_id}/renew"),
        &as_mgr,
        json!({ "expires_in_secs": 3600 }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{refused}");
    assert_eq!(refused["error"], "exceeds", "{refused}");

    // Original token must remain untouched and inspectable.
    let (st, _, inspected) = send_json(
        &env.app,
        "POST",
        INSPECT,
        &[],
        json!({ "tenant_id": tenant, "token": original_token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{inspected}");
}

/// expired invitations cannot be renewed (even before background email erasure),
/// `save_registration` refuses expired/revoked invitations, and revoking cleans up absent or
/// expired drafts without 5xx.
#[tokio::test]
async fn expired_invitation_cannot_be_renewed_and_save_registration_checks_open() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    env.alice(tenant).await;
    let role = env.role(tenant, &["resources:read"]).await;
    let alice = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let as_alice = [(AUTHORIZATION.as_str(), alice.bearer.as_str())];

    // 1. Short-lived invitation that expires before background cleanup erases email.
    let (st, _, created) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice,
        json!({
            "place_id": tenant,
            "email": "expired-inv@example.test",
            "role_id": role,
            "display_name": "Soon Expired",
            "expires_in_secs": 60,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let expired_id = created["id"].as_str().unwrap();
    let expired_token = invitation_token_in(&letter_to(&env, "expired-inv@example.test").await);

    env.clock.advance(Duration::seconds(120));
    let alice_fresh = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let as_alice_fresh = [(AUTHORIZATION.as_str(), alice_fresh.bearer.as_str())];

    // Renewing an expired invitation must fail (404), never resurrect it.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        &format!("{INVITATIONS}/{expired_id}/renew"),
        &as_alice_fresh,
        json!({ "expires_in_secs": 3600 }),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");

    // Saving registration progress for an expired invitation must be refused.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        REGISTRATION,
        &[],
        json!({
            "tenant_id": tenant,
            "token": expired_token,
            "display_name": "Late Name",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");

    // Revoking an expired invitation whose draft has also expired must succeed cleanly without 5xx.
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("{INVITATIONS}/{expired_id}"),
        &as_alice_fresh,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    // 2. Revoking an open invitation with no draft succeeds without 5xx and blocks save_registration.
    let (st, _, created2) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice_fresh,
        json!({
            "place_id": tenant,
            "email": "revoked-inv@example.test",
            "role_id": role,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created2}");
    let revoked_id = created2["id"].as_str().unwrap();
    let revoked_token = invitation_token_in(&letter_to(&env, "revoked-inv@example.test").await);

    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("{INVITATIONS}/{revoked_id}"),
        &as_alice_fresh,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    let (st, _, body) = send_json(
        &env.app,
        "POST",
        REGISTRATION,
        &[],
        json!({
            "tenant_id": tenant,
            "token": revoked_token,
            "display_name": "After Revoke",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
}

/// ending a membership revokes open invitations matching the person's contacts in the
/// same transaction, and an invitation or counter draft created before `ended_at` cannot resurrect
/// an `ended` membership; a NEW invitation after `ended_at` and cross-org invitations still work.
#[tokio::test]
async fn ending_member_revokes_open_invitations_and_blocks_old_invitation_resurrection() {
    let env = TestEnv::start().await;
    let (org_a, org_b) = (env.tenant("org-a").await, env.tenant("org-b").await);
    let alice_a = env.alice(org_a).await;
    env.member(
        org_b,
        "owner-b@example.test",
        Some(PASSWORD),
        Some(StartingRole::OwnerByServer),
        false,
    )
    .await;
    let role_a = env.role(org_a, &["resources:read"]).await;
    let role_b = env.role(org_b, &["resources:read"]).await;

    let alice_a_s = sign_in(&env.app, org_a, ALICE, PASSWORD).await;
    let as_alice_a = [(AUTHORIZATION.as_str(), alice_a_s.bearer.as_str())];

    // Bob already has an account in org_b so he can sign in and hold a session while joining org_a.
    let bob_b = env
        .member(org_b, "bob-end@example.test", Some(PASSWORD), None, false)
        .await;
    let bob_b_s = sign_in(&env.app, org_b, "bob-end@example.test", PASSWORD).await;
    let as_bob_b = [(AUTHORIZATION.as_str(), bob_b_s.bearer.as_str())];

    // Cross-org invitation to org_a for existing org_b account: create TWO invitations + one
    // roleless counter draft BEFORE Bob joins org_a.
    let (st, _, inv1) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice_a,
        json!({ "place_id": org_a, "email": "bob-end@example.test", "role_id": role_a }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inv1}");
    let tok1 = invitation_token_in(&letter_to(&env, "bob-end@example.test").await);

    let (st, _, inv2) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice_a,
        json!({ "place_id": org_a, "email": "BOB-END@EXAMPLE.TEST", "role_id": role_a }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inv2}");
    let inv2_id = inv2["id"].as_str().unwrap().to_owned();
    let tok2 = invitation_token_in(&letter_to(&env, "bob-end@example.test").await);

    let (st, _, counter) = send_json(
        &env.app,
        "POST",
        "/v1/auth/members/onboard",
        &as_alice_a,
        json!({ "place_id": org_a, "email": "bob-end@example.test" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{counter}");
    let counter_id = counter["invitation_id"].as_str().unwrap().to_owned();
    let counter_tok = invitation_token_in(&letter_to(&env, "bob-end@example.test").await);

    // Counter draft is visible in GET /v1/auth/invitations before end_member_as.
    let (st, _, listed_before) = send_get(&env.app, INVITATIONS, &as_alice_a).await;
    assert_eq!(st, StatusCode::OK, "{listed_before}");
    assert!(
        listed_before["invitations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == counter_id && item.get("role_id").is_none()),
        "open roleless counter draft must appear in list: {listed_before}"
    );

    // Bob accepts inv1 -> becomes active member of org_a.
    let (st, _, accepted) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &as_bob_b,
        json!({ "tenant_id": org_a, "token": tok1, "client": "browser" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted}");
    let bob_a = env
        .pg
        .find_member(org_a, bob_b.person_id)
        .await
        .unwrap()
        .unwrap();

    // Advance clock so ended_at > created_at, then end Bob's membership in org_a.
    env.clock.advance(Duration::seconds(10));
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        &format!("/v1/auth/members/{}/end", bob_a.membership_id),
        &as_alice_a,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    // 1. Open invitation inv2 AND open roleless counter draft for Bob were revoked in the same tx.
    let (st, _, listed) = send_get(&env.app, INVITATIONS, &as_alice_a).await;
    assert_eq!(st, StatusCode::OK, "{listed}");
    let ids: Vec<&str> = listed["invitations"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert!(
        !ids.contains(&inv2_id.as_str()),
        "end_member_as must revoke open invitations for Bob: {listed}"
    );
    assert!(
        !ids.contains(&counter_id.as_str()),
        "end_member_as must delete open counter_draft for Bob: {listed}"
    );
    let (st, _, refused_inv2) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &as_bob_b,
        json!({ "tenant_id": org_a, "token": tok2, "client": "browser" }),
    )
    .await;
    assert_ne!(st, StatusCode::OK, "{refused_inv2}");

    // 2. The open counter draft was deleted by end_member_as, so both inspect and accept fail with 403.
    let (st, _, refused_counter) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &as_bob_b,
        json!({ "tenant_id": org_a, "token": counter_tok, "client": "browser" }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{refused_counter}");

    // 2b. Even if a stale counter draft created BEFORE ended_at somehow survived,
    // finish_counter_draft still refuses resurrection with 409 Conflict.
    let (raw_stale_counter, stale_counter_hash) = new_invitation_token();
    let stale_counter = CounterDraft {
        token_hash: stale_counter_hash,
        id: Uuid::now_v7(),
        tenant_id: org_a,
        place_id: org_a,
        email: "bob-end@example.test".to_owned(),
        display_name: None,
        locale: None,
        requires_second_factor: false,
        invited_by: alice_a.membership_id,
        created_at: env.clock.now() - Duration::seconds(30),
        updated_at: env.clock.now() - Duration::seconds(30),
        expires_at: env.clock.now() + Duration::hours(1),
    };
    one_time::upsert(&env.pg, stale_counter, env.clock.now())
        .await
        .unwrap();
    let (st, _, refused_stale_counter) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &as_bob_b,
        json!({
            "tenant_id": org_a,
            "token": raw_stale_counter.expose_secret(),
            "client": "browser",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{refused_stale_counter}");

    // 3. Even if an invitation created BEFORE ended_at somehow survived (race), finish_invitation
    // refuses with Conflict when ended_at > invitation.created_at.
    let (raw_stale, stale_hash) = new_invitation_token();
    let stale_created_at = env.clock.now() - Duration::seconds(30);
    let stale_inv = NewInvitation {
        id: Uuid::now_v7(),
        tenant_id: org_a,
        place_id: org_a,
        email: Email::parse("bob-end@example.test").unwrap(),
        locale: None,
        role_id: role_a,
        requires_second_factor: false,
        token_hash: stale_hash,
        invited_by: alice_a.membership_id,
        expires_at: env.clock.now() + Duration::hours(1),
    };
    env.pg
        .invite(ByServer, stale_inv, stale_created_at)
        .await
        .unwrap();
    let (st, _, refused_stale) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &as_bob_b,
        json!({
            "tenant_id": org_a,
            "token": raw_stale.expose_secret(),
            "client": "browser",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{refused_stale}");

    // 4. Re-hiring Bob with a NEW invitation created AFTER ended_at succeeds.
    env.clock.advance(Duration::seconds(5));
    let (st, _, rehire) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice_a,
        json!({ "place_id": org_a, "email": "bob-end@example.test", "role_id": role_a }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{rehire}");
    let rehire_tok = invitation_token_in(&letter_to(&env, "bob-end@example.test").await);
    let (st, _, rejoined) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &as_bob_b,
        json!({ "tenant_id": org_a, "token": rehire_tok, "client": "browser" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rejoined}");

    // 5. Inviting an existing account from another org (never ended in org_b) still works.
    let carol_a = env
        .member(
            org_a,
            "carol-other@example.test",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    let carol_s = sign_in(&env.app, org_a, "carol-other@example.test", PASSWORD).await;
    let as_carol = [(AUTHORIZATION.as_str(), carol_s.bearer.as_str())];
    let alice_b_s = sign_in(&env.app, org_b, "owner-b@example.test", PASSWORD).await;
    let as_alice_b = [(AUTHORIZATION.as_str(), alice_b_s.bearer.as_str())];
    let (st, _, cross) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice_b,
        json!({ "place_id": org_b, "email": "carol-other@example.test", "role_id": role_b }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{cross}");
    let cross_tok = invitation_token_in(&letter_to(&env, "carol-other@example.test").await);
    let (st, _, cross_ok) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &as_carol,
        json!({ "tenant_id": org_b, "token": cross_tok, "client": "browser" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{cross_ok}");
    assert!(
        env.pg
            .find_member(org_b, carol_a.person_id)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn existing_account_accepting_invitation_preserves_caller_session_methods() {
    let env = TestEnv::start().await;
    let org_a = env.tenant("org-a").await;
    let org_b = env.tenant("org-b").await;
    let org_c = env.tenant("org-c").await;
    env.alice(org_a).await;
    let owner_b = env
        .member(
            org_b,
            "owner-b@example.test",
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let owner_c = env
        .member(
            org_c,
            "owner-c@example.test",
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let role_b = env.role(org_b, &[auth::MEMBERS_VIEW]).await;
    let carol = env
        .member(org_a, "carol-amr@example.test", Some(PASSWORD), None, false)
        .await;

    let carol_session = sign_in(&env.app, org_a, "carol-amr@example.test", PASSWORD).await;
    let as_carol = [(AUTHORIZATION.as_str(), carol_session.bearer.as_str())];
    let owner_b_session = sign_in(&env.app, org_b, "owner-b@example.test", PASSWORD).await;
    let as_owner_b = [(AUTHORIZATION.as_str(), owner_b_session.bearer.as_str())];
    let owner_c_session = sign_in(&env.app, org_c, "owner-c@example.test", PASSWORD).await;
    let as_owner_c = [(AUTHORIZATION.as_str(), owner_c_session.bearer.as_str())];
    assert_ne!(owner_b.person_id, owner_c.person_id);

    // 1. Role-bearing invitation accepted by an existing account preserves `["pwd"]` (never `"invite"`).
    let (st, _, inv) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_owner_b,
        json!({ "place_id": org_b, "email": "carol-amr@example.test", "role_id": role_b }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inv}");
    let inv_tok = invitation_token_in(&letter_to(&env, "carol-amr@example.test").await);
    let (st, _, accepted) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &as_carol,
        json!({ "tenant_id": org_b, "token": inv_tok, "client": "browser" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted}");
    let token_b = accepted["access_token"].as_str().unwrap();
    let claims_b = env
        .state
        .jwt()
        .verify_access_token(token_b, env.clock.now())
        .unwrap();
    let sid_b: Uuid = claims_b.sid.as_deref().unwrap().parse().unwrap();
    let stored_b = env
        .pg
        .check_session(org_b, sid_b, env.clock.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_b.person_id, carol.person_id);
    assert_eq!(stored_b.methods, vec!["pwd".to_owned()]);
    assert!(!stored_b.methods.iter().any(|m| m == "invite"));

    // 2. Counter registration draft accepted by an existing account also preserves `["pwd"]`.
    let (st, _, counter) = send_json(
        &env.app,
        "POST",
        "/v1/auth/members/onboard",
        &as_owner_c,
        json!({
            "place_id": org_c,
            "email": "carol-amr@example.test",
            "display_name": "Carol Counter",
            "requires_second_factor": false,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{counter}");
    let counter_tok = invitation_token_in(&letter_to(&env, "carol-amr@example.test").await);
    let (st, _, accepted_c) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &as_carol,
        json!({ "tenant_id": org_c, "token": counter_tok, "client": "browser" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted_c}");
    let token_c = accepted_c["access_token"].as_str().unwrap();
    let claims_c = env
        .state
        .jwt()
        .verify_access_token(token_c, env.clock.now())
        .unwrap();
    let sid_c: Uuid = claims_c.sid.as_deref().unwrap().parse().unwrap();
    let stored_c = env
        .pg
        .check_session(org_c, sid_c, env.clock.now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_c.person_id, carol.person_id);
    assert_eq!(stored_c.methods, vec!["pwd".to_owned()]);
    assert!(!stored_c.methods.iter().any(|m| m == "invite"));
}

/// roleless counter onboarding (`POST /v1/auth/members/onboard` without
/// `role_id`) is listed in `GET /v1/auth/invitations` (scoped by place) and can be revoked via
/// `DELETE /v1/auth/invitations/{id}` with full place-scoped authorization and audit logging.
#[tokio::test]
async fn roleless_counter_onboarding_is_listed_and_revocable_by_actor() {
    let env = TestEnv::start().await;
    let org_a = env.tenant("org-a").await;
    let org_b = env.tenant("org-b").await;
    let branch_a = env.place(org_a, org_a, "branch").await;
    let branch_b = env.place(org_a, org_a, "branch").await;
    env.alice(org_a).await;
    env.member(
        org_b,
        "owner-b@example.test",
        Some(PASSWORD),
        Some(StartingRole::OwnerByServer),
        false,
    )
    .await;

    let clerk_a = env
        .member(org_a, "clerk-a@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&clerk_a, &[auth::MEMBERS_INVITE], branch_a).await;
    let clerk_b = env
        .member(org_a, "clerk-b@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&clerk_b, &[auth::MEMBERS_INVITE], branch_b).await;

    let clerk_a_s = sign_in(&env.app, org_a, "clerk-a@example.test", PASSWORD).await;
    let clerk_b_s = sign_in(&env.app, org_a, "clerk-b@example.test", PASSWORD).await;
    let owner_b_s = sign_in(&env.app, org_b, "owner-b@example.test", PASSWORD).await;
    let as_clerk_a = [(AUTHORIZATION.as_str(), clerk_a_s.bearer.as_str())];
    let as_clerk_b = [(AUTHORIZATION.as_str(), clerk_b_s.bearer.as_str())];
    let as_owner_b = [(AUTHORIZATION.as_str(), owner_b_s.bearer.as_str())];

    let (st, _, created) = send_json(
        &env.app,
        "POST",
        "/v1/auth/members/onboard",
        &as_clerk_a,
        json!({
            "place_id": branch_a,
            "email": "walkin@example.test",
            "display_name": "Walk-in Reader",
            "locale": "kk",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{created}");
    let invitation_id = Uuid::parse_str(created["invitation_id"].as_str().unwrap()).unwrap();
    let token = invitation_token_in(&letter_to(&env, "walkin@example.test").await);

    // Visible in GET /v1/auth/invitations to branch_a staff (without role_id), hidden from branch_b.
    let (st, _, list_a) = send_get(&env.app, INVITATIONS, &as_clerk_a).await;
    assert_eq!(st, StatusCode::OK, "{list_a}");
    assert_eq!(list_a["invitations"].as_array().unwrap().len(), 1);
    assert_eq!(list_a["invitations"][0]["id"], json!(invitation_id));
    assert_eq!(list_a["invitations"][0]["place_id"], json!(branch_a));
    assert!(list_a["invitations"][0].get("role_id").is_none());

    let (st, _, list_b) = send_get(&env.app, INVITATIONS, &as_clerk_b).await;
    assert_eq!(st, StatusCode::OK, "{list_b}");
    assert!(list_b["invitations"].as_array().unwrap().is_empty());

    // Wrong-place clerk gets 403; foreign-org owner gets 404.
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("{INVITATIONS}/{invitation_id}"),
        &as_clerk_b,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "permission_missing");

    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("{INVITATIONS}/{invitation_id}"),
        &as_owner_b,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");

    // Authorized branch_a clerk revokes the roleless counter draft -> 204 No Content.
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("{INVITATIONS}/{invitation_id}"),
        &as_clerk_a,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    // Second revoke returns 404, open list is empty, and token is immediately refused on inspect & accept.
    let (st, _, body) = send_json(
        &env.app,
        "DELETE",
        &format!("{INVITATIONS}/{invitation_id}"),
        &as_clerk_a,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");

    let (st, _, list_after) = send_get(&env.app, INVITATIONS, &as_clerk_a).await;
    assert_eq!(st, StatusCode::OK, "{list_after}");
    assert!(list_after["invitations"].as_array().unwrap().is_empty());

    let (st, _, inspected) = send_json(
        &env.app,
        "POST",
        INSPECT,
        &[],
        json!({ "tenant_id": org_a, "token": token }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{inspected}");

    let (st, _, accepted) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &[],
        json!({
            "tenant_id": org_a,
            "token": token,
            "password": STRONG_PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{accepted}");

    // Audit log captured auth.invitation_revoked at branch_a with invitation_id.
    let entries = env
        .pg
        .read_audit(org_a, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    assert!(
        entries.iter().any(|e| {
            e.action == "auth.invitation_revoked"
                && e.place_id == Some(branch_a)
                && e.permission.as_deref() == Some(auth::MEMBERS_INVITE)
                && e.details["invitation_id"] == json!(invitation_id)
        }),
        "{entries:?}"
    );
}
