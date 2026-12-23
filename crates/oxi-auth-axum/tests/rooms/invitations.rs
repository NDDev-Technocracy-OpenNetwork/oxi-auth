//! Invitations and server-side unfinished registration over HTTP.

mod hardening;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use chrono::Duration;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::password::PasswordGate;
use oxi_auth_core::people::StartingRole;
use oxi_auth_core::ports::{
    AuditStore, BreachChecker, BreachListKind, BreachLookup, ByServer, DynBreachChecker,
    MembershipStore, RoleStore,
};
use oxi_auth_core::rights::{Confirmation, Question, auth};
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::weak_password::WeakPasswordList;
use oxi_auth_core::{AuthError, AuthResult};
use serde_json::{Value, json};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, letter_to, listen, send_get, send_json, sign_in};

const INVITATIONS: &str = "/v1/auth/invitations";
const INSPECT: &str = "/v1/auth/invitations/inspect";
const REGISTRATION: &str = "/v1/auth/invitations/registration";
const ACCEPT: &str = "/v1/auth/invitations/accept";

const STRONG_PASSWORD: &str = "quiet orange river at midnight";
/// Present in the test breached-passwords file (`breached-test.bin`).
const LEAKED_PASSWORD: &str = "every good boy deserves fudge";

/// Extract the secret invitation token from the link inside a delivered letter.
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

/// Breach list backend that fails to read, proving fail-closed 503 behavior.
struct UnavailableBreachList;

impl BreachChecker for UnavailableBreachList {
    async fn lookup(&self, _: &SecretString) -> AuthResult<BreachLookup> {
        Err(AuthError::StoreUnavailable(
            "breach file missing".to_owned(),
        ))
    }

    fn list_kind(&self) -> BreachListKind {
        BreachListKind::Test
    }
}

#[derive(Default)]
struct RecordedFields(BTreeMap<String, String>);

impl Visit for RecordedFields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let value = format!("{value:?}").trim_matches('"').to_owned();
        self.0.insert(field.name().to_owned(), value);
    }
}

#[derive(Clone, Default)]
struct JournalCapture(Arc<Mutex<Vec<(String, RecordedFields)>>>);

impl JournalCapture {
    fn take(&self) -> Vec<(String, RecordedFields)> {
        std::mem::take(&mut self.0.lock().unwrap())
    }
}

impl Subscriber for JournalCapture {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        if event.metadata().target().starts_with("oxi_auth.") {
            let mut fields = RecordedFields::default();
            event.record(&mut fields);
            let name = event.metadata().name().to_owned();
            self.0.lock().unwrap().push((name, fields));
        }
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[tokio::test]
async fn invitations_enforce_handout_rule_and_forbid_inviting_owner() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let branch_a = env.place(tenant, tenant, "branch").await;
    let branch_b = env.place(tenant, tenant, "branch").await;
    env.alice(tenant).await;
    let manager = env
        .member(tenant, "manager@example.test", Some(PASSWORD), None, false)
        .await;
    let plain = env
        .member(tenant, "plain@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(
        &manager,
        &[auth::MEMBERS_INVITE, "resources:read"],
        branch_a,
    )
    .await;

    let reader_role = env.role(tenant, &["resources:read"]).await;
    let writer_role = env.role(tenant, &["resources:write"]).await;
    let owner_role = env
        .pg
        .roles_of(tenant)
        .await
        .unwrap()
        .into_iter()
        .find(|role| role.is_owner)
        .expect("owner role")
        .id;

    let alice_session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let manager_session = sign_in(&env.app, tenant, "manager@example.test", PASSWORD).await;
    let plain_session = sign_in(&env.app, tenant, "plain@example.test", PASSWORD).await;

    let as_alice = [(AUTHORIZATION.as_str(), alice_session.bearer.as_str())];
    let as_manager = [(AUTHORIZATION.as_str(), manager_session.bearer.as_str())];
    let as_plain = [(AUTHORIZATION.as_str(), plain_session.bearer.as_str())];

    // Unauthorized member cannot invite.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_plain,
        json!({
            "place_id": branch_a,
            "email": "guest@example.test",
            "role_id": reader_role,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "permission_missing");

    // Manager cannot invite with permissions higher than their own (resources:write).
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_manager,
        json!({
            "place_id": branch_a,
            "email": "escalate@example.test",
            "role_id": writer_role,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "exceeds");

    // Manager cannot invite to a place where they lack auth.members.invite.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_manager,
        json!({
            "place_id": branch_b,
            "email": "other-branch@example.test",
            "role_id": reader_role,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "permission_missing");

    // Even an owner cannot invite directly with the owner role (join first, then assign owner).
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice,
        json!({
            "place_id": tenant,
            "email": "second-owner@example.test",
            "role_id": owner_role,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "access_denied");

    // Manager CAN invite at branch_a with a role within their own rights; token never leaks in HTTP response.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_manager,
        json!({
            "place_id": branch_a,
            "email": "dana@example.test",
            "role_id": reader_role,
            "locale": "kk",
            "expires_in_secs": 3600,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    assert_eq!(body["place_id"], json!(branch_a));
    assert_eq!(body["role_id"], json!(reader_role));
    assert_eq!(body["invited_by"], json!(manager.membership_id));
    assert!(body.get("token").is_none() && body.get("token_hash").is_none());

    let letter = letter_to(&env, "dana@example.test").await;
    let token = invitation_token_in(&letter);
    assert!(!body.to_string().contains(&token));

    // Audit log captured both creations and refusals without storing emails.
    env.pg.settle_refusals().await;
    let entries = env
        .pg
        .read_audit(tenant, AuditQuery::new(AuditAbout::Everything, 50))
        .await
        .unwrap();
    let actions: Vec<&str> = entries.iter().map(|e| e.action.as_str()).collect();
    assert!(actions.contains(&"auth.invitation_created"), "{actions:?}");
    assert!(
        entries.iter().any(|e| {
            e.action == "auth.rights_change_refused"
                && e.permission.as_deref() == Some(auth::MEMBERS_INVITE)
                && e.reason.as_deref() == Some("owner_invitation_forbidden")
        }),
        "{entries:?}"
    );
    assert!(
        entries.iter().any(|e| {
            e.action == "auth.rights_change_refused"
                && e.permission.as_deref() == Some(auth::MEMBERS_INVITE)
                && e.reason.as_deref() == Some("exceeds")
                && e.actor_id == Some(manager.person_id)
        }),
        "{entries:?}"
    );
    assert!(
        entries
            .iter()
            .any(|e| { e.action == "auth.access_denied" && e.actor_id == Some(plain.person_id) }),
        "{entries:?}"
    );
    let dumped = format!("{entries:?}");
    assert!(!dumped.contains("dana@example.test") && !dumped.contains("escalate@example.test"));
}

#[tokio::test]
async fn proof_required_before_accepting_an_invitation() {
    use super::dpop_and_challenge::{BASE_ORIGIN, make_ed25519_dpop_proof};
    use ed25519_dalek::SigningKey;
    use oxi_auth_axum::DPOP_HEADER;
    use oxi_auth_core::dpop::DpopMode;

    let env = TestEnv::start().await;
    let tenant = env.tenant("workshop").await;
    let branch = env.place(tenant, tenant, "branch").await;
    env.alice(tenant).await;
    let role = env.role(tenant, &["resources:read"]).await;
    let owner = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let email = "new.member@example.test";
    let (status, _, _) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &[(AUTHORIZATION.as_str(), owner.bearer.as_str())],
        json!({"place_id": branch, "email": email, "role_id": role, "locale": "en"}),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let token = invitation_token_in(&letter_to(&env, email).await);
    let app = env.app_with(|builder| builder.dpop_mode(DpopMode::Required));
    let body =
        json!({"tenant_id": tenant, "token": token, "password": STRONG_PASSWORD, "client": "app"});
    let (status, _, err) = send_json(&app, "POST", ACCEPT, &[], body.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(err["error"], "invalid_dpop_proof");

    let key = SigningKey::from_bytes(&[7; 32]);
    let proof = make_ed25519_dpop_proof(
        &key,
        "POST",
        &format!("{BASE_ORIGIN}{ACCEPT}"),
        "invitation-accept",
        env.clock.now(),
        None,
    );
    let (status, _, accepted) =
        send_json(&app, "POST", ACCEPT, &[(DPOP_HEADER, &proof)], body).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(accepted["token_type"], "DPoP");
    let access = accepted["access_token"].as_str().unwrap();
    let proof = make_ed25519_dpop_proof(
        &key,
        "GET",
        &format!("{BASE_ORIGIN}/v1/auth/me"),
        "invitation-me",
        env.clock.now(),
        Some(access),
    );
    let (status, _, me) = send_get(
        &app,
        "/v1/auth/me",
        &[
            (AUTHORIZATION.as_str(), &format!("DPoP {access}")),
            (DPOP_HEADER, &proof),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["person"]["person_id"], accepted["person_id"]);
}

#[tokio::test]
async fn accepting_invitation_checks_password_gate_with_three_distinct_responses() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let branch = env.place(tenant, tenant, "branch").await;
    env.alice(tenant).await;
    let reader_role = env.role(tenant, &["resources:read"]).await;
    let alice = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let as_alice = [(AUTHORIZATION.as_str(), alice.bearer.as_str())];

    let invitee = "zarina.akhmetova@example.test";
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice,
        json!({
            "place_id": branch,
            "email": invitee,
            "role_id": reader_role,
            "locale": "ru",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let token = invitation_token_in(&letter_to(&env, invitee).await);

    let no_list_app = env.app_with(|builder| {
        let list = Arc::from(DynBreachChecker::new_box(UnavailableBreachList));
        builder.password_gate(PasswordGate::new(list, WeakPasswordList::builtin()))
    });

    let journal = JournalCapture::default();
    let _listening = listen(&journal);

    for (app, password, expected_status, expected_code) in [
        (
            &env.app,
            LEAKED_PASSWORD,
            StatusCode::BAD_REQUEST,
            "password_breached",
        ),
        (
            &env.app,
            "qwertyuiopasdfghjkl",
            StatusCode::BAD_REQUEST,
            "password_too_simple_keyboard",
        ),
        (
            &env.app,
            "zarina.akhmetova-2026",
            StatusCode::BAD_REQUEST,
            "password_too_simple_identifier",
        ),
        (
            &no_list_app,
            STRONG_PASSWORD,
            StatusCode::SERVICE_UNAVAILABLE,
            "password_check_unavailable",
        ),
    ] {
        let (st, _, answer) = send_json(
            app,
            "POST",
            ACCEPT,
            &[],
            json!({
                "tenant_id": tenant,
                "token": token,
                "password": password,
                "display_name": "Zarina",
            }),
        )
        .await;
        assert_eq!(
            (st, answer["error"].as_str()),
            (expected_status, Some(expected_code)),
            "{answer}"
        );
    }

    // One completion per response and exactly one outage. Check every record for private data.
    let events = journal.take();
    let mut completions = 0;
    let mut outages = 0;
    for (name, fields) in events {
        match name.as_str() {
            "http_request_completed" => completions += 1,
            "password_check_unavailable" => outages += 1,
            _ => panic!("unexpected event {name}"),
        }
        let dumped = format!("{:?}", fields.0);
        assert!(
            !dumped.contains(invitee)
                && !dumped.contains(&tenant.to_string())
                && !dumped.contains(&token)
        );
    }
    assert_eq!((completions, outages), (4, 1));

    // Invitation stayed open through all rejected passwords and succeeds with a strong one.
    let (st, _, accepted) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &[],
        json!({
            "tenant_id": tenant,
            "token": token,
            "password": STRONG_PASSWORD,
            "display_name": "Zarina",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted}");
    assert_eq!(accepted["role_granted"], json!(true));
    let person_id: Uuid = accepted["person_id"].as_str().unwrap().parse().unwrap();
    let bearer = format!("Bearer {}", accepted["access_token"].as_str().unwrap());

    let (st, _, me) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{me}");
    assert_eq!(me["person"]["display_name"], "Zarina");
    assert_eq!(me["person"]["locale"], "ru");

    // Role was assigned at the invited branch.
    let held = env
        .pg
        .rights_of(tenant, person_id, vec![branch], env.clock.now())
        .await
        .unwrap();
    assert!(
        held.check(
            &env.pg.catalog(),
            Question {
                permission: "resources:read",
                place: branch,
                confirmation: Confirmation::Absent,
            }
        )
        .granted()
        .is_ok()
    );

    // Reusing the spent invitation token is refused.
    let (st, _, again) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &[],
        json!({
            "tenant_id": tenant,
            "token": token,
            "password": "another quiet orange river",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{again}");
    assert_eq!(again["error"], "access_denied");
}

#[tokio::test]
async fn unfinished_registration_survives_server_restart() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let branch = env.place(tenant, tenant, "branch").await;
    env.alice(tenant).await;
    let reader_role = env.role(tenant, &["resources:read"]).await;
    let alice = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let as_alice = [(AUTHORIZATION.as_str(), alice.bearer.as_str())];

    let invitee = "dana.resume@example.test";
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice,
        json!({
            "place_id": branch,
            "email": invitee,
            "role_id": reader_role,
            "locale": "kk",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let token = invitation_token_in(&letter_to(&env, invitee).await);

    // Step 1: inspect and save partial registration details on server instance 1.
    let (st, _, inspected) = send_json(
        &env.app,
        "POST",
        INSPECT,
        &[],
        json!({ "tenant_id": tenant, "token": token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{inspected}");
    assert_eq!(inspected["email"], invitee);
    assert_eq!(inspected["locale"], "kk");
    assert_eq!(inspected["existing_account"], false);

    let (st, _, saved) = send_json(
        &env.app,
        "POST",
        REGISTRATION,
        &[],
        json!({
            "tenant_id": tenant,
            "token": token,
            "display_name": "Dana Suleimen",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{saved}");
    assert_eq!(saved["display_name"], "Dana Suleimen");
    assert_eq!(saved["locale"], "kk");

    // Simulate client closing the app and server restarting (fresh pools & router state).
    let restarted = env.second_replica().await;

    let (st, _, resumed) = send_json(
        &restarted.app,
        "POST",
        INSPECT,
        &[],
        json!({ "tenant_id": tenant, "token": token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{resumed}");
    assert_eq!(resumed["display_name"], "Dana Suleimen");
    assert_eq!(resumed["locale"], "kk");

    // Step 2: finish on the restarted server with only the password; saved draft fields apply.
    let (st, _, accepted) = send_json(
        &restarted.app,
        "POST",
        ACCEPT,
        &[],
        json!({
            "tenant_id": tenant,
            "token": token,
            "password": STRONG_PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted}");
    let bearer = format!("Bearer {}", accepted["access_token"].as_str().unwrap());
    let (st, _, me) = send_get(
        &restarted.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{me}");
    assert_eq!(me["person"]["display_name"], "Dana Suleimen");
    assert_eq!(me["person"]["locale"], "kk");
}

#[tokio::test]
async fn list_renew_and_revoke_invitations() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let branch_a = env.place(tenant, tenant, "branch").await;
    let branch_b = env.place(tenant, tenant, "branch").await;
    env.alice(tenant).await;
    let branch_mgr = env
        .member(tenant, "mgr@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&branch_mgr, &[auth::MEMBERS_VIEW], branch_a).await;
    let role = env.role(tenant, &["resources:read"]).await;

    let alice = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let mgr = sign_in(&env.app, tenant, "mgr@example.test", PASSWORD).await;
    let as_alice = [(AUTHORIZATION.as_str(), alice.bearer.as_str())];
    let as_mgr = [(AUTHORIZATION.as_str(), mgr.bearer.as_str())];

    let (st, _, inv_a) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice,
        json!({ "place_id": branch_a, "email": "a@example.test", "role_id": role, "display_name": "Alpha" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inv_a}");
    let id_a = inv_a["id"].as_str().unwrap().to_owned();
    let token_a_old = invitation_token_in(&letter_to(&env, "a@example.test").await);

    let (st, _, inv_b) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_alice,
        json!({ "place_id": branch_b, "email": "b@example.test", "role_id": role }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{inv_b}");
    let id_b = inv_b["id"].as_str().unwrap().to_owned();
    let token_b = invitation_token_in(&letter_to(&env, "b@example.test").await);

    // Owner sees both invitations; branch manager sees only branch_a.
    let (st, _, all) = send_get(&env.app, INVITATIONS, &as_alice).await;
    assert_eq!(st, StatusCode::OK, "{all}");
    assert_eq!(all["invitations"].as_array().unwrap().len(), 2);

    let (st, _, only_a) = send_get(&env.app, INVITATIONS, &as_mgr).await;
    assert_eq!(st, StatusCode::OK, "{only_a}");
    assert_eq!(only_a["invitations"].as_array().unwrap().len(), 1);
    assert_eq!(only_a["invitations"][0]["id"], id_a);

    // Branch manager cannot list branch_b.
    let (st, _, _) = send_get(
        &env.app,
        &format!("{INVITATIONS}?place_id={branch_b}"),
        &as_mgr,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Renew invitation A: old token stops working, new token preserves draft and works.
    let (st, _, renewed) = send_json(
        &env.app,
        "POST",
        &format!("{INVITATIONS}/{id_a}/renew"),
        &as_alice,
        json!({ "expires_in_secs": 14 * 24 * 3600 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{renewed}");
    let token_a_new = invitation_token_in(&letter_to(&env, "a@example.test").await);
    assert_ne!(token_a_old, token_a_new);

    let (st, _, _) = send_json(
        &env.app,
        "POST",
        INSPECT,
        &[],
        json!({ "tenant_id": tenant, "token": token_a_old }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, inspected) = send_json(
        &env.app,
        "POST",
        INSPECT,
        &[],
        json!({ "tenant_id": tenant, "token": token_a_new }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{inspected}");
    assert_eq!(inspected["display_name"], "Alpha");

    // Revoke invitation B: disappears from open list and token stops working immediately.
    let (st, _, _) = send_json(
        &env.app,
        "DELETE",
        &format!("{INVITATIONS}/{id_b}"),
        &as_alice,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT);

    let (st, _, _) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &[],
        json!({
            "tenant_id": tenant,
            "token": token_b,
            "password": STRONG_PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    let (st, _, after) = send_get(&env.app, INVITATIONS, &as_alice).await;
    assert_eq!(st, StatusCode::OK, "{after}");
    assert_eq!(after["invitations"].as_array().unwrap().len(), 1);
    assert_eq!(after["invitations"][0]["id"], id_a);
}

#[tokio::test]
async fn author_who_lost_rights_still_lets_invitee_in_without_role() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let branch = env.place(tenant, tenant, "branch").await;
    env.alice(tenant).await;
    let manager = env
        .member(tenant, "manager@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&manager, &[auth::MEMBERS_INVITE, "resources:read"], branch)
        .await;
    let reader_role = env.role(tenant, &["resources:read"]).await;

    let mgr_session = sign_in(&env.app, tenant, "manager@example.test", PASSWORD).await;
    let as_mgr = [(AUTHORIZATION.as_str(), mgr_session.bearer.as_str())];

    let invitee = "carol@example.test";
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_mgr,
        json!({
            "place_id": branch,
            "email": invitee,
            "role_id": reader_role,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{body}");
    let token = invitation_token_in(&letter_to(&env, invitee).await);

    // Author loses their rights at the branch BEFORE Carol accepts.
    env.take(&manager, branch).await;

    let journal = JournalCapture::default();
    let _listening = listen(&journal);

    let (st, _, accepted) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &[],
        json!({
            "tenant_id": tenant,
            "token": token,
            "password": STRONG_PASSWORD,
            "display_name": "Carol",
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "person must still be admitted: {accepted}"
    );
    assert_eq!(accepted["role_granted"], json!(false));

    let person_id: Uuid = accepted["person_id"].as_str().unwrap().parse().unwrap();
    let bearer = format!("Bearer {}", accepted["access_token"].as_str().unwrap());
    let (st, _, _) = send_get(
        &env.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Carol has NO role assignments and NO resources:read permission.
    let held = env
        .pg
        .rights_of(tenant, person_id, vec![branch], env.clock.now())
        .await
        .unwrap();
    assert!(held.rows.assignments.is_empty());
    assert!(
        held.check(
            &env.pg.catalog(),
            Question {
                permission: "resources:read",
                place: branch,
                confirmation: Confirmation::Absent,
            }
        )
        .granted()
        .is_err()
    );

    // Both audit_log and PII-free technical journal recorded invitation_role_refused.
    let entries = env
        .pg
        .read_audit(tenant, AuditQuery::new(AuditAbout::DoneTo(person_id), 20))
        .await
        .unwrap();
    assert!(
        entries.iter().any(|e| {
            e.action == "auth.invitation_role_refused" && e.reason.as_deref() == Some("not_granted")
        }),
        "{entries:?}"
    );
    assert!(
        entries
            .iter()
            .any(|e| e.action == "auth.invitation_accepted" && e.details["role_granted"] == false),
        "{entries:?}"
    );

    let events = journal.take();
    assert!(
        events
            .iter()
            .any(|(name, _)| name == "invitation_role_refused")
    );
    let dumped = format!("{:?}", events.iter().map(|(_, f)| &f.0).collect::<Vec<_>>());
    assert!(
        !dumped.contains(invitee) && !dumped.contains(&person_id.to_string()),
        "{dumped}"
    );

    // Case B: author suspended before acceptance also admits without role.
    let manager2 = env
        .member(tenant, "manager2@example.test", Some(PASSWORD), None, false)
        .await;
    env.give(&manager2, &[auth::MEMBERS_INVITE, "resources:read"], branch)
        .await;
    let mgr2_session = sign_in(&env.app, tenant, "manager2@example.test", PASSWORD).await;
    let as_mgr2 = [(AUTHORIZATION.as_str(), mgr2_session.bearer.as_str())];
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_mgr2,
        json!({ "place_id": branch, "email": "dave@example.test", "role_id": reader_role }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let dave_token = invitation_token_in(&letter_to(&env, "dave@example.test").await);

    env.pg
        .suspend_member(ByServer, tenant, manager2.membership_id, env.clock.now())
        .await
        .unwrap();

    let (st, _, accepted_dave) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &[],
        json!({
            "tenant_id": tenant,
            "token": dave_token,
            "password": STRONG_PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{accepted_dave}");
    assert_eq!(accepted_dave["role_granted"], json!(false));
    let dave_id: Uuid = accepted_dave["person_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let dave_held = env
        .pg
        .rights_of(tenant, dave_id, vec![branch], env.clock.now())
        .await
        .unwrap();
    assert!(dave_held.rows.assignments.is_empty());
}

#[tokio::test]
async fn existing_verified_account_is_not_overwritten_by_invitation() {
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
    let role_b = env.role(org_b, &["resources:read"]).await;
    let owner_b = sign_in(&env.app, org_b, "owner-b@example.test", PASSWORD).await;
    let as_owner_b = [(AUTHORIZATION.as_str(), owner_b.bearer.as_str())];

    // Org B invites Alice's already-verified email.
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        INVITATIONS,
        &as_owner_b,
        json!({ "place_id": org_b, "email": ALICE, "role_id": role_b }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let token = invitation_token_in(&letter_to(&env, ALICE).await);

    // Inspect reports existing_account = true to the holder of the letter.
    let (st, _, inspected) = send_json(
        &env.app,
        "POST",
        INSPECT,
        &[],
        json!({ "tenant_id": org_b, "token": token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{inspected}");
    assert_eq!(inspected["existing_account"], true);

    // Unauthenticated acceptance refuses to overwrite or duplicate Alice's account.
    let (st, _, refused) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &[],
        json!({
            "tenant_id": org_b,
            "token": token,
            "password": STRONG_PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "existing_account");

    // Signed-in Alice joins Org B with the same person_id and untouched credentials.
    let alice_session = sign_in(&env.app, org_a, ALICE, PASSWORD).await;
    let as_alice = [(AUTHORIZATION.as_str(), alice_session.bearer.as_str())];
    let (st, _, joined) = send_json(
        &env.app,
        "POST",
        ACCEPT,
        &as_alice,
        json!({ "tenant_id": org_b, "token": token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{joined}");
    assert_eq!(joined["person_id"], json!(alice_a.person_id));
    assert_eq!(joined["role_granted"], json!(true));

    // Alice's original password still works at Org A (and now Org B too).
    env.clock.advance(Duration::seconds(5));
    sign_in(&env.app, org_a, ALICE, PASSWORD).await;
    sign_in(&env.app, org_b, ALICE, PASSWORD).await;
}

#[tokio::test]
async fn invalid_display_name_does_not_return_configuration_details() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("a").await;
    env.alice(tenant).await;
    let owner = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let (status, _, body) = send_json(
        &env.app, "POST", INVITATIONS, &[("authorization", &owner.bearer)],
        json!({"place_id": tenant, "email": "new@example.org", "role_id": Uuid::now_v7(), "display_name": "x".repeat(201)}),
    ).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body,
        json!({"error": "invalid_request", "message": "invalid request"})
    );
}
