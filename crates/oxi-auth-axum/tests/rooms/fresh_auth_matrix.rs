//! Pre-0.2.0 fresh `auth_time` / `RequireFreshAuth` / `Confirmation::Fresh` matrix across every
//! sensitive mutation route on real PostgreSQL 19 + Valkey 9:
//! 1. Stale interactive session (>5m, even immediately after `POST /v1/auth/refresh`) is refused
//!    with `403 step_up_required` on every sensitive mutation with zero side effects, while
//!    `GET /v1/auth/me`, masked `GET /v1/auth/contacts`, and own-session `POST /v1/auth/logout`
//!    still succeed.
//! 2. Fresh interactive session without verified cryptographic MFA (`amr = ["pwd"]`) is refused
//!    with `403 step_up_required` once MFA is enrolled, whereas a fresh MFA session succeeds.
//! 3. Delegating and accepting results for a `ConfirmationRule::Person` permission (`resources:approve`)
//!    require fresh confirmation, while routine `ConfirmationRule::NotNeeded` delegations do not.
//! 4. Exact `step_up_max_age` boundary (300s allowed, 301s refused).
//! 5. `ServicePrincipal` (`client_credentials`) is rejected with `403 interactive_principal_required`
//!    from every human credential/session/erasure mutation.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::routing::get;
use chrono::Duration;
use oxi_auth_axum::{
    AuthPrincipal, AuthRouterState, HttpAuthError, OAUTH_BROWSER_BINDING_COOKIE, require_access,
};
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::delegation::AgentStatus;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::ports::{
    AccessKeyStore, AgentStore, ContactStore, FactorStore, KeyActor, NewKeyRequest, NewService,
    ServiceStore,
};
use oxi_auth_core::rights::auth;
use oxi_auth_core::totp::TotpSecret;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::support::{
    ALICE, AUDIENCE, PASSWORD, TestEnv, enroll_totp, extract_cookie_pair,
    extract_named_cookie_pair, send_get, send_json, sign_in, totp_code,
};

const BOB: &str = "bob@example.test";
const SECONDARY_EMAIL: &str = "alice-alt@example.test";
const EXTRA_EMAIL: &str = "alice-extra@example.test";
const APPROVED_PERM: &str = "resources:approve";
const ROUTINE_PERM: &str = "resources:write";

/// Helper holding a browser login session (access token + refresh cookie).
struct BrowserSession {
    bearer: String,
    session_id: String,
    cookie: String,
}

async fn login_browser(
    app: &Router,
    tenant_id: Uuid,
    identifier: &str,
    password: &str,
) -> BrowserSession {
    let (st, hdrs, body) = send_json(
        app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": tenant_id,
            "identifier": identifier,
            "password": password,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "login failed: {body}");
    BrowserSession {
        bearer: format!("Bearer {}", body["access_token"].as_str().unwrap()),
        session_id: body["session_id"].as_str().unwrap().to_owned(),
        cookie: extract_cookie_pair(&hdrs),
    }
}

async fn refresh_browser(app: &Router, session: &BrowserSession) -> BrowserSession {
    let (st, hdrs, body) = send_json(
        app,
        "POST",
        "/v1/auth/refresh",
        &[(COOKIE.as_str(), session.cookie.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "refresh failed: {body}");
    BrowserSession {
        bearer: format!("Bearer {}", body["access_token"].as_str().unwrap()),
        session_id: body["session_id"].as_str().unwrap().to_owned(),
        cookie: extract_cookie_pair(&hdrs),
    }
}

async fn assert_me_ok(app: &Router, bearer: &str, label: &str) {
    let (st, _, body) = send_get(app, "/v1/auth/me", &[(AUTHORIZATION.as_str(), bearer)]).await;
    assert_eq!(st, StatusCode::OK, "{label} should remain live: {body}");
}

async fn assert_step_up_required(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Value,
    label: &str,
) {
    let (st, _, resp) = if method == "GET" {
        send_get(app, path, headers).await
    } else {
        send_json(app, method, path, headers, body).await
    };
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "{label} ({method} {path}): expected 403 step_up_required, got {st} {resp}"
    );
    assert_eq!(
        resp["error"], "step_up_required",
        "{label} ({method} {path}): {resp}"
    );
}

async fn check_permission(
    State(state): State<Arc<AuthRouterState>>,
    caller: AuthPrincipal,
    Path((permission, place)): Path<(String, Uuid)>,
) -> Result<StatusCode, HttpAuthError> {
    require_access(&state, &caller, &permission, place).await?;
    Ok(StatusCode::OK)
}

/// Keeps `env` last so `TestDatabase` drops after all handles.
struct MatrixRig {
    tenant: Uuid,
    branch: Uuid,
    agent_id: Uuid,
    secondary_contact_id: Uuid,
    unproved_contact_id: Uuid,
    env: TestEnv,
}

impl MatrixRig {
    async fn start() -> Self {
        let env = TestEnv::start().await;
        let tenant = env.tenant("fresh-matrix").await;
        let branch = env.place(tenant, tenant, "branch").await;
        let alice = env.alice(tenant).await;
        let now = env.clock.now();

        let secondary_email = Contact::from(Email::parse(SECONDARY_EMAIL).unwrap());
        let secondary = env
            .pg
            .add_contact(alice.person_id, &secondary_email, now)
            .await
            .unwrap();
        env.pg
            .confirm_contact(alice.person_id, secondary.id, &Occasion::at(now))
            .await
            .unwrap();

        let unproved_email = Contact::from(Email::parse(EXTRA_EMAIL).unwrap());
        let unproved = env
            .pg
            .add_contact(alice.person_id, &unproved_email, now)
            .await
            .unwrap();

        let alice_fresh = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
        let agent_id = Uuid::now_v7();
        let (st, _, created) = send_json(
            &env.app,
            "POST",
            &format!("/v1/auth/agents/{agent_id}"),
            &[(AUTHORIZATION.as_str(), alice_fresh.bearer.as_str())],
            json!({ "name": "Matrix Agent" }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "{created}");

        Self {
            tenant,
            branch,
            agent_id,
            secondary_contact_id: secondary.id,
            unproved_contact_id: unproved.id,
            env,
        }
    }
}

#[tokio::test]
async fn stale_session_is_refused_on_every_sensitive_mutation_even_after_refresh() {
    let rig = MatrixRig::start().await;
    let app = &rig.env.app;
    let bob = rig
        .env
        .member(rig.tenant, BOB, Some(PASSWORD), None, false)
        .await;

    let alice_s1 = login_browser(app, rig.tenant, ALICE, PASSWORD).await;
    let alice_s2 = login_browser(app, rig.tenant, ALICE, PASSWORD).await;
    let bob_sess = login_browser(app, rig.tenant, BOB, PASSWORD).await;
    let fresh_auth = [(AUTHORIZATION.as_str(), alice_s1.bearer.as_str())];

    // Stage in-flight multi-step ceremonies while fresh so we also verify finish/confirm/callback
    // reject once `auth_time` ages past `step_up_max_age`!
    let (st, _, totp_staged) =
        send_json(app, "POST", "/v1/auth/totp/enroll", &fresh_auth, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{totp_staged}");
    let totp_enrollment_id = totp_staged["enrollment_id"].as_str().unwrap().to_owned();
    let totp_secret =
        TotpSecret::from_base32(totp_staged["secret_base32"].as_str().unwrap()).unwrap();

    let (st, _, pk_started) = send_json(
        app,
        "POST",
        "/v1/auth/passkeys/register/start",
        &fresh_auth,
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{pk_started}");
    let pk_challenge_id = pk_started["challenge_id"].as_str().unwrap().to_owned();

    let (st, oauth_hdrs, oauth_started) = send_json(
        app,
        "POST",
        "/v1/auth/oauth/start",
        &fresh_auth,
        json!({
            "tenant_id": rig.tenant,
            "provider_id": "ext_oidc",
            "redirect_uri": "https://app.example.test/cb",
            "scopes": ["openid"],
            "link_current_user": true,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{oauth_started}");
    let oauth_state = oauth_started["state"].as_str().unwrap().to_owned();
    let oauth_cookie = extract_named_cookie_pair(&oauth_hdrs, OAUTH_BROWSER_BINDING_COOKIE);

    // Advance past the 5-minute step-up window and refresh the session.
    // Refresh issues a brand-new access token, yet preserves original `auth_time` / `confirmed_at`.
    rig.env.clock.advance(Duration::minutes(6));
    let stale_s1 = refresh_browser(app, &alice_s1).await;
    let stale_auth = [(AUTHORIZATION.as_str(), stale_s1.bearer.as_str())];

    // 1. Live non-sensitive read still succeeds, and `GET /v1/auth/contacts` degrades to masked.
    assert_me_ok(app, &stale_s1.bearer, "stale refreshed session").await;
    let (st, _, contacts_view) = send_get(app, "/v1/auth/contacts", &stale_auth).await;
    assert_eq!(st, StatusCode::OK, "{contacts_view}");
    for item in contacts_view.as_array().unwrap() {
        assert_eq!(
            item["in_full"], false,
            "stale session must see masked contacts: {item}"
        );
    }

    // 2. Every sensitive mutation route MUST reject the stale refreshed session with 403 step_up_required.
    let new_agent_id = Uuid::now_v7();
    let cases: Vec<(&str, String, Value, &str)> = vec![
        (
            "POST",
            "/v1/auth/contacts/email".to_owned(),
            json!({ "email": "stale-added@example.test" }),
            "contacts add",
        ),
        (
            "POST",
            format!("/v1/auth/contacts/{}/primary", rig.secondary_contact_id),
            json!({}),
            "contacts make primary",
        ),
        (
            "DELETE",
            format!("/v1/auth/contacts/{}", rig.secondary_contact_id),
            json!({}),
            "contacts delete",
        ),
        (
            "POST",
            "/v1/auth/email-otp/start".to_owned(),
            json!({
                "tenant_id": rig.tenant,
                "contact_id": rig.unproved_contact_id,
                "purpose": "address_validation",
            }),
            "email-otp start for own contact_id",
        ),
        (
            "POST",
            "/v1/auth/oauth/start".to_owned(),
            json!({
                "tenant_id": rig.tenant,
                "provider_id": "ext_oidc",
                "redirect_uri": "https://app.example.test/cb",
                "scopes": ["openid"],
                "link_current_user": true,
            }),
            "oauth link start",
        ),
        (
            "POST",
            "/v1/auth/totp/enroll".to_owned(),
            json!({}),
            "totp enroll",
        ),
        (
            "POST",
            "/v1/auth/totp/confirm".to_owned(),
            json!({
                "enrollment_id": totp_enrollment_id,
                "code": totp_code(&rig.env, &totp_secret),
            }),
            "totp confirm staged while fresh",
        ),
        (
            "POST",
            "/v1/auth/passkeys/register/start".to_owned(),
            json!({}),
            "passkey register start",
        ),
        (
            "POST",
            "/v1/auth/passkeys/register/finish".to_owned(),
            json!({
                "challenge_id": pk_challenge_id,
                "label": "Stale Key",
                "credential": {},
            }),
            "passkey register finish started while fresh",
        ),
        (
            "POST",
            "/v1/auth/privacy/erasure".to_owned(),
            json!({ "jurisdiction": "gdpr_art17" }),
            "privacy erasure request",
        ),
        (
            "POST",
            "/v1/auth/logout".to_owned(),
            json!({ "revoke_all_sessions": true }),
            "logout revoke_all_sessions",
        ),
        (
            "POST",
            "/v1/auth/logout".to_owned(),
            json!({ "session_id": alice_s2.session_id }),
            "logout revoking own sibling session",
        ),
        (
            "POST",
            "/v1/auth/logout".to_owned(),
            json!({ "session_id": bob_sess.session_id }),
            "admin logout revoking another user session",
        ),
        (
            "GET",
            "/v1/auth/agents".to_owned(),
            json!({}),
            "list org agents",
        ),
        (
            "POST",
            format!("/v1/auth/agents/{new_agent_id}"),
            json!({ "name": "Stale Agent" }),
            "add agent",
        ),
        (
            "POST",
            format!("/v1/auth/agents/{}/disable", rig.agent_id),
            json!({}),
            "disable agent",
        ),
        (
            "POST",
            format!("/v1/auth/agents/{}/enable", rig.agent_id),
            json!({}),
            "enable agent",
        ),
    ];

    for (method, path, body, label) in cases {
        assert_step_up_required(app, method, &path, &stale_auth, body, label).await;
    }

    // OAuth LinkAccount callback with valid browser cookie + stale session -> 403 step_up_required.
    let oauth_cb_headers = [
        (AUTHORIZATION.as_str(), stale_s1.bearer.as_str()),
        (COOKIE.as_str(), oauth_cookie.as_str()),
    ];
    assert_step_up_required(
        app,
        "POST",
        "/v1/auth/oauth/callback",
        &oauth_cb_headers,
        json!({
            "state": oauth_state,
            "code": "stale-auth-code",
            "redirect_uri": "https://app.example.test/cb",
        }),
        "oauth link callback after session turned stale",
    )
    .await;

    // 3. Every `ConfirmationRule::Person` module permission checked via `require_access` refuses stale sessions.
    let access_app = Router::new()
        .route("/{permission}/{place}", get(check_permission))
        .with_state(Arc::clone(&rig.env.state));
    for (perm, place) in [
        (auth::MEMBERS_MANAGE, rig.tenant),
        (auth::MEMBERS_RECOVER, rig.tenant),
        (auth::ROLES_EDIT, rig.tenant),
        (auth::ROLES_ASSIGN, rig.branch),
        (auth::PLACES_MANAGE, rig.branch),
        (auth::AGENTS_MANAGE, rig.tenant),
        (auth::SERVICES_MANAGE, rig.tenant),
    ] {
        assert_step_up_required(
            &access_app,
            "GET",
            &format!("/{perm}/{place}"),
            &stale_auth,
            json!({}),
            perm,
        )
        .await;
    }

    // 4. Zero side effects from every refused call above:
    //    - Alice's TOTP is still not active
    //    - All 3 sessions (`stale_s1`, `alice_s2`, `bob_sess`) are still live
    //    - `new_agent_id` was not created and `rig.agent_id` is still active
    let alice_member = rig
        .env
        .pg
        .find_by_contact(&Contact::from(Email::parse(ALICE).unwrap()))
        .await
        .unwrap()
        .unwrap();
    assert!(
        rig.env
            .pg
            .get_active_totp(alice_member.person_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_me_ok(app, &stale_s1.bearer, "alice stale_s1").await;
    assert_me_ok(app, &alice_s2.bearer, "alice sibling s2").await;
    assert_me_ok(app, &bob_sess.bearer, "bob session").await;
    let agents = rig.env.pg.agents_of(rig.tenant).await.unwrap();
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].row.id, rig.agent_id);
    assert_eq!(agents[0].row.status, AgentStatus::Active);

    // 5. Signing out OWN current session MUST still succeed even when stale.
    let (st, _, own_logout) =
        send_json(app, "POST", "/v1/auth/logout", &stale_auth, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{own_logout}");
    assert_eq!(own_logout["revoked"], true);

    // 6. Fresh login of Alice CAN revoke both her own sibling session AND Bob's session (admin).
    let alice_fresh = login_browser(app, rig.tenant, ALICE, PASSWORD).await;
    let fresh_hdr = [(AUTHORIZATION.as_str(), alice_fresh.bearer.as_str())];
    for target in [&alice_s2.session_id, &bob_sess.session_id] {
        let (st, _, body) = send_json(
            app,
            "POST",
            "/v1/auth/logout",
            &fresh_hdr,
            json!({ "session_id": target }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "fresh revoke {target}: {body}");
        assert_eq!(body["revoked"], true, "fresh revoke {target}: {body}");
    }
    let _ = bob;
}

#[tokio::test]
async fn fresh_password_only_session_is_refused_once_mfa_is_enrolled() {
    let rig = MatrixRig::start().await;
    let app = &rig.env.app;

    // Session A and Session B both sign in with password only (`amr = ["pwd"]`) while fresh.
    let sess_a = login_browser(app, rig.tenant, ALICE, PASSWORD).await;
    let sess_b = login_browser(app, rig.tenant, ALICE, PASSWORD).await;

    // Enroll TOTP from Session A: Alice now has active TOTP, while Session B's `amr` is still `["pwd"]`
    // and only 31 seconds old (fresh `auth_time`, NO verified MFA!).
    let (secret, _) = enroll_totp(&rig.env, &sess_a.bearer).await;
    rig.env.clock.advance(Duration::seconds(31));

    let pwd_only = [(AUTHORIZATION.as_str(), sess_b.bearer.as_str())];
    for (method, path, body, label) in [
        (
            "POST",
            "/v1/auth/contacts/email",
            json!({ "email": "mfa-gate@example.test" }),
            "contacts add without mfa",
        ),
        (
            "POST",
            "/v1/auth/totp/enroll",
            json!({}),
            "totp enroll without mfa",
        ),
        (
            "POST",
            "/v1/auth/passkeys/register/start",
            json!({}),
            "passkey register start without mfa",
        ),
        (
            "POST",
            "/v1/auth/privacy/erasure",
            json!({ "jurisdiction": "gdpr_art17" }),
            "erasure without mfa",
        ),
        (
            "POST",
            "/v1/auth/logout",
            json!({ "revoke_all_sessions": true }),
            "logout all without mfa",
        ),
        (
            "POST",
            "/v1/auth/logout",
            json!({ "session_id": sess_a.session_id }),
            "logout sibling without mfa",
        ),
        (
            "POST",
            &format!("/v1/auth/agents/{}/disable", rig.agent_id),
            json!({}),
            "disable agent without mfa",
        ),
    ] {
        assert_step_up_required(app, method, path, &pwd_only, body, label).await;
    }

    // Complete password + TOTP sign-in -> fresh MFA session (`amr = ["pwd", "totp"]`) succeeds.
    let (st, _, challenge) = send_json(
        app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": rig.tenant,
            "identifier": ALICE,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{challenge}");
    let (st, _, mfa_login) = send_json(
        app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": challenge["mfa_challenge_id"],
            "code": totp_code(&rig.env, &secret),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{mfa_login}");
    let mfa_bearer = format!("Bearer {}", mfa_login["access_token"].as_str().unwrap());
    let mfa_hdr = [(AUTHORIZATION.as_str(), mfa_bearer.as_str())];

    let (st, _, body) = send_json(
        app,
        "POST",
        "/v1/auth/logout",
        &mfa_hdr,
        json!({ "session_id": sess_b.session_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["revoked"], true);
}

#[tokio::test]
async fn confirmed_delegation_and_result_require_fresh_auth_while_routine_delegation_does_not() {
    let rig = MatrixRig::start().await;
    let app = &rig.env.app;
    let bob = rig
        .env
        .member(rig.tenant, BOB, Some(PASSWORD), None, false)
        .await;
    rig.env
        .give(
            &bob,
            &[APPROVED_PERM, ROUTINE_PERM, auth::WORK_DELEGATE],
            rig.branch,
        )
        .await;

    let bob_sess = login_browser(app, rig.tenant, BOB, PASSWORD).await;
    let subject = |id: &str| json!({ "place_id": rig.branch, "kind": "case", "id": id });
    let state_key = |byte: u8| format!("{byte:02x}").repeat(32);

    // While fresh: delegating `resources:approve` (`ConfirmationRule::Person`) and accepting a
    // result for it both succeed.
    let fresh_hdr = [(AUTHORIZATION.as_str(), bob_sess.bearer.as_str())];
    let (st, _, delegated) = send_json(
        app,
        "POST",
        "/v1/auth/work/delegations",
        &fresh_hdr,
        json!({
            "id": Uuid::now_v7(),
            "subject": subject("fresh-case"),
            "agent_id": rig.agent_id,
            "permissions": [APPROVED_PERM],
            "expires_at": "2099-01-01T00:00:00Z",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{delegated}");

    let (st, _, receipt) = send_json(
        app,
        "POST",
        "/v1/auth/work/results",
        &fresh_hdr,
        json!({
            "subject": subject("result-case"),
            "permission": APPROVED_PERM,
            "command": state_key(1),
            "result": state_key(2),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{receipt}");

    // Advance past `step_up_max_age` and refresh.
    rig.env.clock.advance(Duration::minutes(6));
    let stale_bob = refresh_browser(app, &bob_sess).await;
    let stale_hdr = [(AUTHORIZATION.as_str(), stale_bob.bearer.as_str())];

    // Stale session CANNOT delegate or accept results for `resources:approve` (`ConfirmationRule::Person`).
    assert_step_up_required(
        app,
        "POST",
        "/v1/auth/work/delegations",
        &stale_hdr,
        json!({
            "id": Uuid::now_v7(),
            "subject": subject("stale-case"),
            "agent_id": rig.agent_id,
            "permissions": [APPROVED_PERM],
            "expires_at": "2099-01-01T00:00:00Z",
        }),
        "delegate confirmed permission while stale",
    )
    .await;
    assert_step_up_required(
        app,
        "POST",
        "/v1/auth/work/results",
        &stale_hdr,
        json!({
            "subject": subject("stale-result-case"),
            "permission": APPROVED_PERM,
            "command": state_key(3),
            "result": state_key(4),
        }),
        "accept result for confirmed permission while stale",
    )
    .await;

    // Routine `resources:write` (`ConfirmationRule::NotNeeded`) still delegates smoothly.
    let (st, _, routine) = send_json(
        app,
        "POST",
        "/v1/auth/work/delegations",
        &stale_hdr,
        json!({
            "id": Uuid::now_v7(),
            "subject": subject("routine-case"),
            "agent_id": rig.agent_id,
            "permissions": [ROUTINE_PERM],
            "expires_at": "2099-01-01T00:00:00Z",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "{routine}");
}

#[tokio::test]
async fn step_up_boundary_allows_within_max_age_and_refuses_past_max_age() {
    let rig = MatrixRig::start().await;
    let app = &rig.env.app;
    let s1 = login_browser(app, rig.tenant, ALICE, PASSWORD).await;
    let s2 = login_browser(app, rig.tenant, ALICE, PASSWORD).await;
    let s3 = login_browser(app, rig.tenant, ALICE, PASSWORD).await;

    // Just inside `step_up_max_age` (299s, clear of PostgreSQL microsecond truncation): still fresh.
    rig.env.clock.advance(Duration::seconds(299));
    let auth = [(AUTHORIZATION.as_str(), s1.bearer.as_str())];
    let (st, _, body) = send_json(
        app,
        "POST",
        "/v1/auth/logout",
        &auth,
        json!({ "session_id": s2.session_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "at 299s within 300s window: {body}");
    assert_eq!(body["revoked"], true);

    // One second past `step_up_max_age` (301s): refused with `403 step_up_required` and `s3` stays live.
    rig.env.clock.advance(Duration::seconds(2));
    assert_step_up_required(
        app,
        "POST",
        "/v1/auth/logout",
        &auth,
        json!({ "session_id": s3.session_id }),
        "301s boundary sibling logout",
    )
    .await;
    assert_step_up_required(
        app,
        "POST",
        "/v1/auth/contacts/email",
        &auth,
        json!({ "email": "boundary@example.test" }),
        "301s boundary contacts add",
    )
    .await;
    assert_me_ok(app, &s3.bearer, "s3 after 301s refusal").await;
}

#[tokio::test]
async fn service_principal_is_rejected_from_human_fresh_auth_mutations() {
    let rig = MatrixRig::start().await;
    let app = &rig.env.app;
    let svc_id = Uuid::now_v7();
    rig.env
        .pg
        .add_service(
            rig.tenant,
            KeyActor::System,
            NewService {
                id: svc_id,
                client_id: "fresh-svc".to_owned(),
                name: "Fresh Service".to_owned(),
                audiences: BTreeSet::from([AUDIENCE.to_owned()]),
            },
            &rig.env.clock,
        )
        .await
        .unwrap();
    let issued = rig
        .env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Service {
                    organization: rig.tenant,
                    service: svc_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &rig.env.clock,
        )
        .await
        .unwrap();
    let key_bearer = format!("Bearer {}", issued.key.text.expose_secret());

    let (st, _, tok) = send_json(
        app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), key_bearer.as_str())],
        json!({ "audience": AUDIENCE }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{tok}");
    let svc_bearer = format!("Bearer {}", tok["access_token"].as_str().unwrap());
    let svc_auth = [(AUTHORIZATION.as_str(), svc_bearer.as_str())];

    for (method, path, body) in [
        (
            "POST",
            "/v1/auth/contacts/email",
            json!({ "email": "svc@example.test" }),
        ),
        (
            "POST",
            &format!("/v1/auth/contacts/{}/primary", rig.secondary_contact_id),
            json!({}),
        ),
        (
            "DELETE",
            &format!("/v1/auth/contacts/{}", rig.secondary_contact_id),
            json!({}),
        ),
        ("POST", "/v1/auth/totp/enroll", json!({})),
        ("POST", "/v1/auth/passkeys/register/start", json!({})),
        (
            "POST",
            "/v1/auth/privacy/erasure",
            json!({ "jurisdiction": "gdpr_art17" }),
        ),
        ("POST", "/v1/auth/logout", json!({})),
        (
            "POST",
            "/v1/auth/oauth/start",
            json!({
                "tenant_id": rig.tenant,
                "provider_id": "ext_oidc",
                "redirect_uri": "https://app.example.test/cb",
                "scopes": ["openid"],
                "link_current_user": true,
            }),
        ),
    ] {
        let (st, _, resp) = send_json(app, method, path, &svc_auth, body).await;
        assert_eq!(
            st,
            StatusCode::FORBIDDEN,
            "service on {method} {path}: {resp}"
        );
        assert_eq!(
            resp["error"], "interactive_principal_required",
            "service on {method} {path}: {resp}"
        );
    }
}
