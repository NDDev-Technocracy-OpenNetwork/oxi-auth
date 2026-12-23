//! Multi-replica concurrency and soak tests on one real PostgreSQL 19 database and one Valkey 9:
//! - parallel refresh races (grace-window repeats, exact late-retry cap, stale-token theft closure),
//! - immediate cross-replica visibility of session, password, invitation, and delegation revocations,
//! - high-concurrency load (24 parallel tasks) mixing refusals, audit log reads/writes, contacts,
//!   and consents with zero HTTP 500s and zero PostgreSQL deadlocks (`40P01`),
//! - live JWKS signing key rotation on Replica A verified via Replica B and `LocalJwksPrincipal`.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration as StdDuration, Instant as StdInstant};

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, COOKIE};
use axum::middleware::{self, Next};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use oxi_auth_axum::OAUTH_BROWSER_BINDING_COOKIE;
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{
    ActionCode, AuditAbout, AuditActor, AuditEntry, AuditQuery, AuditResult,
};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::consent::{
    Code, Demand, DocumentKey, Language, NewVersion, Text, TextDigest, TextLink, VersionLabel,
    Weight, WhoseWord, WithdrawalRule,
};
use oxi_auth_core::contact::Email;
use oxi_auth_core::delegation::{
    Asker, CommandKey, RejectionAnswer, ResultCommand, StateKey, SubjectName,
};
use oxi_auth_core::dto::AuditPageResponse;
use oxi_auth_core::invitation::{NewInvitation, new_invitation_token};
use oxi_auth_core::keys::{
    Ed25519KeyPair, Ed25519KeyRing, KeyDomain, SIGNING_START_DELAY_SECS, sync_key_ring,
};
use oxi_auth_core::oauth::OAuthFlowIntent;
use oxi_auth_core::ports::{
    AuditStore, ByServer, ConsentPolicy, ConsentStore, ContactStore, DelegationStore,
    InvitationStore, KeyMetadataStore, Representation,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_pg::PgAuthStore;
use oxi_auth_pg::store::record_audit_entry;
use oxi_auth_verify::{AccessPolicy, PrincipalKind, TokenVerifier};
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Barrier, oneshot};
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{
    ALICE, AUDIENCE, EnvOptions, ISSUER, LimitStore, PASSWORD, Replica, TestAuthBuilder, TestEnv,
    code_in, letter_to, send_get, send_json, sign_in,
};

const BOB: &str = "bob@example.test";
const CAROL: &str = "carol@example.test";
const DAVE: &str = "dave@example.test";
const WORK: &str = "resources:write";
const NEW_PASSWORD: &str = "silver cedar lantern over quiet stream";

/// Two live `oxi-auth-axum` replicas sharing one PostgreSQL 19 database and one Valkey 9.
/// `env` is listed last so its ephemeral database drops strictly after `replica_b` closes.
struct TwoReplicas {
    replica_b: Replica,
    env: TestEnv,
}

impl TwoReplicas {
    async fn start(tenant_connections: u32, identity_connections: u32) -> Self {
        let env = TestEnv::start_with(EnvOptions {
            tenant_connections,
            identity_connections,
            limits: LimitStore::SharedValkey,
        })
        .await;
        let replica_b = env.second_replica().await;
        Self { replica_b, env }
    }

    fn replica_a(&self) -> Router {
        self.env.app.clone()
    }

    fn replica_b(&self) -> Router {
        self.replica_b.app.clone()
    }

    async fn pg_deadlocks(&self) -> i64 {
        database_deadlocks(self.env.tenant_dsn()).await
    }
}

async fn database_deadlocks(dsn: &str) -> i64 {
    let mut conn = PgConnection::connect(dsn)
        .await
        .expect("connect to inspect pg_stat_database");
    let count: i64 = sqlx::query_scalar(
        "SELECT COALESCE(deadlocks, 0) FROM pg_stat_database WHERE datname = current_database()",
    )
    .fetch_one(&mut conn)
    .await
    .expect("read pg_stat_database.deadlocks");
    conn.close().await.expect("close stats connection");
    count
}

#[derive(Clone, Debug)]
struct AppSession {
    bearer: String,
    refresh: String,
    session_id: Uuid,
}

impl AppSession {
    fn from_body(body: &Value) -> Self {
        let field = |name: &str| body[name].as_str().unwrap_or_else(|| panic!("{body}"));
        Self {
            bearer: format!("Bearer {}", field("access_token")),
            refresh: field("refresh_token").to_owned(),
            session_id: field("session_id").parse().unwrap(),
        }
    }

    async fn sign_in(app: &Router, tenant: Uuid, email: &str, password: &str) -> Self {
        let body = json!({
            "tenant_id": tenant,
            "identifier": email,
            "password": password,
            "client": "app",
        });
        let (status, _, answer) = send_json(app, "POST", "/v1/auth/login", &[], body).await;
        assert_eq!(status, StatusCode::OK, "app sign-in failed: {answer}");
        Self::from_body(&answer)
    }

    async fn try_refresh(&self, app: &Router) -> (StatusCode, Value) {
        let body = json!({ "refresh_token": self.refresh });
        let (status, _, answer) = send_json(app, "POST", "/v1/auth/refresh", &[], body).await;
        (status, answer)
    }

    async fn me_status(&self, app: &Router) -> (StatusCode, Value) {
        let headers = [(AUTHORIZATION.as_str(), self.bearer.as_str())];
        let (status, _, answer) = send_get(app, "/v1/auth/me", &headers).await;
        (status, answer)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_refresh_race_and_theft_closure_across_two_replicas() {
    let cluster = TwoReplicas::start(12, 8).await;
    let tenant = cluster.env.tenant("refresh-soak").await;
    cluster.env.alice(tenant).await;

    let app_a = cluster.replica_a();
    let app_b = cluster.replica_b();

    // Phase A: 20 simultaneous refresh requests with the same token across Replica A and Replica B
    // within the 10-second grace window -> zero 500s, one rotation, all 20 receive the same token.
    let initial = AppSession::sign_in(&app_a, tenant, ALICE, PASSWORD).await;
    let barrier = Arc::new(Barrier::new(20));
    let mut handles = Vec::with_capacity(20);
    for idx in 0..20 {
        let app = if idx % 2 == 0 {
            app_a.clone()
        } else {
            app_b.clone()
        };
        let token = initial.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            token.try_refresh(&app).await
        }));
    }
    let mut rotated = Vec::with_capacity(20);
    for handle in handles {
        let (status, body) = handle.await.unwrap();
        assert!(
            !status.is_server_error(),
            "unexpected 5xx during grace refresh race: {status} {body}"
        );
        assert_eq!(status, StatusCode::OK, "expected 200 OK: {body}");
        rotated.push(AppSession::from_body(&body));
    }
    let first_rotated = rotated[0].clone();
    assert_ne!(first_rotated.refresh, initial.refresh);
    assert_eq!(first_rotated.session_id, initial.session_id);
    for item in &rotated {
        assert_eq!(item.refresh, first_rotated.refresh);
        assert_eq!(item.session_id, initial.session_id);
    }
    assert_eq!(first_rotated.me_status(&app_a).await.0, StatusCode::OK);
    assert_eq!(first_rotated.me_status(&app_b).await.0, StatusCode::OK);

    // Phase B: after the 10-second grace window, 16 concurrent retries with the old token hit the
    // exact 3-retry cap: 3 succeed with the same rotated token, the 4th triggers theft closure,
    // and the remaining 12 see the closed session -> zero 500s, session family dead on both.
    cluster.env.clock.advance(Duration::seconds(30));
    let retry_barrier = Arc::new(Barrier::new(16));
    let mut retry_handles = Vec::with_capacity(16);
    for idx in 0..16 {
        let app = if idx % 2 == 0 {
            app_a.clone()
        } else {
            app_b.clone()
        };
        let token = initial.clone();
        let barrier = Arc::clone(&retry_barrier);
        retry_handles.push(tokio::spawn(async move {
            barrier.wait().await;
            token.try_refresh(&app).await
        }));
    }
    let mut ok_count = 0usize;
    let mut refused_count = 0usize;
    for handle in retry_handles {
        let (status, body) = handle.await.unwrap();
        assert!(
            !status.is_server_error(),
            "unexpected 5xx during late-retry race: {status} {body}"
        );
        match status {
            StatusCode::OK => {
                let renewed = AppSession::from_body(&body);
                assert_eq!(renewed.refresh, first_rotated.refresh);
                ok_count += 1;
            }
            StatusCode::UNAUTHORIZED => {
                assert_eq!(body["error"], "invalid_session", "{body}");
                refused_count += 1;
            }
            other => panic!("unexpected status in late-retry race: {other} {body}"),
        }
    }
    assert_eq!(ok_count, 3, "exact 3 late retries allowed before theft");
    assert_eq!(refused_count, 13, "remaining 13 must be refused");

    // Entire session family is closed immediately on both replicas.
    for app in [&app_a, &app_b] {
        let (st, body) = first_rotated.me_status(app).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("invalid_session"))
        );
        let (st, body) = first_rotated.try_refresh(app).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("invalid_session"))
        );
    }
    let events = cluster
        .env
        .pg
        .read_audit(tenant, AuditQuery::new(AuditAbout::Everything, 100))
        .await
        .unwrap();
    let s1_thefts: Vec<_> = events
        .iter()
        .filter(|e| {
            e.action == "auth.refresh_token_reused" && e.session_id == Some(initial.session_id)
        })
        .collect();
    assert_eq!(
        s1_thefts.len(),
        1,
        "expected exactly 1 theft event for s1: {s1_thefts:?}"
    );

    // Phase C: stale-token (2 steps behind) parallel theft race across Replica A and Replica B.
    let s2_r0 = AppSession::sign_in(&app_b, tenant, ALICE, PASSWORD).await;
    let (st, body) = s2_r0.try_refresh(&app_a).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let s2_r1 = AppSession::from_body(&body);
    let (st, body) = s2_r1.try_refresh(&app_b).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let s2_r2 = AppSession::from_body(&body);
    assert_ne!(s2_r2.refresh, s2_r1.refresh);

    let theft_barrier = Arc::new(Barrier::new(16));
    let mut theft_handles = Vec::with_capacity(16);
    for idx in 0..16 {
        let app = if idx % 2 == 0 {
            app_a.clone()
        } else {
            app_b.clone()
        };
        let stolen = s2_r0.clone();
        let barrier = Arc::clone(&theft_barrier);
        theft_handles.push(tokio::spawn(async move {
            barrier.wait().await;
            stolen.try_refresh(&app).await
        }));
    }
    for handle in theft_handles {
        let (status, body) = handle.await.unwrap();
        assert!(
            !status.is_server_error(),
            "unexpected 5xx during stale-token theft race: {status} {body}"
        );
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body["error"], "invalid_session", "{body}");
    }
    for app in [&app_a, &app_b] {
        let (st, body) = s2_r2.me_status(app).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("invalid_session"))
        );
        let (st, body) = s2_r2.try_refresh(app).await;
        assert_eq!(
            (st, &body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("invalid_session"))
        );
    }

    let events = cluster
        .env
        .pg
        .read_audit(tenant, AuditQuery::new(AuditAbout::Everything, 100))
        .await
        .unwrap();
    let s2_thefts: Vec<_> = events
        .iter()
        .filter(|e| {
            e.action == "auth.refresh_token_reused" && e.session_id == Some(s2_r0.session_id)
        })
        .collect();
    assert_eq!(
        s2_thefts.len(),
        1,
        "expected exactly 1 theft event for s2: {s2_thefts:?}"
    );
    assert_eq!(s2_thefts[0].reason.as_deref(), Some("old_token"));
    assert_eq!(
        cluster.pg_deadlocks().await,
        0,
        "PostgreSQL deadlocks detected"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocations_on_replica_a_are_immediately_visible_on_replica_b() {
    let cluster = TwoReplicas::start(8, 6).await;
    let tenant = cluster.env.tenant("revocations-soak").await;
    let branch = cluster.env.place(tenant, tenant, "branch").await;
    let alice = cluster.env.alice(tenant).await;
    let bob = cluster
        .env
        .member(tenant, BOB, Some(PASSWORD), None, false)
        .await;
    cluster
        .env
        .give(
            &bob,
            &[WORK, "auth.work.delegate", "auth.receipts.view"],
            branch,
        )
        .await;

    let app_a = cluster.replica_a();
    let app_b = cluster.replica_b();

    // 1. Session logout on Replica A -> immediately rejected on Replica B (0 stale responses).
    let session_1 = AppSession::sign_in(&app_a, tenant, ALICE, PASSWORD).await;
    assert_eq!(session_1.me_status(&app_a).await.0, StatusCode::OK);
    assert_eq!(session_1.me_status(&app_b).await.0, StatusCode::OK);

    let (st, _, body) = send_json(
        &app_a,
        "POST",
        "/v1/auth/logout",
        &[(AUTHORIZATION.as_str(), session_1.bearer.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "logout on A failed: {body}");

    let (st, body) = session_1.me_status(&app_b).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_session"))
    );
    let (st, body) = session_1.try_refresh(&app_b).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_session"))
    );

    // 2. Password reset on Replica A -> immediately invalidates Replica B sessions & old password.
    let session_2 = AppSession::sign_in(&app_b, tenant, ALICE, PASSWORD).await;
    assert_eq!(session_2.me_status(&app_a).await.0, StatusCode::OK);
    assert_eq!(session_2.me_status(&app_b).await.0, StatusCode::OK);

    let (st, _, started) = send_json(
        &app_a,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({ "tenant_id": tenant, "email": ALICE, "purpose": "account_recovery" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "otp start failed: {started}");
    let code = code_in(&letter_to(&cluster.env, ALICE).await);
    let (st, _, verified) = send_json(
        &app_a,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": started["challenge_id"],
            "purpose": "account_recovery",
            "code": code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "otp verify failed: {verified}");
    let recovery_token = verified["recovery_token"].as_str().unwrap();

    let (st, _, body) = send_json(
        &app_a,
        "POST",
        "/v1/auth/recovery/password",
        &[],
        json!({ "recovery_token": recovery_token, "new_password": NEW_PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "password reset failed: {body}");

    // Immediately verify zero stale responses on Replica B.
    let (st, body) = session_2.me_status(&app_b).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_session"))
    );
    let (st, body) = session_2.try_refresh(&app_b).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::UNAUTHORIZED, &json!("invalid_session"))
    );
    let (st, _, _) = send_json(
        &app_b,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "old password must fail on B");
    let fresh_alice = AppSession::sign_in(&app_b, tenant, ALICE, NEW_PASSWORD).await;
    assert_eq!(fresh_alice.me_status(&app_a).await.0, StatusCode::OK);

    // 3. Invitation revocation on Replica A -> immediately refused on Replica B.
    let role_id = cluster.env.role(tenant, &["resources:read"]).await;
    let now = cluster.env.clock.now();
    let (raw_revoked_tok, revoked_hash) = new_invitation_token();
    let inv_1 = NewInvitation {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        place_id: branch,
        email: Email::parse("revoked-invitee@example.test").unwrap(),
        locale: Some("en".to_owned()),
        role_id,
        requires_second_factor: false,
        token_hash: revoked_hash,
        invited_by: alice.membership_id,
        expires_at: now + Duration::hours(24),
    };
    cluster
        .env
        .pg
        .invite(ByServer, inv_1.clone(), now)
        .await
        .unwrap();
    cluster
        .env
        .pg
        .revoke_invitation(tenant, inv_1.id, now)
        .await
        .unwrap();

    assert!(
        cluster
            .replica_b
            .pg
            .open_invitations(tenant, now)
            .await
            .unwrap()
            .is_empty(),
        "Replica B must not see revoked invitation"
    );
    let bind_1 = "multi-replica-oauth-bind-1";
    let cookie_1 = format!("{OAUTH_BROWSER_BINDING_COOKIE}={bind_1}");
    cluster
        .env
        .put_oauth_state(tenant, "mr_revoked_state_1", bind_1, OAuthFlowIntent::Login)
        .await;
    let (st, _, cb_body) = send_json(
        &app_b,
        "POST",
        "/v1/auth/oauth/callback",
        &[(COOKIE.as_str(), cookie_1.as_str())],
        json!({
            "state": "mr_revoked_state_1",
            "code": "ext-auth-code-1",
            "redirect_uri": "https://app.example.test/cb",
            "invite_token": raw_revoked_tok.expose_secret(),
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "revoked invitation must fail on Replica B: {cb_body}"
    );
    assert_eq!(cb_body["error"], "access_denied", "{cb_body}");

    // Also race invitation revocation on Replica A against OAuth acceptance on Replica B.
    let (raw_race_tok, race_hash) = new_invitation_token();
    let inv_2 = NewInvitation {
        id: Uuid::now_v7(),
        tenant_id: tenant,
        place_id: branch,
        email: Email::parse("raced-invitee@example.test").unwrap(),
        locale: Some("en".to_owned()),
        role_id,
        requires_second_factor: false,
        token_hash: race_hash,
        invited_by: alice.membership_id,
        expires_at: now + Duration::hours(24),
    };
    cluster
        .env
        .pg
        .invite(ByServer, inv_2.clone(), now)
        .await
        .unwrap();
    let bind_2 = "multi-replica-oauth-bind-2";
    let cookie_2 = format!("{OAUTH_BROWSER_BINDING_COOKIE}={bind_2}");
    cluster
        .env
        .put_oauth_state(tenant, "mr_raced_state_2", bind_2, OAuthFlowIntent::Login)
        .await;

    let inv_barrier = Arc::new(Barrier::new(2));
    let pg_a = cluster.env.pg.clone();
    let inv_id = inv_2.id;
    let b1 = Arc::clone(&inv_barrier);
    let revoke_task = tokio::spawn(async move {
        b1.wait().await;
        pg_a.revoke_invitation(tenant, inv_id, now).await
    });
    let app_b_cb = app_b.clone();
    let raw_secret = raw_race_tok.expose_secret().to_owned();
    let b2 = Arc::clone(&inv_barrier);
    let accept_task = tokio::spawn(async move {
        b2.wait().await;
        send_json(
            &app_b_cb,
            "POST",
            "/v1/auth/oauth/callback",
            &[(COOKIE.as_str(), cookie_2.as_str())],
            json!({
                "state": "mr_raced_state_2",
                "code": "ext-auth-code-1",
                "redirect_uri": "https://app.example.test/cb",
                "invite_token": raw_secret,
            }),
        )
        .await
    });
    let revoke_res = revoke_task.await.unwrap();
    let (cb_status, _, cb_body) = accept_task.await.unwrap();
    assert!(
        !cb_status.is_server_error(),
        "unexpected 5xx in invite revoke/accept race: {cb_status} {cb_body}"
    );
    match revoke_res {
        Ok(()) => {
            assert_eq!(
                cb_status,
                StatusCode::FORBIDDEN,
                "revocation won so acceptance must be refused: {cb_body}"
            );
        }
        Err(AuthError::NotFound(_)) => {
            assert_eq!(
                cb_status,
                StatusCode::OK,
                "acceptance won so callback must succeed: {cb_body}"
            );
        }
        Err(other) => panic!("unexpected revoke_invitation error: {other}"),
    }

    // 4. Delegation revocation & agent disable on Replica A -> immediate fencing on Replica B.
    let bob_bearer = sign_in(&app_a, tenant, BOB, PASSWORD).await.bearer;
    let agent_id = Uuid::now_v7();
    let (st, _, body) = send_json(
        &app_a,
        "POST",
        &format!("/v1/auth/agents/{agent_id}"),
        &[(AUTHORIZATION.as_str(), fresh_alice.bearer.as_str())],
        json!({ "name": "Soak Agent" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "register agent failed: {body}");

    let subject_json = json!({ "place_id": branch, "kind": "trial", "id": "soak-run-1" });
    let subject_name = SubjectName {
        place: branch,
        kind: "trial".to_owned(),
        id: "soak-run-1".to_owned(),
    };
    let (st, _, del_1) = send_json(
        &app_a,
        "POST",
        "/v1/auth/work/delegations",
        &[(AUTHORIZATION.as_str(), bob_bearer.as_str())],
        json!({
            "id": Uuid::now_v7(),
            "subject": subject_json,
            "agent_id": agent_id,
            "permissions": [WORK],
            "expires_at": "2099-01-01T00:00:00Z",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "delegate failed: {del_1}");
    let del_1_id = Uuid::parse_str(del_1["id"].as_str().unwrap()).unwrap();
    let asker_1 = Asker::Agent {
        agent: agent_id,
        delegation: del_1_id,
        generation: del_1["generation"].as_i64().unwrap(),
    };

    // Replica B sees the active delegation and accepts receipt 1.
    cluster
        .replica_b
        .pg
        .may_work(tenant, subject_name.clone(), WORK, asker_1.clone())
        .await
        .expect("Replica B must see active delegation");
    let cmd_1 = ResultCommand {
        key: CommandKey::from([0x11; 32]),
        parent: None,
        result: StateKey::from([0x22; 32]),
    };
    let receipt_1 = cluster
        .replica_b
        .pg
        .accept_result(tenant, subject_name.clone(), WORK, cmd_1, asker_1.clone())
        .await
        .expect("Replica B accept receipt #1");
    assert_eq!(receipt_1.value.number, 1);

    // Revoke delegation on Replica A -> Replica B immediately fences the agent.
    let (st, _, body) = send_json(
        &app_a,
        "POST",
        &format!("/v1/auth/work/delegations/{del_1_id}/revoke"),
        &[(AUTHORIZATION.as_str(), bob_bearer.as_str())],
        json!({ "subject": subject_json, "generation": 1 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "revoke delegation failed: {body}");

    let check_b = cluster
        .replica_b
        .pg
        .may_work(tenant, subject_name.clone(), WORK, asker_1.clone())
        .await;
    assert!(
        matches!(&check_b, Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive),
        "Replica B must immediately fence revoked delegation: {check_b:?}"
    );
    let stale_cmd = ResultCommand {
        key: CommandKey::from([0x33; 32]),
        parent: Some(oxi_auth_core::delegation::AcceptedState {
            number: 1,
            state: StateKey::from([0x22; 32]),
        }),
        result: StateKey::from([0x44; 32]),
    };
    let submit_b = cluster
        .replica_b
        .pg
        .accept_result(tenant, subject_name.clone(), WORK, stale_cmd, asker_1)
        .await;
    assert!(
        matches!(&submit_b, Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive),
        "Replica B must refuse work submission after revocation: {submit_b:?}"
    );

    // Re-delegate generation 2 on Replica B, then disable agent on Replica A -> fenced on B.
    let (st, _, del_2) = send_json(
        &app_b,
        "POST",
        "/v1/auth/work/delegations",
        &[(AUTHORIZATION.as_str(), bob_bearer.as_str())],
        json!({
            "id": Uuid::now_v7(),
            "subject": subject_json,
            "agent_id": agent_id,
            "permissions": [WORK],
            "expires_at": "2099-01-01T00:00:00Z",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "delegate gen 2 failed: {del_2}");
    let asker_2 = Asker::Agent {
        agent: agent_id,
        delegation: Uuid::parse_str(del_2["id"].as_str().unwrap()).unwrap(),
        generation: del_2["generation"].as_i64().unwrap(),
    };
    cluster
        .replica_b
        .pg
        .may_work(tenant, subject_name.clone(), WORK, asker_2.clone())
        .await
        .expect("gen 2 active before disable");

    let (st, _, body) = send_json(
        &app_a,
        "POST",
        &format!("/v1/auth/agents/{agent_id}/disable"),
        &[(AUTHORIZATION.as_str(), fresh_alice.bearer.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "disable agent failed: {body}");

    let after_disable = cluster
        .replica_b
        .pg
        .may_work(tenant, subject_name, WORK, asker_2)
        .await;
    assert!(
        matches!(&after_disable, Err(AuthError::WorkRefused(r)) if r.for_caller() == RejectionAnswer::DelegationInactive),
        "Replica B must immediately fence disabled agent: {after_disable:?}"
    );
    assert_eq!(
        cluster.pg_deadlocks().await,
        0,
        "PostgreSQL deadlocks detected"
    );
}

#[derive(Clone)]
struct SoakConsentPolicy;

fn doc_key(code: &str, organization: Option<Uuid>) -> DocumentKey {
    DocumentKey {
        organization,
        code: Code::new(code).unwrap(),
    }
}

impl ConsentPolicy for SoakConsentPolicy {
    async fn demands(
        &self,
        _: Option<Uuid>,
        organization: Uuid,
    ) -> oxi_auth_core::AuthResult<Vec<Demand>> {
        let demand = |document, weight| Demand {
            document,
            weight,
            whose: WhoseWord::Anyone,
        };
        Ok(vec![
            demand(doc_key("privacy_policy", None), Weight::Mandatory),
            demand(doc_key("advertising", Some(organization)), Weight::Optional),
        ])
    }

    async fn withdrawal_rule(
        &self,
        _: Uuid,
        document: &DocumentKey,
    ) -> oxi_auth_core::AuthResult<WithdrawalRule> {
        Ok(if document.code == Code::new("privacy_policy").unwrap() {
            WithdrawalRule::Mandatory
        } else {
            WithdrawalRule::Optional
        })
    }

    async fn representation(
        &self,
        _: Uuid,
        _: Uuid,
    ) -> oxi_auth_core::AuthResult<Option<Representation>> {
        Ok(None)
    }

    fn early_consents_wait(&self) -> Duration {
        Duration::hours(1)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_refusals_audit_contacts_and_consents_across_two_replicas() {
    let env = TestEnv::start_with(EnvOptions {
        tenant_connections: 16,
        identity_connections: 12,
        limits: LimitStore::SharedValkey,
    })
    .await;
    let tenant = env.tenant("concurrency-soak").await;
    let branch_a = env.place(tenant, tenant, "branch").await;

    let alice = env.alice(tenant).await;
    let bob = env.member(tenant, BOB, Some(PASSWORD), None, false).await;
    let carol = env.member(tenant, CAROL, Some(PASSWORD), None, false).await;
    let dave = env.member(tenant, DAVE, Some(PASSWORD), None, false).await;
    env.give(&bob, &["auth.journal.view"], branch_a).await;

    for document in [
        doc_key("privacy_policy", None),
        doc_key("advertising", Some(tenant)),
    ] {
        let texts = ["kk", "ru"].map(|language| Text {
            language: Language::new(language).unwrap(),
            digest: TextDigest::of(format!("{} {language}", document.code).as_bytes()),
            link: TextLink::new(format!("https://example.org/{language}")).unwrap(),
        });
        let version = NewVersion {
            label: VersionLabel::new("2026-12").unwrap(),
            in_force_from: Utc::now() - Duration::days(1),
            accept_again: true,
            lasts_days: None,
            texts: texts.into(),
        };
        env.pg.publish_document(document, version).await.unwrap();
    }

    let configure = |b: TestAuthBuilder| {
        b.consent_policy(SoakConsentPolicy)
            .mfa_rate_limit(RateLimitPolicy::new(500, 60).unwrap())
            .network_requests(RateLimitPolicy::new(500, 60).unwrap())
            .network_failures(RateLimitPolicy::new(500, 60).unwrap())
    };
    let app_a = env.app_with(configure);
    let app_b = env.second_replica_with(configure).await;

    let alice_bearer = sign_in(&app_a, tenant, ALICE, PASSWORD).await.bearer;
    let bob_bearer = sign_in(&app_b, tenant, BOB, PASSWORD).await.bearer;
    let carol_bearer = sign_in(&app_a, tenant, CAROL, PASSWORD).await.bearer;
    let dave_bearer = sign_in(&app_b, tenant, DAVE, PASSWORD).await.bearer;

    // Fetch Alice's and Bob's primary contact IDs so concurrent workers also test primary-delete
    // protection under contention.
    let alice_primary = env
        .pg
        .contacts_of(alice.person_id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.is_primary)
        .unwrap()
        .id;
    let bob_primary = env
        .pg
        .contacts_of(bob.person_id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.is_primary)
        .unwrap()
        .id;

    let rounds = 4usize;
    let shared_alice_privacy_req = Uuid::new_v4();
    let shared_carol_privacy_req = Uuid::new_v4();
    let barrier = Arc::new(Barrier::new(24));
    let mut handles = Vec::with_capacity(24);

    // 4 refusal-generating tasks (Dave hits /v1/auth/audit and /v1/auth/work/check on A and B).
    for task_idx in 0..4usize {
        let app_a = app_a.clone();
        let app_b = app_b.clone();
        let bearer = dave_bearer.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let auth = [(AUTHORIZATION.as_str(), bearer.as_str())];
            for round in 0..rounds {
                let first = if (task_idx + round) % 2 == 0 {
                    &app_a
                } else {
                    &app_b
                };
                let second = if (task_idx + round) % 2 == 0 {
                    &app_b
                } else {
                    &app_a
                };
                let (st, _, body) = send_get(first, "/v1/auth/audit", &auth).await;
                assert!(!st.is_server_error(), "audit refusal 5xx: {st} {body}");
                assert_eq!(st, StatusCode::FORBIDDEN, "expected 403 on /audit: {body}");

                let (st, _, body) = send_json(
                    second,
                    "POST",
                    "/v1/auth/work/check",
                    &auth,
                    json!({
                        "subject": { "place_id": branch_a, "kind": "trial", "id": "soak" },
                        "permission": WORK,
                    }),
                )
                .await;
                assert!(!st.is_server_error(), "work check refusal 5xx: {st} {body}");
                assert_eq!(
                    st,
                    StatusCode::FORBIDDEN,
                    "expected 403 on /work/check: {body}"
                );
            }
        }));
    }

    // 2 audit write + read/export tasks across both replicas. Alice and Bob each run 4 rounds
    // (staying within the production 5/300s per-person `audit_export_default` limit so all 8
    // concurrent exports exercise PostgreSQL without weakening production defaults).
    for task_idx in 0..2usize {
        let app_a = app_a.clone();
        let app_b = app_b.clone();
        let pg = env.pg.clone();
        let clock = env.clock.clone();
        let (bearer, actor_person) = if task_idx == 0 {
            (alice_bearer.clone(), alice.person_id)
        } else {
            (bob_bearer.clone(), bob.person_id)
        };
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let auth = [(AUTHORIZATION.as_str(), bearer.as_str())];
            for round in 0..rounds {
                let mut tx = pg.db().tenant_write(tenant).await.unwrap();
                let entry = AuditEntry::new(
                    tenant,
                    ActionCode::of_project("cases.soak_event").unwrap(),
                    AuditResult::Done,
                    AuditActor::Person {
                        person: actor_person,
                    },
                    clock.now(),
                )
                .at_place(branch_a);
                record_audit_entry(&mut tx, &entry).await.unwrap();
                tx.commit().await.unwrap();

                let reader = if (task_idx + round) % 2 == 0 {
                    &app_b
                } else {
                    &app_a
                };
                let (st, _, body) =
                    send_get(reader, "/v1/auth/audit?action=cases.soak_event", &auth).await;
                assert!(!st.is_server_error(), "audit read 5xx: {st} {body}");
                assert_eq!(st, StatusCode::OK, "{body}");

                let exporter = if (task_idx + round) % 2 == 0 {
                    &app_a
                } else {
                    &app_b
                };
                let (st, _, _) = send_get(
                    exporter,
                    "/v1/auth/audit/export?action=cases.soak_event&limit=50",
                    &auth,
                )
                .await;
                assert!(!st.is_server_error(), "audit export 5xx: {st}");
                assert_eq!(st, StatusCode::OK);
            }
        }));
    }

    // 4 unique-contact add/list/delete tasks on Alice across Replica A and Replica B.
    for task_idx in 0..4usize {
        let app_a = app_a.clone();
        let app_b = app_b.clone();
        let bearer = alice_bearer.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let auth = [(AUTHORIZATION.as_str(), bearer.as_str())];
            for round in 0..rounds {
                let writer = if (task_idx + round) % 2 == 0 {
                    &app_a
                } else {
                    &app_b
                };
                let peer = if (task_idx + round) % 2 == 0 {
                    &app_b
                } else {
                    &app_a
                };
                let email = format!("alice-soak-{task_idx}-{round}@example.test");
                let (st, _, added) = send_json(
                    writer,
                    "POST",
                    "/v1/auth/contacts/email",
                    &auth,
                    json!({ "email": email }),
                )
                .await;
                assert!(!st.is_server_error(), "contact add 5xx: {st} {added}");
                assert_eq!(st, StatusCode::OK, "{added}");
                let id = added["id"].as_str().unwrap().to_owned();

                let (st, _, listed) = send_get(peer, "/v1/auth/contacts", &auth).await;
                assert!(!st.is_server_error(), "contact list 5xx: {st} {listed}");
                assert_eq!(st, StatusCode::OK, "{listed}");
                assert!(
                    listed
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|item| item["id"] == id),
                    "contact added on writer missing on peer replica: {listed}"
                );

                let (st, _, del_body) = send_json(
                    peer,
                    "DELETE",
                    &format!("/v1/auth/contacts/{id}"),
                    &auth,
                    Value::Null,
                )
                .await;
                assert!(!st.is_server_error(), "contact delete 5xx: {st} {del_body}");
                assert_eq!(st, StatusCode::NO_CONTENT, "{del_body}");
            }
        }));
    }

    // 6 contended shared-contact tasks (3 on Alice, 3 on Bob) racing on the same email + trying to
    // delete primary contact under concurrency.
    for task_idx in 0..6usize {
        let app_a = app_a.clone();
        let app_b = app_b.clone();
        let (bearer, primary_id, email) = if task_idx < 3 {
            (
                alice_bearer.clone(),
                alice_primary,
                "shared-contended-alice@example.test",
            )
        } else {
            (
                bob_bearer.clone(),
                bob_primary,
                "shared-contended-bob@example.test",
            )
        };
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let auth = [(AUTHORIZATION.as_str(), bearer.as_str())];
            for round in 0..rounds {
                let first = if (task_idx + round) % 2 == 0 {
                    &app_a
                } else {
                    &app_b
                };
                let second = if (task_idx + round) % 2 == 0 {
                    &app_b
                } else {
                    &app_a
                };
                let (st, _, added) = send_json(
                    first,
                    "POST",
                    "/v1/auth/contacts/email",
                    &auth,
                    json!({ "email": email }),
                )
                .await;
                assert!(!st.is_server_error(), "contended add 5xx: {st} {added}");
                assert_eq!(st, StatusCode::OK, "{added}");
                let id = added["id"].as_str().unwrap().to_owned();

                let (st, _, body) = send_json(
                    second,
                    "DELETE",
                    &format!("/v1/auth/contacts/{id}"),
                    &auth,
                    Value::Null,
                )
                .await;
                assert!(!st.is_server_error(), "contended delete 5xx: {st} {body}");
                assert!(
                    matches!(st, StatusCode::NO_CONTENT | StatusCode::NOT_FOUND),
                    "expected 204 or 404 on contended delete, got {st}: {body}"
                );

                // Deleting the only verified sign-in contact must always fail cleanly with 409.
                let (st, _, body) = send_json(
                    first,
                    "DELETE",
                    &format!("/v1/auth/contacts/{primary_id}"),
                    &auth,
                    Value::Null,
                )
                .await;
                assert!(!st.is_server_error(), "primary delete 5xx: {st} {body}");
                assert_eq!(st, StatusCode::CONFLICT, "{body}");
            }
        }));
    }

    // 8 parallel consent tasks (4 on Alice, 4 on Carol) mixing accept (unique + shared idempotent
    // request IDs), withdraw, due, and history reads across Replica A and Replica B.
    for task_idx in 0..8usize {
        let app_a = app_a.clone();
        let app_b = app_b.clone();
        let (bearer, shared_req) = if task_idx < 4 {
            (alice_bearer.clone(), shared_alice_privacy_req)
        } else {
            (carol_bearer.clone(), shared_carol_privacy_req)
        };
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let auth = [(AUTHORIZATION.as_str(), bearer.as_str())];
            for round in 0..rounds {
                let first = if (task_idx + round) % 2 == 0 {
                    &app_a
                } else {
                    &app_b
                };
                let second = if (task_idx + round) % 2 == 0 {
                    &app_b
                } else {
                    &app_a
                };

                if task_idx % 2 == 0 {
                    // Shared idempotent request UUID for privacy_policy across replicas.
                    let (st, _, body) = send_json(
                        first,
                        "POST",
                        "/v1/auth/consents/accept",
                        &auth,
                        json!({
                            "request": shared_req,
                            "code": "privacy_policy",
                            "of_organization": false,
                            "version": 1,
                            "language": "kk",
                            "method": "checkbox_web",
                        }),
                    )
                    .await;
                    assert!(!st.is_server_error(), "idempotent accept 5xx: {st} {body}");
                    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

                    let (st, _, body) = send_json(
                        second,
                        "POST",
                        "/v1/auth/consents/accept",
                        &auth,
                        json!({
                            "request": Uuid::new_v4(),
                            "code": "advertising",
                            "of_organization": true,
                            "version": 1,
                            "language": "ru",
                            "method": "checkbox_web",
                        }),
                    )
                    .await;
                    assert!(!st.is_server_error(), "advertising accept 5xx: {st} {body}");
                    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");
                } else {
                    let (st, _, body) = send_json(
                        first,
                        "POST",
                        "/v1/auth/consents/withdraw",
                        &auth,
                        json!({
                            "request": Uuid::new_v4(),
                            "code": "advertising",
                            "of_organization": true,
                            "method": "button_app",
                        }),
                    )
                    .await;
                    assert!(!st.is_server_error(), "withdraw 5xx: {st} {body}");
                    assert_eq!(st, StatusCode::OK, "{body}");

                    let (st, _, due) = send_get(second, "/v1/auth/consents/due", &auth).await;
                    assert!(!st.is_server_error(), "consents/due 5xx: {st} {due}");
                    assert_eq!(st, StatusCode::OK, "{due}");

                    let (st, _, history) = send_get(first, "/v1/auth/consents", &auth).await;
                    assert!(
                        !st.is_server_error(),
                        "consents history 5xx: {st} {history}"
                    );
                    assert_eq!(st, StatusCode::OK, "{history}");
                }
            }
        }));
    }

    for handle in handles {
        handle.await.expect("soak task panicked");
    }

    // Zero PostgreSQL 40P01 deadlocks across the entire 24-task multi-replica soak run.
    assert_eq!(
        database_deadlocks(env.tenant_dsn()).await,
        0,
        "PostgreSQL deadlocks detected during multi-replica soak"
    );

    // Wait for background refusal writers on both Replica A and Replica B to land in audit_log.
    env.pg.settle_refusals().await;
    let expected_dave_refusals = 4 * rounds * 2;
    let alice_auth = [(AUTHORIZATION.as_str(), alice_bearer.as_str())];
    let deadline = StdInstant::now() + StdDuration::from_secs(5);
    loop {
        let (st, _, raw) = send_get(
            &app_b,
            &format!(
                "/v1/auth/audit?actor_id={}&action=auth.access_denied&limit=100",
                dave.person_id
            ),
            &alice_auth,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{raw}");
        let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
        if page.entries.len() == expected_dave_refusals {
            break;
        }
        assert!(
            StdInstant::now() < deadline,
            "expected {expected_dave_refusals} refusal entries for Dave, got {}",
            page.entries.len()
        );
        tokio::time::sleep(StdDuration::from_millis(20)).await;
    }

    // Both replicas report identical project audit count (2 tasks * 4 rounds = 8).
    for app in [&app_a, &app_b] {
        let (st, _, raw) = send_get(
            app,
            "/v1/auth/audit?action=cases.soak_event&limit=50",
            &alice_auth,
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{raw}");
        let page: AuditPageResponse = serde_json::from_value(raw).unwrap();
        assert_eq!(page.entries.len(), 2 * rounds);
    }

    // Strict post-load state integrity: contacts and consents match identically across A and B.
    for (person_id, bearer) in [
        (alice.person_id, alice_bearer.as_str()),
        (bob.person_id, bob_bearer.as_str()),
        (carol.person_id, carol_bearer.as_str()),
    ] {
        let stored = env.pg.contacts_of(person_id).await.unwrap();
        let primaries: Vec<_> = stored
            .iter()
            .filter(|c| c.is_primary && c.verified_at.is_some())
            .collect();
        assert_eq!(
            primaries.len(),
            1,
            "person {person_id} must keep exactly 1 primary verified contact: {stored:?}"
        );
        let auth = [(AUTHORIZATION.as_str(), bearer)];
        let (st_a, _, list_a) = send_get(&app_a, "/v1/auth/contacts", &auth).await;
        let (st_b, _, list_b) = send_get(&app_b, "/v1/auth/contacts", &auth).await;
        assert_eq!((st_a, st_b), (StatusCode::OK, StatusCode::OK));
        assert_eq!(list_a, list_b, "contacts diverged across replicas");
    }

    for bearer in [alice_bearer.as_str(), carol_bearer.as_str()] {
        let auth = [(AUTHORIZATION.as_str(), bearer)];
        let (st_a, _, hist_a) = send_get(&app_a, "/v1/auth/consents", &auth).await;
        let (st_b, _, hist_b) = send_get(&app_b, "/v1/auth/consents", &auth).await;
        assert_eq!((st_a, st_b), (StatusCode::OK, StatusCode::OK));
        assert_eq!(hist_a, hist_b, "consent history diverged across replicas");
        let entries = hist_a["entries"].as_array().unwrap();
        assert!(
            !entries.is_empty(),
            "consent history must record soak entries"
        );
        // Mandatory privacy_policy accepted via shared idempotent request -> exactly 1 entry for it.
        let privacy_entries = entries
            .iter()
            .filter(|e| e["code"] == "privacy_policy")
            .count();
        assert_eq!(
            privacy_entries, 1,
            "shared idempotent request must yield exactly 1 privacy_policy row: {entries:?}"
        );

        let (st_a, _, due_a) = send_get(&app_a, "/v1/auth/consents/due", &auth).await;
        let (st_b, _, due_b) = send_get(&app_b, "/v1/auth/consents/due", &auth).await;
        assert_eq!((st_a, st_b), (StatusCode::OK, StatusCode::OK));
        assert_eq!(due_a, due_b, "consents/due diverged across replicas");
        assert_eq!(
            due_a["complete"], true,
            "mandatory consent must be satisfied"
        );
    }

    // Explicitly drop routers before `env` closes the ephemeral database.
    drop(app_b);
    drop(app_a);
    drop(env);
}

/// Minimal downstream project service verifying tokens strictly with `oxi-auth-verify`
/// (`LocalJwksPrincipal`) against Replica B's live TCP `/.well-known/jwks.json`.
mod downstream_service {
    use std::sync::Arc;

    use axum::extract::{FromRef, State};
    use axum::routing::get;
    use axum::{Json, Router};
    use oxi_auth_verify::{LocalJwksPrincipal, TokenVerifier};
    use serde_json::{Value, json};

    #[derive(Clone)]
    pub struct ServiceState {
        pub tokens: TokenVerifier,
    }

    impl FromRef<ServiceState> for TokenVerifier {
        fn from_ref(state: &ServiceState) -> Self {
            state.tokens.clone()
        }
    }

    pub fn router(tokens: TokenVerifier) -> Router {
        Router::new()
            .route("/api/whoami", get(whoami))
            .with_state(Arc::new(ServiceState { tokens }))
    }

    async fn whoami(
        State(_): State<Arc<ServiceState>>,
        LocalJwksPrincipal { claims }: LocalJwksPrincipal,
    ) -> Json<Value> {
        Json(json!({
            "sub": claims.sub,
            "tenant_id": claims.tenant_id,
            "kid": claims.kid,
            "sid": claims.sid,
        }))
    }
}

fn access_key(number: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(format!("k{number}"), KeyDomain::AccessJwt, [number; 32]).unwrap()
}

fn jwt_kid(token: &str) -> String {
    let header_b64 = token.split('.').next().expect("JWT header");
    let header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).unwrap()).unwrap();
    header["kid"].as_str().unwrap().to_owned()
}

async fn call_downstream(app: &Router, bearer: &str) -> (StatusCode, Value) {
    let request = Request::get("/api/whoami")
        .header(AUTHORIZATION, bearer)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).expect("JSON response");
    (status, json)
}

/// Two independent replicas with separate in-memory `Ed25519KeyRing` instances sharing only PG 19.
/// Replica B is exposed on loopback TCP so `TokenVerifier` fetches JWKS live over HTTP.
/// Field order: TCP thread stops and joins, then `replica_b_sync_pg` closes, then `env`
/// drops the ephemeral database last.
struct RotatingCluster {
    stop: Option<oneshot::Sender<()>>,
    server_thread: Option<std::thread::JoinHandle<()>>,
    addr_b: SocketAddr,
    jwks_hits_b: Arc<AtomicUsize>,
    ring_a: Arc<RwLock<Ed25519KeyRing>>,
    ring_b: Arc<RwLock<Ed25519KeyRing>>,
    app_a: Router,
    app_b: Router,
    replica_b_sync_pg: PgAuthStore,
    env: TestEnv,
}

impl Drop for RotatingCluster {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.server_thread.take() {
            let _ = thread.join();
        }
    }
}

impl RotatingCluster {
    async fn start() -> Self {
        let env = TestEnv::start().await;

        // Separate in-memory key rings for Replica A and Replica B, both starting with `k1`.
        let ring_a = Arc::new(RwLock::new(Ed25519KeyRing::new(access_key(1))));
        let ring_b = Arc::new(RwLock::new(Ed25519KeyRing::new(access_key(1))));
        let keys_a = env.keys_with_access(Arc::clone(&ring_a));
        let keys_b = env.keys_with_access(Arc::clone(&ring_b));

        let app_a = env.app_with(|b| b.keys(keys_a));
        let app_b = env.second_replica_with(|b| b.keys(keys_b)).await;
        let replica_b_sync_pg = env.second_replica().await.pg;

        // Initial key sync in PostgreSQL so `k1` is active on both replicas.
        let initial_at = env.clock.now() - Duration::seconds(SIGNING_START_DELAY_SECS + 60);
        sync_key_ring(&env.pg, &ring_a, initial_at).await.unwrap();
        sync_key_ring(&replica_b_sync_pg, &ring_b, initial_at)
            .await
            .unwrap();
        assert_eq!(ring_a.read().unwrap().active_kid(), Some("k1"));
        assert_eq!(ring_b.read().unwrap().active_kid(), Some("k1"));

        // Expose Replica B on a real TCP listener to serve `/.well-known/jwks.json`.
        let jwks_hits_b = Arc::new(AtomicUsize::new(0));
        let hits = Arc::clone(&jwks_hits_b);
        let served_b = app_b
            .clone()
            .layer(middleware::from_fn(move |req: Request, next: Next| {
                let hits = Arc::clone(&hits);
                async move {
                    if req.uri().path() == "/.well-known/jwks.json" {
                        hits.fetch_add(1, Ordering::Relaxed);
                    }
                    next.run(req).await
                }
            }));

        let (ready_tx, ready_rx) = oneshot::channel();
        let (stop_tx, stop_rx) = oneshot::channel();
        let server_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("replica b tcp runtime");
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind replica b");
                let addr = listener.local_addr().expect("replica b addr");
                let _ = ready_tx.send(addr);
                let svc = served_b.into_make_service_with_connect_info::<SocketAddr>();
                tokio::select! {
                    _ = axum::serve(listener, svc) => {}
                    _ = stop_rx => {}
                }
            });
        });

        let addr_b = ready_rx.await.expect("replica b addr");
        let mut probe = TcpStream::connect(addr_b).await.expect("connect replica b");
        probe
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        probe.read_to_end(&mut resp).await.unwrap();
        assert!(
            resp.starts_with(b"HTTP/1.1 200"),
            "replica b not ready: {}",
            String::from_utf8_lossy(&resp)
        );

        Self {
            stop: Some(stop_tx),
            server_thread: Some(server_thread),
            addr_b,
            jwks_hits_b,
            ring_a,
            ring_b,
            app_a,
            app_b,
            replica_b_sync_pg,
            env,
        }
    }

    fn jwks_url_b(&self) -> String {
        format!("http://{}/.well-known/jwks.json", self.addr_b)
    }

    async fn jwks_kids_b(&self) -> BTreeSet<String> {
        let (st, _, jwks) = send_get(&self.app_b, "/.well-known/jwks.json", &[]).await;
        assert_eq!(st, StatusCode::OK, "{jwks}");
        jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key["kid"].as_str().unwrap().to_owned())
            .collect()
    }
}

#[tokio::test]
async fn jwks_key_rotation_on_replica_a_verified_via_replica_b_and_local_jwks_principal() {
    let cluster = RotatingCluster::start().await;
    let tenant = cluster.env.tenant("jwks-multi-replica").await;
    let alice = cluster.env.alice(tenant).await;

    // Downstream service points ONLY at Replica B's live `/.well-known/jwks.json`.
    let policy = AccessPolicy::new(ISSUER, AUDIENCE, &[PrincipalKind::Interactive]).unwrap();
    let verifier = TokenVerifier::new(&cluster.jwks_url_b(), policy).unwrap();
    let client_app = downstream_service::router(verifier);

    // 1. Replica A issues a token signed with `k1` -> verified via Replica B and LocalJwksPrincipal.
    let s1 = sign_in(&cluster.app_a, tenant, ALICE, PASSWORD).await;
    let raw_k1 = s1.bearer.strip_prefix("Bearer ").unwrap();
    assert_eq!(jwt_kid(raw_k1), "k1");

    let (st, body) = call_downstream(&client_app, &s1.bearer).await;
    assert_eq!(st, StatusCode::OK, "k1 token rejected: {body}");
    assert_eq!(body["kid"], "k1");
    assert_eq!(body["sub"], alice.person_id.to_string());
    assert_eq!(body["tenant_id"], tenant.to_string());
    assert_eq!(cluster.jwks_hits_b.load(Ordering::Relaxed), 1);

    let (st, _, _) = send_get(
        &cluster.app_b,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), s1.bearer.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "Replica B must accept k1 token");

    // 2. Rotate signing key on Replica A to `k2`; Replica B learns `k2` strictly from PostgreSQL.
    cluster
        .ring_a
        .write()
        .unwrap()
        .offer_signing_key(access_key(2))
        .unwrap();
    let now = cluster.env.clock.now();
    sync_key_ring(
        &cluster.env.pg,
        &cluster.ring_a,
        now - Duration::seconds(SIGNING_START_DELAY_SECS),
    )
    .await
    .unwrap();
    sync_key_ring(&cluster.env.pg, &cluster.ring_a, now)
        .await
        .unwrap();
    assert_eq!(cluster.ring_a.read().unwrap().active_kid(), Some("k2"));

    // Replica B syncs from PostgreSQL without ever holding `k2`'s private key.
    sync_key_ring(&cluster.replica_b_sync_pg, &cluster.ring_b, now)
        .await
        .unwrap();
    let kids_b = cluster.jwks_kids_b().await;
    assert!(
        kids_b.contains("k2") && kids_b.contains("k1"),
        "Replica B JWKS must publish both k2 and retired k1: {kids_b:?}"
    );

    // 3. Replica A issues a new token signed with `k2` -> Replica B accepts it immediately, and
    //    `LocalJwksPrincipal` picks up `k2` from Replica B over live TCP without restart.
    let s2 = sign_in(&cluster.app_a, tenant, ALICE, PASSWORD).await;
    let raw_k2 = s2.bearer.strip_prefix("Bearer ").unwrap();
    assert_eq!(jwt_kid(raw_k2), "k2");

    let (st, _, body) = send_get(
        &cluster.app_b,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), s2.bearer.as_str())],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "Replica B must immediately accept k2 token from Replica A: {body}"
    );

    // Advance Tokio's monotonic timer past `UNKNOWN_KEY_PAUSE` (30s) before triggering reload.
    tokio::time::pause();
    tokio::time::advance(StdDuration::from_secs(31)).await;
    tokio::time::resume();

    // First request with unknown kid triggers background JWKS refresh from Replica B.
    let (st, body) = call_downstream(&client_app, &s2.bearer).await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "expected initial unknown-kid miss: {body}"
    );

    let deadline = StdInstant::now() + StdDuration::from_secs(5);
    let body = loop {
        let (st, body) = call_downstream(&client_app, &s2.bearer).await;
        if st == StatusCode::OK {
            break body;
        }
        assert!(
            StdInstant::now() < deadline,
            "LocalJwksPrincipal did not reload k2 from Replica B in time: {st} {body}"
        );
        tokio::time::sleep(StdDuration::from_millis(20)).await;
    };
    assert_eq!(body["kid"], "k2");
    assert_eq!(body["sub"], alice.person_id.to_string());
    assert_eq!(body["tenant_id"], tenant.to_string());
    assert_eq!(cluster.jwks_hits_b.load(Ordering::Relaxed), 2);

    // Overlapping retired `k1` token still verifies cleanly via LocalJwksPrincipal.
    let (st, body) = call_downstream(&client_app, &s1.bearer).await;
    assert_eq!(st, StatusCode::OK, "retired k1 overlap failed: {body}");
    assert_eq!(body["kid"], "k1");

    // 4. Revoke `k1` on Replica A's DB -> Replica B drops `k1` from JWKS and rejects `s1` while
    //    continuing to accept `s2`.
    cluster.env.pg.revoke_key("k1", false, now).await.unwrap();
    sync_key_ring(&cluster.replica_b_sync_pg, &cluster.ring_b, now)
        .await
        .unwrap();
    let kids_after = cluster.jwks_kids_b().await;
    assert!(
        kids_after.contains("k2") && !kids_after.contains("k1"),
        "Replica B must remove revoked k1 from JWKS: {kids_after:?}"
    );
    let (st, _, body) = send_get(
        &cluster.app_b,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), s1.bearer.as_str())],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "revoked k1 must be rejected: {body}"
    );
    let (st, _, body) = send_get(
        &cluster.app_b,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), s2.bearer.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "active k2 must stay accepted: {body}");
    assert_eq!(
        database_deadlocks(cluster.env.tenant_dsn()).await,
        0,
        "PostgreSQL deadlocks detected"
    );
}
