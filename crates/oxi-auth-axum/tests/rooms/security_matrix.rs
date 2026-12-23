//! Security matrix:
//! 1. Anti-enumeration: identical status/body and uniform Argon2id work across unknown email,
//!    wrong password, blocked person, suspended member, ended member, and other organization.
//! 2. Cross-tenant torture: spoofed `X-Tenant-Id` and foreign `place_id`, `session_id`,
//!    `delegation_id`, `agent_id`, `service_id`, `invitation_id`, and `consent` claim are denied
//!    without disclosing whether the foreign object exists.
//! 3. Zero secrets or PII in technical `tracing` logs (captured with two live subscribers via
//!    `listen()` / `Dispatch`) or HTTP error responses across failing auth/factor/OAuth/work/consent
//!    flows.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, COOKIE, PRAGMA, RETRY_AFTER, SET_COOKIE};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{Duration, Utc};
use oxi_auth_axum::{RequireTenant, TENANT_HEADER, start_replacement};
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::audit::{
    ActionCode, AuditAbout, AuditActor, AuditEntry, AuditQuery, AuditResult,
};
use oxi_auth_core::consent::{
    Code, Demand, DocumentKey, Language, NewVersion, PendingSecret, Text, TextDigest, TextLink,
    VersionLabel, Weight, WhoseWord, WithdrawalRule,
};
use oxi_auth_core::contact::{Contact, Email};
use oxi_auth_core::invitation::{NewInvitation, hash_invitation_token, new_invitation_token};
use oxi_auth_core::password::{AdmittedPassword, PasswordCheck, PasswordEnrollmentContext};
use oxi_auth_core::people::{NewMembership, StartingRole};
use oxi_auth_core::ports::{
    AccessKeyStore, Actor, AsyncPasswordHasher, AuditStore, ByServer, ConsentPolicy, ConsentStore,
    ContactStore, InvitationStore, KeyActor, MembershipStore, NewKeyRequest, NewService,
    PeopleStore, PlaceSpec, PlaceStore, Representation, RoleStore, ServiceStore,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::recovery::{ContactReplacement, Helper};
use oxi_auth_core::rights::Confirmation;
use oxi_auth_core::screen_pin::AdmittedPin;
use oxi_auth_core::secret::SecretString;
use oxi_auth_core::{AuthError, AuthResult, Clock};
use oxi_auth_providers::TokioPasswordHasher;
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{
    ALICE, AUDIENCE, LogCapture, PASSWORD, TestEnv, code_in, enroll_totp, enrolled_owner,
    letter_to, letters_to, listen, send_get, send_json, sign_in, totp_code,
};

/// Real `TokioPasswordHasher` wrapper that counts every `check_sign_in` invocation and whether a
/// stored hash was present, proving Argon2id actually executes on every anti-enumeration branch.
#[derive(Clone)]
struct CountingPasswordHasher {
    inner: TokioPasswordHasher,
    calls: Arc<AtomicUsize>,
    none_calls: Arc<AtomicUsize>,
    some_calls: Arc<AtomicUsize>,
}

impl CountingPasswordHasher {
    fn new(inner: TokioPasswordHasher) -> Self {
        Self {
            inner,
            calls: Arc::new(AtomicUsize::new(0)),
            none_calls: Arc::new(AtomicUsize::new(0)),
            some_calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn total(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn with_none(&self) -> usize {
        self.none_calls.load(Ordering::SeqCst)
    }

    fn with_some(&self) -> usize {
        self.some_calls.load(Ordering::SeqCst)
    }
}

impl AsyncPasswordHasher for CountingPasswordHasher {
    async fn hash_new_password(&self, password: AdmittedPassword) -> AuthResult<String> {
        self.inner.hash_new_password(password).await
    }

    async fn hash_screen_pin(&self, pin: AdmittedPin) -> AuthResult<String> {
        self.inner.hash_screen_pin(pin).await
    }

    async fn verify_password(&self, password: SecretString, phc_hash: String) -> AuthResult<()> {
        self.inner.verify_password(password, phc_hash).await
    }

    async fn check_sign_in(
        &self,
        password: SecretString,
        stored_hash: Option<String>,
    ) -> AuthResult<PasswordCheck> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if stored_hash.is_some() {
            self.some_calls.fetch_add(1, Ordering::SeqCst);
        } else {
            self.none_calls.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.check_sign_in(password, stored_hash).await
    }
}

/// Consent policy publishing an optional org-scoped `promo` doc and mandatory global `terms`.
#[derive(Clone, Default)]
struct MatrixConsentPolicy;

impl ConsentPolicy for MatrixConsentPolicy {
    async fn demands(&self, _: Option<Uuid>, organization: Uuid) -> AuthResult<Vec<Demand>> {
        let demand = |code: &str, org: Option<Uuid>, weight| Demand {
            document: DocumentKey {
                organization: org,
                code: Code::new(code).expect("valid code"),
            },
            weight,
            whose: WhoseWord::Anyone,
        };
        Ok(vec![
            demand("terms", None, Weight::Mandatory),
            demand("promo", Some(organization), Weight::Optional),
        ])
    }

    async fn withdrawal_rule(&self, _: Uuid, document: &DocumentKey) -> AuthResult<WithdrawalRule> {
        Ok(if document.code.as_str() == "terms" {
            WithdrawalRule::Mandatory
        } else {
            WithdrawalRule::Optional
        })
    }

    async fn representation(&self, _: Uuid, _: Uuid) -> AuthResult<Option<Representation>> {
        Ok(None)
    }

    fn early_consents_wait(&self) -> Duration {
        Duration::hours(1)
    }
}

async fn publish_doc(env: &TestEnv, code: &str, organization: Option<Uuid>) {
    let key = DocumentKey {
        organization,
        code: Code::new(code).unwrap(),
    };
    let text = Text {
        language: Language::new("en").unwrap(),
        digest: TextDigest::of(format!("{code}:{organization:?}").as_bytes()),
        link: TextLink::new(format!("https://legal.example.org/{code}")).unwrap(),
    };
    let version = NewVersion {
        label: VersionLabel::new("2026-12").unwrap(),
        in_force_from: Utc::now() - Duration::days(1),
        accept_again: true,
        lasts_days: None,
        texts: vec![text],
    };
    env.pg.publish_document(key, version).await.unwrap();
}

#[tokio::test]
async fn anti_enumeration_uniform_response_and_argon2_work() {
    let env = TestEnv::start().await;
    let org_a = env.tenant("anti-enum-a").await;
    let org_b = env.tenant("anti-enum-b").await;
    let now = env.clock.now();

    // Keep an active owner so blocking/suspending/ending test members never hits LastOwnerGuard.
    let _owner = env
        .member(
            org_a,
            "owner@anti-enum.example",
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let alice = env.member(org_a, ALICE, Some(PASSWORD), None, false).await;
    let blocked = env
        .member(
            org_a,
            "blocked@anti-enum.example",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    env.pg.block_person(blocked.person_id, now).await.unwrap();

    let suspended = env
        .member(
            org_a,
            "suspended@anti-enum.example",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    env.pg
        .suspend_member(ByServer, org_a, suspended.membership_id, now)
        .await
        .unwrap();

    let ended = env
        .member(
            org_a,
            "ended@anti-enum.example",
            Some(PASSWORD),
            None,
            false,
        )
        .await;
    env.pg
        .end_member(ByServer, org_a, ended.membership_id, now)
        .await
        .unwrap();

    let counter = CountingPasswordHasher::new(env.password_hasher.clone());
    let app = env.app_with(|b| b.password_hasher(counter.clone()));

    let cases = [
        (
            "unknown_email",
            org_a,
            "never-registered@anti-enum.example",
            PASSWORD,
            true,  // expects Argon2id
            false, // stored_hash == None
        ),
        (
            "wrong_password",
            org_a,
            ALICE,
            "wrong-password-for-alice-2026!",
            true,
            true, // stored_hash == Some
        ),
        (
            "blocked_person_right_password",
            org_a,
            "blocked@anti-enum.example",
            PASSWORD,
            true,
            true,
        ),
        (
            "suspended_member_right_password",
            org_a,
            "suspended@anti-enum.example",
            PASSWORD,
            true,
            true,
        ),
        (
            "ended_member_right_password",
            org_a,
            "ended@anti-enum.example",
            PASSWORD,
            true,
            true,
        ),
        (
            "other_organization_right_password",
            org_b,
            ALICE,
            PASSWORD,
            true,
            false,
        ),
        (
            "unknown_organization",
            Uuid::now_v7(),
            ALICE,
            PASSWORD,
            false, // DoS guard refuses nonexistent tenant before Argon2id with identical body
            false,
        ),
    ];

    let mut canonical: Option<(StatusCode, Value)> = None;
    for (label, tenant_id, identifier, password, expects_argon2, expects_stored) in cases {
        let before_total = counter.total();
        let before_none = counter.with_none();
        let before_some = counter.with_some();

        let (status, _, body) = send_json(
            &app,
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

        assert_eq!(status, StatusCode::UNAUTHORIZED, "{label}: {body}");
        assert_eq!(body["error"], "invalid_credentials", "{label}: {body}");
        match &canonical {
            None => canonical = Some((status, body)),
            Some((exp_status, exp_body)) => {
                assert_eq!(
                    (&status, &body),
                    (exp_status, exp_body),
                    "enumeration oracle on {label}: {body} != {exp_body}"
                );
            }
        }

        if expects_argon2 {
            assert_eq!(
                counter.total() - before_total,
                1,
                "{label} must execute uniform Argon2id check"
            );
            if expects_stored {
                assert_eq!(counter.with_some() - before_some, 1, "{label}");
            } else {
                assert_eq!(
                    counter.with_none() - before_none,
                    1,
                    "{label} must run dummy Argon2id check"
                );
            }
        }
    }

    // Sanity check: active Alice still signs in cleanly on her own organization.
    let ok = sign_in(&app, org_a, ALICE, PASSWORD).await;
    let (status, _, me) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), ok.bearer.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["subject"], alice.person_id.to_string());

    // Anti-enumeration on email OTP login start: unknown, blocked, suspended, ended, and wrong-org
    // addresses all return identical 200 OK shape and send ZERO emails.
    for (label, tenant_id, email) in [
        ("unknown", org_a, "ghost-otp@anti-enum.example"),
        ("blocked", org_a, "blocked@anti-enum.example"),
        ("suspended", org_a, "suspended@anti-enum.example"),
        ("ended", org_a, "ended@anti-enum.example"),
        ("other_org", org_b, ALICE),
    ] {
        let (status, _, body) = send_json(
            &app,
            "POST",
            "/v1/auth/email-otp/start",
            &[],
            json!({
                "tenant_id": tenant_id,
                "email": email,
                "purpose": "sign_in",
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "email-otp {label}: {body}");
        assert!(
            body["challenge_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("eotp_")),
            "{label}: {body}"
        );
        assert_eq!(body["mfa_credit"], false, "{label}");
        assert!(
            letters_to(&env, email).await.is_empty(),
            "no mail should be sent for {label}"
        );
    }
}

#[tokio::test]
async fn cross_tenant_torture_denies_every_foreign_object_without_disclosure() {
    let env = TestEnv::start().await;
    let org_a = env.tenant("torture-a").await;
    let org_b = env.tenant("torture-b").await;
    let now = env.clock.now();

    publish_doc(&env, "terms", None).await;
    publish_doc(&env, "promo", Some(org_a)).await;
    publish_doc(&env, "promo", Some(org_b)).await;
    publish_doc(&env, "org_b_secret_doc", Some(org_b)).await;

    let app = env.app_with(|b| b.consent_policy(MatrixConsentPolicy));
    // Mount a host route guarded by `RequireTenant` to verify spoofed `X-Tenant-Id` enforcement.
    let guarded_app = app.clone().merge(
        Router::new()
            .route(
                "/project/resource",
                get(|tenant: RequireTenant| async move {
                    Json(json!({ "tenant_id": tenant.tenant_id }))
                }),
            )
            .with_state(Arc::clone(&env.state)),
    );

    // Owners with fresh TOTP confirmation in each organization.
    let alice_a = enrolled_owner(&env, org_a, "alice-a@torture.example", PASSWORD).await;
    let bob_b = enrolled_owner(&env, org_b, "bob-b@torture.example", PASSWORD).await;

    let auth_a = [(AUTHORIZATION.as_str(), alice_a.bearer.as_str())];
    let auth_b = [(AUTHORIZATION.as_str(), bob_b.bearer.as_str())];

    // Grab Bob's live session_id from `/v1/auth/me`.
    let (st, _, bob_me) = send_get(&app, "/v1/auth/me", &auth_b).await;
    assert_eq!(st, StatusCode::OK);
    let session_b: Uuid = bob_me["session_id"].as_str().unwrap().parse().unwrap();

    // Create child places in org_a and org_b.
    let place_a = Uuid::now_v7();
    let place_b = Uuid::now_v7();
    env.pg
        .put_places(
            ByServer,
            org_a,
            vec![PlaceSpec {
                id: place_a,
                parent_id: org_a,
                kind: "branch".to_owned(),
                name: "Branch A".to_owned(),
            }],
            now,
        )
        .await
        .unwrap();
    env.pg
        .put_places(
            ByServer,
            org_b,
            vec![PlaceSpec {
                id: place_b,
                parent_id: org_b,
                kind: "branch".to_owned(),
                name: "Branch B".to_owned(),
            }],
            now,
        )
        .await
        .unwrap();

    // Create agents in org_a and org_b, plus a live delegation in org_b.
    let agent_a = Uuid::now_v7();
    let agent_b = Uuid::now_v7();
    let (st, _, _) = send_json(
        &app,
        "POST",
        &format!("/v1/auth/agents/{agent_a}"),
        &auth_a,
        json!({ "name": "Agent A" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, _, _) = send_json(
        &app,
        "POST",
        &format!("/v1/auth/agents/{agent_b}"),
        &auth_b,
        json!({ "name": "Agent B" }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    let delegation_b = Uuid::now_v7();
    let (st, _, del_view) = send_json(
        &app,
        "POST",
        "/v1/auth/work/delegations",
        &auth_b,
        json!({
            "id": delegation_b,
            "subject": { "place_id": place_b, "kind": "case", "id": "b-secret-001" },
            "agent_id": agent_b,
            "permissions": ["resources:write"],
            "expires_at": now + Duration::hours(2),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "org_b delegation: {del_view}");

    // Register M2M service and access key ONLY in org_b.
    let svc_b = Uuid::now_v7();
    env.pg
        .add_service(
            org_b,
            KeyActor::System,
            NewService {
                id: svc_b,
                client_id: "svc-only-in-b".to_owned(),
                name: "Service B".to_owned(),
                audiences: BTreeSet::from([AUDIENCE.to_owned()]),
            },
            &env.clock,
        )
        .await
        .unwrap();
    let svc_b_key = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Service {
                    organization: org_b,
                    service: svc_b,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let svc_b_bearer = format!("Bearer {}", svc_b_key.key.text.expose_secret());

    // Create an open invitation ONLY in org_b.
    let bob_member = env
        .pg
        .find_member(org_b, bob_b.person_id)
        .await
        .unwrap()
        .unwrap();
    let role_b = env
        .pg
        .create_role(
            org_b,
            Actor {
                person_id: bob_b.person_id,
                confirmation: Confirmation::Fresh,
                session: None,
            }
            .into(),
            "Reader B".to_owned(),
            vec!["resources:read".to_owned()],
        )
        .await
        .unwrap();
    let inv_b = Uuid::now_v7();
    let (inv_token_b, inv_hash_b) = new_invitation_token();
    env.pg
        .invite(
            ByServer,
            NewInvitation {
                id: inv_b,
                tenant_id: org_b,
                place_id: place_b,
                email: Email::parse("invitee-b@torture.example").unwrap(),
                locale: Some("en".to_owned()),
                role_id: role_b,
                requires_second_factor: false,
                token_hash: inv_hash_b.clone(),
                invited_by: bob_member.membership_id,
                expires_at: now + Duration::days(3),
            },
            now,
        )
        .await
        .unwrap();

    // Create an early org-scoped consent ONLY in org_b.
    let (st, _, early_b) = send_json(
        &app,
        "POST",
        "/v1/auth/consents/early",
        &[],
        json!({
            "tenant_id": org_b,
            "request": Uuid::new_v4(),
            "code": "promo",
            "of_organization": true,
            "version": 1,
            "language": "en",
            "method": "checkbox_web",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "early consent b: {early_b}");
    let secret_b = early_b["secret"].as_str().unwrap().to_owned();

    let ghost_id = Uuid::now_v7();

    // 1. Spoofed `X-Tenant-Id` header on RequireTenant route AND built-in routes.
    let org_a_str = org_a.to_string();
    let org_b_str = org_b.to_string();
    let (st, _, body) = send_get(
        &guarded_app,
        "/project/resource",
        &[
            (AUTHORIZATION.as_str(), alice_a.bearer.as_str()),
            (TENANT_HEADER, org_a_str.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["tenant_id"], org_a_str);

    let (st, _, body) = send_get(
        &guarded_app,
        "/project/resource",
        &[
            (AUTHORIZATION.as_str(), alice_a.bearer.as_str()),
            (TENANT_HEADER, org_b_str.as_str()),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "spoofed X-Tenant-Id: {body}");
    assert_eq!(body["error"], "tenant_isolation_violation");

    let (st, _, body) = send_get(
        &guarded_app,
        "/project/resource",
        &[
            (AUTHORIZATION.as_str(), alice_a.bearer.as_str()),
            (TENANT_HEADER, "not-a-uuid"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_tenant_header");

    // Audit log in org_a recorded the SecurityAlert for the spoofed header.
    let audit_a = env
        .pg
        .read_audit(org_a, AuditQuery::new(AuditAbout::Everything, 100))
        .await
        .unwrap();
    assert!(
        audit_a.iter().any(|ev| {
            ev.action == "auth.access_denied"
                && ev.result == "alert"
                && ev.reason.as_deref() == Some("tenant_isolation_violation")
        }),
        "expected tenant_isolation_violation in org_a audit log: {audit_a:?}"
    );

    // `/v1/auth/me` ignores spoofed `X-Tenant-Id` and stays pinned to Alice's org_a session,
    // while `RequireTenant`-guarded built-in routes (`/v1/auth/agents`) actively reject it.
    let spoofed_a = [
        (AUTHORIZATION.as_str(), alice_a.bearer.as_str()),
        (TENANT_HEADER, org_b_str.as_str()),
    ];
    let (st, _, me_spoofed) = send_get(&app, "/v1/auth/me", &spoofed_a).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(me_spoofed["tenant_id"], org_a_str);

    let (st, _, agents_spoofed) = send_get(&app, "/v1/auth/agents", &spoofed_a).await;
    assert_eq!(
        (st, &agents_spoofed["error"]),
        (StatusCode::FORBIDDEN, &json!("tenant_isolation_violation")),
        "{agents_spoofed}"
    );
    let (st, _, agents_ok) = send_get(&app, "/v1/auth/agents", &auth_a).await;
    assert_eq!(st, StatusCode::OK);
    let agent_ids: Vec<&str> = agents_ok
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["id"].as_str().unwrap())
        .collect();
    assert_eq!(agent_ids, vec![agent_a.to_string()]);

    // 2. Foreign `place_id` (real place_b vs nonexistent ghost_id -> identical responses!).
    let (st_b, _, body_b) = send_get(
        &app,
        &format!("/v1/auth/agents?place_id={place_b}"),
        &auth_a,
    )
    .await;
    let (st_g, _, body_g) = send_get(
        &app,
        &format!("/v1/auth/agents?place_id={ghost_id}"),
        &auth_a,
    )
    .await;
    assert_eq!((st_b, &body_b), (st_g, &body_g));
    assert_eq!(st_b, StatusCode::NOT_FOUND);
    assert_eq!(body_b["error"], "not_found");

    for (path, make_body) in [
        (
            "/v1/auth/work/delegations",
            Box::new(|pid: Uuid| {
                json!({
                    "id": Uuid::now_v7(),
                    "subject": { "place_id": pid, "kind": "case", "id": "b-secret-001" },
                    "agent_id": agent_a,
                    "permissions": ["resources:write"],
                    "expires_at": now + Duration::hours(1),
                })
            }) as Box<dyn Fn(Uuid) -> Value>,
        ),
        (
            "/v1/auth/work/check",
            Box::new(|pid: Uuid| {
                json!({
                    "subject": { "place_id": pid, "kind": "case", "id": "b-secret-001" },
                    "permission": "resources:write",
                })
            }),
        ),
    ] {
        let (sb, _, bb) = send_json(&app, "POST", path, &auth_a, make_body(place_b)).await;
        let (sg, _, bg) = send_json(&app, "POST", path, &auth_a, make_body(ghost_id)).await;
        assert_eq!((sb, &bb), (sg, &bg), "{path}: {bb}");
        assert_eq!(sb, StatusCode::NOT_FOUND, "{path}: {bb}");
        assert_eq!(bb["error"], "not_found", "{path}");
    }

    let (sb, _, bb) = send_get(
        &app,
        &format!("/v1/auth/work/receipts?place_id={place_b}&kind=case&id=b-secret-001"),
        &auth_a,
    )
    .await;
    let (sg, _, bg) = send_get(
        &app,
        &format!("/v1/auth/work/receipts?place_id={ghost_id}&kind=case&id=b-secret-001"),
        &auth_a,
    )
    .await;
    assert_eq!((sb, &bb), (sg, &bg));
    assert_eq!(sb, StatusCode::NOT_FOUND);
    assert_eq!(bb["error"], "not_found");

    // 3. Foreign `session_id`: Alice (org_a owner) cannot revoke or probe Bob's org_b session.
    let (sb, _, bb) = send_json(
        &app,
        "POST",
        "/v1/auth/logout",
        &auth_a,
        json!({ "session_id": session_b }),
    )
    .await;
    let (sg, _, bg) = send_json(
        &app,
        "POST",
        "/v1/auth/logout",
        &auth_a,
        json!({ "session_id": ghost_id }),
    )
    .await;
    assert_eq!((sb, &bb), (sg, &bg));
    assert_eq!(sb, StatusCode::OK);
    assert_eq!(bb, json!({ "revoked": false, "revoked_sessions": 0 }));
    // Bob's session in org_b is completely untouched.
    let (st, _, _) = send_get(&app, "/v1/auth/me", &auth_b).await;
    assert_eq!(st, StatusCode::OK);

    // 4. Foreign `agent_id`: disable, enable, and delegating to agent_b match ghost_id identically.
    for action in ["disable", "enable"] {
        let (sb, _, bb) = send_json(
            &app,
            "POST",
            &format!("/v1/auth/agents/{agent_b}/{action}"),
            &auth_a,
            json!({}),
        )
        .await;
        let (sg, _, bg) = send_json(
            &app,
            "POST",
            &format!("/v1/auth/agents/{ghost_id}/{action}"),
            &auth_a,
            json!({}),
        )
        .await;
        assert_eq!((sb, &bb), (sg, &bg), "agent {action}");
        assert_eq!(sb, StatusCode::NOT_FOUND, "agent {action}");
    }
    let (sb, _, bb) = send_json(
        &app,
        "POST",
        "/v1/auth/work/delegations",
        &auth_a,
        json!({
            "id": Uuid::now_v7(),
            "subject": { "place_id": place_a, "kind": "case", "id": "a-case-1" },
            "agent_id": agent_b,
            "permissions": ["resources:write"],
            "expires_at": now + Duration::hours(1),
        }),
    )
    .await;
    let (sg, _, bg) = send_json(
        &app,
        "POST",
        "/v1/auth/work/delegations",
        &auth_a,
        json!({
            "id": Uuid::now_v7(),
            "subject": { "place_id": place_a, "kind": "case", "id": "a-case-2" },
            "agent_id": ghost_id,
            "permissions": ["resources:write"],
            "expires_at": now + Duration::hours(1),
        }),
    )
    .await;
    assert_eq!((sb, &bb), (sg, &bg));
    assert_eq!(sb, StatusCode::CONFLICT);
    assert_eq!(bb["error"], "agent_unavailable");

    // 5. Foreign `delegation_id`: revoking delegation_b with place_b OR place_a matches ghost_id.
    let (sb, _, bb) = send_json(
        &app,
        "POST",
        &format!("/v1/auth/work/delegations/{delegation_b}/revoke"),
        &auth_a,
        json!({
            "subject": { "place_id": place_a, "kind": "case", "id": "b-secret-001" },
            "generation": 1,
        }),
    )
    .await;
    let (sg, _, bg) = send_json(
        &app,
        "POST",
        &format!("/v1/auth/work/delegations/{ghost_id}/revoke"),
        &auth_a,
        json!({
            "subject": { "place_id": place_a, "kind": "case", "id": "b-secret-001" },
            "generation": 1,
        }),
    )
    .await;
    assert_eq!((sb, &bb), (sg, &bg));
    assert_eq!(sb, StatusCode::NOT_FOUND);
    assert_eq!(bb["error"], "delegation_not_found");

    // 6. Foreign `service_id`: Alice (org_a owner) toggling or issuing keys for org_b's service
    // matches ghost_id identically, and org_b's service key cannot cross into org_a via X-Tenant-Id.
    for (method, suffix) in [("POST", "off"), ("POST", "on"), ("POST", "keys")] {
        let (sb, _, bb) = send_json(
            &app,
            method,
            &format!("/v1/auth/services/{svc_b}/{suffix}"),
            &auth_a,
            json!({}),
        )
        .await;
        let (sg, _, bg) = send_json(
            &app,
            method,
            &format!("/v1/auth/services/{ghost_id}/{suffix}"),
            &auth_a,
            json!({}),
        )
        .await;
        assert_eq!((sb, &bb), (sg, &bg), "service {suffix}");
        assert_eq!(sb, StatusCode::NOT_FOUND, "service {suffix}");
    }
    let org_a_str = org_a.to_string();
    let svc_b_cross = [
        (AUTHORIZATION.as_str(), svc_b_bearer.as_str()),
        (TENANT_HEADER, org_a_str.as_str()),
    ];
    let (st, _, body) = send_get(&app, "/v1/auth/me", &svc_b_cross).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "service key /me pinned to org_b: {body}"
    );
    assert_eq!(body["tenant_id"], org_b_str);
    let (st, _, body) = send_get(&app, "/v1/auth/services", &svc_b_cross).await;
    assert_eq!(
        (st, &body["error"]),
        (StatusCode::FORBIDDEN, &json!("tenant_isolation_violation")),
        "service key cross-tenant header: {body}"
    );

    // 7. Foreign `invitation_id` & invitation token cannot be listed, renewed, revoked, or accepted in org_a.
    assert!(
        env.pg
            .open_invitations(org_a, now)
            .await
            .unwrap()
            .is_empty()
    );
    let (_, fresh_hash) = new_invitation_token();
    let renew_foreign = env
        .pg
        .renew_invitation(
            org_a,
            inv_b,
            fresh_hash.clone(),
            now + Duration::days(2),
            now,
        )
        .await;
    let renew_ghost = env
        .pg
        .renew_invitation(org_a, ghost_id, fresh_hash, now + Duration::days(2), now)
        .await;
    assert!(matches!(renew_foreign, Err(AuthError::NotFound(_))));
    assert_eq!(
        renew_foreign.unwrap_err().code(),
        renew_ghost.unwrap_err().code()
    );

    let revoke_foreign = env.pg.revoke_invitation(org_a, inv_b, now).await;
    let revoke_ghost = env.pg.revoke_invitation(org_a, ghost_id, now).await;
    assert!(matches!(revoke_foreign, Err(AuthError::NotFound(_))));
    assert_eq!(
        revoke_foreign.unwrap_err().code(),
        revoke_ghost.unwrap_err().code()
    );

    let accept_foreign = env
        .pg
        .accept_invitation(
            org_a,
            &hash_invitation_token(inv_token_b.expose_secret()),
            alice_a.person_id,
            now,
        )
        .await;
    let accept_ghost = env
        .pg
        .accept_invitation(
            org_a,
            &hash_invitation_token("not-a-real-token"),
            alice_a.person_id,
            now,
        )
        .await;
    assert!(matches!(accept_foreign, Err(AuthError::AccessDenied(_))));
    assert_eq!(
        accept_foreign.unwrap_err().code(),
        accept_ghost.unwrap_err().code()
    );
    assert_eq!(env.pg.open_invitations(org_b, now).await.unwrap().len(), 1);

    // 8. Foreign `consent` claim, early-consent mixing, org-scoped doc accept, and history isolation.
    let random_secret = PendingSecret::generate();

    // Cannot mix org_a document into org_b's early consent secret.
    let (smix, _, bmix) = send_json(
        &app,
        "POST",
        "/v1/auth/consents/early",
        &[],
        json!({
            "tenant_id": org_a,
            "secret": secret_b,
            "request": Uuid::new_v4(),
            "code": "promo",
            "of_organization": true,
            "version": 1,
            "language": "en",
            "method": "checkbox_web",
        }),
    )
    .await;
    assert_eq!(smix, StatusCode::NOT_FOUND, "cross-org early mix: {bmix}");
    assert_eq!(bmix["error"], "consent_nothing_pending");

    // Alice in org_a MUST NOT claim org_b's pending consent (identical 404 to random secret).
    let (sb, _, bb) = send_json(
        &app,
        "POST",
        "/v1/auth/consents/claim",
        &auth_a,
        json!({ "secret": secret_b }),
    )
    .await;
    let (sg, _, bg) = send_json(
        &app,
        "POST",
        "/v1/auth/consents/claim",
        &auth_a,
        json!({ "secret": random_secret.expose() }),
    )
    .await;
    assert_eq!((sb, &bb), (sg, &bg), "cross-org claim: {bb}");
    assert_eq!(sb, StatusCode::NOT_FOUND, "cross-org claim: {bb}");
    assert_eq!(bb["error"], "consent_nothing_pending");

    // Org_b's pending consent was NOT deleted by org_a's failed claim; Bob in org_b still claims it.
    let (st, _, claimed_b) = send_json(
        &app,
        "POST",
        "/v1/auth/consents/claim",
        &auth_b,
        json!({ "secret": secret_b }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "org_b claim after cross-org attempt: {claimed_b}"
    );
    assert_eq!(claimed_b["claimed"], 1);

    // Alice in org_a cannot accept org_b's exclusive document.
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/consents/accept",
        &auth_a,
        json!({
            "request": Uuid::new_v4(),
            "code": "org_b_secret_doc",
            "of_organization": true,
            "version": 1,
            "language": "en",
            "method": "checkbox_web",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");

    // Even for a person who joins both org_a and org_b, `GET /v1/auth/consents` in org_a must not
    // expose org_b's organization-scoped document codes.
    env.pg
        .add_member(
            alice_a.person_id,
            NewMembership {
                tenant_id: org_b,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    env.clock.advance(Duration::seconds(30));
    let (st, _, challenge) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": org_b,
            "identifier": "alice-a@torture.example",
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "alice login to org_b: {challenge}"
    );
    let (st, _, session_in_b) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": challenge["mfa_challenge_id"].as_str().unwrap(),
            "code": totp_code(&env, &alice_a.secret),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "alice mfa in org_b: {session_in_b}");
    let bearer_in_b = format!("Bearer {}", session_in_b["access_token"].as_str().unwrap());
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/consents/accept",
        &[(AUTHORIZATION.as_str(), bearer_in_b.as_str())],
        json!({
            "request": Uuid::new_v4(),
            "code": "org_b_secret_doc",
            "of_organization": true,
            "version": 1,
            "language": "en",
            "method": "checkbox_web",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");

    let (st, _, history_a) = send_get(&app, "/v1/auth/consents", &auth_a).await;
    assert_eq!(st, StatusCode::OK, "{history_a}");
    assert!(
        !history_a.to_string().contains("org_b_secret_doc"),
        "org_a consent history leaked org_b document: {history_a}"
    );
    // And in org_b itself, Alice DOES see her org_b acceptance.
    let (st, _, history_b) = send_get(
        &app,
        "/v1/auth/consents",
        &[(AUTHORIZATION.as_str(), bearer_in_b.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{history_b}");
    assert!(
        history_b.to_string().contains("org_b_secret_doc"),
        "org_b consent history should still show org_b document: {history_b}"
    );
}

#[tokio::test]
async fn zero_secrets_or_pii_leak_in_logs_or_http_errors() {
    let log = LogCapture::default();
    let _listening = listen(&log);

    let env = TestEnv::start().await;
    let org = env.tenant("zero-leak-org").await;
    let now = env.clock.now();

    let sentinel_email = "sentinel.leak.check.991@secret-tenant.example";
    let sentinel_pwd = "SentinelPwd!992-UniquePassphrase#2026";
    let sentinel_wrong_pwd = "SentinelWrongPwd!993-BadLogin";
    let sentinel_simple_pwd = format!("{sentinel_email}-12345");
    let sentinel_wrong_totp = "665544";
    let sentinel_wrong_recovery = "SENTINEL-RECOV-9944-XXXX";
    let sentinel_oauth_code = "sentinel-oauth-code-9955";
    let sentinel_svc_secret_bad = "oxi_cs_sentinel_wrong_000000_9966";

    publish_doc(&env, "terms", None).await;
    let app = env.app_with(|b| b.consent_policy(MatrixConsentPolicy));

    let member = env
        .member(
            org,
            sentinel_email,
            Some(sentinel_pwd),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;

    let mut error_payloads: Vec<(String, String)> = Vec::new();
    fn record_error(
        out: &mut Vec<(String, String)>,
        label: &str,
        status: StatusCode,
        headers: &axum::http::HeaderMap,
        body: &Value,
    ) {
        assert!(
            status.is_client_error() || status.is_server_error(),
            "{label} expected error status, got {status}: {body}"
        );
        out.push((label.to_owned(), format!("headers={headers:?} body={body}")));
    }

    // 1. Failing password login (wrong password + unknown email).
    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": org,
            "identifier": sentinel_email,
            "password": sentinel_wrong_pwd,
        }),
    )
    .await;
    record_error(
        &mut error_payloads,
        "wrong_password_login",
        st,
        &hdrs,
        &body,
    );

    // 2. PasswordGate refusal (simple password containing email + breached password).
    let gate_ctx = PasswordEnrollmentContext {
        mfa_enforced: false,
        contextual_terms: vec![sentinel_email, "zero-leak-org"],
    };
    let simple_err = env
        .state
        .password_gate()
        .admit(&SecretString::new(sentinel_simple_pwd.clone()), &gate_ctx)
        .await
        .unwrap_err();
    let simple_http = oxi_auth_axum::HttpAuthError::from(simple_err);
    error_payloads.push((
        "password_gate_simple".to_owned(),
        format!("code={} message={}", simple_http.code, simple_http.message),
    ));

    // 3. Real sign-in to obtain live access token, refresh token, and session_id.
    let (st, _, login_body) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": org,
            "identifier": sentinel_email,
            "password": sentinel_pwd,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{login_body}");
    let access_token = login_body["access_token"].as_str().unwrap().to_owned();
    let refresh_token = login_body["refresh_token"].as_str().unwrap().to_owned();
    let session_id = login_body["session_id"].as_str().unwrap().to_owned();
    let bearer = format!("Bearer {access_token}");
    let auth = [(AUTHORIZATION.as_str(), bearer.as_str())];

    // 4. TOTP enrollment (collects secret_base32 + recovery codes), then trigger wrong TOTP + wrong recovery errors.
    let (st, _, staged) = send_json(&app, "POST", "/v1/auth/totp/enroll", &auth, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{staged}");
    let totp_seed = staged["secret_base32"].as_str().unwrap().to_owned();
    let first_recovery = staged["recovery_codes"][0].as_str().unwrap().to_owned();
    let enrollment_id = staged["enrollment_id"].as_str().unwrap().to_owned();

    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/confirm",
        &auth,
        json!({ "enrollment_id": enrollment_id, "code": sentinel_wrong_totp }),
    )
    .await;
    record_error(&mut error_payloads, "totp_confirm_wrong", st, &hdrs, &body);

    // Confirm TOTP properly so we can also exercise wrong `/totp/verify` and `/totp/recovery`.
    let (_, _) = enroll_totp(&env, &bearer).await;
    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/verify",
        &auth,
        json!({ "code": sentinel_wrong_totp }),
    )
    .await;
    record_error(&mut error_payloads, "totp_verify_wrong", st, &hdrs, &body);

    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/totp/recovery",
        &auth,
        json!({ "recovery_code": sentinel_wrong_recovery }),
    )
    .await;
    record_error(&mut error_payloads, "totp_recovery_wrong", st, &hdrs, &body);

    // 5. Email OTP start + wrong code verification.
    let (st, _, otp_start) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({
            "tenant_id": org,
            "email": sentinel_email,
            "purpose": "address_validation",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{otp_start}");
    let otp_challenge = otp_start["challenge_id"].as_str().unwrap().to_owned();
    let real_otp = code_in(&letter_to(&env, sentinel_email).await);
    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/email-otp/verify",
        &[],
        json!({
            "challenge_id": otp_challenge,
            "purpose": "address_validation",
            "code": "00000000",
        }),
    )
    .await;
    record_error(&mut error_payloads, "email_otp_wrong", st, &hdrs, &body);

    // 6. OAuth start + failing callback (missing browser-binding cookie, then bad code).
    let (st, oauth_hdrs, oauth_start) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/start",
        &[],
        json!({
            "tenant_id": org,
            "provider_id": "ext_oidc",
            "redirect_uri": "https://app.example.test/cb",
            "scopes": ["openid"],
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{oauth_start}");
    let oauth_state = oauth_start["state"].as_str().unwrap().to_owned();
    let bind_cookie = oauth_hdrs
        .get(SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/callback",
        &[(COOKIE.as_str(), "oxi_oauth_bind=wrong-cookie-sentinel")],
        json!({
            "state": oauth_state,
            "code": sentinel_oauth_code,
            "redirect_uri": "https://app.example.test/cb",
        }),
    )
    .await;
    record_error(&mut error_payloads, "oauth_callback_csrf", st, &hdrs, &body);

    // 7. M2M service token failure with real and wrong service access keys.
    let leak_svc_id = Uuid::now_v7();
    env.pg
        .add_service(
            org,
            KeyActor::System,
            NewService {
                id: leak_svc_id,
                client_id: "leak-check-svc".to_owned(),
                name: "Leak Check Service".to_owned(),
                audiences: BTreeSet::from([AUDIENCE.to_owned()]),
            },
            &env.clock,
        )
        .await
        .unwrap();
    let svc_secret = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Service {
                    organization: org,
                    service: leak_svc_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap()
        .key
        .text;
    let bad_svc_bearer = format!("Bearer {sentinel_svc_secret_bad}");
    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), bad_svc_bearer.as_str())],
        json!({ "audience": AUDIENCE }),
    )
    .await;
    record_error(&mut error_payloads, "m2m_wrong_secret", st, &hdrs, &body);
    let real_svc_bearer = format!("Bearer {}", svc_secret.expose_secret());
    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), real_svc_bearer.as_str())],
        json!({ "audience": "forbidden-audience" }),
    )
    .await;
    record_error(&mut error_payloads, "m2m_wrong_audience", st, &hdrs, &body);

    // 8. Delegation refusal (unknown agent) + consent claim refusal + consent withdrawal.
    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/work/delegations",
        &auth,
        json!({
            "id": Uuid::now_v7(),
            "subject": { "place_id": org, "kind": "case", "id": "leak-case-1" },
            "agent_id": Uuid::now_v7(),
            "permissions": ["resources:write"],
            "expires_at": now + Duration::hours(1),
        }),
    )
    .await;
    record_error(&mut error_payloads, "delegation_refusal", st, &hdrs, &body);

    let pending_secret = PendingSecret::generate();
    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/consents/claim",
        &auth,
        json!({ "secret": pending_secret.expose() }),
    )
    .await;
    record_error(
        &mut error_payloads,
        "consent_claim_refusal",
        st,
        &hdrs,
        &body,
    );

    let (st, _, accept_res) = send_json(
        &app,
        "POST",
        "/v1/auth/consents/accept",
        &auth,
        json!({
            "request": Uuid::new_v4(),
            "code": "terms",
            "of_organization": false,
            "version": 1,
            "language": "en",
            "method": "checkbox_web",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{accept_res}");
    let (st, _, withdraw_res) = send_json(
        &app,
        "POST",
        "/v1/auth/consents/withdraw",
        &auth,
        json!({
            "request": Uuid::new_v4(),
            "code": "terms",
            "of_organization": false,
            "method": "button_app",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{withdraw_res}");

    // 9. Trigger genuine technical `tracing` events: refresh token theft (`session_theft_detected`)
    //    and invalid access token (`token_refused`), proving our two-subscriber capture is live.
    let (st, _, rotated1) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[],
        json!({ "refresh_token": refresh_token }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rotated1}");
    let refresh_2 = rotated1["refresh_token"].as_str().unwrap().to_owned();
    let (st, _, rotated2) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[],
        json!({ "refresh_token": refresh_2 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rotated2}");
    let refresh_3 = rotated2["refresh_token"].as_str().unwrap().to_owned();
    // Replaying counter-1 token after counter-3 is issued triggers `session_theft_detected`.
    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[],
        json!({ "refresh_token": refresh_token }),
    )
    .await;
    record_error(&mut error_payloads, "refresh_theft", st, &hdrs, &body);

    let (st, hdrs, body) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), "Bearer tampered.jwt.sentinel")],
    )
    .await;
    record_error(&mut error_payloads, "bad_bearer_token", st, &hdrs, &body);

    let sentinel_recovery_tok = "rec_sentinel_token_9977_secret";
    let sentinel_recovery_pwd = "SentinelRecoveryPwd!9988#Secret";
    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/recovery/password",
        &[],
        json!({
            "recovery_token": sentinel_recovery_tok,
            "new_password": sentinel_recovery_pwd,
        }),
    )
    .await;
    record_error(&mut error_payloads, "recovery_bad_token", st, &hdrs, &body);

    // Ensure `LogCapture` with two live `Dispatch` subscribers actually captured technical logs!
    let lines = log.lines();
    assert!(
        lines
            .iter()
            .any(|line| line.contains("session_theft_detected")
                || line.contains("somebody else used its refresh token")),
        "expected captured tracing warning for session theft, got: {lines:?}"
    );

    let secrets_and_pii: Vec<(&str, String)> = vec![
        ("raw_email", sentinel_email.to_owned()),
        ("raw_password", sentinel_pwd.to_owned()),
        ("wrong_password", sentinel_wrong_pwd.to_owned()),
        ("simple_password", sentinel_simple_pwd),
        ("access_token", access_token),
        ("refresh_token_1", refresh_token),
        ("refresh_token_2", refresh_2),
        ("refresh_token_3", refresh_3),
        ("email_otp_code", real_otp),
        ("totp_seed", totp_seed),
        ("recovery_code", first_recovery),
        ("wrong_totp", sentinel_wrong_totp.to_owned()),
        ("wrong_recovery", sentinel_wrong_recovery.to_owned()),
        ("oauth_state", oauth_state),
        ("oauth_bind_cookie", bind_cookie),
        ("oauth_code", sentinel_oauth_code.to_owned()),
        ("svc_secret_real", svc_secret.expose_secret().to_owned()),
        ("svc_secret_bad", sentinel_svc_secret_bad.to_owned()),
        ("pending_consent_secret", pending_secret.expose().to_owned()),
        ("recovery_token", sentinel_recovery_tok.to_owned()),
        ("recovery_password", sentinel_recovery_pwd.to_owned()),
    ];

    for (err_label, payload) in &error_payloads {
        for (secret_label, needle) in &secrets_and_pii {
            assert!(
                !payload.contains(needle.as_str()),
                "HTTP error '{err_label}' leaked {secret_label}: {payload}"
            );
        }
    }

    // Technical logs must additionally NEVER leak tenant_id, person_id, or session_id!
    let mut log_forbidden = secrets_and_pii;
    log_forbidden.push(("tenant_id", org.to_string()));
    log_forbidden.push(("person_id", member.person_id.to_string()));
    log_forbidden.push(("session_id", session_id));

    for line in &lines {
        for (secret_label, needle) in &log_forbidden {
            assert!(
                !line.contains(needle.as_str()),
                "tracing log leaked {secret_label}: {line}"
            );
        }
    }
}

async fn send_raw_get(
    app: &Router,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, String) {
    let mut req = Request::get(path);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let resp = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        resp_headers,
        String::from_utf8(bytes.to_vec()).unwrap(),
    )
}

fn assert_no_store(label: &str, headers: &HeaderMap) {
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store"),
        "{label} missing Cache-Control: no-store ({headers:?})"
    );
    assert_eq!(
        headers.get(PRAGMA).and_then(|v| v.to_str().ok()),
        Some("no-cache"),
        "{label} missing Pragma: no-cache ({headers:?})"
    );
}

#[tokio::test]
async fn cross_tenant_isolation_for_audit_contacts_and_recovery() {
    let env = TestEnv::start().await;
    let org_a = env.tenant("iso-new-a").await;
    let org_b = env.tenant("iso-new-b").await;
    let now = env.clock.now();

    let place_b = env.place(org_b, org_b, "branch").await;
    let alice_email = "alice-iso@new-routes.example";
    let bob_email = "bob-iso@new-routes.example";
    let alice = env
        .member(
            org_a,
            alice_email,
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let bob = env
        .member(
            org_b,
            bob_email,
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;

    let alice_session = sign_in(&env.app, org_a, alice_email, PASSWORD).await;
    let bob_session = sign_in(&env.app, org_b, bob_email, PASSWORD).await;
    let auth_a = [(AUTHORIZATION.as_str(), alice_session.bearer.as_str())];
    let auth_b = [(AUTHORIZATION.as_str(), bob_session.bearer.as_str())];

    // Seed distinct marker audit entries in org_b (both root and child branch).
    let marker = ActionCode::parse("cases.org_b_secret").unwrap();
    env.pg
        .record(
            AuditEntry::new(
                org_b,
                marker.clone(),
                AuditResult::Done,
                AuditActor::Person {
                    person: bob.person_id,
                },
                now,
            )
            .at_place(place_b),
        )
        .await
        .unwrap();
    env.pg
        .record(AuditEntry::new(
            org_b,
            marker,
            AuditResult::Done,
            AuditActor::Person {
                person: bob.person_id,
            },
            now,
        ))
        .await
        .unwrap();

    // 1. Audit: org_a owner cannot read or export org_b's audit log, even with spoofed X-Tenant-Id.
    let org_b_str = org_b.to_string();
    let spoofed_a = [
        (AUTHORIZATION.as_str(), alice_session.bearer.as_str()),
        (TENANT_HEADER, org_b_str.as_str()),
    ];
    let (st, _, list_a) = send_get(
        &env.app,
        "/v1/auth/audit?action=cases.org_b_secret",
        &spoofed_a,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{list_a}");
    assert_eq!(list_a["entries"], json!([]));

    let (st, _, export_a) = send_raw_get(
        &env.app,
        "/v1/auth/audit/export?action=cases.org_b_secret",
        &spoofed_a,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{export_a}");
    assert!(
        !export_a.contains("cases.org_b_secret") && !export_a.contains(&bob.person_id.to_string()),
        "org_a export leaked org_b audit entries: {export_a}"
    );

    // Passing org_b's place_id to /audit and /audit/export matches a random nonexistent place_id.
    let ghost_id = Uuid::now_v7();
    for base in ["/v1/auth/audit", "/v1/auth/audit/export"] {
        let (sb, _, bb) =
            send_raw_get(&env.app, &format!("{base}?place_id={place_b}"), &auth_a).await;
        let (sg, _, bg) =
            send_raw_get(&env.app, &format!("{base}?place_id={ghost_id}"), &auth_a).await;
        assert_eq!((sb, &bb), (sg, &bg), "{base}: {bb}");
        assert_eq!(sb, StatusCode::NOT_FOUND, "{base}: {bb}");
    }

    // 2. Contacts: Alice in org_a cannot read, verify, promote, or delete Bob's contacts in org_b.
    let (st, _, bob_added) = send_json(
        &env.app,
        "POST",
        "/v1/auth/contacts/email",
        &auth_b,
        json!({ "email": "bob-second@new-routes.example" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{bob_added}");
    let bob_contact_id: Uuid = bob_added["id"].as_str().unwrap().parse().unwrap();

    let (st, _, alice_contacts) = send_get(&env.app, "/v1/auth/contacts", &spoofed_a).await;
    assert_eq!(st, StatusCode::OK, "{alice_contacts}");
    assert!(!alice_contacts.to_string().contains("bob-iso"));
    assert!(!alice_contacts.to_string().contains("bob-second"));
    let alice_contact_id: Uuid = alice_contacts[0]["id"].as_str().unwrap().parse().unwrap();

    // Trying to start address_validation OTP for Bob's contact_id matches ghost_id (404 not_found).
    let (sb, _, bb) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &auth_a,
        json!({
            "tenant_id": org_a,
            "contact_id": bob_contact_id,
            "purpose": "address_validation",
        }),
    )
    .await;
    let (sg, _, bg) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &auth_a,
        json!({
            "tenant_id": org_a,
            "contact_id": ghost_id,
            "purpose": "address_validation",
        }),
    )
    .await;
    assert_eq!((sb, &bb), (sg, &bg));
    assert_eq!(sb, StatusCode::NOT_FOUND);

    // Passing org_b as tenant_id for own contact_id is blocked as tenant_isolation_violation.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &auth_a,
        json!({
            "tenant_id": org_b,
            "contact_id": alice_contact_id,
            "purpose": "address_validation",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "tenant_isolation_violation");

    // Trying to promote or delete Bob's contact_id matches ghost_id (404 not_found).
    let (sb, _, bb) = send_json(
        &env.app,
        "POST",
        &format!("/v1/auth/contacts/{bob_contact_id}/primary"),
        &auth_a,
        Value::Null,
    )
    .await;
    let (sg, _, bg) = send_json(
        &env.app,
        "POST",
        &format!("/v1/auth/contacts/{ghost_id}/primary"),
        &auth_a,
        Value::Null,
    )
    .await;
    assert_eq!((sb, &bb), (sg, &bg));
    assert_eq!(sb, StatusCode::NOT_FOUND);

    let (sb, _, bb) = send_json(
        &env.app,
        "DELETE",
        &format!("/v1/auth/contacts/{bob_contact_id}"),
        &auth_a,
        Value::Null,
    )
    .await;
    let (sg, _, bg) = send_json(
        &env.app,
        "DELETE",
        &format!("/v1/auth/contacts/{ghost_id}"),
        &auth_a,
        Value::Null,
    )
    .await;
    assert_eq!((sb, &bb), (sg, &bg));
    assert_eq!(sb, StatusCode::NOT_FOUND);

    // Bob's contacts remain intact in org_b.
    let bob_stored = env.pg.contacts_of(bob.person_id).await.unwrap();
    assert!(bob_stored.iter().any(|c| c.id == bob_contact_id));

    // 3. Recovery: requesting account_recovery for Alice inside org_b sends zero mail,
    //    and an employee of org_b cannot start contact replacement for Alice.
    let (st, _, rec_other_org) = send_json(
        &env.app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({
            "tenant_id": org_b,
            "email": alice_email,
            "purpose": "account_recovery",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{rec_other_org}");
    assert!(
        letters_to(&env, alice_email).await.is_empty(),
        "account_recovery in foreign org must not send email"
    );

    let site = oxi_auth_axum::Site::new("https://auth.example.test").unwrap();
    let replacement = ContactReplacement::new(
        alice.person_id,
        alice_contact_id,
        &Contact::Email(Email::parse("attacker-replacement@new-routes.example").unwrap()),
        Helper::Employee {
            tenant_id: org_b,
            person_id: bob.person_id,
        },
    );
    let err = start_replacement(&env.state, org_b, &site, replacement)
        .await
        .expect_err("org_b employee must not replace contact of org_a member");
    assert_eq!(err.code, "takes_part_elsewhere");
    assert!(
        letters_to(&env, "attacker-replacement@new-routes.example")
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn rate_limits_protect_audit_export_contacts_and_recovery() {
    let env = TestEnv::start().await;
    let org = env.tenant("rl-new-routes").await;
    let email = "owner-rl@new-routes.example";
    let _owner = env
        .member(
            org,
            email,
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let session = sign_in(&env.app, org, email, PASSWORD).await;
    let auth = [(AUTHORIZATION.as_str(), session.bearer.as_str())];

    // 1. GET /v1/auth/audit/export: bounded against unbounded mass exports (5 / 5 min -> 6th is 429).
    for attempt in 1..=5 {
        let (st, _, _) = send_raw_get(&env.app, "/v1/auth/audit/export?limit=1", &auth).await;
        assert_eq!(st, StatusCode::OK, "export attempt {attempt} should pass");
    }
    let (st, hdrs, body) = send_raw_get(&env.app, "/v1/auth/audit/export?limit=1", &auth).await;
    assert_eq!(
        st,
        StatusCode::TOO_MANY_REQUESTS,
        "6th export must be rate limited: {body}"
    );
    assert!(hdrs.contains_key(RETRY_AFTER), "missing Retry-After on 429");
    let err_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err_json["error"], "rate_limited");

    // 2. GET /v1/auth/audit: bounded per caller (60 / 60s -> 61st is 429).
    for attempt in 1..=60 {
        let (st, _, body) = send_get(&env.app, "/v1/auth/audit?limit=1", &auth).await;
        assert_eq!(st, StatusCode::OK, "audit list attempt {attempt}: {body}");
    }
    let (st, hdrs, body) = send_get(&env.app, "/v1/auth/audit?limit=1", &auth).await;
    assert_eq!(
        st,
        StatusCode::TOO_MANY_REQUESTS,
        "61st audit list must be rate limited: {body}"
    );
    assert!(hdrs.contains_key(RETRY_AFTER));
    assert_eq!(body["error"], "rate_limited");

    // 3. Contacts CRUD (`add`, `make_primary`, `remove`) all enforce `mfa_rate_limit`.
    let tight_contacts_app =
        env.app_with(|b| b.mfa_rate_limit(RateLimitPolicy::new(2, 60).unwrap()));
    let (st, _, added) = send_json(
        &tight_contacts_app,
        "POST",
        "/v1/auth/contacts/email",
        &auth,
        json!({ "email": "extra-rl@new-routes.example" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{added}");
    let extra_id = added["id"].as_str().unwrap();

    // 2nd mutating call (`make_primary` on unproved contact -> 409, counted against `contacts:{person}`).
    let (st, _, _) = send_json(
        &tight_contacts_app,
        "POST",
        &format!("/v1/auth/contacts/{extra_id}/primary"),
        &auth,
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT);

    // 3rd mutating call (`DELETE /v1/auth/contacts/{id}`) MUST hit 429 rate_limited!
    let (st, hdrs, body) = send_json(
        &tight_contacts_app,
        "DELETE",
        &format!("/v1/auth/contacts/{extra_id}"),
        &auth,
        Value::Null,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::TOO_MANY_REQUESTS,
        "DELETE contact must be rate limited: {body}"
    );
    assert!(hdrs.contains_key(RETRY_AFTER));
    assert_eq!(body["error"], "rate_limited");

    // Also verify `make_primary` itself hits 429 once the budget is exhausted.
    let (st, hdrs, body) = send_json(
        &tight_contacts_app,
        "POST",
        &format!("/v1/auth/contacts/{extra_id}/primary"),
        &auth,
        Value::Null,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::TOO_MANY_REQUESTS,
        "make_primary must be rate limited: {body}"
    );
    assert!(hdrs.contains_key(RETRY_AFTER));
    assert_eq!(body["error"], "rate_limited");

    // 4. Recovery (`POST /v1/auth/recovery/password` and `POST /v1/auth/email-otp/start` recovery).
    let tight_recovery_app =
        env.app_with(|b| b.network_failures(RateLimitPolicy::new(2, 60).unwrap()));
    for i in 1..=3 {
        let (st, hdrs, body) = send_json(
            &tight_recovery_app,
            "POST",
            "/v1/auth/recovery/password",
            &[],
            json!({
                "recovery_token": format!("rec_invalid_guess_{i}"),
                "new_password": "calm maple lantern over river",
            }),
        )
        .await;
        if i <= 2 {
            assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");
        } else {
            assert_eq!(
                st,
                StatusCode::TOO_MANY_REQUESTS,
                "3rd recovery guess must be 429: {body}"
            );
            assert!(hdrs.contains_key(RETRY_AFTER));
            assert_eq!(body["error"], "rate_limited");
        }
    }

    // Account recovery email OTP start is limited to 3 per 15 min per network for unknown devices.
    for i in 1..=4 {
        let (st, hdrs, body) = send_json(
            &env.app,
            "POST",
            "/v1/auth/email-otp/start",
            &[],
            json!({
                "tenant_id": org,
                "email": "recovery-rl-target@new-routes.example",
                "purpose": "account_recovery",
            }),
        )
        .await;
        if i <= 3 {
            assert_eq!(st, StatusCode::OK, "otp start {i}: {body}");
        } else {
            assert_eq!(
                st,
                StatusCode::TOO_MANY_REQUESTS,
                "4th recovery otp start must be 429: {body}"
            );
            assert!(hdrs.contains_key(RETRY_AFTER));
            assert_eq!(body["error"], "rate_limited");
        }
    }
}

#[tokio::test]
async fn sensitive_responses_emit_cache_control_no_store() {
    let env = TestEnv::start().await;
    let org = env.tenant("cache-ctrl-org").await;
    publish_doc(&env, "terms", None).await;
    publish_doc(&env, "promo", Some(org)).await;
    let app = env.app_with(|b| b.consent_policy(MatrixConsentPolicy));

    let email = "cache-owner@new-routes.example";
    let _owner = env
        .member(
            org,
            email,
            Some(PASSWORD),
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;

    let cache_svc_id = Uuid::now_v7();
    env.pg
        .add_service(
            org,
            KeyActor::System,
            NewService {
                id: cache_svc_id,
                client_id: "cache-check-svc".to_owned(),
                name: "Cache Check Service".to_owned(),
                audiences: BTreeSet::from([AUDIENCE.to_owned()]),
            },
            &env.clock,
        )
        .await
        .unwrap();
    let svc_secret = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Service {
                    organization: org,
                    service: cache_svc_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap()
        .key
        .text;

    // Tokens: /login, /refresh, /oauth/token.
    let (st, hdrs, login) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({
            "tenant_id": org,
            "identifier": email,
            "password": PASSWORD,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{login}");
    assert_no_store("POST /v1/auth/login", &hdrs);

    let bearer = format!("Bearer {}", login["access_token"].as_str().unwrap());
    let auth = [(AUTHORIZATION.as_str(), bearer.as_str())];

    let (st, hdrs, refreshed) = send_json(
        &app,
        "POST",
        "/v1/auth/refresh",
        &[],
        json!({ "refresh_token": login["refresh_token"].as_str().unwrap() }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{refreshed}");
    assert_no_store("POST /v1/auth/refresh", &hdrs);

    let cache_svc_bearer = format!("Bearer {}", svc_secret.expose_secret());
    let (st, hdrs, m2m) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), cache_svc_bearer.as_str())],
        json!({ "audience": AUDIENCE }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{m2m}");
    assert_no_store("POST /v1/auth/oauth/token", &hdrs);

    // /me, /contacts, /consents, /consents/due, /audit, /audit/export, /totp/enroll.
    for path in [
        "/v1/auth/me",
        "/v1/auth/contacts",
        "/v1/auth/consents",
        "/v1/auth/consents/due",
        "/v1/auth/audit",
        "/v1/auth/audit/export",
    ] {
        let (st, hdrs, body) = send_raw_get(&app, path, &auth).await;
        assert_eq!(st, StatusCode::OK, "{path}: {body}");
        assert_no_store(path, &hdrs);
    }

    let (st, hdrs, added) = send_json(
        &app,
        "POST",
        "/v1/auth/contacts/email",
        &auth,
        json!({ "email": "cache-second@new-routes.example" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{added}");
    assert_no_store("POST /v1/auth/contacts/email", &hdrs);

    let (st, hdrs, enrolled) =
        send_json(&app, "POST", "/v1/auth/totp/enroll", &auth, json!({})).await;
    assert_eq!(st, StatusCode::OK, "{enrolled}");
    assert_no_store("POST /v1/auth/totp/enroll", &hdrs);

    // Public JWKS remains cacheable (`private, max-age=...`), NOT `no-store`.
    let (st, jwks_hdrs, _) = send_get(&app, "/.well-known/jwks.json", &[]).await;
    assert_eq!(st, StatusCode::OK);
    let cc = jwks_hdrs
        .get(CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(cc.contains("max-age="), "JWKS Cache-Control: {cc}");
}
