//! Failures of requests in the technical journal. The names are described in `docs/events.md`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration as StdDuration;

use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, COOKIE};
use chrono::Duration;
use oxi_auth_axum::{KeyCaller, TRACEPARENT_HEADER};
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::Email;
use oxi_auth_core::guessing::{GuessLimits, GuessMethod, reopen_unknown_devices};
use oxi_auth_core::keys::{Ed25519KeyPair, Ed25519KeyRing, KeyDomain, sync_key_ring};
use oxi_auth_core::password::Argon2Policy;
use oxi_auth_core::ports::{
    AccessKeyStore, KeyActor, KeyMetadataStore, MembershipStore, NewKeyRequest,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_providers::TokioPasswordHasher;
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};
use uuid::Uuid;

use crate::support::{
    ALICE, PASSWORD, TestEnv, enrolled_owner, extract_cookie_pair, listen, send_get, send_json,
};

#[derive(Default)]
struct Fields(BTreeMap<String, String>);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        let value = format!("{value:?}").trim_matches('"').to_owned();
        self.0.insert(field.name().to_owned(), value);
    }
}

/// Remembers the events of this module.
#[derive(Clone, Default)]
struct Journal(Arc<Mutex<Vec<(String, Fields)>>>);

impl Journal {
    fn take_names(&self, requests: usize) -> Vec<String> {
        self.take(requests)
            .into_iter()
            .map(|(name, _)| name)
            .collect()
    }

    fn take(&self, requests: usize) -> Vec<(String, Fields)> {
        let mut events = std::mem::take(&mut *self.0.lock().unwrap());
        let mut completed = 0;
        events.retain(|(name, Fields(fields))| {
            if name != "http_request_completed" {
                return true;
            }
            assert_eq!(
                fields.keys().map(String::as_str).collect::<Vec<_>>(),
                [
                    "latency_bucket",
                    "message",
                    "method",
                    "route_template",
                    "service_alias",
                    "status_class",
                    "trace_id"
                ]
            );
            completed += 1;
            false
        });
        assert_eq!(completed, requests, "one completion per HTTP request");
        events
    }
}

impl Subscriber for Journal {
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
            let mut fields = Fields::default();
            event.record(&mut fields);
            let name = event.metadata().name().to_owned();
            self.0.lock().unwrap().push((name, fields));
        }
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[tokio::test]
async fn failures_of_the_service_are_named_and_mistakes_of_people_are_not_written() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("journal").await;
    env.alice(tenant).await;
    // Build alternate routers before listening so startup warnings (`trusted_proxies_empty`,
    // closed-pool warnings) do not enter the request-failure capture below.
    let closed = env.second_replica().await.pg;
    closed.close().await;
    let without_database = env.app_with(|b| b.credentials(closed));
    let key = Ed25519KeyPair::from_seed("k1", KeyDomain::AccessJwt, [1; 32]).unwrap();
    let ring = Arc::new(RwLock::new(Ed25519KeyRing::new(key)));
    let now = env.clock.now();
    sync_key_ring(&env.pg, &ring, now).await.unwrap();
    env.pg.revoke_key("k1", true, now).await.unwrap();
    sync_key_ring(&env.pg, &ring, now).await.unwrap();
    let keyless = env.app_with(|b| b.keys(env.keys_with_access(ring)));

    let journal = Journal::default();
    let _listening = listen(&journal);
    let login = async |app: &axum::Router, tenant: Uuid, password: &str| {
        let body = serde_json::json!({
            "tenant_id": tenant, "identifier": ALICE, "password": password
        });
        let (status, headers, _) = send_json(app, "POST", "/v1/auth/login", &[], body).await;
        let trace = headers[&TRACEPARENT_HEADER].to_str().unwrap().to_owned();
        (status, trace)
    };

    let (status, _) = login(&env.app, tenant, "wrong-password-of-a-person").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = login(&env.app, Uuid::now_v7(), PASSWORD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = login(&env.app, tenant, PASSWORD).await;
    assert_eq!(status, StatusCode::OK);
    assert!(journal.take(3).is_empty());

    // Nobody can sign in without a key, and the journal tells it from a lost database.
    for (app, name, category) in [
        (&keyless, "no_signing_key", "config"),
        (&without_database, "store_unavailable", "database"),
    ] {
        let (status, trace) = login(app, tenant, PASSWORD).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let events = journal.take(1);
        assert_eq!(events.len(), 1);
        let (written, Fields(fields)) = &events[0];
        assert_eq!(written, name);
        assert_eq!(fields["route_template"], "/v1/auth/login");
        assert_eq!(fields["status_class"], "5xx");
        assert_eq!(fields["error_category"], category);
        assert!(trace.contains(&fields["trace_id"]));
        let text = format!("{fields:?}");
        assert!(!text.contains(ALICE) && !text.contains(&tenant.to_string()));
    }
}

#[tokio::test]
async fn stolen_session_is_reported_once_and_without_its_owner() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("journal").await;
    let alice = env.alice(tenant).await;
    let (_, headers, session) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    let cookie = extract_cookie_pair(&headers);
    let tenant_text = tenant.to_string();
    let refresh = async || {
        let headers = [(COOKIE.as_str(), cookie.as_str())];
        let body = serde_json::json!({});
        send_json(&env.app, "POST", "/v1/auth/refresh", &headers, body)
            .await
            .0
    };
    let journal = Journal::default();
    let _listening = listen(&journal);
    assert_eq!(refresh().await, StatusCode::OK);
    assert!(journal.take(1).is_empty());

    env.clock.advance(Duration::minutes(6));
    let (first, second) = tokio::join!(refresh(), refresh());
    assert_eq!(
        (first, second),
        (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
    );
    assert_eq!(refresh().await, StatusCode::UNAUTHORIZED);
    let events = journal.take(3);
    assert_eq!(events.len(), 1, "one event for one closed session");
    let (name, Fields(fields)) = &events[0];
    assert_eq!(name, "session_theft_detected");
    let text = format!("{fields:?}");
    for owner in [
        tenant_text.as_str(),
        &alice.person_id.to_string(),
        session["session_id"].as_str().unwrap(),
        ALICE,
    ] {
        assert!(!text.contains(owner), "{text}");
    }
}

#[tokio::test]
async fn every_lock_is_reported_once() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("journal").await;
    let owner = enrolled_owner(&env, tenant, ALICE, PASSWORD).await;
    let contact = Email::parse(ALICE).unwrap().into();
    let member = env.pg.find_member_by_contact(tenant, &contact).await;
    let person = member.unwrap().unwrap().person_id;
    // The usual hundred failures would take the test too long.
    let many = RateLimitPolicy::new(50, 900).unwrap();
    let limits = GuessLimits::new(many, many, many, 5).unwrap();
    let app = env.app_with(|b| b.password_limits(limits).second_factor_limits(limits));
    let guess = async |path: &str, body: serde_json::Value| {
        let headers = [(AUTHORIZATION.as_str(), owner.bearer.as_str())];
        send_json(&app, "POST", path, &headers, body).await.0
    };
    let login = serde_json::json!({
        "tenant_id": tenant, "identifier": ALICE, "password": "wrong-password-of-a-person"
    });
    let journal = Journal::default();
    let _listening = listen(&journal);
    for (event, method, path, body) in [
        (
            "second_factor_locked",
            GuessMethod::SecondFactor,
            "/v1/auth/totp/verify",
            serde_json::json!({ "code": "000000" }),
        ),
        (
            "password_locked",
            GuessMethod::Password,
            "/v1/auth/login",
            login,
        ),
    ] {
        for _ in 0..2 {
            for _ in 1..5 {
                assert_eq!(guess(path, body.clone()).await, StatusCode::UNAUTHORIZED);
            }
            assert!(journal.take(4).is_empty());
            // Guesses that arrive together, and later ones, belong to the same lock.
            let _ = tokio::join!(
                guess(path, body.clone()),
                guess(path, body.clone()),
                guess(path, body.clone())
            );
            assert_eq!(guess(path, body.clone()).await, StatusCode::FORBIDDEN);
            assert_eq!(journal.take_names(4), [event]);
            reopen_unknown_devices(env.state.attempts(), person, method)
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn a_full_password_queue_has_its_own_name() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("journal").await;
    env.alice(tenant).await;
    let policy = Argon2Policy::owasp_default();
    let hasher = TokioPasswordHasher::new(policy, 1, StdDuration::ZERO).unwrap();
    let app = env.app_with(|b| b.password_hasher(hasher));
    let login = async || {
        let body = serde_json::json!({
            "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD
        });
        send_json(&app, "POST", "/v1/auth/login", &[], body).await.0
    };
    let journal = Journal::default();
    let _listening = listen(&journal);
    // The four meet in the queue at once, or in one of the next rounds.
    for _ in 0..20 {
        let answers: [StatusCode; 4] = tokio::join!(login(), login(), login(), login()).into();
        let refused = answers
            .iter()
            .filter(|status| **status == StatusCode::SERVICE_UNAVAILABLE)
            .count();
        assert_eq!(
            journal.take_names(answers.len()),
            vec!["password_queue_full"; refused]
        );
        if refused > 0 {
            return;
        }
    }
    panic!("the test did not fill the queue");
}

#[tokio::test]
async fn key_of_operator_at_the_ordinary_address_raises_an_alarm() {
    let env = TestEnv::start().await;
    let request = NewKeyRequest {
        holder: Holder::Operator,
        expires_at: None,
        by: KeyActor::System,
    };
    let issued = env.pg.issue_access_key(request, &env.clock).await.unwrap();
    let text = issued.key.text.expose_secret();
    let app = axum::Router::new()
        .route("/", axum::routing::get(async |_: KeyCaller| ()))
        // Model the network listener even if this test is the first request in the process.
        .layer(axum::Extension(axum::extract::ConnectInfo(
            std::net::SocketAddr::from(([192, 0, 2, 74], 443)),
        )))
        .with_state(Arc::clone(&env.state));
    let journal = Journal::default();
    let _listening = listen(&journal);
    let invented =
        "oxi_operator_0123456789abcdef_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop027P4rf";
    for (key, alarms) in [(invented, 0), (text, 1)] {
        let bearer = format!("Bearer {key}");
        let (status, ..) = send_get(&app, "/", &[(AUTHORIZATION.as_str(), &bearer)]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let events = journal.take(0);
        assert_eq!(events.len(), alarms);
        for (name, Fields(fields)) in &events {
            assert_eq!(name, "operator_key_outside");
            assert!(!format!("{fields:?}").contains(issued.row.code.as_str()));
        }
    }
}
