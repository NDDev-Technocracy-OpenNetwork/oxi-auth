//! Callers that carry a key: who they are, and when they are nobody.

use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{Duration, SubsecRound};
use oxi_auth_axum::KeyCaller;
use oxi_auth_core::access_key::{Holder, IssuedKey, KeyState};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::delegation::Asker;
use oxi_auth_core::ports::{AccessKeyStore, AgentStore, KeyActor, NewAgent, NewKeyRequest};
use oxi_auth_pg::PgAuthStore;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, send_get, sign_in};

/// A route of a project: `/who` needs a key, `/any` also takes requests without one.
fn project(env: &TestEnv) -> Router {
    project_over(env, &env.pg)
}

fn project_over(env: &TestEnv, pg: &PgAuthStore) -> Router {
    let state = env.state_with(|b| b.access_keys(pg.clone()));
    let who = async |KeyCaller(caller): KeyCaller| Json(json!(caller));
    let any = async |caller: Option<KeyCaller>| Json(json!(caller.map(|KeyCaller(who)| who)));
    Router::new()
        .route("/who", get(who))
        .route("/any", get(any))
        .with_state(state)
}

async fn ask(app: &Router, path: &str, text: &str) -> (StatusCode, Value) {
    let bearer = format!("Bearer {text}");
    let (status, _, body) = send_get(app, path, &[(AUTHORIZATION.as_str(), &bearer)]).await;
    (status, body)
}

async fn agent(env: &TestEnv, tenant: Uuid) -> Holder {
    let id = Uuid::now_v7();
    let agent = NewAgent {
        id,
        name: "Solver".to_owned(),
    };
    env.pg
        .add_agent(tenant, agent, Asker::System)
        .await
        .unwrap();
    Holder::Agent {
        organization: tenant,
        agent: id,
    }
}

async fn issue(env: &TestEnv, holder: Holder) -> IssuedKey {
    let request = NewKeyRequest {
        holder,
        expires_at: None,
        by: KeyActor::System,
    };
    env.pg.issue_access_key(request, &env.clock).await.unwrap()
}

#[tokio::test]
async fn key_of_an_agent_says_who_is_calling_until_the_call_after_its_revocation() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("keys").await;
    let holder = agent(&env, tenant).await;
    let issued = issue(&env, holder).await;
    let text = issued.key.text.expose_secret();
    let app = project(&env);

    let Holder::Agent { agent, .. } = holder else {
        unreachable!()
    };
    let expected = json!({
        "caller": "agent", "organization": tenant, "agent": agent, "key": issued.row.id
    });
    for path in ["/who", "/any"] {
        assert_eq!(
            ask(&app, path, text).await,
            (StatusCode::OK, expected.clone())
        );
    }
    let used = env.pg.keys_of(holder).await.unwrap();
    let noted = used[0].last_used_at.unwrap();
    assert_eq!(noted, env.clock.now().trunc_subsecs(6));

    // The other copy of the server learns about it on the very next call.
    let other = project_over(&env, &env.second_replica().await.pg);
    assert_eq!(ask(&other, "/who", text).await.0, StatusCode::OK);
    let revoked = env
        .pg
        .revoke_access_key(holder, issued.row.id, KeyActor::System, &env.clock)
        .await;
    assert!(revoked.unwrap());
    for app in [&app, &other] {
        for path in ["/who", "/any"] {
            let (status, body) = ask(app, path, text).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(
                body,
                json!({ "error": "invalid_api_key", "message": "invalid key" })
            );
        }
    }
    assert!(
        !env.pg
            .revoke_access_key(holder, issued.row.id, KeyActor::System, &env.clock)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn both_keys_work_while_one_replaces_the_other() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("keys").await;
    let holder = agent(&env, tenant).await;
    let old = issue(&env, holder).await;
    let request = NewKeyRequest {
        holder,
        expires_at: None,
        by: KeyActor::System,
    };
    let new = env
        .pg
        .replace_access_key(old.row.id, Duration::hours(1), request, &env.clock)
        .await
        .unwrap();
    let app = project(&env);
    let works = async |issued: &IssuedKey| {
        ask(&app, "/who", issued.key.text.expose_secret()).await.0 == StatusCode::OK
    };
    assert!(works(&old).await && works(&new).await);
    // A third one would hide a forgotten key.
    assert!(env.pg.issue_access_key(request, &env.clock).await.is_err());
    env.clock.advance(Duration::hours(1));
    assert!(!works(&old).await && works(&new).await);

    let now = env.clock.now();
    let states: Vec<_> = env.pg.keys_of(holder).await.unwrap();
    let states: Vec<_> = states.iter().map(|key| key.state(now)).collect();
    assert_eq!(states, [KeyState::Live, KeyState::Expired]);
}

#[tokio::test]
async fn disabled_agent_is_nobody() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("keys").await;
    let holder = agent(&env, tenant).await;
    let issued = issue(&env, holder).await;
    let Holder::Agent { agent, .. } = holder else {
        unreachable!()
    };
    env.pg
        .disable_agent(tenant, agent, Asker::System)
        .await
        .unwrap();
    let answer = ask(&project(&env), "/who", issued.key.text.expose_secret()).await;
    assert_eq!(answer.0, StatusCode::UNAUTHORIZED);
}

/// A request without a key may still be let in by something else. A wrong key may not.
#[tokio::test]
async fn token_is_not_a_key_and_a_wrong_key_is_not_nothing() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("keys").await;
    env.alice(tenant).await;
    let person = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let app = project(&env);
    let token = person.bearer.strip_prefix("Bearer ").unwrap();
    assert_eq!(
        ask(&app, "/any", token).await,
        (StatusCode::OK, Value::Null)
    );
    assert_eq!(ask(&app, "/who", token).await.0, StatusCode::UNAUTHORIZED);
    let (status, _, body) = send_get(&app, "/any", &[]).await;
    assert_eq!((status, body), (StatusCode::OK, Value::Null));

    let real = issue(&env, agent(&env, tenant).await).await;
    let text = real.key.text.expose_secret();
    let mut typo = text.to_owned();
    typo.replace_range(
        text.len() - 1..,
        if text.ends_with('0') { "1" } else { "0" },
    );
    let unknown = "oxi_agent_0123456789abcdef_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop03vQZIw";
    for wrong in [typo.as_str(), unknown, "oxi_agent_x"] {
        assert_eq!(
            ask(&app, "/any", wrong).await.0,
            StatusCode::UNAUTHORIZED,
            "{wrong}"
        );
    }
}

/// It answers like any wrong key. Only the local operator door takes it.
#[tokio::test]
async fn key_of_operator_is_nothing_at_the_ordinary_address() {
    let env = TestEnv::start().await;
    let issued = issue(&env, Holder::Operator).await;
    let text = issued.key.text.expose_secret();
    let app = project(&env);
    let (status, body) = ask(&app, "/who", text).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_api_key");
    assert_eq!(
        env.pg.keys_of(Holder::Operator).await.unwrap()[0].last_used_at,
        None
    );
}

#[tokio::test]
async fn operator_checks_the_host_and_place_on_each_local_request() {
    use crate::support::{EnvOptions, LimitStore, OpenDoor};
    use axum::extract::State;
    use axum::http::Method;
    use oxi_auth_axum::{
        AuthPrincipal, AuthRouterState, CurrentSite, HttpAuthError, Site, Sites, TENANT_HEADER,
        require_access,
    };
    use oxi_auth_core::principal::Principal;
    use std::sync::Arc;

    async fn view(
        State(state): State<Arc<AuthRouterState>>,
        site: CurrentSite,
        caller: AuthPrincipal,
    ) -> Result<Json<Value>, HttpAuthError> {
        let place = site.known()?.place_for(caller.tenant_id())?;
        require_access(&state, &caller, "resources:read", place).await?;
        Ok(Json(json!({
            "operator": matches!(caller.principal, Principal::Operator(_)),
            "place": place,
        })))
    }

    let env = TestEnv::start_with(EnvOptions {
        limits: LimitStore::PostgresOnly,
        ..EnvOptions::default()
    })
    .await;
    let tenant = env.tenant("company").await;
    let other = env.tenant("other").await;
    let mut sites = Vec::new();
    let mut hosts = Vec::new();
    for index in 1..=6 {
        let host = format!("site-{index}.example");
        let place = env.place(tenant, tenant, "branch").await;
        sites.push(
            Site::new(&format!("https://{host}"))
                .unwrap()
                .of_place(tenant, place),
        );
        hosts.push((host, place));
    }
    let state = env.state_with(|b| b.sites(Sites::new(sites).unwrap()));
    let app = Router::new().route("/view", get(view)).with_state(state);
    let issued = issue(&env, Holder::Operator).await;
    let key = format!("Bearer {}", issued.key.text.expose_secret());
    let target = tenant.to_string();
    let door = OpenDoor::start(&env, app.clone()).await;
    for (host, place) in &hosts {
        let headers = [
            ("host", host.as_str()),
            (TENANT_HEADER, target.as_str()),
            (AUTHORIZATION.as_str(), key.as_str()),
        ];
        let (status, body) = door.send(Method::GET, "/view", &headers, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"operator": true, "place": place}));
        assert_eq!(
            send_get(&app, "/view", &headers).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    let no_key = [
        ("host", hosts[0].0.as_str()),
        (TENANT_HEADER, target.as_str()),
    ];
    assert_eq!(
        door.send(Method::GET, "/view", &no_key, None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let no_tenant = [
        ("host", hosts[0].0.as_str()),
        (AUTHORIZATION.as_str(), key.as_str()),
    ];
    assert_eq!(
        door.send(Method::GET, "/view", &no_tenant, None).await.0,
        StatusCode::BAD_REQUEST
    );
    let wrong_tenant = other.to_string();
    for (host, organization, expected) in [
        (
            "unlisted.example",
            target.as_str(),
            StatusCode::MISDIRECTED_REQUEST,
        ),
        (
            hosts[0].0.as_str(),
            wrong_tenant.as_str(),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let headers = [
            ("host", host),
            (TENANT_HEADER, organization),
            (AUTHORIZATION.as_str(), key.as_str()),
        ];
        let (status, _) = door.send(Method::GET, "/view", &headers, None).await;
        assert_eq!(status, expected);
    }
    // Keep the socket open so the refusal must come from a fresh key check.
    let _other_key = issue(&env, Holder::Operator).await;
    assert!(
        env.pg
            .revoke_access_key(
                Holder::Operator,
                issued.row.id,
                KeyActor::System,
                &env.clock
            )
            .await
            .unwrap()
    );
    for (host, _) in &hosts {
        let headers = [
            ("host", host.as_str()),
            (TENANT_HEADER, target.as_str()),
            (AUTHORIZATION.as_str(), key.as_str()),
        ];
        assert_eq!(
            door.send(Method::GET, "/view", &headers, None).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn another_site_cannot_use_an_agent_key_or_mark_it_used() {
    let env = TestEnv::start().await;
    let a = env.tenant("a").await;
    let b = env.tenant("b").await;
    let app = env.app_with(|builder| builder.sites(super::sites::two_sites(a, b)));
    let holder = agent(&env, a).await;
    let issued = issue(&env, holder).await;
    let bearer = format!("Bearer {}", issued.key.text.expose_secret());
    let current = async |host: &str| {
        send_get(
            &app,
            "/v1/auth/keys/current",
            &[("host", host), ("authorization", &bearer)],
        )
        .await
    };
    let (status, _, body) = current("b.example").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_api_key");
    assert!(
        env.pg.keys_of(holder).await.unwrap()[0]
            .last_used_at
            .is_none()
    );
    assert_eq!(current("a.example").await.0, StatusCode::OK);
    assert!(
        env.pg.keys_of(holder).await.unwrap()[0]
            .last_used_at
            .is_some()
    );
}
