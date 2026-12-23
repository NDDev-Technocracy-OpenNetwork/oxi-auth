//! The server without Valkey, and with a Valkey that disappears while people sign in.

use std::process::Command;

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use oxi_auth_valkey::ValkeyAttemptStore;
use uuid::Uuid;

use crate::support::{
    ALICE, EnvOptions, LimitStore, PASSWORD, TestEnv, resolve_docker_port, run_container, send_get,
    send_json, sign_in, spawn_watchdog,
};

async fn login(app: &Router, tenant: Uuid, password: &str) -> StatusCode {
    let body = serde_json::json!({
        "tenant_id": tenant, "identifier": ALICE, "password": password
    });
    send_json(app, "POST", "/v1/auth/login", &[], body).await.0
}

async fn me(app: &Router, bearer: &str) -> StatusCode {
    send_get(app, "/v1/auth/me", &[(AUTHORIZATION.as_str(), bearer)])
        .await
        .0
}

async fn logout(app: &Router, bearer: &str) -> StatusCode {
    let headers = [(AUTHORIZATION.as_str(), bearer)];
    send_json(
        app,
        "POST",
        "/v1/auth/logout",
        &headers,
        serde_json::json!({}),
    )
    .await
    .0
}

async fn ten_guesses_are_compared(first: &Router, second: &Router, tenant: Uuid) {
    let mut answers = Vec::new();
    for guess in 0..12 {
        let app = if guess % 2 == 0 { first } else { second };
        answers.push(login(app, tenant, "wrong-password-1").await);
    }
    assert!(
        answers[..10]
            .iter()
            .all(|st| *st == StatusCode::UNAUTHORIZED)
    );
    assert!(
        answers[10..]
            .iter()
            .all(|st| *st == StatusCode::TOO_MANY_REQUESTS)
    );
}

#[tokio::test]
async fn postgres_alone_is_enough() {
    let env = TestEnv::start_with(EnvOptions {
        limits: LimitStore::PostgresOnly,
        ..EnvOptions::default()
    })
    .await;
    let second = env.second_replica().await.app;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let (st, _, ready) = send_get(&env.app, "/readyz", &[]).await;
    assert_eq!(st, StatusCode::OK, "{ready}");
    let signed_in = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    assert_eq!(me(&second, &signed_in.bearer).await, StatusCode::OK);
    assert_eq!(logout(&env.app, &signed_in.bearer).await, StatusCode::OK);
    assert_eq!(
        me(&second, &signed_in.bearer).await,
        StatusCode::UNAUTHORIZED
    );
    ten_guesses_are_compared(&env.app, &second, tenant).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn valkey_goes_down_while_people_sign_in() {
    let name = format!("oxi-auth-test-outage-{}", Uuid::now_v7().simple());
    let mut watchdog = spawn_watchdog(&[&name]);
    let options = ["--memory", "128m", "--tmpfs", "/data:size=64m"];
    let image = "valkey/valkey:9.2.2-alpine";
    run_container(
        &name,
        "6379",
        &options,
        image,
        &["valkey-server", "--save", ""],
    );
    let port = resolve_docker_port(&name, "6379/tcp");
    let probe = ValkeyAttemptStore::new(&format!("redis://127.0.0.1:{port}"), "probe").unwrap();
    while probe.check().await.is_err() {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    let env = TestEnv::start_with(EnvOptions {
        limits: LimitStore::Valkey { port },
        ..EnvOptions::default()
    })
    .await;
    let second = env.second_replica().await.app;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let kept = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let revoked = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    assert_eq!(logout(&env.app, &revoked.bearer).await, StatusCode::OK);

    let stopped = Command::new("docker")
        .args(["kill", &name])
        .output()
        .unwrap();
    assert!(stopped.status.success());

    for app in [&env.app, &second] {
        assert_eq!(login(app, tenant, PASSWORD).await, StatusCode::OK);
        assert_eq!(me(app, &kept.bearer).await, StatusCode::OK);
        assert_eq!(me(app, &revoked.bearer).await, StatusCode::UNAUTHORIZED);
        assert_eq!(send_get(app, "/readyz", &[]).await.0, StatusCode::OK);
    }
    // Both copies of the server have moved to one common count.
    ten_guesses_are_compared(&env.app, &second, tenant).await;
    drop(watchdog.stdin.take());
    watchdog.wait().unwrap();
}
