//! Browsers and applications, and the sites they come to.

use axum::http::StatusCode;
use axum::http::header::{HOST, ORIGIN, SET_COOKIE};
use oxi_auth_axum::{Site, Sites};
use oxi_auth_core::AuthError;
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, send_json};

fn login(tenant: Uuid, client: Option<&str>) -> serde_json::Value {
    let mut body = serde_json::json!({
        "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD
    });
    if let Some(client) = client {
        body["client"] = client.into();
    }
    body
}

fn sets_refresh_cookie(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .any(|cookie| cookie.as_bytes().starts_with(b"__Host-oxi_refresh="))
}

#[tokio::test]
async fn application_gets_the_refresh_token_in_the_answer_and_uses_it() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let alice = env.alice(tenant).await;
    let (status, headers, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        login(tenant, Some("app")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!sets_refresh_cookie(&headers));
    assert_eq!(body["person_id"], alice.person_id.to_string());
    assert_eq!(body["membership_id"], alice.membership_id.to_string());
    assert_eq!(body["place_id"], tenant.to_string());

    let (status, headers, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/refresh",
        &[],
        serde_json::json!({ "refresh_token": body["refresh_token"] }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["refresh_token"].is_string() && !sets_refresh_cookie(&headers));
}

#[tokio::test]
async fn browser_gets_a_cookie_and_cannot_call_itself_an_application() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let own_page = [
        (HOST.as_str(), "auth.example.test"),
        (ORIGIN.as_str(), "https://auth.example.test"),
        ("sec-fetch-site", "same-origin"),
    ];
    for client in [None, Some("browser")] {
        let (status, headers, body) = send_json(
            &env.app,
            "POST",
            "/v1/auth/login",
            &own_page,
            login(tenant, client),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(sets_refresh_cookie(&headers) && body.get("refresh_token").is_none());
    }
    // Each of the two headers is enough to recognise a browser.
    for headers in [&own_page[..2], &own_page[2..]] {
        for (path, body) in [
            ("/v1/auth/login", login(tenant, Some("app"))),
            (
                "/v1/auth/passkeys/auth/start",
                serde_json::json!({ "tenant_id": tenant, "identifier": ALICE, "client": "app" }),
            ),
            (
                "/v1/auth/oauth/start",
                serde_json::json!({
                    "tenant_id": tenant, "provider_id": "ext_oidc", "client": "app",
                    "redirect_uri": "https://app.example.test/cb", "scopes": ["openid"]
                }),
            ),
        ] {
            let (status, answer, body) = send_json(&env.app, "POST", path, headers, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
            assert_eq!(body["error"], "browser_is_not_an_app");
            assert!(answer.get(SET_COOKIE).is_none());
        }
    }
}

#[tokio::test]
async fn site_decides_which_organization_signs_in_and_where() {
    let env = TestEnv::start().await;
    let (a, b) = (env.tenant("a").await, env.tenant("b").await);
    env.alice(a).await;
    let branch = env.place(a, a, "branch").await;
    let sites = Sites::new(vec![
        Site::new("https://a.example").unwrap().of_place(a, branch),
        Site::new("https://b.example").unwrap().of_place(b, b),
        Site::new("https://all.example").unwrap(),
    ])
    .unwrap();
    let app = env.app_with(|b| b.sites(sites));
    let sign_in = async |host: Option<&str>| {
        let headers: Vec<_> = host.map(|host| (HOST.as_str(), host)).into_iter().collect();
        let (status, _, body) =
            send_json(&app, "POST", "/v1/auth/login", &headers, login(a, None)).await;
        (status, body)
    };
    let (status, body) = sign_in(Some("a.example")).await;
    assert_eq!(
        (status, &body["place_id"]),
        (StatusCode::OK, &branch.to_string().into())
    );
    let (status, body) = sign_in(Some("all.example")).await;
    assert_eq!(
        (status, &body["place_id"]),
        (StatusCode::OK, &a.to_string().into())
    );

    let (status, body) = sign_in(Some("b.example")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_credentials");
    for unknown in [Some("evil.example"), Some("a.example:8443"), None] {
        let (status, body) = sign_in(unknown).await;
        assert_eq!(status, StatusCode::MISDIRECTED_REQUEST, "{unknown:?}");
        assert_eq!(body["error"], "unknown_site");
    }
}

#[test]
fn addresses_of_sites_are_checked_at_the_start() {
    let site = |origin| Site::new(origin);
    for wrong in [
        "",
        "a.example",
        "https://a.example/",
        "https://*.example",
        "https://A.example",
    ] {
        assert!(
            matches!(site(wrong), Err(AuthError::InvalidConfig(_))),
            "{wrong}"
        );
    }
    assert!(Sites::new(Vec::new()).is_err());
    let twice = vec![
        site("https://a.example").unwrap(),
        site("https://a.example").unwrap(),
    ];
    assert!(Sites::new(twice).is_err());
    assert!(Sites::single("https://auth.example.org/base").is_ok());
    assert!(Sites::single("not an address").is_err());
}
