//! No other site can change anything, own pages, phones and services can. Session cookie.

use axum::Router;
use axum::body::Body;
use axum::http::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, COOKIE, HOST, ORIGIN, SET_COOKIE, X_CONTENT_TYPE_OPTIONS,
};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::routing::{any, get};
use cookie::{Cookie, SameSite};
use oxi_auth_axum::{
    APPLE_FORM_RETURN_PATH, CrossSiteProtection, DEVICE_COOKIE, OAUTH_BROWSER_BINDING_COOKIE,
    SessionCookie,
};
use oxi_auth_core::{AuthError, SecretString};
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{ALICE, LogCapture, PASSWORD, TestEnv, listen, send_get, send_json, sign_in};

const FETCH_SITE: &str = "sec-fetch-site";
const SITE: &str = "admin.a.example";
const REFUSED: &str = "cross_site_request";

type Headers = &'static [(&'static str, &'static str)];

/// The cases of the review for a request that changes something: name, headers, does it pass.
const CASES: [(&str, Headers, bool); 13] = [
    (
        "own page",
        &[
            ("host", SITE),
            ("origin", "https://admin.a.example"),
            (FETCH_SITE, "same-origin"),
        ],
        true,
    ),
    (
        "foreign site",
        &[
            ("host", SITE),
            ("origin", "https://evil.example"),
            (FETCH_SITE, "cross-site"),
        ],
        false,
    ),
    (
        "neighbour subdomain",
        &[
            ("host", SITE),
            ("origin", "https://blog.a.example"),
            (FETCH_SITE, "same-site"),
        ],
        false,
    ),
    (
        "neighbour without Origin",
        &[("host", SITE), (FETCH_SITE, "same-site")],
        false,
    ),
    (
        "our other site",
        &[
            ("host", SITE),
            ("origin", "https://admin.b.example"),
            (FETCH_SITE, "cross-site"),
        ],
        false,
    ),
    (
        "sandbox, Origin null",
        &[("host", SITE), ("origin", "null")],
        false,
    ),
    (
        "old browser, own Origin",
        &[("host", SITE), ("origin", "https://admin.a.example")],
        true,
    ),
    (
        "old browser, foreign Origin",
        &[("host", SITE), ("origin", "https://evil.example")],
        false,
    ),
    // The scheme is not compared. HSTS closes it: a browser that knows the site never opens it
    // over http.
    (
        "old browser, same host over http",
        &[("host", SITE), ("origin", "http://admin.a.example")],
        true,
    ),
    ("phone or service, no headers", &[("host", SITE)], true),
    (
        "foreign site without Origin",
        &[("host", SITE), (FETCH_SITE, "cross-site")],
        false,
    ),
    (
        "proxy changed Host, old browser",
        &[
            ("host", "backend:8080"),
            ("origin", "https://admin.a.example"),
        ],
        false,
    ),
    (
        "proxy changed Host, current browser",
        &[
            ("host", "backend:8080"),
            ("origin", "https://admin.a.example"),
            (FETCH_SITE, "same-origin"),
        ],
        true,
    ),
];

struct Route {
    path: String,
    uri: String,
    methods: Vec<Method>,
}

impl Route {
    fn reads(&self) -> bool {
        self.methods.contains(&Method::GET)
    }

    fn changes(&self) -> impl Iterator<Item = &Method> {
        self.methods
            .iter()
            .filter(|method| !matches!(**method, Method::GET | Method::HEAD | Method::OPTIONS))
    }
}

/// Stands for an id in a path. Nothing has it.
const SOME_ID: &str = "019b4c1e-7a55-7c3f-8a01-000000000000";

/// `/agents/{id}/keys` with an id.
fn with_ids(path: &str) -> String {
    path.split('/')
        .map(|part| if part.starts_with('{') { SOME_ID } else { part })
        .collect::<Vec<_>>()
        .join("/")
}

/// Every route the router really has. The paths are in its `Debug` output, and the router itself
/// names the methods of a path in the answer to an unknown one.
async fn routes_of(router: &Router) -> Vec<Route> {
    let debug = format!("{router:?}");
    let (_, paths) = debug.split_once("Node { paths: ").expect("path table");
    let (paths, _) = paths.split_once("fallback_router").expect("table end");
    let mut routes = Vec::new();
    for path in paths.split('"').filter(|text| text.starts_with('/')) {
        let uri = with_ids(path);
        assert!(!uri.contains('{'), "give the test a value for {path}");
        let request = Request::builder().method("PROBE").uri(&uri);
        let response = router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
        let methods = response.headers()[ALLOW].to_str().unwrap().split(',');
        routes.push(Route {
            methods: methods.map(|name| name.parse().unwrap()).collect(),
            path: path.to_owned(),
            uri,
        });
    }
    routes.sort_by(|a, b| a.path.cmp(&b.path));
    routes
}

async fn is_refused(router: &Router, method: &Method, path: &str, headers: Headers) -> bool {
    let (status, _, body) = send_json(
        router,
        method.as_str(),
        path,
        headers,
        serde_json::json!({}),
    )
    .await;
    let refused = body["error"] == REFUSED;
    if refused {
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    refused
}

#[tokio::test]
async fn every_changing_route_obeys_every_case() {
    let env = TestEnv::start().await;
    let routes = routes_of(&env.app).await;
    let mut checked = Vec::new();
    for route in &routes {
        for method in route.changes() {
            for (case, headers, passes) in CASES {
                let refused = is_refused(&env.app, method, &route.uri, headers).await;
                let open = route.path == APPLE_FORM_RETURN_PATH;
                assert_eq!(refused, !passes && !open, "{method} {}: {case}", route.path);
            }
            checked.push(route.path.as_str());
        }
    }
    // The list came from the router and is not empty or cut.
    for known in [
        "/v1/auth/login",
        "/v1/auth/own/{way}/start",
        "/v1/auth/refresh",
        "/v1/auth/logout",
        "/v1/auth/invitations",
        "/v1/auth/invitations/{invitation_id}",
        "/v1/auth/invitations/{invitation_id}/renew",
        "/v1/auth/invitations/inspect",
        "/v1/auth/invitations/registration",
        "/v1/auth/invitations/accept",
        "/v1/auth/members/onboard",
        "/v1/auth/members/{membership_id}/suspend",
        "/v1/auth/members/{membership_id}/resume",
        "/v1/auth/members/{membership_id}/end",
        "/v1/auth/members/{membership_id}/sign-out",
        "/v1/auth/members/{membership_id}/recover-contact",
        "/v1/auth/members/{membership_id}/confirm-recovery",
        "/v1/auth/merges",
        "/v1/auth/sessions/exchange",
        "/v1/auth/phone-code/start",
        "/v1/auth/phone-code/verify",
        "/v1/auth/privacy/erasure",
        "/v1/auth/privacy/erasure/{erasure_id}/cancel",
        APPLE_FORM_RETURN_PATH,
    ] {
        assert!(checked.contains(&known), "{known} in {checked:?}");
    }
    assert!(checked.len() >= 20, "{checked:?}");
}

/// A `GET` passes from any site, so it must not change anything. A new one is added here only
/// after a look at what it does.
#[tokio::test]
async fn get_routes_only_read_and_open_from_a_foreign_link() {
    let env = TestEnv::start().await;
    let routes = routes_of(&env.app).await;
    let reading: Vec<&Route> = routes.iter().filter(|route| route.reads()).collect();
    let paths: Vec<&str> = reading.iter().map(|route| route.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/.well-known/id-token-jwks.json",
            "/.well-known/jwks.json",
            "/healthz",
            "/readyz",
            "/v1/auth/agents",
            "/v1/auth/agents/{id}/keys",
            "/v1/auth/audit",
            "/v1/auth/audit/export",
            "/v1/auth/consents",
            "/v1/auth/consents/due",
            "/v1/auth/consents/early/due",
            "/v1/auth/contacts",
            "/v1/auth/invitations",
            "/v1/auth/keys/current",
            "/v1/auth/me",
            "/v1/auth/members",
            "/v1/auth/members/{membership_id}",
            "/v1/auth/merges",
            "/v1/auth/privacy/erasure/{erasure_id}",
            "/v1/auth/privacy/export",
            "/v1/auth/rights",
            "/v1/auth/roles",
            "/v1/auth/screen-pin",
            "/v1/auth/services",
            "/v1/auth/services/{id}/keys",
            "/v1/auth/sessions",
            "/v1/auth/sign-in-methods",
            "/v1/auth/sign-in/methods",
            "/v1/auth/trusted-places",
            "/v1/auth/work/receipts",
        ]
    );
    for route in reading {
        // Listing invitations and creating one, listing merges and executing one, and listing and
        // issuing keys share a path. Everything else that is read has its own.
        let is_shared = route.path == "/v1/auth/invitations"
            || route.path == "/v1/auth/merges"
            || route.path.ends_with("/keys");
        assert_eq!(route.changes().count() > 0, is_shared, "{}", route.path);
        let link = &[("host", SITE), (FETCH_SITE, "cross-site")];
        assert!(!is_refused(&env.app, &Method::GET, &route.uri, link).await);
    }
}

#[tokio::test]
async fn refused_request_changes_nothing() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let session = sign_in(&env.app, tenant, ALICE, PASSWORD).await;
    let mut browser = Browser::default();
    let (status, _) = browser
        .send(&env.app, Initiator::OwnPage, login(tenant))
        .await;
    assert_eq!(status, StatusCode::OK);

    // A foreign page has the browser send everything it can, even the cookie.
    let cookie = browser.jar[0].stripped().to_string();
    let foreign = [
        (HOST.as_str(), SITE),
        (ORIGIN.as_str(), "https://evil.example"),
        (FETCH_SITE, "cross-site"),
        (COOKIE.as_str(), cookie.as_str()),
        (AUTHORIZATION.as_str(), session.bearer.as_str()),
    ];
    for path in ["/v1/auth/refresh", "/v1/auth/logout"] {
        let (status, headers, body) =
            send_json(&env.app, "POST", path, &foreign, serde_json::json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], REFUSED);
        assert!(headers.get(SET_COOKIE).is_none());
        assert_eq!(headers[CACHE_CONTROL], "no-store");
        assert_eq!(headers[X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    let bearer = [(AUTHORIZATION.as_str(), session.bearer.as_str())];
    let (status, _, _) = send_get(&env.app, "/v1/auth/me", &bearer).await;
    assert_eq!(status, StatusCode::OK, "the session is alive");
    let (status, body) = browser.send(&env.app, Initiator::OwnPage, refresh()).await;
    assert_eq!(status, StatusCode::OK, "the token is not spent: {body}");
}

#[tokio::test]
async fn page_opened_from_a_letter_gets_its_session_itself() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    // The project shows a page to anybody and tells whether the first request had a cookie.
    let page = get(|headers: HeaderMap| async move {
        if headers.contains_key(COOKIE) {
            "with cookie"
        } else {
            "without cookie"
        }
    });
    let app = env.app.clone().route("/orders/7", page);
    let mut browser = Browser::default();
    browser.send(&app, Initiator::OwnPage, login(tenant)).await;

    let open_page = || Request::get("/orders/7").body(Body::empty()).unwrap();
    let (status, body) = browser.send(&app, Initiator::Letter, open_page()).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "without cookie"));

    let (status, body) = browser.send(&app, Initiator::OwnPage, refresh()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let body: serde_json::Value = serde_json::from_str(&body).unwrap();
    let bearer = format!("Bearer {}", body["access_token"].as_str().unwrap());
    let headers = [(AUTHORIZATION.as_str(), bearer.as_str())];
    let (status, _, _) = send_get(&app, "/v1/auth/me", &headers).await;
    assert_eq!(status, StatusCode::OK);

    // The replacement cookie is as strict as the first one.
    let (_, body) = browser.send(&app, Initiator::Letter, open_page()).await;
    assert_eq!(body, "without cookie");
}

#[tokio::test]
async fn project_puts_the_same_layer_on_its_routes() {
    let app: Router = Router::new()
        .route("/orders", any(|| async { "done" }))
        .layer(CrossSiteProtection::new([""; 0]).unwrap());
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        for (case, headers, passes) in CASES {
            let (_, _, body) = send_json(
                &app,
                method.as_str(),
                "/orders",
                headers,
                serde_json::Value::Null,
            )
            .await;
            assert_eq!(body["error"] == REFUSED, !passes, "{method}: {case}");
        }
    }
}

#[tokio::test]
async fn trusted_origin_lets_in_exactly_that_page() {
    let app: Router = Router::new()
        .route("/orders", any(|| async {}))
        .layer(CrossSiteProtection::new(["https://app.a.example"]).unwrap());
    for (origin, site, passes) in [
        ("https://app.a.example", "same-site", true),
        ("https://app.a.example:8443", "same-site", false),
        ("http://app.a.example", "cross-site", false),
        ("https://app.a.example.evil.example", "cross-site", false),
        ("https://blog.a.example", "same-site", false),
    ] {
        let headers = [("host", SITE), ("origin", origin), (FETCH_SITE, site)];
        let (status, _, _) =
            send_json(&app, "POST", "/orders", &headers, serde_json::json!({})).await;
        assert_eq!(status == StatusCode::OK, passes, "{origin}");
    }
}

#[test]
fn trusted_origin_that_no_browser_sends_is_a_configuration_error() {
    for origin in [
        "",
        "app.a.example",
        "https://app.a.example/",
        "https://app.a.example:443",
        "https://App.a.example",
        "https://app.a.example/page",
        crate::test_text::get("non_ascii_origin"),
        "https://*.a.example",
        "null",
        "file:///",
    ] {
        assert!(
            matches!(
                CrossSiteProtection::new([origin]),
                Err(AuthError::InvalidConfig(_))
            ),
            "{origin}"
        );
    }
    CrossSiteProtection::new(["https://app.a.example:8443", "http://localhost:3000"]).unwrap();
}

#[test]
fn trusted_origin_error_never_echoes_embedded_credentials_or_raw_origin() {
    let raw = "https://alice:supersecret@example.com";
    let err = CrossSiteProtection::new([raw]).unwrap_err();
    let display = err.to_string();
    let debug = format!("{err:?}");
    for rendered in [display.as_str(), debug.as_str()] {
        assert!(
            !rendered.contains("supersecret"),
            "error leaked password: {rendered}"
        );
        assert!(
            !rendered.contains("alice"),
            "error leaked username: {rendered}"
        );
        assert!(
            !rendered.contains(raw),
            "error echoed raw origin: {rendered}"
        );
    }
    assert!(matches!(err, AuthError::InvalidConfig(_)));
}

#[tokio::test]
async fn only_the_apple_form_return_is_open_to_another_site() {
    let app: Router = Router::new()
        .fallback(|| async {})
        .layer(CrossSiteProtection::new([""; 0]).unwrap());
    let apple = &[
        ("host", SITE),
        ("origin", "https://appleid.apple.com"),
        (FETCH_SITE, "cross-site"),
    ];
    let returned = format!("{APPLE_FORM_RETURN_PATH}?from=apple");
    for path in [APPLE_FORM_RETURN_PATH, &returned] {
        assert!(!is_refused(&app, &Method::POST, path, apple).await);
    }
    for method in [Method::PUT, Method::PATCH, Method::DELETE] {
        assert!(is_refused(&app, &method, APPLE_FORM_RETURN_PATH, apple).await);
    }
    for path in [
        "/v1/auth/oauth/callback",
        "/v1/auth/oauth/callback/",
        "/v1/auth/oauth/callback/form/",
        "/v1/auth/oauth/callback/form/x",
        "/v1/auth/oauth/callback/forms",
        "/v1/auth/oauth/callback/FORM",
        "/v1/auth/oauth/callback/%66orm",
        "/v1/auth/oauth//callback/form",
        "/x/v1/auth/oauth/callback/form",
        "/v1/auth/logout?next=/v1/auth/oauth/callback/form",
    ] {
        assert!(is_refused(&app, &Method::POST, path, apple).await, "{path}");
    }
}

/// Technical log of a refusal: a proxy that changes `Host` is told apart from a foreign page.
#[tokio::test]
async fn log_names_the_reason_and_no_address() {
    let env = TestEnv::start().await;
    let log = LogCapture::default();
    let listening = listen(&log);
    for (_, headers, _) in [CASES[1], CASES[11]] {
        assert!(is_refused(&env.app, &Method::POST, "/v1/auth/logout", headers).await);
    }
    drop(listening);
    let lines: Vec<String> = log
        .lines()
        .into_iter()
        .filter(|line| line.contains("request refused"))
        .collect();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("INFO") && lines[0].contains("\"forbidden\""));
    assert!(lines[1].contains("WARN") && lines[1].contains("\"config\""));
    for line in &lines {
        assert!(
            line.contains("route_template=\"/v1/auth/logout\""),
            "{line}"
        );
        assert!(
            !line.contains("example") && !line.contains("backend"),
            "{line}"
        );
    }
}

#[tokio::test]
async fn cookies_have_the_agreed_attributes() {
    let cookie = SessionCookie::new("__Host-readers", 3600).unwrap();
    assert_eq!(
        cookie.issue(&SecretString::from("oxi_rt_abc")).unwrap(),
        "__Host-readers=oxi_rt_abc; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=3600"
    );
    assert_eq!(
        cookie.removal(),
        "__Host-readers=; HttpOnly; SameSite=Strict; Secure; Path=/; Max-Age=0"
    );

    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let mut browser = Browser::default();
    browser
        .send(&env.app, Initiator::OwnPage, login(tenant))
        .await;
    let refresh = env.state.refresh_cookie().name().to_owned();
    for name in [refresh.as_str(), DEVICE_COOKIE] {
        let cookie = browser.jar.iter().find(|cookie| cookie.name() == name);
        let cookie = cookie.unwrap_or_else(|| panic!("no {name}"));
        assert_eq!(cookie.same_site(), Some(SameSite::Strict), "{name}");
        assert_eq!(cookie.secure(), Some(true), "{name}");
        assert_eq!(cookie.http_only(), Some(true), "{name}");
    }

    // The person returns from the provider by a link of its site: this cookie must survive that.
    let start = json_post(
        "/v1/auth/oauth/start",
        serde_json::json!({
            "tenant_id": tenant,
            "provider_id": "ext_oidc",
            "redirect_uri": "https://app.example.test/cb",
            "scopes": ["openid"]
        }),
    );
    let (status, body) = browser.send(&env.app, Initiator::OwnPage, start).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let binding = browser
        .jar
        .iter()
        .find(|cookie| cookie.name() == OAUTH_BROWSER_BINDING_COOKIE)
        .unwrap();
    assert_eq!(binding.same_site(), Some(SameSite::Lax));
    assert_eq!(binding.secure(), Some(true));
    assert_eq!(binding.http_only(), Some(true));
    assert_eq!(binding.max_age().map(|age| age.whole_seconds()), Some(600));
}

#[test]
fn session_cookie_refuses_a_wrong_name_lifetime_or_value() {
    for name in [
        "",
        "refresh",
        "__Host-",
        "__Secure-x",
        "__Host-a b",
        "__Host-a;",
    ] {
        assert!(SessionCookie::new(name, 60).is_err(), "{name}");
    }
    for seconds in [0, -1] {
        assert!(SessionCookie::new("__Host-a", seconds).is_err());
    }
    let cookie = SessionCookie::new("__Host-a", 60).unwrap();
    for value in [
        "a;b",
        "a b",
        "a\r\nb",
        "a\"b",
        "a,b",
        "a\\b",
        crate::test_text::get("cookie_value"),
    ] {
        assert!(cookie.issue(&SecretString::from(value)).is_err(), "{value}");
    }
}

#[test]
fn session_cookie_is_found_next_to_any_other_cookie() {
    let cookie = SessionCookie::new("__Host-a", 60).unwrap();
    let read = |lines: &[&str]| {
        let mut headers = HeaderMap::new();
        for line in lines {
            headers.append(COOKIE, HeaderValue::from_bytes(line.as_bytes()).unwrap());
        }
        cookie
            .read(&headers)
            .map(|token| token.expose_secret().to_owned())
    };
    let found = Some("tok".to_owned());
    assert_eq!(read(&["__Host-a=tok"]), found);
    assert_eq!(read(&["theme=dark; __Host-a=tok; x=1"]), found);
    assert_eq!(read(&[crate::test_text::get("neighbor_cookie")]), found);
    assert_eq!(read(&["broken; =; __Host-a=tok"]), found);
    // HTTP/2 sends cookies apart.
    assert_eq!(read(&["theme=dark", "__Host-a=tok"]), found);
    for absent in ["", "__Host-a=", "a=tok", "__Host-ab=tok", "x=__Host-a=tok"] {
        assert_eq!(read(&[absent]), None, "{absent}");
    }
}

/// Who made the browser send the request.
#[derive(Clone, Copy, PartialEq)]
enum Initiator {
    OwnPage,
    /// A link in a letter opened in a new tab.
    Letter,
}

/// Cookie jar with the `SameSite` rule of browsers.
#[derive(Default)]
struct Browser {
    jar: Vec<Cookie<'static>>,
}

impl Browser {
    async fn send(
        &mut self,
        app: &Router,
        initiator: Initiator,
        mut request: Request<Body>,
    ) -> (StatusCode, String) {
        let own_page = initiator == Initiator::OwnPage;
        let sent: Vec<String> = self
            .jar
            .iter()
            .filter(|cookie| own_page || cookie.same_site() == Some(SameSite::Lax))
            .map(|cookie| cookie.stripped().to_string())
            .collect();
        let headers = request.headers_mut();
        headers.insert(HOST, HeaderValue::from_static(SITE));
        if own_page {
            headers.insert(ORIGIN, HeaderValue::from_static("https://admin.a.example"));
        }
        let site = if own_page {
            "same-origin"
        } else {
            "cross-site"
        };
        headers.insert(FETCH_SITE, HeaderValue::from_static(site));
        if !sent.is_empty() {
            headers.insert(COOKIE, sent.join("; ").parse().unwrap());
        }
        let response = app.clone().oneshot(request).await.unwrap();
        for set in response.headers().get_all(SET_COOKIE) {
            let cookie = Cookie::parse(set.to_str().unwrap().to_owned()).unwrap();
            self.jar.retain(|old| old.name() != cookie.name());
            self.jar.push(cookie);
        }
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }
}

fn json_post(path: &str, body: serde_json::Value) -> Request<Body> {
    Request::post(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn login(tenant: Uuid) -> Request<Body> {
    let body = serde_json::json!({
        "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD
    });
    json_post("/v1/auth/login", body)
}

fn refresh() -> Request<Body> {
    json_post("/v1/auth/refresh", serde_json::json!({}))
}
