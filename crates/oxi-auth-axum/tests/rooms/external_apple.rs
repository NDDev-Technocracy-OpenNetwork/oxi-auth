//! Sign-in through a provider that answers with a form POST from its own site, on the example of a
//! fake Apple. Such a request carries no `SameSite=Lax` cookie, so the tests send the form without
//! one, the way a browser does.

use std::collections::HashMap;

use axum::Router;
use axum::http::header::{CACHE_CONTROL, COOKIE, LOCATION, REFERRER_POLICY, SET_COOKIE};
use axum::http::{HeaderMap, StatusCode};
use chrono::Duration;
use oxi_auth_axum::{
    APPLE_FORM_RETURN_PATH, MAX_AUTH_BODY_BYTES, OAUTH_BROWSER_BINDING_COOKIE, Site, Sites,
};
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::oauth::{OAuthClientAuth, OAuthFlowIntent};
use oxi_auth_core::people::StartingRole;
use oxi_auth_core::ports::{AuditStore, MembershipStore, PeopleStore, PlaceStore};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use serde_json::{Value, json};
use url::Url;
use uuid::Uuid;

use crate::fakes::apple::{FakeApple, PAGE, RELAY};
use crate::support::{
    ALICE, EnvOptions, LimitStore, TestEnv, extract_named_cookie_pair, send_form, send_json,
};

const FORM_ADDRESS: &str = "https://auth.example.test/v1/auth/oauth/callback/form";

/// Environment with Apple configured and open sign-up.
struct Apple {
    fake: FakeApple,
    app: Router,
    tenant: Uuid,
    env: TestEnv,
}

/// A started sign-in: what the browser and Apple know.
struct Started {
    state: String,
    nonce: String,
    cookie: String,
    asked: HashMap<String, String>,
}

impl Apple {
    async fn start() -> Self {
        Self::start_with(EnvOptions::default()).await
    }

    async fn start_with(options: EnvOptions) -> Self {
        let env = TestEnv::start_with(options).await;
        let fake = FakeApple::start().await;
        let config = fake.config();
        let app = env.app_with(|b| b.oauth_provider("apple", config));
        let tenant = env.tenant("tenant-a").await;
        env.pg.set_self_signup(tenant, true).await.unwrap();
        Self {
            env,
            fake,
            app,
            tenant,
        }
    }

    async fn begin(&self) -> Started {
        self.begin_at(self.tenant, false).await
    }

    async fn begin_at(&self, tenant: Uuid, new_person: bool) -> Started {
        let (status, headers, body) = send_json(
            &self.app,
            "POST",
            "/v1/auth/oauth/start",
            &[],
            json!({
                "tenant_id": tenant, "provider_id": "apple", "redirect_uri": PAGE,
                "scopes": ["name", "email"], "new_person": new_person
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let asked = query_of(body["authorization_url"].as_str().unwrap());
        Started {
            state: asked["state"].clone(),
            nonce: asked["nonce"].clone(),
            cookie: extract_named_cookie_pair(&headers, OAUTH_BROWSER_BINDING_COOKIE),
            asked,
        }
    }

    async fn post_form(&self, fields: &[(&str, &str)]) -> (StatusCode, HeaderMap, Value) {
        send_form(&self.app, APPLE_FORM_RETURN_PATH, fields).await
    }

    /// What the page of the application does after the redirect.
    async fn finish(&self, state: &str, cookie: Option<&str>) -> (StatusCode, HeaderMap, Value) {
        let cookies: Vec<(&str, &str)> = cookie.map(|c| (COOKIE.as_str(), c)).into_iter().collect();
        send_json(
            &self.app,
            "POST",
            "/v1/auth/oauth/callback",
            &cookies,
            json!({"state": state, "code": "apple-code", "redirect_uri": PAGE}),
        )
        .await
    }

    /// The whole way as this person of Apple.
    async fn sign_in(&self, tenant: Uuid, subject: &str, new_person: bool) -> (StatusCode, Value) {
        let started = self.begin_at(tenant, new_person).await;
        let fields = [("state", started.state.as_str()), ("code", "c")];
        let (status, _, _) = self.post_form(&fields).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        self.fake.sign_in_as(subject, &started.nonce).await;
        let (status, _, body) = self.finish(&started.state, Some(&started.cookie)).await;
        (status, body)
    }

    /// Reasons of failed external sign-ins in the audit log.
    async fn audited_reasons(&self) -> Vec<String> {
        self.env
            .pg
            .read_audit(self.tenant, AuditQuery::new(AuditAbout::Everything, 100))
            .await
            .unwrap()
            .into_iter()
            .filter(|entry| entry.action == "auth.oauth_callback_failed")
            .map(|entry| {
                assert_eq!(entry.details["provider_id"], "apple");
                entry.details["reason"].as_str().unwrap().to_owned()
            })
            .collect()
    }
}

fn query_of(address: &str) -> HashMap<String, String> {
    Url::parse(address)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

fn location(headers: &HeaderMap) -> &str {
    headers[LOCATION].to_str().unwrap()
}

#[tokio::test]
async fn apple_sign_in_returns_through_the_form_and_keeps_the_browser_check() {
    let apple = Apple::start().await;
    let started = apple.begin().await;
    assert_eq!(started.asked["response_mode"], "form_post");
    assert_eq!(started.asked["redirect_uri"], FORM_ADDRESS);
    assert_eq!(started.asked["scope"], "name email");
    // Apple does not promise PKCE, the code is protected by the nonce.
    assert!(!started.asked.contains_key("code_challenge"));

    let user = json!({
        "name": {"firstName": crate::test_text::get("bidi_name"), "lastName": crate::test_text::get("family_name")},
        "email": "victim@example.com"
    })
    .to_string();
    let (status, headers, _) = apple
        .post_form(&[
            ("state", &started.state),
            ("code", "apple-code"),
            ("user", &user),
        ])
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(headers[REFERRER_POLICY], "no-referrer");
    assert!(
        !headers.contains_key(SET_COOKIE),
        "the form signs nobody in"
    );
    let target = location(&headers);
    assert!(target.starts_with(&format!("{PAGE}?")));
    assert_eq!(
        query_of(target),
        HashMap::from([
            ("code".to_owned(), "apple-code".to_owned()),
            ("state".to_owned(), started.state.clone()),
        ])
    );

    apple.fake.sign_in_as("001.apple", &started.nonce).await;
    let (status, _, session) = apple.finish(&started.state, Some(&started.cookie)).await;
    assert_eq!(status, StatusCode::OK, "{session}");
    assert!(session["access_token"].is_string());
    assert_eq!(
        session["suggested_name"],
        json!({"given_name": crate::test_text::get("given_name"), "family_name": crate::test_text::get("family_name")})
    );
    // Kept at once, and marked as a name nobody has confirmed.
    let id = session["person_id"].as_str().unwrap().parse().unwrap();
    let person = apple.env.pg.find_person(id).await.unwrap().unwrap();
    assert_eq!(
        person.display_name.as_deref(),
        Some(crate::test_text::get("full_name"))
    );
    assert_eq!(person.name_confirmed_at, None);
    let exchange: HashMap<_, _> = apple.fake.exchanges().await.remove(0).into_iter().collect();
    assert_eq!(exchange["redirect_uri"], FORM_ADDRESS);
    assert!(!exchange.contains_key("code_verifier"));

    // The same person again. A name in the form is ignored now: the account exists.
    let again = apple.begin().await;
    let forged = json!({"name": {"firstName": "Admin"}}).to_string();
    let (status, _, _) = apple
        .post_form(&[
            ("state", &again.state),
            ("code", "apple-code"),
            ("user", &forged),
        ])
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    apple.fake.sign_in_as("001.apple", &again.nonce).await;
    let (status, _, second) = apple.finish(&again.state, Some(&again.cookie)).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["person_id"], session["person_id"]);
    assert!(second.get("suggested_name").is_none());
}

/// The address Apple vouches for belongs to an account here. Nobody gets into it, and no second
/// record appears unless the visitor says that they are somebody else.
#[tokio::test]
async fn an_address_that_changed_hands_opens_a_new_account_only_on_request() {
    let apple = Apple::start().await;
    let (env, tenant) = (&apple.env, apple.tenant);
    let owner = env
        .member(
            tenant,
            RELAY,
            None,
            Some(StartingRole::OwnerByServer),
            false,
        )
        .await;
    let (status, body) = apple.sign_in(tenant, "003.apple", false).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "existing_account");
    assert!(!body.to_string().contains(RELAY));

    let (status, session) = apple.sign_in(tenant, "003.apple", true).await;
    assert_eq!(status, StatusCode::OK, "{session}");
    assert_ne!(session["person_id"], owner.person_id.to_string());
    // From now on the account of Apple is known, and nothing has to be said.
    let (status, again) = apple.sign_in(tenant, "003.apple", false).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["person_id"], session["person_id"]);
}

#[tokio::test]
async fn a_person_known_elsewhere_needs_an_invitation() {
    let apple = Apple::start().await;
    let closed = apple.env.tenant("tenant-b").await;
    let (_, stranger) = apple.sign_in(closed, "004.apple", false).await;
    assert_eq!(stranger["error"], "access_denied");
    let (_, session) = apple.sign_in(apple.tenant, "004.apple", false).await;
    let (status, body) = apple.sign_in(closed, "004.apple", false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "membership_required");
    apple.env.pg.set_self_signup(closed, true).await.unwrap();
    let (status, joined) = apple.sign_in(closed, "004.apple", false).await;
    assert_eq!(status, StatusCode::OK, "{joined}");
    assert_eq!(joined["person_id"], session["person_id"]);
    assert_ne!(joined["membership_id"], session["membership_id"]);
    assert!(joined.get("suggested_name").is_none());
}

/// Whatever refuses a sign-in does so before a person is created.
#[tokio::test]
async fn a_refused_sign_in_creates_nobody() {
    let mut apple = Apple::start().await;
    let elsewhere = Uuid::now_v7();
    let of_another = Site::new("https://auth.example.test")
        .unwrap()
        .of_place(elsewhere, elsewhere);
    let config = apple.fake.config();
    let usual = std::mem::replace(
        &mut apple.app,
        apple.env.app_with(|b| {
            b.oauth_provider("apple", config)
                .sites(Sites::new(vec![of_another]).unwrap())
        }),
    );
    // A different tenant's site must refuse the start before issuing any browser state.
    let (status, headers, body) = send_json(
        &apple.app,
        "POST",
        "/v1/auth/oauth/start",
        &[],
        json!({
            "tenant_id": apple.tenant, "provider_id": "apple", "redirect_uri": PAGE,
            "scopes": ["name", "email"], "new_person": false
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_credentials");
    assert!(body.get("authorization_url").is_none());
    assert!(headers.get(SET_COOKIE).is_none());
    apple.app = usual;
    let (_, _, body) = {
        let started = apple.begin().await;
        let fields = [("state", started.state.as_str()), ("code", "c")];
        apple.post_form(&fields).await;
        apple.fake.sign_in_as("005.apple", &started.nonce).await;
        let headers = [
            (COOKIE.as_str(), started.cookie.as_str()),
            ("x-oxi-bff-proof", "forged"),
        ];
        let body = json!({"state": started.state, "code": "c", "redirect_uri": PAGE});
        send_json(
            &apple.app,
            "POST",
            "/v1/auth/oauth/callback",
            &headers,
            body,
        )
        .await
    };
    assert!(body.get("access_token").is_none(), "{body}");
    assert!(
        apple
            .env
            .pg
            .members_page(apple.tenant, None, 10)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn another_site_may_post_the_form_and_nothing_else() {
    let apple = Apple::start().await;
    let started = apple.begin().await;
    let fields = [("state", started.state.as_str()), ("code", "c")];
    for path in [
        "/v1/auth/oauth/start",
        "/v1/auth/oauth/callback",
        "/v1/auth/oauth/telegram",
        "/v1/auth/login",
    ] {
        let (status, _, body) = send_form(&apple.app, path, &fields).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(body["error"], "cross_site_request", "{path}");
    }
    let (status, _, _) = apple.post_form(&fields).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_forged_name_and_email_do_not_lead_to_another_account() {
    let apple = Apple::start().await;
    let victim = apple.env.alice(apple.tenant).await;
    let started = apple.begin().await;
    let user = json!({
        "name": {"firstName": ALICE, "lastName": "owner"},
        "email": ALICE,
        "roles": ["owner"],
        "sub": victim.person_id
    })
    .to_string();
    apple
        .post_form(&[("state", &started.state), ("code", "c"), ("user", &user)])
        .await;
    apple.fake.sign_in_as("002.apple", &started.nonce).await;
    let (status, _, session) = apple.finish(&started.state, Some(&started.cookie)).await;
    assert_eq!(status, StatusCode::OK, "{session}");
    assert_ne!(session["person_id"], victim.person_id.to_string());

    let bearer = format!("Bearer {}", session["access_token"].as_str().unwrap());
    let (_, _, me) =
        crate::support::send_get(&apple.app, "/v1/auth/me", &[("authorization", &bearer)]).await;
    assert!(me.get("roles").is_none(), "{me}");
}

#[tokio::test]
async fn without_the_cookie_of_the_same_browser_the_sign_in_ends() {
    let apple = Apple::start().await;
    let other = apple.begin().await;
    for cookie in [None, Some(other.cookie.as_str())] {
        let started = apple.begin().await;
        apple
            .post_form(&[("state", &started.state), ("code", "c")])
            .await;
        let (status, headers, body) = apple.finish(&started.state, cookie).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "csrf_validation_failed");
        assert!(!headers.contains_key(SET_COOKIE));

        // No second attempt, not even with the right cookie.
        let (status, _, body) = apple.finish(&started.state, Some(&started.cookie)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "invalid_oauth_state");
    }
    assert!(apple.fake.exchanges().await.is_empty());
    assert_eq!(
        apple.audited_reasons().await,
        ["browser_mismatch", "browser_mismatch"]
    );
}

#[tokio::test]
async fn a_second_form_ends_the_sign_in() {
    let apple = Apple::start().await;
    let started = apple.begin().await;
    let fields = [("state", started.state.as_str()), ("code", "c")];
    assert_eq!(apple.post_form(&fields).await.0, StatusCode::SEE_OTHER);
    let (status, headers, body) = apple.post_form(&fields).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_oauth_state");
    assert!(!headers.contains_key(LOCATION));
    let (status, _, _) = apple.finish(&started.state, Some(&started.cookie)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(apple.audited_reasons().await, ["form_post_repeated"]);
}

#[tokio::test]
async fn the_form_does_not_prolong_the_sign_in() {
    let apple = Apple::start().await;
    let started = apple.begin().await;
    apple.env.clock.advance(Duration::seconds(590));
    let (status, _, _) = apple
        .post_form(&[("state", &started.state), ("code", "c")])
        .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    apple.env.clock.advance(Duration::seconds(10));
    let (status, _, body) = apple.finish(&started.state, Some(&started.cookie)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_oauth_state");

    // And a form that is late itself leads nowhere.
    let late = apple.begin().await;
    apple.env.clock.advance(Duration::seconds(600));
    let (status, headers, _) = apple
        .post_form(&[("state", &late.state), ("code", "c")])
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!headers.contains_key(LOCATION));
}

#[tokio::test]
async fn a_refusal_at_the_provider_returns_to_the_page_as_a_known_error() {
    let apple = Apple::start().await;
    for (sent, shown) in [
        ("user_cancelled_authorize", "access_denied"),
        ("<script>alert(1)</script>", "server_error"),
    ] {
        let started = apple.begin().await;
        let (status, headers, _) = apple
            .post_form(&[("state", &started.state), ("error", sent)])
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(
            query_of(location(&headers)),
            HashMap::from([
                ("error".to_owned(), shown.to_owned()),
                ("state".to_owned(), started.state.clone()),
            ])
        );
        let (status, _, _) = apple.finish(&started.state, Some(&started.cookie)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let mut reasons = apple.audited_reasons().await;
    reasons.sort();
    assert_eq!(
        reasons,
        ["provider_cancelled_by_user", "provider_returned_error"]
    );
}

#[tokio::test]
async fn a_form_nobody_asked_for_is_refused() {
    let apple = Apple::start().await;
    let (status, headers, body) = apple
        .post_form(&[("state", "invented"), ("code", "c")])
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_oauth_state");
    assert!(!headers.contains_key(LOCATION));

    // A provider that answers with a redirect must not come through the form.
    apple
        .env
        .put_oauth_state(apple.tenant, "redirecting", "bind", OAuthFlowIntent::Login)
        .await;
    let (status, headers, _) = apple
        .post_form(&[("state", "redirecting"), ("code", "c")])
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(!headers.contains_key(LOCATION));

    let started = apple.begin().await;
    let long = "c".repeat(2049);
    for fields in [
        vec![("code", "c")],
        vec![("state", started.state.as_str()), ("code", &long)],
    ] {
        let (status, _, body) = apple.post_form(&fields).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_request");
    }
}

#[tokio::test]
async fn the_form_has_a_size_limit_and_a_limit_of_failures() {
    // Count failures directly in PostgreSQL so a slow Valkey reply under load cannot trigger
    // failover mid-window and reset the short failure count before the third request.
    let apple = Apple::start_with(EnvOptions {
        limits: LimitStore::PostgresOnly,
        ..EnvOptions::default()
    })
    .await;
    let huge = "x".repeat(MAX_AUTH_BODY_BYTES);
    let (status, _, _) = apple
        .post_form(&[("state", "s"), ("code", "c"), ("user", &huge)])
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let tight = apple
        .env
        .app_with(|b| b.network_failures(RateLimitPolicy::new(2, 60).unwrap()));
    let mut statuses = Vec::new();
    for _ in 0..3 {
        statuses.push(
            send_form(&tight, APPLE_FORM_RETURN_PATH, &[("state", "s")])
                .await
                .0,
        );
    }
    assert_eq!(
        statuses,
        [
            StatusCode::UNAUTHORIZED,
            StatusCode::UNAUTHORIZED,
            StatusCode::TOO_MANY_REQUESTS,
        ]
    );
}

#[tokio::test]
async fn the_reason_of_a_refusal_goes_to_the_audit_log_and_not_to_the_person() {
    let apple = Apple::start().await;
    let started = apple.begin().await;
    apple
        .post_form(&[("state", &started.state), ("code", "c")])
        .await;
    apple.fake.sign_in_as("003.apple", "another-nonce").await;
    let (status, _, body) = apple.finish(&started.state, Some(&started.cookie)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        body,
        json!({
            "error": "oauth_verification_failed",
            "message": "sign-in through the external provider was not confirmed"
        })
    );
    assert_eq!(apple.audited_reasons().await, ["id_token_nonce_mismatch"]);
}

#[tokio::test]
async fn a_wrong_registration_does_not_explain_itself_to_the_person() {
    let apple = Apple::start().await;
    let mut config = apple.fake.config();
    config.client_auth = OAuthClientAuth::None;
    let app = apple.env.app_with(|b| b.oauth_provider("apple", config));
    let (status, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/start",
        &[],
        json!({
            "tenant_id": apple.tenant, "provider_id": "apple", "redirect_uri": PAGE,
            "scopes": ["email"]
        }),
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        body,
        json!({
            "error": "invalid_config",
            "message": "sign-in through this provider is not available"
        })
    );
}
