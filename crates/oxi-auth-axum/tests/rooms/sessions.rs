//! Refresh, theft, logout, the lock of a screen, and step-up freshness.

use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, COOKIE, HOST, RETRY_AFTER, SET_COOKIE};
use axum::routing::get;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Duration;
use oxi_auth_axum::{AuthPrincipal, BFF_PROOF_HEADER, Site, Sites};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::{Clock, OsEntropy};
use oxi_auth_core::people::{NewMembership, StartingRole};
use oxi_auth_core::ports::{
    AuditStore, ByServer, MembershipStore, PlaceStore, ScreenPinStore, SessionStore,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::refresh::{RefreshLimits, RefreshRefusal, RefreshRow, RefreshToken};
use oxi_auth_core::screen_pin::{PinCheck, ScreenPinPolicy};
use oxi_auth_core::secret::{SealingKeyRing, SecretString};
use oxi_auth_core::session::{
    BffSigningKey, RefreshAttempt, RefreshOutcome, sign_bff_sender_proof,
};
use oxi_auth_core::sign_in::TrustedPlaces;
use serde_json::Value;
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::support::{
    ALICE, LogCapture, PASSWORD, TestEnv, extract_cookie_pair, listen, send_get, send_json, sign_in,
};

const REFRESH: &str = "/v1/auth/refresh";
const PIN: &str = "274913";

/// A phone: it keeps both tokens itself.
#[derive(Clone, Debug)]
struct Phone {
    bearer: String,
    refresh: String,
    session_id: Uuid,
}

impl Phone {
    fn read(body: &serde_json::Value) -> Self {
        let text = |field: &str| body[field].as_str().unwrap_or_else(|| panic!("{body}"));
        Self {
            bearer: format!("Bearer {}", text("access_token")),
            refresh: text("refresh_token").to_owned(),
            session_id: text("session_id").parse().unwrap(),
        }
    }

    async fn sign_in(app: &Router, tenant: Uuid) -> Self {
        Self::sign_in_with(app, tenant, &[]).await
    }

    async fn sign_in_with(app: &Router, tenant: Uuid, headers: &[(&str, &str)]) -> Self {
        let body = serde_json::json!({
            "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD, "client": "app"
        });
        let (status, _, body) = send_json(app, "POST", "/v1/auth/login", headers, body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        Self::read(&body)
    }

    async fn try_refresh(
        &self,
        app: &Router,
        headers: &[(&str, &str)],
    ) -> Result<Self, (StatusCode, serde_json::Value)> {
        let body = serde_json::json!({ "refresh_token": self.refresh });
        let (status, _, body) = send_json(app, "POST", REFRESH, headers, body).await;
        if status == StatusCode::OK {
            Ok(Self::read(&body))
        } else {
            Err((status, body))
        }
    }

    async fn refresh(&self, app: &Router) -> Self {
        self.try_refresh(app, &[]).await.unwrap()
    }

    async fn unlock(&self, app: &Router, pin: &str) -> Result<Self, (StatusCode, Value)> {
        let body = serde_json::json!({ "refresh_token": self.refresh, "pin": pin });
        let (status, _, body) = send_json(app, "POST", "/v1/auth/unlock", &[], body).await;
        if status == StatusCode::OK {
            Ok(Self::read(&body))
        } else {
            Err((status, body))
        }
    }

    /// Status and answer of a request with the access token.
    async fn ask(&self, app: &Router, method: &str, path: &str) -> (StatusCode, Value) {
        let headers = [(AUTHORIZATION.as_str(), self.bearer.as_str())];
        let (status, _, body) = send_json(app, method, path, &headers, Value::Null).await;
        (status, body)
    }

    async fn is_refused(&self, app: &Router) -> bool {
        match self.try_refresh(app, &[]).await {
            Ok(_) => false,
            Err((status, body)) => {
                assert_eq!(status, StatusCode::UNAUTHORIZED);
                assert_eq!(body["error"], "invalid_session");
                true
            }
        }
    }

    /// The place the access token names. A service that checks tokens itself believes it.
    fn place_in_token(&self) -> Uuid {
        let payload = self.bearer.split('.').nth(1).unwrap();
        let payload = URL_SAFE_NO_PAD.decode(payload).unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        claims["place_id"].as_str().unwrap().parse().unwrap()
    }

    async fn works(&self, app: &Router) -> bool {
        let headers = [(AUTHORIZATION.as_str(), self.bearer.as_str())];
        let (status, _, body) = send_get(app, "/v1/auth/me", &headers).await;
        if status == StatusCode::UNAUTHORIZED {
            assert_eq!(body["error"], "invalid_session");
        }
        status == StatusCode::OK
    }
}

#[tokio::test]
async fn lost_answer_is_given_again_and_an_old_token_closes_the_session() {
    let env = TestEnv::start().await;
    let (a, b) = (env.app.clone(), env.second_replica().await.app);
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let first = Phone::sign_in(&a, tenant).await;

    // Five at once on two copies of the server: one rotation, one and the same new token.
    let (one, two, three, four, five) = tokio::join!(
        first.refresh(&a),
        first.refresh(&b),
        first.refresh(&a),
        first.refresh(&b),
        first.refresh(&a),
    );
    for other in [&two, &three, &four, &five] {
        assert_eq!(other.refresh, one.refresh);
        assert_eq!(other.session_id, first.session_id);
        assert!(other.works(&b).await);
    }
    // The phone was offline for a while. Three times, and then it is somebody else.
    env.clock.advance(Duration::seconds(30));
    for _ in 0..3 {
        assert_eq!(first.refresh(&b).await.refresh, one.refresh);
    }
    let second = one.refresh(&a).await;
    assert_ne!(second.refresh, one.refresh);

    assert!(first.is_refused(&b).await, "two steps back is a theft");
    assert!(!second.works(&a).await && !second.works(&b).await);
    assert!(second.is_refused(&a).await);
    let page = AuditQuery::new(AuditAbout::Everything, 50);
    let events = env.pg.read_audit(tenant, page).await.unwrap();
    let thefts: Vec<_> = events
        .iter()
        .filter(|event| event.action == "auth.refresh_token_reused")
        .collect();
    assert_eq!(thefts.len(), 1);
    let ordinary = events.iter().filter(|event| event.result == "done");
    let ordinary: Vec<_> = ordinary.map(|event| event.action.as_str()).collect();
    assert_eq!(ordinary, ["auth.login_succeeded"], "a refresh is no news");
    assert_eq!(thefts[0].reason.as_deref(), Some("old_token"));
}

#[tokio::test]
async fn fourth_late_repeat_and_one_after_five_minutes_are_thefts() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let first = Phone::sign_in(&env.app, tenant).await;
    first.refresh(&env.app).await;
    env.clock.advance(Duration::seconds(11));
    for _ in 0..3 {
        first.refresh(&env.app).await;
    }
    assert!(first.is_refused(&env.app).await);

    let first = Phone::sign_in(&env.app, tenant).await;
    let second = first.refresh(&env.app).await;
    env.clock
        .advance(Duration::minutes(5) + Duration::seconds(1));
    assert!(first.is_refused(&env.app).await);
    assert!(!second.works(&env.app).await);
}

/// Whatever is wrong with a token, the answer is the same, and the session goes on.
#[tokio::test]
async fn stranger_learns_nothing_and_closes_nothing() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let sites = Sites::new(vec![
        Site::new("https://a.example").unwrap(),
        Site::new("https://b.example").unwrap(),
    ]);
    let sites = sites.unwrap();
    let app = env.app_with(|b| b.sites(sites));
    let [here, there] = [
        [(HOST.as_str(), "a.example")],
        [(HOST.as_str(), "b.example")],
    ];
    let phone = Phone::sign_in_with(&app, tenant, &here).await;

    let mut forged = phone.clone();
    let last = if forged.refresh.pop() == Some('A') {
        'E'
    } else {
        'A'
    };
    forged.refresh.push(last);
    let nonsense = Phone {
        refresh: "nonsense".to_owned(),
        ..phone.clone()
    };
    let other_site = phone.try_refresh(&app, &there).await.unwrap_err();
    for refusal in [
        forged.try_refresh(&app, &here).await.unwrap_err(),
        nonsense.try_refresh(&app, &here).await.unwrap_err(),
    ] {
        assert_eq!(refusal, other_site);
    }
    assert_eq!(other_site.0, StatusCode::UNAUTHORIZED);
    assert_eq!(other_site.1["error"], "invalid_session");
    let unknown = [(HOST.as_str(), "c.example")];
    let (status, _) = phone.try_refresh(&app, &unknown).await.unwrap_err();
    assert_eq!(status, StatusCode::MISDIRECTED_REQUEST);
    phone.try_refresh(&app, &here).await.unwrap();

    // A browser drops the dead cookie.
    let cookie = format!("{}={}", env.state.refresh_cookie().name(), forged.refresh);
    let headers = [here[0], (COOKIE.as_str(), cookie.as_str())];
    let (status, answer, _) =
        send_json(&app, "POST", REFRESH, &headers, serde_json::json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let removal = answer[SET_COOKIE].to_str().unwrap();
    assert!(removal.contains("Max-Age=0"), "{removal}");
}

/// The web server of a project signs in for its pages: its tokens are of no use to anybody else.
#[tokio::test]
async fn token_of_a_web_server_works_only_with_its_proof() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let own = env.bff_key.clone();
    let stranger = BffSigningKey {
        bff_id: "bff-beta".to_owned(),
        secret: SecretString::new("another-secret-bff-hmac-key-for-real-suite-2026"),
    };
    let app = env.app_with(|b| b.bff_signing_key(stranger.clone()));
    let prove = |key: &BffSigningKey, path: &str| {
        let nonce = Uuid::now_v7().simple().to_string();
        let address = format!("https://auth.example.test{path}");
        sign_bff_sender_proof(key, "POST", &address, &nonce, env.clock.now()).unwrap()
    };
    for thief in [Some(&stranger), None] {
        let proof = prove(&own, "/v1/auth/login");
        let phone = Phone::sign_in_with(&app, tenant, &[(BFF_PROOF_HEADER, &proof)]).await;
        let proof = prove(&own, REFRESH);
        let next = phone.try_refresh(&app, &[(BFF_PROOF_HEADER, &proof)]).await;
        let next = next.unwrap();

        let proof = thief.map(|key| prove(key, REFRESH));
        let headers: Vec<_> = proof
            .iter()
            .map(|proof| (BFF_PROOF_HEADER, proof.as_str()))
            .collect();
        let (status, _) = next.try_refresh(&app, &headers).await.unwrap_err();
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!next.works(&app).await, "the token was stolen");
    }
}

/// Scenario: the member is stopped or shown out, comes back, and the old session is dead.
/// At their other organization the same person notices nothing.
#[tokio::test]
async fn session_ends_with_what_it_stands_on_and_does_not_come_back() {
    let env = TestEnv::start().await;
    let (app, pg, now) = (&env.app, &env.pg, env.clock.now());
    let (tenant, other) = (env.tenant("a").await, env.tenant("b").await);
    let alice = env.alice(tenant).await;
    env.member(
        tenant,
        "owner@example.test",
        None,
        Some(StartingRole::OwnerByServer),
        false,
    )
    .await;
    let join = |tenant_id| NewMembership {
        tenant_id,
        requires_second_factor: false,
        role: None,
    };
    pg.add_member(alice.person_id, join(other), now)
        .await
        .unwrap();
    let mut elsewhere = Phone::sign_in(app, other).await;
    let mut untouched = async |step: &str| {
        assert!(elsewhere.works(app).await, "{step}");
        elsewhere = elsewhere.refresh(app).await;
        assert!(elsewhere.works(app).await, "{step}");
    };
    let is_dead = async |phone: &Phone| !phone.works(app).await && phone.is_refused(app).await;
    let id = alice.membership_id;

    let phone = Phone::sign_in(app, tenant).await;
    pg.suspend_member(ByServer, tenant, id, now).await.unwrap();
    assert!(is_dead(&phone).await);
    untouched("suspended").await;
    pg.resume_member(ByServer, tenant, id, now).await.unwrap();
    assert!(is_dead(&phone).await);
    untouched("resumed").await;

    let phone = Phone::sign_in(app, tenant).await;
    assert!(phone.works(app).await);
    pg.end_member(ByServer, tenant, id, now).await.unwrap();
    assert!(is_dead(&phone).await);
    untouched("shown out").await;
    pg.add_member(alice.person_id, join(tenant), now)
        .await
        .unwrap();
    assert!(is_dead(&phone).await);
    untouched("back again").await;

    let phone = Phone::sign_in(app, tenant).await;
    pg.sign_out_here(tenant, id, now).await.unwrap();
    assert!(is_dead(&phone).await);
    untouched("signed out here").await;
}

/// A place that is closed stops everything below it, and everything goes on when it opens again.
#[tokio::test]
async fn closed_place_stops_the_sessions_below_it() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let branch = env.place(tenant, tenant, "branch").await;
    let desk = env.place(tenant, branch, "desk").await;
    let site = Site::new("https://a.example").unwrap();
    let sites = Sites::new(vec![site.of_place(tenant, desk)]).unwrap();
    let below = env.app_with(|b| b.sites(sites));
    let at_desk = Phone::sign_in(&below, tenant).await;
    let elsewhere = Phone::sign_in(&env.app, tenant).await;
    assert_eq!(at_desk.place_in_token(), desk);
    assert_eq!(elsewhere.place_in_token(), tenant);

    let now = env.clock.now();
    env.pg
        .suspend_place(ByServer, tenant, branch, now)
        .await
        .unwrap();
    assert!(!at_desk.works(&below).await && at_desk.is_refused(&below).await);
    assert!(elsewhere.works(&env.app).await);
    env.pg
        .resume_place(ByServer, tenant, branch, now)
        .await
        .unwrap();
    assert!(at_desk.works(&below).await);
    assert_eq!(at_desk.refresh(&below).await.place_in_token(), desk);
}

#[tokio::test]
async fn locked_screen_keeps_the_session_and_opens_nothing() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let alice = env.alice(tenant).await;
    let mut phone = Phone::sign_in(&env.app, tenant).await;
    let id = phone.session_id;
    set_pin(&env, &phone, PIN).await;
    let enroll = async |phone: &Phone| {
        let headers = [(AUTHORIZATION.as_str(), phone.bearer.as_str())];
        let path = "/v1/auth/totp/enroll";
        let body = serde_json::json!({});
        send_json(&env.app, "POST", path, &headers, body).await.0
    };
    assert!(matches!(
        env.pg
            .lock_screen(tenant, Uuid::now_v7(), id, env.clock.now())
            .await,
        Err(AuthError::ScreenPinNotSet)
    ));
    let bob = env
        .member(tenant, "bob-lock@example.test", Some(PASSWORD), None, false)
        .await;
    env.pg
        .set_pin(bob.person_id, "pin-hash", env.clock.now())
        .await
        .unwrap();
    assert!(
        !env.pg
            .lock_screen(tenant, bob.person_id, id, env.clock.now())
            .await
            .unwrap(),
        "another person cannot lock Alice's session"
    );
    assert!(
        env.pg
            .lock_screen(tenant, alice.person_id, id, env.clock.now())
            .await
            .unwrap()
    );
    let (status, body) = phone.try_refresh(&env.app, &[]).await.unwrap_err();
    assert_eq!(
        (status, &body["error"]),
        (StatusCode::LOCKED, &"session_locked".into())
    );
    assert_eq!(enroll(&phone).await, StatusCode::LOCKED);

    // Closed by default, in the module and in the handlers of a project.
    let headers = [(AUTHORIZATION.as_str(), phone.bearer.as_str())];
    let orders = Router::new()
        .route("/orders", get(|_: AuthPrincipal| async { "orders" }))
        .with_state(Arc::clone(&env.state));
    assert_eq!(
        send_get(&orders, "/orders", &headers).await.0,
        StatusCode::LOCKED
    );
    let consents = "/v1/auth/consents";
    let (status, _, _) = send_get(&env.app, consents, &headers).await;
    assert_eq!(status, StatusCode::LOCKED);
    // The page shows whose screen it is, and may only sign out.
    let (status, _, me) = send_get(&env.app, "/v1/auth/me", &headers).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["person"]["screen_locked"], true);
    let other = Phone::sign_in(&env.app, tenant).await;
    for (locked, wanted) in [
        (
            serde_json::json!({ "session_id": other.session_id }),
            StatusCode::LOCKED,
        ),
        (
            serde_json::json!({ "revoke_all_sessions": true }),
            StatusCode::LOCKED,
        ),
    ] {
        let (status, _, _) = send_json(&env.app, "POST", "/v1/auth/logout", &headers, locked).await;
        assert_eq!(status, wanted);
    }

    phone = phone.unlock(&env.app, PIN).await.unwrap();
    let headers = [(AUTHORIZATION.as_str(), phone.bearer.as_str())];
    assert_eq!(enroll(&phone).await, StatusCode::OK);
    let (status, _, answer) = send_get(&env.app, consents, &headers).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the lock was the only reason: {answer}"
    );
    assert_eq!(
        send_get(&orders, "/orders", &headers).await.0,
        StatusCode::OK
    );
    phone = phone.refresh(&env.app).await;
    let headers = [(AUTHORIZATION.as_str(), phone.bearer.as_str())];
    let foreign = env.tenant("tenant-b").await;
    let locked = env
        .pg
        .lock_screen(foreign, alice.person_id, id, env.clock.now())
        .await;
    assert!(!locked.unwrap(), "another organization");

    let now = env.clock.now();
    assert!(
        env.pg
            .lock_screen(tenant, alice.person_id, id, now)
            .await
            .unwrap()
    );
    let empty = serde_json::json!({});
    let (status, _, _) = send_json(&env.app, "POST", "/v1/auth/logout", &headers, empty).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!phone.works(&env.app).await);
}

#[tokio::test]
async fn signing_out_everywhere_reaches_every_organization() {
    let env = TestEnv::start().await;
    let (a, b) = (env.tenant("a").await, env.tenant("b").await);
    let alice = env.alice(a).await;
    let at_b = NewMembership {
        tenant_id: b,
        requires_second_factor: false,
        role: None,
    };
    let now = env.clock.now();
    env.pg.add_member(alice.person_id, at_b, now).await.unwrap();
    let here = Phone::sign_in(&env.app, a).await;
    let there = Phone::sign_in(&env.app, b).await;
    let headers = [(AUTHORIZATION.as_str(), here.bearer.as_str())];
    let everywhere = serde_json::json!({ "revoke_all_sessions": true });
    let (status, _, body) =
        send_json(&env.app, "POST", "/v1/auth/logout", &headers, everywhere).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revoked_sessions"], 2);
    for phone in [here, there] {
        assert!(!phone.works(&env.app).await && phone.is_refused(&env.app).await);
    }
}

#[tokio::test]
async fn profile_says_who_and_where() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let alice = env.alice(tenant).await;
    let phone = Phone::sign_in(&env.app, tenant).await;
    let headers = [(AUTHORIZATION.as_str(), phone.bearer.as_str())];
    let (_, _, me) = send_get(&env.app, "/v1/auth/me", &headers).await;
    assert_eq!(me["session_id"], phone.session_id.to_string());
    let person = &me["person"];
    assert_eq!(person["person_id"], alice.person_id.to_string());
    assert_eq!(person["membership_id"], alice.membership_id.to_string());
    assert_eq!(person["place_id"], tenant.to_string());
}

#[tokio::test]
async fn logout_cannot_revoke_a_foreign_session() {
    let env = TestEnv::start().await;
    let replica_a = env.app.clone();
    let replica_b = env.second_replica().await.app;
    let tenant_a = env.tenant("tenant-a").await;
    env.alice(tenant_a).await;
    let signed_in = sign_in(&env.app, tenant_a, ALICE, PASSWORD).await;
    let viewer_pw = "viewer-super-secure-nist-passphrase-2026!";
    let viewer = env
        .member(
            tenant_a,
            "viewer@example.test",
            Some(viewer_pw),
            None,
            false,
        )
        .await;
    let (st, _, viewer_login) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": "viewer@example.test",
            "password": viewer_pw
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let viewer_bearer = format!("Bearer {}", viewer_login["access_token"].as_str().unwrap());

    // Viewer attempts IDOR logout targeting Alice's live session_id -> MUST NOT revoke!
    let (st, _, idor_resp) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/logout",
        &[(AUTHORIZATION.as_str(), &viewer_bearer)],
        serde_json::json!({ "session_id": signed_in.session_id }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(idor_resp["revoked"], false);
    assert_eq!(idor_resp["revoked_sessions"], 0);

    // Alice's session MUST remain 100% live on Replica B!
    let (st, _, _) = send_get(
        &replica_b,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "viewer IDOR logout MUST NOT revoke admin Alice's session!"
    );

    // With the right to manage members it can, while the confirmation is fresh.
    env.give(&viewer, &["auth.members.manage"], tenant_a).await;
    let close = async |bearer: &str| {
        send_json(
            &env.app,
            "POST",
            "/v1/auth/logout",
            &[(AUTHORIZATION.as_str(), bearer)],
            serde_json::json!({ "session_id": signed_in.session_id }),
        )
        .await
    };
    env.clock.advance(Duration::minutes(6));
    let (st, _, stale) = close(&viewer_bearer).await;
    assert_eq!(
        (st, &stale["error"]),
        (StatusCode::FORBIDDEN, &"step_up_required".into())
    );
    let again = sign_in(&env.app, tenant_a, "viewer@example.test", viewer_pw).await;
    let (st, _, closed) = close(&again.bearer).await;
    assert_eq!(
        (st, &closed["revoked"]),
        (StatusCode::OK, &true.into()),
        "{closed}"
    );
}

#[tokio::test]
async fn refresh_does_not_renew_step_up_freshness() {
    let env = TestEnv::start().await;
    let clock = env.clock.clone();
    let replica_a = env.app.clone();
    let replica_b = env.second_replica().await.app;
    let tenant_a = env.tenant("tenant-a").await;
    env.alice(tenant_a).await;

    // Stale interactive session (>5m after original auth_time, EVEN AFTER refresh!) MUST require step-up!
    let (st, stale_hdrs, _) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": "alice@example.test",
            "password": PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let stale_cookie = extract_cookie_pair(&stale_hdrs);
    clock.advance(Duration::minutes(6));
    let (st, _, stale_ref) = send_json(
        &replica_b,
        "POST",
        "/v1/auth/refresh",
        &[(COOKIE.as_str(), &stale_cookie)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let stale_bearer = format!("Bearer {}", stale_ref["access_token"].as_str().unwrap());
    let (st, _, step_up_err) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), &stale_bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(step_up_err["error"], "step_up_required");

    // Stale session MUST also require fresh step-up for `revoke_all_sessions: true`!
    let (st, _, revoke_all_step_up_err) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/logout",
        &[(AUTHORIZATION.as_str(), &stale_bearer)],
        serde_json::json!({ "revoke_all_sessions": true }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(revoke_all_step_up_err["error"], "step_up_required");
}

#[tokio::test]
async fn unknown_refresh_tokens_are_counted_by_network() {
    let env = TestEnv::start().await;
    let tight_app = env.app_with(|b| b.network_failures(RateLimitPolicy::new(2, 60).unwrap()));
    for i in 1..=3 {
        let (st, _, _) = send_json(
            &tight_app,
            "POST",
            "/v1/auth/refresh",
            &[],
            serde_json::json!({ "refresh_token": "oxi_rt_bogus" }),
        )
        .await;
        if i <= 2 {
            assert_eq!(st, StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
        }
    }
}

/// Two readers behind one address: one of them refreshes too often, the other does not notice.
#[tokio::test]
async fn refreshes_are_counted_by_session() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("acme").await;
    let app = env.app_with(|b| b.refresh_rate_limit(RateLimitPolicy::new(2, 60).unwrap()));
    let refresh = async |cookie: &str| {
        let headers = [("cookie", cookie)];
        let body = serde_json::json!({});
        let (st, headers, _) = send_json(&app, "POST", "/v1/auth/refresh", &headers, body).await;
        let next = (st == StatusCode::OK).then(|| extract_cookie_pair(&headers));
        (st, next)
    };
    let mut cookies = Vec::new();
    for reader in ["first@example.test", "second@example.test"] {
        env.member(tenant, reader, Some(PASSWORD), None, false)
            .await;
        let body = serde_json::json!({
            "tenant_id": tenant, "identifier": reader, "password": PASSWORD
        });
        let (st, headers, _) = send_json(&app, "POST", "/v1/auth/login", &[], body).await;
        assert_eq!(st, StatusCode::OK);
        cookies.push(extract_cookie_pair(&headers));
    }
    let mut first = cookies[0].clone();
    for _ in 0..2 {
        let (st, next) = refresh(&first).await;
        assert_eq!(st, StatusCode::OK);
        first = next.unwrap();
    }
    assert_eq!(refresh(&first).await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(refresh(&cookies[1]).await.0, StatusCode::OK);
}

/// Forged refresh tokens carrying a victim's real `session_id` must return 401 and MUST NOT
/// consume the victim's `refresh:{session_id}` rate-limit bucket.
#[tokio::test]
async fn forged_refresh_tokens_cannot_exhaust_victims_session_rate_limit() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("refresh-dos-org").await;
    env.alice(tenant).await;
    let victim = Phone::sign_in(&env.app, tenant).await;

    // Tamper the MAC byte while keeping the exact key_id, session_id, and counter intact.
    let mut forged_mac = victim.clone();
    let replacement = if forged_mac.refresh.pop() == Some('A') {
        'E'
    } else {
        'A'
    };
    forged_mac.refresh.push(replacement);

    // 40 forged attempts exceed `refresh_default` (30/min): every one must return 401, never 429.
    for attempt in 1..=40 {
        let (status, body) = forged_mac
            .try_refresh(&env.app, &[])
            .await
            .expect_err("forged refresh token must never succeed");
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "forged attempt {attempt} must return 401, not 429: {body}"
        );
        assert_eq!(body["error"], "invalid_session");
    }

    // Also craft a structurally valid token with victim's session_id and an unknown key_id.
    let mut raw = vec![1u8, 7u8];
    raw.extend_from_slice(b"unknown");
    raw.extend_from_slice(victim.session_id.as_bytes());
    raw.extend_from_slice(&1i64.to_be_bytes());
    raw.extend_from_slice(&[0x55; 32]);
    let forged_unknown_kid = Phone {
        refresh: URL_SAFE_NO_PAD.encode(raw),
        ..victim.clone()
    };
    for attempt in 1..=40 {
        let (status, body) = forged_unknown_kid
            .try_refresh(&env.app, &[])
            .await
            .expect_err("unknown-kid forged token must never succeed");
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "unknown-kid attempt {attempt} must return 401: {body}"
        );
        assert_eq!(body["error"], "invalid_session");
    }

    // Victim's genuine refresh MUST succeed cleanly (200 OK).
    let renewed = victim.refresh(&env.app).await;
    assert_eq!(renewed.session_id, victim.session_id);
    assert!(renewed.works(&env.app).await);
}

/// Concurrent refreshes sharing one `session_id` must not bypass `refresh_rate_limit` through the
/// `peek`-then-`take` window.
#[tokio::test]
async fn concurrent_refreshes_enforce_rate_limit_without_toctou_bypass() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("refresh-burst-org").await;
    env.alice(tenant).await;
    let app = env.app_with(|b| b.refresh_rate_limit(RateLimitPolicy::new(2, 60).unwrap()));
    let phone = Phone::sign_in(&app, tenant).await;

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (app, phone) = (app.clone(), phone.clone());
        set.spawn(async move { phone.try_refresh(&app, &[]).await });
    }
    let (mut ok_count, mut rate_limited) = (0usize, 0usize);
    while let Some(joined) = set.join_next().await {
        match joined.unwrap() {
            Ok(_) => ok_count += 1,
            Err((StatusCode::TOO_MANY_REQUESTS, body)) => {
                assert_eq!(body["error"], "rate_limited", "{body}");
                rate_limited += 1;
            }
            Err((status, body)) => panic!("unexpected status {status}: {body}"),
        }
    }
    assert!(
        (1..=2).contains(&ok_count),
        "at most 2 concurrent refreshes may pass a limit of 2; got ok={ok_count}, 429={rate_limited}"
    );
    assert_eq!(ok_count + rate_limited, 8);
}

async fn set_pin(env: &TestEnv, phone: &Phone, pin: &str) {
    let headers = [(AUTHORIZATION.as_str(), phone.bearer.as_str())];
    let body = serde_json::json!({ "pin": pin });
    let path = "/v1/auth/screen-pin/set";
    let (status, _, body) = send_json(&env.app, "POST", path, &headers, body).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
}

/// The access token of a locked screen has run out long ago. The refresh token and the PIN open it
/// together, and neither does alone.
#[tokio::test]
async fn screen_is_locked_with_a_pin_and_opens_with_it() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let phone = Phone::sign_in(&env.app, tenant).await;
    let (status, body) = phone.ask(&env.app, "POST", "/v1/auth/lock").await;
    assert_eq!(status, StatusCode::CONFLICT, "nothing could open it again");
    assert_eq!(body["error"], "screen_pin_not_set");

    set_pin(&env, &phone, PIN).await;
    let (status, _) = phone.ask(&env.app, "POST", "/v1/auth/lock").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    env.clock.advance(Duration::hours(1));
    let (status, _) = phone.try_refresh(&env.app, &[]).await.unwrap_err();
    assert_eq!(status, StatusCode::LOCKED);
    let (status, body) = phone.unlock(&env.app, "111112").await.unwrap_err();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "wrong_screen_pin");

    // Neither answer has spent the token.
    let open = phone.unlock(&env.app, PIN).await.unwrap();
    assert!(open.works(&env.app).await);
    // The answer was lost: the same request again gives the same token.
    let again = phone.unlock(&env.app, PIN).await.unwrap();
    assert_eq!(again.refresh, open.refresh);
}

#[tokio::test]
async fn wrong_pins_close_the_screen_and_nobody_elses() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let here = Phone::sign_in(&env.app, tenant).await;
    let elsewhere = Phone::sign_in(&env.app, tenant).await;
    set_pin(&env, &here, PIN).await;
    here.ask(&env.app, "POST", "/v1/auth/lock").await;

    // Without the token of the session nobody uses up its attempts.
    let mut forged = here.clone();
    let last = if forged.refresh.pop() == Some('A') {
        'E'
    } else {
        'A'
    };
    forged.refresh.push(last);
    for _ in 0..6 {
        let (_, body) = forged.unlock(&env.app, "111112").await.unwrap_err();
        assert_eq!(body["error"], "invalid_session");
    }
    for _ in 0..4 {
        let (_, body) = here.unlock(&env.app, "111112").await.unwrap_err();
        assert_eq!(body["error"], "wrong_screen_pin");
    }
    let (_, body) = here.unlock(&env.app, "111112").await.unwrap_err();
    assert_eq!(body["error"], "invalid_session");
    let (_, body) = here.unlock(&env.app, PIN).await.unwrap_err();
    assert_eq!(body["error"], "invalid_session", "the session is closed");
    assert!(elsewhere.works(&env.app).await);
}

/// A stolen token closes a locked session too, and the right PIN does not help the thief.
#[tokio::test]
async fn theft_is_noticed_behind_a_locked_screen() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;
    let first = Phone::sign_in(&env.app, tenant).await;
    set_pin(&env, &first, PIN).await;
    let second = first.refresh(&env.app).await;
    let third = second.refresh(&env.app).await;
    third.ask(&env.app, "POST", "/v1/auth/lock").await;
    let (_, body) = first.unlock(&env.app, PIN).await.unwrap_err();
    assert_eq!(body["error"], "invalid_session");
    let (_, body) = third.unlock(&env.app, PIN).await.unwrap_err();
    assert_eq!(body["error"], "invalid_session");
}

/// A person sees where they are signed in at every organization and closes any of it. Somebody
/// else's session is neither shown nor closed.
#[tokio::test]
async fn own_sessions_are_listed_and_closed_from_anywhere() {
    let env = TestEnv::start().await;
    let (a, b) = (env.tenant("a").await, env.tenant("b").await);
    let alice = env.alice(a).await;
    let now = env.clock.now();
    let at_b = NewMembership {
        tenant_id: b,
        requires_second_factor: false,
        role: None,
    };
    env.pg.add_member(alice.person_id, at_b, now).await.unwrap();
    let chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
                  Chrome/143.0.0.0 Safari/537.36";
    let agent = [("user-agent", chrome)];
    let there = Phone::sign_in_with(&env.app, b, &agent).await;
    env.clock.advance(Duration::minutes(1));
    let here = Phone::sign_in(&env.app, a).await;
    let bob = env
        .member(a, "bob@example.test", Some(PASSWORD), None, false)
        .await;
    let bobs = sign_in(&env.app, a, "bob@example.test", PASSWORD).await;

    let (status, body) = here.ask(&env.app, "GET", "/v1/auth/sessions").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let lines = body["sessions"].as_array().unwrap();
    let ids: Vec<_> = lines.iter().map(|line| &line["session_id"]).collect();
    let (here_id, there_id) = (here.session_id.to_string(), there.session_id.to_string());
    assert_eq!(ids, [&Value::from(here_id), &Value::from(there_id)]);
    assert_eq!(lines[0]["is_current"], true);
    assert_eq!(lines[1]["is_current"], false);
    assert_eq!(lines[1]["device_name"], "Chrome, Windows");
    assert_eq!(lines[1]["tenant_id"], b.to_string());
    assert_eq!(lines[1]["client"], "app");
    assert!(!body.to_string().contains(&bob.person_id.to_string()));

    let headers = [(AUTHORIZATION.as_str(), here.bearer.as_str())];
    let close = serde_json::json!({ "session_id": there.session_id });
    let (_, _, body) = send_json(&env.app, "POST", "/v1/auth/logout", &headers, close).await;
    assert_eq!(body["revoked"], true);
    assert!(!there.works(&env.app).await && here.works(&env.app).await);
    let (_, body) = here.ask(&env.app, "GET", "/v1/auth/sessions").await;
    assert_eq!(body["sessions"].as_array().unwrap().len(), 1);

    // Bob closes only his own.
    let headers = [(AUTHORIZATION.as_str(), bobs.bearer.as_str())];
    let close = serde_json::json!({ "session_id": here.session_id });
    let (_, _, body) = send_json(&env.app, "POST", "/v1/auth/logout", &headers, close).await;
    assert_eq!(body["revoked"], false);
    assert!(here.works(&env.app).await);
}

/// While `set_pin` holds the row lock on `screen_pin` to change the PIN, an unlock carrying a
/// proof of the old PIN must wait for the change and then refuse, never unlocking on a stale read.
/// Concurrent `remove_pin` and `unlock` must also never deadlock.
#[tokio::test]
async fn unlock_waits_for_concurrent_pin_change_and_never_deadlocks_with_removal() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let alice = env.alice(tenant).await;
    let phone = Phone::sign_in(&env.app, tenant).await;
    set_pin(&env, &phone, PIN).await;
    let (status, _) = phone.ask(&env.app, "POST", "/v1/auth/lock").await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let PinCheck::Right(old_proof) = env
        .state
        .screen_pins()
        .check(phone.session_id, alice.person_id, &SecretString::new(PIN))
        .await
        .unwrap()
    else {
        panic!("PIN check should produce a proof");
    };

    // Hold an uncommitted `set_pin`-like update on `screen_pin` (bumps version 1 -> 2).
    let mut conn = PgConnection::connect(env.identity_dsn()).await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query(
        "SELECT set_config('role', 'auth_identity', true), set_config('search_path', 'auth', true)",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("SELECT 1 FROM person WHERE id = $1 FOR SHARE")
        .bind(alice.person_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE screen_pin SET hash = 'replacement-hash', changed_at = $2, version = version + 1 \
         WHERE person_id = $1",
    )
    .bind(alice.person_id)
    .bind(env.clock.now())
    .execute(&mut *tx)
    .await
    .unwrap();

    let attempt = RefreshAttempt {
        dpop_jkt: None,
        token: RefreshToken::parse(&SecretString::new(&phone.refresh)).unwrap(),
        origin: "https://auth.example.test".to_owned(),
        sender_binding_hash: None,
        unlock: Some(old_proof),
        keys: env.refresh_keys(),
        limits: RefreshLimits::default(),
        idle_ttl: Duration::days(7),
        clock: Arc::clone(env.state.clock()),
        client_address: None,
        trusted_computer_hash: None,
        trusted_places: TrustedPlaces::default(),
    };
    let commit_change = async {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        tx.commit().await.unwrap();
    };
    let (outcome, ()) = tokio::join!(env.pg.refresh_session(attempt), commit_change);
    assert!(
        matches!(outcome, Err(AuthError::WrongScreenPin { .. })),
        "stale PIN proof must be refused after concurrent PIN change, got: {outcome:?}"
    );
    // Session must remain locked.
    let live = env
        .pg
        .check_session(tenant, phone.session_id, env.clock.now())
        .await
        .unwrap()
        .unwrap();
    assert!(live.locked_at.is_some());

    // Race `remove_pin` against `refresh_session` with a live unlock proof: never deadlock.
    for _ in 0..8 {
        let screen = Phone::sign_in(&env.app, tenant).await;
        set_pin(&env, &screen, PIN).await;
        let (status, _) = screen.ask(&env.app, "POST", "/v1/auth/lock").await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let PinCheck::Right(proof) = env
            .state
            .screen_pins()
            .check(screen.session_id, alice.person_id, &SecretString::new(PIN))
            .await
            .unwrap()
        else {
            panic!("PIN check should succeed");
        };
        let attempt = RefreshAttempt {
            dpop_jkt: None,
            token: RefreshToken::parse(&SecretString::new(&screen.refresh)).unwrap(),
            origin: "https://auth.example.test".to_owned(),
            sender_binding_hash: None,
            unlock: Some(proof),
            keys: env.refresh_keys(),
            limits: RefreshLimits::default(),
            idle_ttl: Duration::days(7),
            clock: Arc::clone(env.state.clock()),
            client_address: None,
            trusted_computer_hash: None,
            trusted_places: TrustedPlaces::default(),
        };
        let now = env.clock.now();
        let (unlock_res, remove_res) = tokio::join!(
            env.pg.refresh_session(attempt),
            env.pg.remove_pin(alice.person_id, now),
        );
        assert!(remove_res.unwrap());
        match unlock_res {
            Ok(RefreshOutcome::Renewed(_))
            | Ok(RefreshOutcome::Refused(RefreshRefusal::Closed))
            | Err(AuthError::WrongScreenPin { .. }) => {}
            other => panic!("unexpected race outcome (deadlock?): {other:?}"),
        }
    }
}

/// Calling `/v1/auth/unlock` on an unlocked session must neither kill it (when no PIN is set)
/// nor burn PIN attempts (when a PIN is set).
#[tokio::test]
async fn unlock_on_an_open_session_keeps_it_alive_and_spends_no_pin_attempts() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.alice(tenant).await;

    // Without a PIN: `/v1/auth/unlock` on an open session renews it cleanly.
    let phone = Phone::sign_in(&env.app, tenant).await;
    let renewed = phone
        .unlock(&env.app, "000000")
        .await
        .expect("unlock on an open session without a PIN must not kill the session");
    assert!(renewed.works(&env.app).await);

    // With a PIN set, wrong PINs on an open session spend zero attempts.
    set_pin(&env, &renewed, PIN).await;
    let mut current = renewed;
    for _ in 0..6 {
        current = current
            .unlock(&env.app, "111112")
            .await
            .expect("unlock on an open session must not spend PIN attempts");
    }
    assert!(current.works(&env.app).await);

    // Now lock the screen: all 5 PIN attempts are still intact.
    let (status, _) = current.ask(&env.app, "POST", "/v1/auth/lock").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    for _ in 0..4 {
        let (status, body) = current.unlock(&env.app, "111112").await.unwrap_err();
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body["error"], "wrong_screen_pin");
    }
    let opened = current.unlock(&env.app, PIN).await.unwrap();
    assert!(opened.works(&env.app).await);
}

/// Removing a PIN closes every already-locked screen across all organizations in the same
/// transaction, keeps open screens alive, and setting a new PIN cannot reopen old locked screens.
#[tokio::test]
async fn removing_a_pin_closes_locked_screens_and_keeps_open_ones() {
    let env = TestEnv::start().await;
    let (a, b) = (env.tenant("a").await, env.tenant("b").await);
    let alice = env.alice(a).await;
    let now = env.clock.now();
    env.pg
        .add_member(
            alice.person_id,
            NewMembership {
                tenant_id: b,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();

    let open = Phone::sign_in(&env.app, a).await;
    let locked_a = Phone::sign_in(&env.app, a).await;
    let locked_b = Phone::sign_in(&env.app, b).await;
    set_pin(&env, &open, PIN).await;
    assert_eq!(
        locked_a.ask(&env.app, "POST", "/v1/auth/lock").await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        locked_b.ask(&env.app, "POST", "/v1/auth/lock").await.0,
        StatusCode::NO_CONTENT
    );

    let (status, _) = open
        .ask(&env.app, "POST", "/v1/auth/screen-pin/remove")
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    assert!(open.works(&env.app).await);
    assert!(!locked_a.works(&env.app).await);
    assert!(!locked_b.works(&env.app).await);
    let (_, listed) = open.ask(&env.app, "GET", "/v1/auth/sessions").await;
    assert_eq!(listed["sessions"].as_array().unwrap().len(), 1);

    // Setting a new PIN must NOT reopen the screen that was locked before removal.
    set_pin(&env, &open, "739204").await;
    let (status, body) = locked_a.unlock(&env.app, "739204").await.unwrap_err();
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_session");

    // `remove_pin` must also check `hold_person` (missing/merged person -> NotFound).
    let missing = env.pg.remove_pin(Uuid::now_v7(), env.clock.now()).await;
    assert!(
        matches!(missing, Err(AuthError::NotFound(_))),
        "{missing:?}"
    );
}

/// Failed PIN attempts and PIN-triggered revocations write audit entries with the right target and
/// reason (`screen_pin_attempts` vs `screen_pin_removed`), and technical warnings carry `/v1/auth/unlock`.
#[tokio::test]
async fn unlock_writes_failed_pin_and_revocation_reasons_with_target_and_route() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let alice = env.alice(tenant).await;

    // Part 1: 5 wrong PINs -> failed PIN audit entries + revocation with `screen_pin_attempts`.
    let phone = Phone::sign_in(&env.app, tenant).await;
    set_pin(&env, &phone, PIN).await;
    assert_eq!(
        phone.ask(&env.app, "POST", "/v1/auth/lock").await.0,
        StatusCode::NO_CONTENT
    );
    for _ in 0..5 {
        let _ = phone.unlock(&env.app, "111112").await.unwrap_err();
    }
    let page = AuditQuery::new(AuditAbout::DoneTo(alice.person_id), 50);
    let events = env.pg.read_audit(tenant, page.clone()).await.unwrap();
    let failed_pins: Vec<_> = events
        .iter()
        .filter(|e| e.action == "auth.screen_pin_failed" && e.session_id == Some(phone.session_id))
        .collect();
    assert_eq!(failed_pins.len(), 5, "{events:?}");
    assert!(failed_pins.iter().all(|e| e.actor_kind == "anonymous"));
    assert!(
        failed_pins
            .iter()
            .all(|e| e.target_id == Some(alice.person_id))
    );
    let revoked: Vec<_> = events
        .iter()
        .filter(|e| e.action == "auth.session_revoked" && e.session_id == Some(phone.session_id))
        .collect();
    assert_eq!(revoked.len(), 1, "{events:?}");
    assert_eq!(revoked[0].target_id, Some(alice.person_id));
    assert_eq!(revoked[0].reason.as_deref(), Some("screen_pin_attempts"));

    // Part 2: Locked session without a PIN (`PinCheck::NotSet`) -> `screen_pin_removed`, NOT `screen_pin_attempts`.
    let open = Phone::sign_in(&env.app, tenant).await;
    let (status, _) = open
        .ask(&env.app, "POST", "/v1/auth/screen-pin/remove")
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    env.execute_as_identity(
        sqlx::query("UPDATE session SET locked_at = $2 WHERE id = $1")
            .bind(open.session_id)
            .bind(env.clock.now()),
    )
    .await
    .unwrap();
    let (_, body) = open.unlock(&env.app, PIN).await.unwrap_err();
    assert_eq!(body["error"], "invalid_session");
    let events = env.pg.read_audit(tenant, page).await.unwrap();
    let not_set_revoked: Vec<_> = events
        .iter()
        .filter(|e| e.action == "auth.session_revoked" && e.session_id == Some(open.session_id))
        .collect();
    assert_eq!(not_set_revoked.len(), 1, "{events:?}");
    assert_eq!(not_set_revoked[0].target_id, Some(alice.person_id));
    assert_eq!(
        not_set_revoked[0].reason.as_deref(),
        Some("screen_pin_removed")
    );

    // Part 3: `report()` logs `route_template = "/v1/auth/unlock"` on `/v1/auth/unlock`.
    let foreign_keys = SealingKeyRing::generate("unknown-key").unwrap();
    let row = RefreshRow::open(
        open.session_id,
        "https://auth.example.test".to_owned(),
        &OsEntropy,
        env.clock.now(),
    )
    .unwrap();
    let unknown_key_token = row.issue(&foreign_keys).unwrap();
    let log = LogCapture::default();
    let listening = listen(&log);
    let (status, _, _) = send_json(
        &env.app,
        "POST",
        "/v1/auth/unlock",
        &[],
        serde_json::json!({
            "refresh_token": unknown_key_token.expose_secret(),
            "pin": PIN
        }),
    )
    .await;
    drop(listening);
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let warnings: Vec<_> = log
        .lines()
        .into_iter()
        .filter(|line| line.contains("a refresh token is signed with a key"))
        .collect();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains("route_template=\"/v1/auth/unlock\""),
        "{warnings:?}"
    );
}

/// `lock_screen` and `remove_pin` serialize on `screen_pin` in the order `person -> screen_pin ->
/// session`, so a removed PIN never leaves a live locked session behind and never deadlocks.
#[tokio::test]
async fn lock_screen_and_remove_pin_never_leave_a_locked_session_without_a_pin() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    let alice = env.alice(tenant).await;
    let phone = Phone::sign_in(&env.app, tenant).await;
    set_pin(&env, &phone, PIN).await;

    // Deterministic interleaving: hold an uncommitted `remove_pin` update on `screen_pin` while
    // `lock_screen` runs; `lock_screen` must wait and fail with `ScreenPinNotSet`.
    let mut conn = PgConnection::connect(env.identity_dsn()).await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query(
        "SELECT set_config('role', 'auth_identity', true), set_config('search_path', 'auth', true)",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    sqlx::query("SELECT 1 FROM person WHERE id = $1 FOR SHARE")
        .bind(alice.person_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE screen_pin SET hash = NULL, changed_at = $2, version = version + 1 \
         WHERE person_id = $1 AND hash IS NOT NULL",
    )
    .bind(alice.person_id)
    .bind(env.clock.now())
    .execute(&mut *tx)
    .await
    .unwrap();

    let commit_remove = async {
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        tx.commit().await.unwrap();
    };
    let (locked, ()) = tokio::join!(
        env.pg
            .lock_screen(tenant, alice.person_id, phone.session_id, env.clock.now()),
        commit_remove,
    );
    assert!(
        matches!(locked, Err(AuthError::ScreenPinNotSet)),
        "lock_screen must wait for remove_pin and fail with ScreenPinNotSet, got: {locked:?}"
    );
    let live = env
        .pg
        .check_session(tenant, phone.session_id, env.clock.now())
        .await
        .unwrap()
        .unwrap();
    assert!(live.locked_at.is_none());

    // Real concurrent races between `lock_screen` and `remove_pin`: zero deadlocks, and after
    // `remove_pin` completes no live locked session ever remains.
    for _ in 0..8 {
        let screen = Phone::sign_in(&env.app, tenant).await;
        set_pin(&env, &screen, PIN).await;
        let now = env.clock.now();
        let (lock_res, remove_res) = tokio::join!(
            env.pg
                .lock_screen(tenant, alice.person_id, screen.session_id, now),
            env.pg.remove_pin(alice.person_id, now),
        );
        assert!(remove_res.unwrap());
        let check = env
            .pg
            .check_session(tenant, screen.session_id, now)
            .await
            .unwrap();
        match lock_res {
            Ok(true) => assert!(
                check.is_none(),
                "a session locked before remove_pin must be revoked: {check:?}"
            ),
            Err(AuthError::ScreenPinNotSet) => assert!(
                check.as_ref().is_some_and(|live| live.locked_at.is_none()),
                "an unlocked session must stay open when remove_pin wins: {check:?}"
            ),
            other => panic!("unexpected lock_screen/remove_pin race result: {other:?}"),
        }
    }
}

/// `/v1/auth/unlock` enforces `ScreenPinPolicy` (warning, cooldown pause blocking even the right
/// PIN until the pause expires, and revocation at `max_attempts`) with zero bypass.
#[tokio::test]
async fn unlock_enforces_screen_pin_policy_warning_pause_and_revocation() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("pin-policy-org").await;
    env.alice(tenant).await;

    let policy = ScreenPinPolicy {
        max_attempts: 5,
        warn_after: Some(2),
        pause_after: Some(3),
        pause_duration: Duration::seconds(2),
    };
    let app = env.app_with(|b| b.screen_pin_policy(policy));
    let phone = Phone::sign_in(&app, tenant).await;
    let bearer = [(AUTHORIZATION.as_str(), phone.bearer.as_str())];
    let (st, _, body) = send_json(
        &app,
        "POST",
        "/v1/auth/screen-pin/set",
        &bearer,
        serde_json::json!({ "pin": PIN }),
    )
    .await;
    assert_eq!(st, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(
        phone.ask(&app, "POST", "/v1/auth/lock").await.0,
        StatusCode::NO_CONTENT
    );

    // Attempt 1 -> 401 wrong_screen_pin.
    let (st, body) = phone.unlock(&app, "111222").await.unwrap_err();
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("wrong_screen_pin")),
        "{body}"
    );
    // Attempt 2 -> 401 screen_pin_warning.
    let (st, body) = phone.unlock(&app, "111222").await.unwrap_err();
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("screen_pin_warning")),
        "{body}"
    );
    // Attempt 3 -> 429 screen_pin_paused with Retry-After.
    let (st, hdrs, body) = send_json(
        &app,
        "POST",
        "/v1/auth/unlock",
        &[],
        serde_json::json!({ "refresh_token": phone.refresh, "pin": "111222" }),
    )
    .await;
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("screen_pin_paused")),
        "{body}"
    );
    assert!(hdrs.contains_key(RETRY_AFTER), "missing Retry-After header");

    // During pause, even the RIGHT PIN is rejected with 429 screen_pin_paused (zero bypass).
    let (st, body) = phone.unlock(&app, PIN).await.unwrap_err();
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("screen_pin_paused")),
        "right PIN must not bypass cooldown pause: {body}"
    );

    // After cooldown expires, remaining attempts continue and right PIN unlocks cleanly.
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    let opened = phone.unlock(&app, PIN).await.unwrap();
    assert!(opened.works(&app).await);

    // Lock again and exhaust all 5 attempts to confirm revocation at custom max_attempts.
    assert_eq!(
        opened.ask(&app, "POST", "/v1/auth/lock").await.0,
        StatusCode::NO_CONTENT
    );
    for _ in 0..3 {
        let _ = opened.unlock(&app, "111222").await.unwrap_err();
    }
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    let (st, body) = opened.unlock(&app, "111222").await.unwrap_err();
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("screen_pin_warning")),
        "{body}"
    );
    let (st, body) = opened.unlock(&app, "111222").await.unwrap_err();
    assert_eq!(
        (st, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("invalid_session")),
        "{body}"
    );
    assert!(!opened.works(&app).await);
}
