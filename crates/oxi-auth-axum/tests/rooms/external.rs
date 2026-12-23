//! OAuth and Telegram sign-in, invitations, and account linking.

use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, COOKIE};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Duration;
use ed25519_dalek::Signer;
use oxi_auth_axum::OAUTH_BROWSER_BINDING_COOKIE;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::Email;
use oxi_auth_core::external::{ExternalAccount, PersonHere};
use oxi_auth_core::invitation::{NewInvitation, new_invitation_token};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::oauth::{OAuthFlowIntent, OAuthProviderKind};
use oxi_auth_core::people::StartingRole;
use oxi_auth_core::ports::{ByServer, CredentialStore, InvitationStore, PlaceStore};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use uuid::Uuid;

use crate::support::{
    EXT_ISSUER, EXT_SUBJECT, PASSWORD, TestEnv, enroll_totp, extract_named_cookie_pair, send_get,
    send_json,
};

fn external_account() -> ExternalAccount {
    ExternalAccount {
        provider_kind: OAuthProviderKind::GenericOidc,
        issuer: EXT_ISSUER.to_owned(),
        subject: EXT_SUBJECT.to_owned(),
    }
}

#[tokio::test]
async fn oauth_flow_is_bound_to_the_browser_that_started_it() {
    let env = TestEnv::start().await;
    let replica_a = env.app.clone();
    let tenant_a = env.tenant("tenant-a").await;

    // Start OAuth login flow via `/v1/auth/oauth/start` -> sets random `__Host-oxi_oauth_bind` cookie!
    let (st, oauth_start_hdrs, oauth_start_body) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/oauth/start",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "provider_id": "ext_oidc",
            "redirect_uri": "https://app.example.test/cb",
            "scopes": ["openid"]
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "oauth start failed: {oauth_start_body}");
    let oauth_state_1 = oauth_start_body["state"].as_str().unwrap().to_owned();
    let oauth_bind_cookie_1 =
        extract_named_cookie_pair(&oauth_start_hdrs, OAUTH_BROWSER_BINDING_COOKIE);

    // browser CSRF check: callback WITHOUT browser binding cookie MUST fail with 403!
    let (st, _, csrf_cb_err) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/oauth/callback",
        &[],
        serde_json::json!({
            "state": oauth_state_1,
            "code": "ext-auth-code-1",
            "redirect_uri": "https://app.example.test/cb"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(csrf_cb_err["error"], "csrf_validation_failed");

    // LinkAccount requires fresh interactive auth on start!
    let (st, _, _) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/oauth/start",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "provider_id": "ext_oidc",
            "redirect_uri": "https://app.example.test/cb",
            "scopes": ["openid"],
            "link_current_user": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // A valid browser cookie does not help an unknown state.
    let (st, _, deny_signup) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/oauth/callback",
        &[(COOKIE.as_str(), &oauth_bind_cookie_1)],
        serde_json::json!({
            "state": "invalid-replayed-state-test",
            "code": "ext-auth-code-1",
            "redirect_uri": "https://app.example.test/cb"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(deny_signup["error"], "invalid_oauth_state");
}

#[tokio::test]
async fn uninvited_oauth_sign_up_is_denied() {
    let env = TestEnv::start().await;
    let replica_a = env.app.clone();
    let tenant_a = env.tenant("tenant-a").await;

    // Fresh OAuth start + matching browser cookie on private tenant (self-signup disabled, no invite) -> 403!
    let ext_state_private = "oauth_private_tenant_state";
    let private_bind_tok = "random-browser-bind-private-1";
    env.put_oauth_state(
        tenant_a,
        ext_state_private,
        private_bind_tok,
        OAuthFlowIntent::Login,
    )
    .await;
    let private_cookie_hdr = format!("{OAUTH_BROWSER_BINDING_COOKIE}={private_bind_tok}");
    let (st, _, private_deny) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/oauth/callback",
        &[(COOKIE.as_str(), &private_cookie_hdr)],
        serde_json::json!({
            "state": ext_state_private,
            "code": "ext-auth-code-1",
            "redirect_uri": "https://app.example.test/cb"
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "uninvited OAuth signup into private tenant MUST fail closed: {private_deny}"
    );
    assert_eq!(private_deny["error"], "access_denied");
}

#[tokio::test]
async fn invitation_enrolls_and_the_last_sign_in_method_is_kept() {
    let env = TestEnv::start().await;
    let clock = env.clock.clone();
    let pg_a = env.pg.clone();
    let replica_a = env.app.clone();
    let tenant_a = env.tenant("tenant-a").await;
    let alice = env.alice(tenant_a).await;
    let private_bind_tok = "random-browser-bind-private-1";
    let private_cookie_hdr = format!("{OAUTH_BROWSER_BINDING_COOKIE}={private_bind_tok}");

    // A single-use invitation to a branch allows OAuth enrollment on private tenant!
    let branch = env.place(tenant_a, tenant_a, "branch").await;
    let (raw_invite_tok, token_hash) = new_invitation_token();
    let invitation = NewInvitation {
        id: Uuid::now_v7(),
        tenant_id: tenant_a,
        place_id: branch,
        email: Email::parse("ext@example.test").unwrap(),
        locale: Some("kk".to_owned()),
        role_id: env.role(tenant_a, &["resources:read"]).await,
        requires_second_factor: false,
        token_hash,
        invited_by: alice.membership_id,
        expires_at: clock.now() + Duration::hours(24),
    };
    pg_a.invite(ByServer, invitation, clock.now())
        .await
        .unwrap();

    let ext_state_invited = "oauth_invited_state";
    env.put_oauth_state(
        tenant_a,
        ext_state_invited,
        private_bind_tok,
        OAuthFlowIntent::Login,
    )
    .await;

    let (st, _, oauth_cb_body) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/oauth/callback",
        &[(COOKIE.as_str(), &private_cookie_hdr)],
        serde_json::json!({
            "state": ext_state_invited,
            "code": "ext-auth-code-1",
            "redirect_uri": "https://app.example.test/cb",
            "invite_token": raw_invite_tok.expose_secret()
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "invited oauth callback failed: {oauth_cb_body}"
    );
    let ext_person_id = Uuid::parse_str(oauth_cb_body["person_id"].as_str().unwrap()).unwrap();
    // Unlinking the user's SOLE external auth method MUST fail with LastAuthMethodGuard!
    assert!(matches!(
        pg_a.unlink_external(
            PersonHere {
                person_id: ext_person_id,
                tenant_id: tenant_a,
                session: None,
            },
            EXT_ISSUER,
            EXT_SUBJECT,
            oxi_auth_core::recovery::RemovalProof::default(),
            &Occasion::at(env.clock.now()),
        )
        .await,
        Err(oxi_auth_core::AuthError::LastAuthMethodGuard)
    ));
}

#[tokio::test]
async fn signed_in_user_links_an_external_identity() {
    let env = TestEnv::start().await;
    let replica_a = env.app.clone();
    let replica_b = env.second_replica().await.app;
    let tenant_b = env.tenant("tenant-b").await;
    env.member(
        tenant_b,
        "alice-b@example.test",
        Some(PASSWORD),
        Some(StartingRole::OwnerByServer),
        false,
    )
    .await;

    let (st, _, alice_b_login) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_b,
            "identifier": "alice-b@example.test",
            "password": PASSWORD
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let alice_b_bearer = format!("Bearer {}", alice_b_login["access_token"].as_str().unwrap());
    let alice_b_sid = alice_b_login["session_id"].as_str().unwrap().to_owned();
    let alice_b_uid = Uuid::parse_str(alice_b_login["person_id"].as_str().unwrap()).unwrap();
    let link_state = "oauth_link_alice_b";
    let link_bind = "link-browser-bind-token";
    env.put_oauth_state(
        tenant_b,
        link_state,
        link_bind,
        OAuthFlowIntent::LinkAccount {
            person_id: alice_b_uid,
            initiating_sid: alice_b_sid,
        },
    )
    .await;
    let link_cookie_hdr = format!("{OAUTH_BROWSER_BINDING_COOKIE}={link_bind}");
    let (st, _, link_body) = send_json(
        &replica_b,
        "POST",
        "/v1/auth/oauth/callback",
        &[
            (AUTHORIZATION.as_str(), &alice_b_bearer),
            (COOKIE.as_str(), &link_cookie_hdr),
        ],
        serde_json::json!({
            "state": link_state,
            "code": "ext-auth-code-1",
            "redirect_uri": "https://app.example.test/cb"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "OAuth LinkAccount failed: {link_body}");
    assert_eq!(link_body["linked"], true);
    assert_eq!(link_body["person_id"], alice_b_uid.to_string());
}

#[tokio::test]
async fn telegram_mini_app_needs_open_sign_up_and_rejects_replay() {
    let env = TestEnv::start().await;
    let clock = env.clock.clone();
    let pg_a = env.pg.clone();
    let replica_a = env.app.clone();
    let replica_b = env.second_replica().await.app;
    let tenant_a = env.tenant("tenant-a").await;
    let tg_ed_sk = env.telegram_key.clone();

    // Telegram Mini App Third-Party Ed25519: FAILS CLOSED when self-signup disabled, then succeeds once enabled!
    let tg_auth_date = clock.now().timestamp() - 5;
    let tg_user_json = r#"{"id":70012345,"first_name":"Alex","username":"example_user"}"#;
    let ed_dcs = format!("888888:WebAppData\nauth_date={tg_auth_date}\nuser={tg_user_json}");
    let ed_sig = URL_SAFE_NO_PAD.encode(tg_ed_sk.sign(ed_dcs.as_bytes()).to_bytes());
    let enc_user: String = url::form_urlencoded::byte_serialize(tg_user_json.as_bytes()).collect();
    let tg_init_ed = format!("auth_date={tg_auth_date}&user={enc_user}&signature={ed_sig}");

    // Uninvited Telegram auth on private tenant MUST fail closed (403)!
    let tg_auth_date_deny = tg_auth_date - 1;
    let ed_dcs_deny =
        format!("888888:WebAppData\nauth_date={tg_auth_date_deny}\nuser={tg_user_json}");
    let ed_sig_deny = URL_SAFE_NO_PAD.encode(tg_ed_sk.sign(ed_dcs_deny.as_bytes()).to_bytes());
    let tg_init_deny =
        format!("auth_date={tg_auth_date_deny}&user={enc_user}&signature={ed_sig_deny}");
    let (st, _, tg_deny_body) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/oauth/telegram",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "bot_id": "888888",
            "mini_app_init_data": tg_init_deny,
            "use_ed25519_third_party": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(tg_deny_body["error"], "access_denied");

    // Explicitly opt Tenant A into external self-signup -> Telegram succeeds once, then replay REJECTED!
    pg_a.set_self_signup(tenant_a, true).await.unwrap();
    let (st, _, tg_body) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/oauth/telegram",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "bot_id": "888888",
            "mini_app_init_data": tg_init_ed,
            "use_ed25519_third_party": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "telegram ed25519 failed: {tg_body}");

    // Exact replay on Replica B MUST BE REJECTED (`telegram_replay_detected`)!
    let (st, _, tg_replay) = send_json(
        &replica_b,
        "POST",
        "/v1/auth/oauth/telegram",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "bot_id": "888888",
            "mini_app_init_data": tg_init_ed,
            "use_ed25519_third_party": true
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    assert_eq!(tg_replay["error"], "telegram_replay_detected");
}

#[tokio::test]
async fn oauth_sign_in_respects_mandatory_mfa() {
    let env = TestEnv::start().await;
    let clock = env.clock.clone();
    let pg = env.pg.clone();
    let app = env.app.clone();
    let tenant_a = env.tenant("tenant-a").await;

    // OAuth login proof: a member who needs a second factor, linked to external OIDC MUST receive
    // 202 `mfa_enrollment_required` (NOT a full session!) before TOTP, and 202 `mfa_required` after!
    let oauth_user = env
        .member(tenant_a, "oauth-mfa-user@example.test", None, None, true)
        .await;
    pg.link_external(
        PersonHere {
            person_id: oauth_user.person_id,
            tenant_id: tenant_a,
            session: None,
        },
        &external_account(),
        &Occasion::at(clock.now()),
    )
    .await
    .unwrap();

    let bind_tok = "oauth-mfa-bind-tok-1";
    let bind_cookie = format!("{OAUTH_BROWSER_BINDING_COOKIE}={bind_tok}");
    env.put_oauth_state(
        tenant_a,
        "oauth_mfa_enforced_state_1",
        bind_tok,
        OAuthFlowIntent::Login,
    )
    .await;
    let (st, _, oauth_mfa_enroll) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/callback",
        &[(COOKIE.as_str(), &bind_cookie)],
        serde_json::json!({
            "state": "oauth_mfa_enforced_state_1",
            "code": "ext-auth-code-1",
            "redirect_uri": "https://app.example.test/cb"
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "OAuth login for mfa_enforced user without TOTP must require enrollment: {oauth_mfa_enroll}"
    );
    assert_eq!(oauth_mfa_enroll["mfa_enrollment_required"], true);
    let oauth_enroll_bearer = format!(
        "Bearer {}",
        oauth_mfa_enroll["enrollment_token"].as_str().unwrap()
    );
    let (_, oa_conf) = enroll_totp(&env, &oauth_enroll_bearer).await;
    let oa_upgraded_bearer = format!(
        "Bearer {}",
        oa_conf["session"]["access_token"].as_str().unwrap()
    );
    let (st, _, oa_me) = send_get(
        &app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &oa_upgraded_bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(oa_me["amr"], serde_json::json!(["oauth:oidc", "totp"]));

    // Subsequent OAuth login now that TOTP is active MUST return 202 `mfa_required` challenge!
    env.put_oauth_state(
        tenant_a,
        "oauth_mfa_enforced_state_2",
        bind_tok,
        OAuthFlowIntent::Login,
    )
    .await;
    let (st, _, oauth_mfa_chal) = send_json(
        &app,
        "POST",
        "/v1/auth/oauth/callback",
        &[(COOKIE.as_str(), &bind_cookie)],
        serde_json::json!({
            "state": "oauth_mfa_enforced_state_2",
            "code": "ext-auth-code-1",
            "redirect_uri": "https://app.example.test/cb"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED);
    assert_eq!(oauth_mfa_chal["mfa_required"], true);
}

#[tokio::test]
async fn oauth_start_is_rate_limited() {
    let env = TestEnv::start().await;
    let tenant_a = env.tenant("tenant-a").await;
    let tight_app = env.app_with(|b| b.network_requests(RateLimitPolicy::new(2, 60).unwrap()));

    // `/v1/auth/oauth/start`: 3rd request within 60s -> 429!
    for i in 1..=3 {
        let (st, _, _) = send_json(
            &tight_app,
            "POST",
            "/v1/auth/oauth/start",
            &[],
            serde_json::json!({
                "tenant_id": tenant_a,
                "provider_id": "ext_oidc",
                "redirect_uri": "https://app.example.test/cb",
                "scopes": ["openid"]
            }),
        )
        .await;
        if i <= 2 {
            assert_eq!(st, StatusCode::OK);
        } else {
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
        }
    }
}

#[tokio::test]
async fn oauth_callback_is_rate_limited() {
    let env = TestEnv::start().await;
    let tight_app = env.app_with(|b| b.network_failures(RateLimitPolicy::new(2, 60).unwrap()));

    // `/v1/auth/oauth/callback`: 3rd failure within 60s -> 429!
    for i in 1..=3 {
        let (st, _, _) = send_json(
            &tight_app,
            "POST",
            "/v1/auth/oauth/callback",
            &[],
            serde_json::json!({
                "state": "missing-state",
                "code": "c",
                "redirect_uri": "https://app.example.test/cb"
            }),
        )
        .await;
        if i <= 2 {
            assert_eq!(st, StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
        }
    }
}

/// The account came with a record that was merged into Alice's. It neither signs in nor opens a
/// new record, and the answer does not say why.
#[tokio::test]
async fn former_external_account_does_not_sign_in() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("tenant-a").await;
    env.pg.set_self_signup(tenant, true).await.unwrap();
    let alice = env.alice(tenant).await;
    env.pg
        .link_external(
            PersonHere {
                person_id: alice.person_id,
                tenant_id: tenant,
                session: None,
            },
            &external_account(),
            &Occasion::at(env.clock.now()),
        )
        .await
        .unwrap();
    let sign_in = async |state: &str| {
        env.put_oauth_state(tenant, state, "bind", OAuthFlowIntent::Login)
            .await;
        let cookie = format!("{OAUTH_BROWSER_BINDING_COOKIE}=bind");
        let body = serde_json::json!({
            "state": state, "code": "ext-auth-code-1", "redirect_uri": "https://app.example.test/cb"
        });
        let headers = [(COOKIE.as_str(), cookie.as_str())];
        send_json(&env.app, "POST", "/v1/auth/oauth/callback", &headers, body).await
    };
    let (status, _, body) = sign_in("before").await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Merging people is not there yet, what it leaves is.
    let mark = "UPDATE external_identity SET use = 'former' WHERE person_id = $1";
    env.execute_as_identity(sqlx::query(mark).bind(alice.person_id))
        .await
        .unwrap();
    let (status, _, body) = sign_in("after").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_credentials");
}
