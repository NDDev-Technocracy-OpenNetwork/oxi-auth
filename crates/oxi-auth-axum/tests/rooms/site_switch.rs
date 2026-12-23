//! Six application handles over a single password and email sign-in.

use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use chrono::Duration;
use oxi_auth_axum::{AuthRouterState, Site, SitePass, SiteSwitch, Sites, build_router};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::people::Member;
use oxi_auth_core::ports::SessionStore;
use oxi_auth_core::sign_in::SignInRules;
use oxi_auth_core::{AuthError, SecretString};
use serde_json::json;
use uuid::Uuid;

use crate::support::{
    ALICE, EnvOptions, LimitStore, PASSWORD, TestEnv, code_in, letters_to, send_json,
};

const VIEW: &str = "resources:read";
const FIRST: &str = "https://office-0.example.test";

struct Offices {
    env: TestEnv,
    state: Arc<AuthRouterState>,
    app: Router,
    member: Member,
    offices: Vec<(String, Uuid)>,
    pass: SitePass,
    bearer: SecretString,
}

impl Offices {
    async fn open() -> Self {
        let env = TestEnv::start_with(EnvOptions {
            limits: LimitStore::PostgresOnly,
            ..EnvOptions::default()
        })
        .await;
        let tenant = env.tenant("staff").await;
        let member = env.member(tenant, ALICE, Some(PASSWORD), None, true).await;
        let mut sites = Vec::new();
        let mut offices = Vec::new();
        for index in 0..6 {
            let place = env.place(tenant, tenant, "office").await;
            let origin = format!("https://office-{index}.example.test");
            let extra = if index == 1 {
                "resources:approve"
            } else {
                "resources:write"
            };
            env.give(&member, &[VIEW, extra], place).await;
            sites.push(Site::new(&origin).unwrap().of_place(tenant, place));
            offices.push((origin, place));
        }
        sites.push(
            Site::new("https://alias.example.test")
                .unwrap()
                .of_place(tenant, offices[0].1),
        );
        sites.push(Site::new("https://public.example.test").unwrap());
        let other = env.tenant("other").await;
        sites.push(
            Site::new("https://other.example.test")
                .unwrap()
                .of_place(other, other),
        );
        let state = env.state_with(|builder| {
            builder
                .sites(Sites::new(sites).unwrap())
                .sign_in_rules(SignInRules::staff_admin())
        });
        let app = build_router(state.clone());
        let headers = [("host", "office-0.example.test")];
        let (status, _, step) = send_json(
            &app,
            "POST",
            "/v1/auth/login",
            &headers,
            json!({"tenant_id": tenant, "identifier": ALICE, "password": PASSWORD}),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED);
        let (status, _, email) = send_json(
            &app,
            "POST",
            "/v1/auth/mfa/email/start",
            &headers,
            json!({"mfa_challenge_id": step["mfa_challenge_id"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let letters = letters_to(&env, ALICE).await;
        assert_eq!(letters.len(), 1);
        let (status, _, signed) = send_json(
            &app, "POST", "/v1/auth/mfa/complete", &headers,
            json!({"mfa_challenge_id": step["mfa_challenge_id"],
                "email_challenge_id": email["email_challenge_id"], "email_code": code_in(&letters[0])}),
        ).await;
        assert_eq!(status, StatusCode::OK);
        let sid = signed["session_id"].as_str().unwrap().parse().unwrap();
        let bearer = SecretString::new(format!(
            "Bearer {}",
            signed["access_token"].as_str().unwrap()
        ));
        let pass = SiteSwitch::new(&state, VIEW)
            .attach(FIRST, sid, member.person_id, member.membership_id)
            .await
            .unwrap();
        Self {
            env,
            state,
            app,
            member,
            offices,
            pass,
            bearer,
        }
    }

    fn switches(&self) -> SiteSwitch<'_> {
        SiteSwitch::new(&self.state, VIEW)
    }

    async fn issue(&self, target: &str) -> (SecretString, SecretString) {
        let verifier = SiteSwitch::verifier();
        let code = self
            .switches()
            .issue(&self.pass, FIRST, target, &SiteSwitch::challenge(&verifier))
            .await
            .unwrap();
        (code, verifier)
    }
}

#[tokio::test]
async fn one_login_serves_six_places_and_one_logout_ends_them_all() {
    let offices = Offices::open().await;
    let switches = offices.switches();
    let mut passes = vec![offices.pass.clone()];
    let sid = offices.pass.session_id();
    let sessions = async || {
        offices
            .env
            .pg
            .sessions_of(offices.member.person_id, offices.env.clock.now())
            .await
            .unwrap()
    };
    let before = sessions().await;
    assert_eq!(before.len(), 1);
    for (origin, place) in &offices.offices[1..] {
        let current = passes.last().unwrap();
        let verifier = SiteSwitch::verifier();
        let code = switches
            .issue(
                current,
                current.origin(),
                origin,
                &SiteSwitch::challenge(&verifier),
            )
            .await
            .unwrap();
        let pass = switches.redeem(origin, &code, &verifier).await.unwrap();
        assert!(switches.redeem(origin, &code, &verifier).await.is_err());
        assert_eq!(pass.session_id(), sid);
        assert_eq!(pass.person_id(), offices.member.person_id);
        assert_eq!(pass.membership_id(), offices.member.membership_id);
        assert_eq!(pass.tenant_id(), offices.member.tenant_id);
        assert_eq!(pass.place_id(), *place);
        assert_eq!(pass.origin(), origin);
        switches.check(&pass, origin, VIEW).await.unwrap();
        assert!(switches.check(&pass, FIRST, VIEW).await.is_err());
        passes.push(pass);
    }
    assert_eq!(passes.len(), 6);
    assert_eq!(letters_to(&offices.env, ALICE).await.len(), 1);
    let after = sessions().await;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].id, sid);
    assert_eq!(after[0].origin, FIRST);
    assert_eq!(after[0].expires_at, before[0].expires_at);
    assert_eq!(after[0].authenticated_at, before[0].authenticated_at);

    // A fresh login at the first site cannot confirm an approval at the second.
    let second = &passes[1];
    assert!(matches!(
        switches.check(second, second.origin(), "resources:approve").await,
        Err(AuthError::Denied(denial)) if denial.for_caller().code() == "step_up_required"
    ));
    assert!(
        switches
            .check(second, second.origin(), "resources:write")
            .await
            .is_err()
    );
    switches
        .check(&passes[0], FIRST, "resources:write")
        .await
        .unwrap();

    let target = second.origin();
    let (code, verifier) = offices.issue(target).await;
    let (status, _, _) = send_json(
        &offices.app,
        "POST",
        "/v1/auth/logout",
        &[
            ("host", "office-0.example.test"),
            ("authorization", offices.bearer.expose_secret()),
        ],
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(sessions().await.is_empty());
    assert!(switches.redeem(target, &code, &verifier).await.is_err());
    for pass in &passes {
        assert!(switches.check(pass, pass.origin(), VIEW).await.is_err());
        assert!(
            switches
                .issue(
                    pass,
                    pass.origin(),
                    "https://alias.example.test",
                    &SiteSwitch::challenge(&verifier)
                )
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn one_recipient_one_browser_one_winner_and_a_strict_deadline() {
    let offices = Offices::open().await;
    let switches = offices.switches();
    let target = &offices.offices[1].0;
    let (code, verifier) = offices.issue(target).await;
    let challenge = SiteSwitch::challenge(&verifier);
    assert!(
        switches
            .attach(
                "https://alias.example.test",
                offices.pass.session_id(),
                offices.member.person_id,
                offices.member.membership_id
            )
            .await
            .is_err()
    );
    assert!(
        switches
            .attach(
                FIRST,
                offices.pass.session_id(),
                Uuid::now_v7(),
                offices.member.membership_id
            )
            .await
            .is_err()
    );
    assert!(
        switches
            .issue(&offices.pass, target, FIRST, &challenge)
            .await
            .is_err()
    );
    assert!(
        switches
            .issue(&offices.pass, FIRST, target, "")
            .await
            .is_err()
    );
    for wrong in [
        FIRST,
        "http://office-1.example.test",
        "https://office-1.example.test/",
        "https://unknown.example.test",
        "https://other.example.test",
        "https://public.example.test",
    ] {
        assert!(
            switches
                .issue(&offices.pass, FIRST, wrong, &challenge)
                .await
                .is_err()
        );
        assert!(switches.redeem(wrong, &code, &verifier).await.is_err());
    }
    assert!(
        switches
            .redeem(&offices.offices[2].0, &code, &verifier)
            .await
            .is_err()
    );
    assert!(
        switches
            .redeem(target, &code, &SiteSwitch::verifier())
            .await
            .is_err()
    );
    offices.env.clock.advance(Duration::seconds(44));
    let (a, b) = tokio::join!(
        switches.redeem(target, &code, &verifier),
        switches.redeem(target, &code, &verifier)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let (code, verifier) = offices.issue(target).await;
    offices.env.clock.advance(Duration::seconds(45));
    assert!(switches.redeem(target, &code, &verifier).await.is_err());
}

#[tokio::test]
async fn permissions_are_live_at_issue_redemption_and_every_use() {
    let offices = Offices::open().await;
    let switches = offices.switches();
    let (target, place) = &offices.offices[1];
    let (code, verifier) = offices.issue(target).await;
    let second = switches.redeem(target, &code, &verifier).await.unwrap();
    let (pending, verifier) = offices.issue(target).await;
    offices.env.take(&offices.member, *place).await;
    assert!(switches.check(&second, target, VIEW).await.is_err());
    assert!(
        switches
            .issue(
                &offices.pass,
                FIRST,
                target,
                &SiteSwitch::challenge(&verifier)
            )
            .await
            .is_err()
    );
    assert!(switches.redeem(target, &pending, &verifier).await.is_err());
    switches.check(&offices.pass, FIRST, VIEW).await.unwrap();
    offices.env.give(&offices.member, &[VIEW], *place).await;
    assert!(switches.redeem(target, &pending, &verifier).await.is_err());
    let (code, verifier) = offices.issue(target).await;
    let closed = offices
        .env
        .pg
        .revoke_own_session(
            offices.member.person_id,
            offices.pass.session_id(),
            "user_logout",
            offices.env.clock.now(),
        )
        .await
        .unwrap();
    assert!(closed.is_some());
    assert!(switches.check(&second, target, VIEW).await.is_err());
    assert!(switches.check(&offices.pass, FIRST, VIEW).await.is_err());
    assert!(switches.redeem(target, &code, &verifier).await.is_err());
}
