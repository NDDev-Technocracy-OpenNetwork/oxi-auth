//! Consents: the sign-in screen, consents from before the account, children, taking back.

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use chrono::{Duration, Utc};
use oxi_auth_core::AuthResult;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::consent::{
    Code, Demand, DocumentKey, Language, NewVersion, Text, TextDigest, TextLink, VersionLabel,
    Weight, WhoseWord, WithdrawalRule,
};
use oxi_auth_core::ports::{AuditStore, ConsentPolicy, ConsentStore, Representation};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, send_get, send_json, sign_in};

fn code(text: &str) -> Code {
    Code::new(text).unwrap()
}

fn key(text: &str, organization: Option<Uuid>) -> DocumentKey {
    DocumentKey {
        organization,
        code: code(text),
    }
}

/// What a project says: a mandatory policy of its own, optional advertising of the organization,
/// and one parent with one child.
#[derive(Clone)]
struct Workspace {
    parent: Uuid,
    child: Uuid,
}

impl ConsentPolicy for Workspace {
    async fn demands(&self, _: Option<Uuid>, organization: Uuid) -> AuthResult<Vec<Demand>> {
        let demand = |document, weight| Demand {
            document,
            weight,
            whose: WhoseWord::Anyone,
        };
        Ok(vec![
            demand(key("privacy_policy", None), Weight::Mandatory),
            demand(key("advertising", Some(organization)), Weight::Optional),
        ])
    }

    async fn withdrawal_rule(&self, _: Uuid, document: &DocumentKey) -> AuthResult<WithdrawalRule> {
        Ok(if document.code == code("privacy_policy") {
            WithdrawalRule::Mandatory
        } else {
            WithdrawalRule::Optional
        })
    }

    async fn representation(
        &self,
        representative: Uuid,
        person: Uuid,
    ) -> AuthResult<Option<Representation>> {
        let known = representative == self.parent && person == self.child;
        Ok(known.then(|| Representation {
            basis: code("parent"),
            until: Utc::now() + Duration::days(365),
        }))
    }

    fn early_consents_wait(&self) -> Duration {
        Duration::hours(1)
    }
}

struct Scene {
    app: Router,
    tenant: Uuid,
    alice: Uuid,
    child: Uuid,
    bearer: String,
    env: TestEnv,
}

impl Scene {
    async fn start() -> Self {
        let env = TestEnv::start().await;
        let tenant = env.tenant("tenant-a").await;
        let alice = env.alice(tenant).await.person_id;
        let child = env
            .member(tenant, "child@example.test", None, None, false)
            .await
            .person_id;
        for document in [
            key("privacy_policy", None),
            key("advertising", Some(tenant)),
        ] {
            let texts = ["kk", "ru"].map(|language| Text {
                language: Language::new(language).unwrap(),
                digest: TextDigest::of(format!("{} {language}", document.code).as_bytes()),
                link: TextLink::new(format!("https://example.org/{language}")).unwrap(),
            });
            let version = NewVersion {
                label: VersionLabel::new("2026-12").unwrap(),
                in_force_from: Utc::now() - Duration::days(1),
                accept_again: true,
                lasts_days: None,
                texts: texts.into(),
            };
            env.pg.publish_document(document, version).await.unwrap();
        }
        let policy = Workspace {
            parent: alice,
            child,
        };
        let app = env.app_with(|b| b.consent_policy(policy));
        let bearer = sign_in(&app, tenant, ALICE, PASSWORD).await.bearer;
        Self {
            env,
            app,
            tenant,
            alice,
            child,
            bearer,
        }
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let headers = [(AUTHORIZATION.as_str(), self.bearer.as_str())];
        let (status, _, body) = send_get(&self.app, path, &headers).await;
        (status, body)
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let headers = [(AUTHORIZATION.as_str(), self.bearer.as_str())];
        let (status, _, body) = send_json(&self.app, "POST", path, &headers, body).await;
        (status, body)
    }

    async fn stranger(&self, body: Value) -> (StatusCode, Value) {
        let path = "/v1/auth/consents/early";
        let (status, _, body) = send_json(&self.app, "POST", path, &[], body).await;
        (status, body)
    }

    /// Codes of the documents still to be accepted: mandatory and optional.
    async fn due(&self, query: &str) -> [Vec<String>; 2] {
        let (status, body) = self.get(&format!("/v1/auth/consents/due{query}")).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let codes = |list: &str| {
            let asks = body[list].as_array().unwrap().iter();
            asks.map(|ask| ask["code"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        let [mandatory, optional] = [codes("mandatory"), codes("optional")];
        assert_eq!(body["complete"], mandatory.is_empty());
        [mandatory, optional]
    }
}

fn yes(code: &str) -> Value {
    json!({
        "request": Uuid::new_v4(), "code": code, "of_organization": code == "advertising",
        "version": 1, "language": "kk", "method": "checkbox_web"
    })
}

fn with(mut body: Value, field: &str, value: impl Into<Value>) -> Value {
    body[field] = value.into();
    body
}

#[tokio::test]
async fn a_newcomer_accepts_before_the_account_and_gets_it_after() {
    let scene = Scene::start().await;
    let path = format!("/v1/auth/consents/early/due?tenant_id={}", scene.tenant);
    let (status, _, due) = send_get(&scene.app, &path, &[]).await;
    assert_eq!(status, StatusCode::OK, "{due}");
    let ask = &due["mandatory"][0];
    assert_eq!(
        (&ask["code"], &ask["version"]),
        (&json!("privacy_policy"), &json!(1))
    );
    assert_eq!(ask["reason"], "never_accepted");
    assert_eq!(
        ask["texts"][0]["digest"],
        TextDigest::of(b"privacy_policy kk").to_string()
    );

    let early = |code| with(yes(code), "tenant_id", scene.tenant.to_string());
    let (status, first) = scene.stranger(early("privacy_policy")).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let secret = first["secret"].as_str().unwrap();
    let (_, second) = scene
        .stranger(with(early("advertising"), "secret", secret))
        .await;
    assert_eq!(second["secret"], secret);

    let path = "/v1/auth/consents/claim";
    for wrong in ["AAAA", &"A".repeat(43)] {
        let (status, body) = scene.post(path, json!({"secret": wrong})).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body["error"], "consent_nothing_pending");
    }
    let (status, body) = scene.post(path, json!({"secret": secret})).await;
    assert_eq!((status, &body["claimed"]), (StatusCode::OK, &json!(2)));
    assert_eq!(scene.due("").await, [vec![], vec![] as Vec<String>]);
    let (status, _) = scene.post(path, json!({"secret": secret})).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "claimed once");
}

#[tokio::test]
async fn a_mandatory_consent_taken_back_is_told_apart() {
    let scene = Scene::start().await;
    for code in ["privacy_policy", "advertising"] {
        let body = yes(code);
        for _ in 0..2 {
            let (status, answer) = scene.post("/v1/auth/consents/accept", body.clone()).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{answer}");
        }
    }
    let no = |code: &str| {
        json!({
            "request": Uuid::new_v4(), "code": code, "of_organization": code == "advertising",
            "method": "button_app"
        })
    };
    let path = "/v1/auth/consents/withdraw";
    for (code, withdrawn, mandatory) in [
        ("advertising", true, false),
        ("advertising", false, false),
        ("privacy_policy", true, true),
    ] {
        let (status, body) = scene.post(path, no(code)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!({"withdrawn": withdrawn, "mandatory": mandatory})
        );
    }
    let left = ["privacy_policy", "advertising"].map(|code| vec![code.to_owned()]);
    assert_eq!(scene.due("").await, left);

    let (_, history) = scene.get("/v1/auth/consents").await;
    let entries = history["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries[0]["accepted"]["label"], "2026-12");
    assert_eq!(entries[0]["accepted"]["language"], "kk");
    assert!(entries[3].get("accepted").is_none());

    // The journal of actions does not repeat consents: it would lead to them after an erasure.
    let page = AuditQuery::new(AuditAbout::Everything, 100);
    let journal = scene.env.pg.read_audit(scene.tenant, page).await.unwrap();
    assert!(!journal.is_empty());
    let told: String = journal.iter().map(|event| event.action.as_str()).collect();
    assert!(!told.contains("consent"), "{told}");
}

#[tokio::test]
async fn only_a_representative_known_to_the_project_decides_for_a_child() {
    let scene = Scene::start().await;
    let about_child = format!("?person={}", scene.child);
    assert_eq!(scene.due(&about_child).await[0], ["privacy_policy"]);
    let path = "/v1/auth/consents/accept";
    let for_child = with(yes("privacy_policy"), "person", scene.child.to_string());
    let (status, body) = scene.post(path, for_child).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert!(scene.due(&about_child).await[0].is_empty());
    // Oneself is still to accept.
    assert_eq!(scene.due("").await[0], ["privacy_policy"]);

    let (_, history) = scene.get(&format!("/v1/auth/consents{about_child}")).await;
    assert_eq!(history["entries"][0]["basis"], "parent");
    assert!(!history.to_string().contains(&scene.alice.to_string()));

    let stranger = Uuid::now_v7();
    let for_stranger = with(yes("privacy_policy"), "person", stranger.to_string());
    let (status, body) = scene.post(path, for_stranger).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "access_denied");
    for path in ["/v1/auth/consents", "/v1/auth/consents/due"] {
        let (status, _) = scene.get(&format!("{path}?person={stranger}")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn wrong_requests_are_refused_with_a_reason() {
    let scene = Scene::start().await;
    let path = "/v1/auth/consents/accept";
    let good = yes("privacy_policy");
    scene.post(path, good.clone()).await;
    for (body, status, error) in [
        (with(good, "language", "ru"), 409, "consent_request_taken"),
        (
            with(yes("privacy_policy"), "version", 2),
            404,
            "consent_no_such_version",
        ),
        (
            with(yes("privacy_policy"), "language", "en"),
            404,
            "consent_no_such_text",
        ),
        (
            with(
                yes("privacy_policy"),
                "method",
                crate::test_text::get("consent_name"),
            ),
            400,
            "invalid_request",
        ),
        (yes("never_published"), 404, "not_found"),
        // The code exists, but as a document of the organization.
        (
            with(yes("advertising"), "of_organization", false),
            404,
            "not_found",
        ),
    ] {
        let (told, answer) = scene.post(path, body).await;
        assert_eq!(
            (told.as_u16(), &answer["error"]),
            (status, &json!(error)),
            "{answer}"
        );
    }
    let (status, _, _) = send_json(&scene.app, "POST", path, &[], yes("privacy_policy")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn another_site_cannot_list_or_take_early_consents() {
    let scene = Scene::start().await;
    let other = scene.env.tenant("other").await;
    let app = scene.env.app_with(|b| {
        b.sites(super::sites::two_sites(scene.tenant, other))
            .consent_policy(Workspace {
                parent: scene.alice,
                child: scene.child,
            })
    });
    let path = format!("/v1/auth/consents/early/due?tenant_id={}", scene.tenant);
    let consent = with(yes("privacy_policy"), "tenant_id", scene.tenant.to_string());
    for (host, expected) in [
        ("b.example", StatusCode::UNAUTHORIZED),
        ("a.example", StatusCode::OK),
    ] {
        let headers = [("host", host)];
        let due = send_get(&app, &path, &headers).await;
        let accept = send_json(
            &app,
            "POST",
            "/v1/auth/consents/early",
            &headers,
            consent.clone(),
        )
        .await;
        assert_eq!((due.0, accept.0), (expected, expected));
        if expected == StatusCode::OK {
            assert!(accept.2["secret"].is_string());
        }
    }
}
