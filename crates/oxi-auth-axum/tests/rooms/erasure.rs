//! Personal data erasure HTTP routes and `/readyz` recovery gating.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL};
use chrono::{Duration, SubsecRound, Utc};
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::code::Code;
use oxi_auth_core::consent::{
    DocumentKey, Language, NewVersion, Text, TextDigest, TextLink, VersionLabel,
};
use oxi_auth_core::contact::{Contact, DefaultCountry};
use oxi_auth_core::dto::MAX_EXPORT_ITEMS;
use oxi_auth_core::erasure::{
    By, DynErasureStep, Eraser, ErasureJournal, ErasureStep, ForeignLine, Grace, JournalEntry,
    JournalError, JournalLine, JournalPage, Receipt, SealWith, StepAnswer, StepFailure, StepOrder,
    StepOwner,
};
use oxi_auth_core::external::{ExternalAccount, PersonHere};
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::guessing::GuessLimits;
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::oauth::OAuthProviderKind;
use oxi_auth_core::people::NewMembership;
use oxi_auth_core::ports::{
    AcceptanceSpec, AccessKeyStore, AuditStore, ConsentStore, ContactStore, CredentialStore,
    ErasureAsk, ErasureStore, FactorStore, KeyActor, MembershipStore, NewKeyRequest, NewService,
    PeopleStore, ServiceStore, SpokenBy,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::rights::PersonStatus;
use oxi_auth_core::sign_in::{FirstStep, SignInRules};
use oxi_auth_core::totp::TotpSecret;
use oxi_auth_pg::store::{
    ErasureWorkerConfig, NoMerges, module_erasure_steps, process_erasure_tick, run_recovery,
};
use uuid::Uuid;

use crate::support::{ALICE, PASSWORD, TestEnv, send_get, send_json, sign_in};

#[derive(Clone, Default)]
struct HttpTestJournal {
    state: Arc<Mutex<(bool, Vec<JournalEntry>)>>,
}

impl HttpTestJournal {
    fn set_down(&self, down: bool) {
        self.state.lock().unwrap().0 = down;
    }

    fn push_foreign(&self, line: ForeignLine) {
        self.state
            .lock()
            .unwrap()
            .1
            .push(JournalEntry::Line(JournalLine::from(line)));
    }
}

impl ErasureJournal for HttpTestJournal {
    async fn append(&self, line: &JournalLine) -> Result<Receipt, JournalError> {
        let mut guard = self.state.lock().unwrap();
        if guard.0 {
            return Err(JournalError {
                code: Code::new("offline").unwrap(),
            });
        }
        guard.1.push(JournalEntry::Line(line.clone()));
        Ok(Receipt {
            erasure: line.erasure(),
            line: line.digest().unwrap(),
            stored_at: Utc::now().trunc_subsecs(6),
        })
    }

    async fn read(&self, cursor: Option<&str>) -> Result<JournalPage, JournalError> {
        let guard = self.state.lock().unwrap();
        if guard.0 {
            return Err(JournalError {
                code: Code::new("offline").unwrap(),
            });
        }
        let from: usize = cursor.map_or(0, |s| s.parse().unwrap());
        let entries = guard.1.iter().skip(from).take(10).cloned().collect();
        let next = (from + 10 < guard.1.len()).then(|| (from + 10).to_string());
        Ok(JournalPage {
            entries,
            next,
            complete_since: None,
        })
    }
}

#[tokio::test]
async fn erasure_marks_leaving_revokes_sessions_and_exposes_status_without_session() {
    let env = TestEnv::start().await;
    let pg = env.pg.clone();
    let replica_a = env.app.clone();
    let replica_b = env.second_replica().await.app;
    let tenant_a = env.tenant("tenant-a").await;
    let _alice = env.alice(tenant_a).await;
    let signed_in_owner = sign_in(&env.app, tenant_a, ALICE, PASSWORD).await;

    // Last permanent owner is refused with 409 Conflict (`last_owner_guard`).
    let (st, _, owner_err) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/privacy/erasure",
        &[(AUTHORIZATION.as_str(), &signed_in_owner.bearer)],
        serde_json::json!({ "jurisdiction": "kz_law_94v_art18" }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "sole owner must be refused: {owner_err}"
    );
    assert_eq!(owner_err["error"], "last_owner_guard");

    // Non-owner member can request erasure cleanly.
    let bob_email = "bob@example.test";
    let bob = env
        .member(tenant_a, bob_email, Some(PASSWORD), None, false)
        .await;
    let signed_in = sign_in(&env.app, tenant_a, bob_email, PASSWORD).await;

    // Oversized grace_secs MUST return 400 invalid_request and NEVER panic!
    for huge in [10_000_000_000_000_u64, u64::MAX] {
        let (st, _, err_body) = send_json(
            &replica_a,
            "POST",
            "/v1/auth/privacy/erasure",
            &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
            serde_json::json!({ "grace_secs": huge }),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "huge grace_secs={huge} must return 400: {err_body}"
        );
        assert_eq!(err_body["error"], "invalid_request");
    }

    // Request erasure under Kazakhstan Law 94-V Art. 18.
    let (st, _, erasure_body) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/privacy/erasure",
        &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
        serde_json::json!({ "jurisdiction": "kz_law_94v_art18" }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "erasure failed: {erasure_body}");
    assert_eq!(erasure_body["stage"], "can_come_back");
    assert!(erasure_body["until"].is_string());
    assert!(erasure_body["due_by"].is_string());
    let erasure_id = Uuid::parse_str(erasure_body["erasure_id"].as_str().unwrap()).unwrap();

    // Person is immediately `leaving` and session is revoked on replica B!
    assert_eq!(
        pg.find_person(bob.person_id).await.unwrap().unwrap().status,
        PersonStatus::Leaving
    );
    let (st, _, _) = send_get(
        &replica_b,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), &signed_in.bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Person-facing status endpoint works WITHOUT a session by random `erasure_id` and sets
    // `Cache-Control: no-store`.
    let (st, headers, status_body) = send_get(
        &replica_b,
        &format!("/v1/auth/privacy/erasure/{erasure_id}"),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "status failed: {status_body}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(status_body["erasure_id"], erasure_id.to_string());
    assert_eq!(status_body["stage"], "can_come_back");

    // End-to-end: request with `grace_secs: 0` + background erasure tick reaches `stage == "erased"`.
    let carol_email = "carol@example.test";
    let carol = env
        .member(tenant_a, carol_email, Some(PASSWORD), None, false)
        .await;
    let carol_session = sign_in(&env.app, tenant_a, carol_email, PASSWORD).await;
    let (st, _, carol_body) = send_json(
        &replica_a,
        "POST",
        "/v1/auth/privacy/erasure",
        &[(AUTHORIZATION.as_str(), &carol_session.bearer)],
        serde_json::json!({ "grace_secs": 0 }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{carol_body}");
    let carol_erasure = Uuid::parse_str(carol_body["erasure_id"].as_str().unwrap()).unwrap();

    let journal = HttpTestJournal::default();
    let steps = module_erasure_steps(pg.db().clone()).unwrap();
    let eraser = Eraser::new(journal.clone(), steps).unwrap();
    let now = Utc::now().trunc_subsecs(6);
    pg.register_steps(eraser.steps(), now).await.unwrap();
    let base_mark = pg.readiness_state().await.unwrap().base_mark;
    let worker_cfg =
        ErasureWorkerConfig::new(Code::new("auth").unwrap()).with_expected_base_mark(base_mark);
    let report = process_erasure_tick(&pg, &eraser, &worker_cfg, now + Duration::seconds(1))
        .await
        .unwrap();
    assert_eq!(report.sealed, 1);
    assert_eq!(report.acknowledged, 1);
    assert_eq!(report.stepped, 1);
    assert_eq!(
        pg.find_person(carol.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Erased
    );
    let (st, _, erased_status) = send_get(
        &replica_b,
        &format!("/v1/auth/privacy/erasure/{carol_erasure}"),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{erased_status}");
    assert_eq!(erased_status["stage"], "erased");
}

#[tokio::test]
async fn readyz_returns_503_until_erasure_replay_finishes_and_stays_200_when_journal_is_silent_on_same_db()
 {
    let env = TestEnv::start().await;
    let tenant_a = env.tenant("tenant-a").await;
    let alice = env.alice(tenant_a).await;

    let journal = HttpTestJournal::default();
    let app_no_mark = env.app_with(|b| b.erasure_journal(journal.clone()));
    let (st, _, body_no_mark) = send_get(&app_no_mark, "/readyz", &[]).await;
    assert_eq!(
        st,
        StatusCode::SERVICE_UNAVAILABLE,
        "journal configured without expected base_mark must fail closed: {body_no_mark}"
    );
    assert_eq!(body_no_mark["checks"]["erasure"], "recovery_needed");

    let base_mark = env.pg.readiness_state().await.unwrap().base_mark;
    let app = env.app_with(|b| {
        b.erasure_journal(journal.clone())
            .erasure_base_mark(base_mark)
    });

    // Normal state: 200 OK with checks.erasure = "ok".
    let (st, _, body) = send_get(&app, "/readyz", &[]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["checks"]["erasure"], "ok");

    // A sealed request that has already reached the journal while the DB is still in
    // `Stage::Sending` (window between `journal.append` and `acknowledge_erasure`) MUST NOT
    // trigger a false `503 recovery_needed`!
    let now_sending = Utc::now().trunc_subsecs(6);
    let dave = env
        .member(tenant_a, "dave@example.test", Some(PASSWORD), None, false)
        .await;
    let sending_id = Uuid::new_v4();
    env.pg
        .request_erasure(
            oxi_auth_core::ports::ErasureAsk {
                id: sending_id,
                person: dave.person_id,
                by: oxi_auth_core::erasure::By::Operator,
                grace: oxi_auth_core::erasure::Grace::None,
                due_by: None,
            },
            now_sending,
        )
        .await
        .unwrap();
    let sealed_line = env
        .pg
        .seal_erasure(
            sending_id,
            oxi_auth_core::erasure::SealWith {
                kept: dave.person_id,
                joined: vec![],
                people: Code::new("auth").unwrap(),
                project: std::collections::BTreeMap::from([(dave.person_id, Default::default())]),
            },
            now_sending,
        )
        .await
        .unwrap();
    journal.append(&sealed_line).await.unwrap();
    let (st, _, body) = send_get(&app, "/readyz", &[]).await;
    assert_eq!(
        st,
        StatusCode::OK,
        "sending line already in journal must not falsely trip 503: {body}"
    );
    assert_eq!(body["checks"]["erasure"], "ok");

    // Silent journal on the SAME database: 200 OK with `ready_without_journal` (people still served).
    journal.set_down(true);
    let (st, _, body) = send_get(&app, "/readyz", &[]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["checks"]["erasure"], "ready_without_journal");
    journal.set_down(false);

    // An unknown line appears in the journal (simulating a database restored from an older copy):
    // `/readyz` MUST return 503 `recovery_needed`!
    let now = Utc::now().trunc_subsecs(6);
    let foreign_erasure = Uuid::new_v4();
    journal.push_foreign(ForeignLine {
        erasure: foreign_erasure,
        people: Code::new("reader").unwrap(),
        person: alice.person_id,
        joined: None,
        sealed_at: now,
        origin: Code::new("northwind_v1").unwrap(),
        project: std::collections::BTreeMap::from([(alice.person_id, Default::default())]),
        rest: Default::default(),
    });
    let (st, _, body) = send_get(&app, "/readyz", &[]).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["checks"]["erasure"], "recovery_needed");

    // Start recovery -> `/readyz` stays 503 `recovering: ...`!
    let rec_id = Uuid::now_v7();
    env.pg
        .begin_recovery(rec_id, now - Duration::minutes(1), now)
        .await
        .unwrap();
    let (st, _, body) = send_get(&app, "/readyz", &[]).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body["checks"]["erasure"]
            .as_str()
            .unwrap()
            .starts_with("recovering:"),
        "{body}"
    );

    // Run full replay -> Alice is erased, recovery finishes, `/readyz` returns 200 OK!
    let steps = module_erasure_steps(env.pg.db().clone()).unwrap();
    let eraser = Eraser::new(journal.clone(), steps).unwrap();
    env.pg.register_steps(eraser.steps(), now).await.unwrap();
    run_recovery(
        &env.pg,
        &eraser,
        &NoMerges,
        rec_id,
        None,
        Duration::minutes(10),
        now,
    )
    .await
    .unwrap();

    assert_eq!(
        env.pg
            .find_person(alice.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Erased
    );
    let (st, _, body) = send_get(&app, "/readyz", &[]).await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["checks"]["erasure"], "ok");
}

/// Helper: issue a service client `Bearer` token to prove M2M principals are denied on human
/// privacy routes (`/cancel`, `/export`).
async fn m2m_token(env: &TestEnv, tenant_id: Uuid, client_id: &str) -> String {
    let service_id = Uuid::now_v7();
    env.pg
        .add_service(
            tenant_id,
            KeyActor::System,
            NewService {
                id: service_id,
                client_id: client_id.to_owned(),
                name: "Erasure Room Test Worker".to_owned(),
                audiences: BTreeSet::from(["oxi-api".to_owned()]),
            },
            &env.clock,
        )
        .await
        .unwrap();
    let issued = env
        .pg
        .issue_access_key(
            NewKeyRequest {
                holder: Holder::Service {
                    organization: tenant_id,
                    service: service_id,
                },
                expires_at: None,
                by: KeyActor::System,
            },
            &env.clock,
        )
        .await
        .unwrap();
    let key_bearer = format!("Bearer {}", issued.key.text.expose_secret());
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        "/v1/auth/oauth/token",
        &[(AUTHORIZATION.as_str(), &key_bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "m2m token failed: {body}");
    format!("Bearer {}", body["access_token"].as_str().unwrap())
}

/// Helper: enroll & confirm TOTP for a freshly signed-in user, returning the live secret,
/// recovery codes, and a fresh MFA-verified bearer token.
async fn enroll_totp(
    env: &TestEnv,
    tenant_id: Uuid,
    email: &str,
) -> (TotpSecret, Vec<String>, String) {
    let first = sign_in(&env.app, tenant_id, email, PASSWORD).await;
    let (st, _, enrolled) = send_json(
        &env.app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), &first.bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "totp enroll failed: {enrolled}");
    let enrollment_id = enrolled["enrollment_id"].as_str().unwrap();
    let secret = TotpSecret::from_base32(enrolled["secret_base32"].as_str().unwrap()).unwrap();
    let recovery_codes: Vec<String> = enrolled["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    let code = env
        .state
        .totp()
        .generate_code(&secret, env.clock.now())
        .unwrap();

    let (st, _, confirmed) = send_json(
        &env.app,
        "POST",
        "/v1/auth/totp/confirm",
        &[(AUTHORIZATION.as_str(), &first.bearer)],
        serde_json::json!({
            "enrollment_id": enrollment_id,
            "code": code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "totp confirm failed: {confirmed}");

    // Advance one TOTP step (30s) and complete full password + TOTP sign-in so `amr` has `totp`.
    env.clock.advance(Duration::seconds(31));
    let (st, _, challenge) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_id,
            "identifier": email,
            "password": PASSWORD,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "expected MFA challenge: {challenge}"
    );
    let mfa_id = challenge["mfa_challenge_id"].as_str().unwrap();
    let login_code = env
        .state
        .totp()
        .generate_code(&secret, env.clock.now())
        .unwrap();
    let (st, _, mfa_done) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({
            "mfa_challenge_id": mfa_id,
            "code": login_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "mfa complete failed: {mfa_done}");
    let bearer = format!("Bearer {}", mfa_done["access_token"].as_str().unwrap());
    (secret, recovery_codes, bearer)
}

/// Helper: publish a global privacy policy and an org-scoped document, then accept them for a person.
async fn seed_consents(env: &TestEnv, tenant_id: Uuid, person_id: Uuid) {
    let docs = [
        DocumentKey {
            organization: None,
            code: Code::fixed("privacy_policy"),
        },
        DocumentKey {
            organization: Some(tenant_id),
            code: Code::fixed("library_rules"),
        },
    ];
    for doc in &docs {
        let texts = vec![Text {
            language: Language::new("ru").unwrap(),
            digest: TextDigest::of(format!("text-of-{}", doc.code).as_bytes()),
            link: TextLink::new(format!("https://example.org/docs/{}", doc.code)).unwrap(),
        }];
        let version = NewVersion {
            label: VersionLabel::new("2026-12").unwrap(),
            in_force_from: env.clock.now() - Duration::days(1),
            accept_again: true,
            lasts_days: None,
            texts,
        };
        env.pg.publish_document(doc.clone(), version).await.unwrap();
        env.pg
            .accept(
                person_id,
                AcceptanceSpec {
                    document: doc.clone(),
                    request: Uuid::now_v7(),
                    version: 1,
                    language: Language::new("ru").unwrap(),
                    method: Code::fixed("checkbox_web"),
                },
                SpokenBy::Person,
                &env.clock,
            )
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn returned_in_time_cancels_erasure_keeps_all_data_and_refuses_stranger_and_sealed() {
    let env = TestEnv::start().await;
    let tenant_a = env.tenant("tenant-a").await;
    let tenant_b = env.tenant("tenant-b").await;
    let _alice = env.alice(tenant_a).await;

    let bob_email = "bob.return@example.test";
    let bob = env
        .member(tenant_a, bob_email, Some(PASSWORD), None, false)
        .await;
    let carol_email = "carol.stranger@example.test";
    let _carol = env
        .member(tenant_a, carol_email, Some(PASSWORD), None, false)
        .await;
    let now = env.clock.now();

    // Give Bob rich personal data across two organizations before requesting erasure.
    env.pg
        .rename(bob.person_id, "Bob Return", now)
        .await
        .unwrap();
    env.pg
        .set_locale(bob.person_id, Some("kk"), now)
        .await
        .unwrap();
    env.pg
        .add_member(
            bob.person_id,
            NewMembership {
                tenant_id: tenant_b,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    let bob_phone =
        Contact::parse("+12025550105", "KZ".parse::<DefaultCountry>().unwrap()).unwrap();
    let added_phone = env
        .pg
        .add_contact(bob.person_id, &bob_phone, now)
        .await
        .unwrap();
    env.pg
        .confirm_contact(bob.person_id, added_phone.id, &Occasion::at(now))
        .await
        .unwrap();
    seed_consents(&env, tenant_a, bob.person_id).await;
    env.pg
        .link_external(
            PersonHere {
                person_id: bob.person_id,
                tenant_id: tenant_a,
                session: None,
            },
            &ExternalAccount {
                provider_kind: OAuthProviderKind::Google,
                issuer: "https://accounts.google.com".to_owned(),
                subject: "google-bob-sub-77".to_owned(),
            },
            &Occasion::at(now),
        )
        .await
        .unwrap();
    // Enroll TOTP before adding passkey (an enrolled passkey requires cryptographic MFA for
    // fresh step-up), then add passkey and request erasure with a fresh MFA session.
    let (bob_totp, _bob_recovery, bob_bearer) = enroll_totp(&env, tenant_a, bob_email).await;
    let passkey_now = env.clock.now();
    env.pg
        .add_passkey(
            PasskeyRecord {
                id: Uuid::now_v7(),
                person_id: bob.person_id,
                rp_id: "oxi.ai".to_owned(),
                credential_id: "cred-bob-secret-blob".to_owned(),
                credential_json: serde_json::json!({ "public_key": "raw-bob-key-material" }),
                sign_count: 1,
                backup_eligible: true,
                backup_state: false,
                label: "Bob's Hardware Key".to_owned(),
                created_at: passkey_now,
                last_used_at: None,
                revoked_at: None,
            },
            &Occasion::at(passkey_now),
        )
        .await
        .unwrap();
    let (st, headers, asked) = send_json(
        &env.app,
        "POST",
        "/v1/auth/privacy/erasure",
        &[(AUTHORIZATION.as_str(), &bob_bearer)],
        serde_json::json!({ "grace_secs": 3600 }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "request erasure failed: {asked}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    let erasure_id = Uuid::parse_str(asked["erasure_id"].as_str().unwrap()).unwrap();
    let cancel_path = format!("/v1/auth/privacy/erasure/{erasure_id}/cancel");

    assert_eq!(
        env.pg
            .find_person(bob.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Leaving
    );

    // 1. Unauthenticated -> 401 missing_credentials.
    let (st, _, err) = send_json(&env.app, "POST", &cancel_path, &[], serde_json::json!({})).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "missing_credentials");

    // 2. M2M service token -> 403 interactive_principal_required.
    let service_bearer = m2m_token(&env, tenant_a, "cancel-probe-svc").await;
    let (st, _, err) = send_json(
        &env.app,
        "POST",
        &cancel_path,
        &[(AUTHORIZATION.as_str(), &service_bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "interactive_principal_required");

    // 3. Mixed Bearer + body credentials -> 400 mixed_credentials_rejected.
    let carol_session = sign_in(&env.app, tenant_a, carol_email, PASSWORD).await;
    let (st, _, err) = send_json(
        &env.app,
        "POST",
        &cancel_path,
        &[(AUTHORIZATION.as_str(), &carol_session.bearer)],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": carol_email,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
    assert_eq!(err["error"], "mixed_credentials_rejected");

    // 4. Stranger (Carol) gets IDENTICAL 404 for Bob's erasure_id and for a random missing UUID!
    let missing_path = format!("/v1/auth/privacy/erasure/{}/cancel", Uuid::new_v4());
    let (st_bob, _, err_bob) = send_json(
        &env.app,
        "POST",
        &cancel_path,
        &[(AUTHORIZATION.as_str(), &carol_session.bearer)],
        serde_json::json!({}),
    )
    .await;
    let (st_missing, _, err_missing) = send_json(
        &env.app,
        "POST",
        &missing_path,
        &[(AUTHORIZATION.as_str(), &carol_session.bearer)],
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st_bob, StatusCode::NOT_FOUND, "{err_bob}");
    assert_eq!(st_missing, StatusCode::NOT_FOUND, "{err_missing}");
    assert_eq!(err_bob["error"], err_missing["error"]);

    // 5. Wrong password -> 401 invalid_credentials.
    let (st, _, err) = send_json(
        &env.app,
        "POST",
        &cancel_path,
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": bob_email,
            "password": "Wrong-Password-999!",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_credentials");

    // 6. Right password WITHOUT TOTP when TOTP is enrolled -> 403 step_up_required!
    let (st, _, err) = send_json(
        &env.app,
        "POST",
        &cancel_path,
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": bob_email,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "step_up_required");

    // 7. Right password + wrong TOTP -> 401 invalid_totp_code!
    let (st, _, err) = send_json(
        &env.app,
        "POST",
        &cancel_path,
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": bob_email,
            "password": PASSWORD,
            "totp_code": "000000",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    assert_eq!(err["error"], "invalid_totp_code");

    // 8. Bob proves fresh password + live TOTP -> 200 OK, `came_back`, person active, ALL data kept!
    env.clock.advance(Duration::seconds(31));
    let cancel_code = env
        .state
        .totp()
        .generate_code(&bob_totp, env.clock.now())
        .unwrap();
    let app = env.app_with(|b| b.sites(super::sites::two_sites(tenant_a, tenant_b)));
    let cancel = async |host: &str| {
        send_json(
            &app,
            "POST",
            &cancel_path,
            &[("host", host)],
            serde_json::json!({
                "tenant_id": tenant_a,
                "identifier": bob_email,
                "password": PASSWORD,
                "totp_code": cancel_code,
            }),
        )
        .await
    };
    let (status, _, body) = cancel("b.example").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "invalid_credentials");
    let (st, headers, cancelled) = cancel("a.example").await;
    assert_eq!(st, StatusCode::OK, "cancel failed: {cancelled}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(cancelled["stage"], "came_back");
    assert_eq!(cancelled["erasure_id"], erasure_id.to_string());

    // Status endpoint also shows `came_back` with `Cache-Control: no-store`.
    let (st, headers, status_after) = send_get(
        &env.app,
        &format!("/v1/auth/privacy/erasure/{erasure_id}"),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{status_after}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(status_after["stage"], "came_back");

    // All of Bob's data stayed completely intact!
    let person_after = env.pg.find_person(bob.person_id).await.unwrap().unwrap();
    assert_eq!(person_after.status, PersonStatus::Active);
    assert_eq!(person_after.display_name.as_deref(), Some("Bob Return"));
    assert_eq!(person_after.locale.as_deref(), Some("kk"));
    assert_eq!(env.pg.contacts_of(bob.person_id).await.unwrap().len(), 2);
    assert_eq!(env.pg.memberships_of(bob.person_id).await.unwrap().len(), 2);
    assert_eq!(
        env.pg
            .consents_of(bob.person_id)
            .await
            .unwrap()
            .entries()
            .count(),
        2
    );
    assert_eq!(
        env.pg
            .list_external_identities(bob.person_id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(env.pg.list_passkeys(bob.person_id).await.unwrap().len(), 1);
    assert!(
        env.pg
            .get_active_totp(bob.person_id)
            .await
            .unwrap()
            .is_some()
    );

    // Audit log recorded `auth.erasure_cancelled` for Bob!
    let audit_rows = env
        .pg
        .read_audit(tenant_a, AuditQuery::new(AuditAbout::Everything, 100))
        .await
        .unwrap();
    assert!(
        audit_rows.iter().any(|r| {
            r.action == "auth.erasure_cancelled"
                && r.actor_kind == "person"
                && r.actor_id == Some(bob.person_id)
        }),
        "expected auth.erasure_cancelled in audit_log: {audit_rows:?}"
    );

    // Cancelling again after `came_back` is refused with 409 Conflict!
    env.clock.advance(Duration::seconds(31));
    let retry_code = env
        .state
        .totp()
        .generate_code(&bob_totp, env.clock.now())
        .unwrap();
    let (st, _, err) = send_json(
        &env.app,
        "POST",
        &cancel_path,
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": bob_email,
            "password": PASSWORD,
            "totp_code": retry_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "double cancel must be 409: {err}");

    // Bob can sign in again normally!
    env.clock.advance(Duration::seconds(31));
    let (st, _, challenge) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": bob_email,
            "password": PASSWORD,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "bob must be able to login again: {challenge}"
    );

    // 9. Refusal after leaving `Stage::Waiting` (`Sending` / `Erasing` / `Erased`) -> 409 Conflict!
    let dave_email = "dave.sealed@example.test";
    let dave = env
        .member(tenant_a, dave_email, Some(PASSWORD), None, false)
        .await;
    let dave_session = sign_in(&env.app, tenant_a, dave_email, PASSWORD).await;
    let (st, _, dave_asked) = send_json(
        &env.app,
        "POST",
        "/v1/auth/privacy/erasure",
        &[(AUTHORIZATION.as_str(), &dave_session.bearer)],
        serde_json::json!({ "grace_secs": 0 }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{dave_asked}");
    let dave_erasure = Uuid::parse_str(dave_asked["erasure_id"].as_str().unwrap()).unwrap();
    env.pg
        .seal_erasure(
            dave_erasure,
            SealWith {
                kept: dave.person_id,
                joined: vec![],
                people: Code::fixed("auth"),
                project: BTreeMap::from([(dave.person_id, Default::default())]),
            },
            env.clock.now() + Duration::seconds(1),
        )
        .await
        .unwrap();
    let (st, _, too_late) = send_json(
        &env.app,
        "POST",
        &format!("/v1/auth/privacy/erasure/{dave_erasure}/cancel"),
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": dave_email,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "cancel after seal must be refused with 409: {too_late}"
    );
}

/// Project step used to prove hold reason visibility and project-step confirmation before `erased`.
struct ToggleProjectStep {
    code: Code,
    held: Arc<AtomicBool>,
    calls: Arc<Mutex<Vec<Uuid>>>,
}

impl ErasureStep for ToggleProjectStep {
    fn name(&self) -> Code {
        self.code.clone()
    }

    fn owner(&self) -> StepOwner {
        StepOwner::Project
    }

    async fn erase(&self, order: &StepOrder) -> Result<StepAnswer, StepFailure> {
        self.calls.lock().unwrap().push(order.line().erasure());
        if self.held.load(Ordering::SeqCst) {
            Ok(StepAnswer::Held {
                reason: Code::fixed("unreturned_books"),
                review_at: Utc::now().trunc_subsecs(6) + Duration::days(7),
            })
        } else {
            Ok(StepAnswer::Done)
        }
    }
}

#[tokio::test]
async fn did_not_return_shows_project_hold_then_completes_erasure_after_project_step_confirms() {
    let env = TestEnv::start().await;
    let tenant_a = env.tenant("tenant-a").await;
    let _alice = env.alice(tenant_a).await;

    let reader_email = "reader.gone@example.test";
    let reader = env
        .member(tenant_a, reader_email, Some(PASSWORD), None, false)
        .await;
    let session = sign_in(&env.app, tenant_a, reader_email, PASSWORD).await;

    let (st, _, asked) = send_json(
        &env.app,
        "POST",
        "/v1/auth/privacy/erasure",
        &[(AUTHORIZATION.as_str(), &session.bearer)],
        serde_json::json!({ "grace_secs": 0 }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{asked}");
    let erasure_id = Uuid::parse_str(asked["erasure_id"].as_str().unwrap()).unwrap();

    let held_flag = Arc::new(AtomicBool::new(true));
    let project_calls = Arc::new(Mutex::new(Vec::new()));
    let mut steps = module_erasure_steps(env.pg.db().clone()).unwrap();
    steps.push(Arc::from(DynErasureStep::new_box(ToggleProjectStep {
        code: Code::fixed("library_loans"),
        held: Arc::clone(&held_flag),
        calls: Arc::clone(&project_calls),
    })));
    let journal = HttpTestJournal::default();
    let eraser = Eraser::new(journal, steps).unwrap();
    let now = env.clock.now();
    env.pg.register_steps(eraser.steps(), now).await.unwrap();
    let base_mark = env.pg.readiness_state().await.unwrap().base_mark;
    let worker_cfg =
        ErasureWorkerConfig::new(Code::fixed("auth")).with_expected_base_mark(base_mark);

    // Tick 1: project step holds with `unreturned_books`; erasure stays `being_erased` and
    // exposes the hold reason code on `GET /v1/auth/privacy/erasure/{erasure_id}`!
    process_erasure_tick(&env.pg, &eraser, &worker_cfg, now + Duration::seconds(1))
        .await
        .unwrap();
    let (st, headers, held_status) = send_get(
        &env.app,
        &format!("/v1/auth/privacy/erasure/{erasure_id}"),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{held_status}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(held_status["stage"], "being_erased");
    assert_eq!(held_status["held"], serde_json::json!(["unreturned_books"]));
    assert!(held_status["erased_at"].is_null());

    // Release hold (books returned) and advance past the 7-day `review_at` so the project step runs
    // again and confirms `Done`!
    held_flag.store(false, Ordering::SeqCst);
    process_erasure_tick(&env.pg, &eraser, &worker_cfg, now + Duration::days(8))
        .await
        .unwrap();

    let (st, headers, done_status) = send_get(
        &env.app,
        &format!("/v1/auth/privacy/erasure/{erasure_id}"),
        &[],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{done_status}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(done_status["stage"], "erased");
    assert!(done_status["erased_at"].is_string());
    assert!(done_status.get("held").is_none());
    assert!(project_calls.lock().unwrap().contains(&erasure_id));
    assert_eq!(
        env.pg
            .find_person(reader.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Erased
    );
    assert!(
        env.pg
            .contacts_of(reader.person_id)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn personal_data_export_returns_complete_own_data_without_secrets_or_foreign_data() {
    let env = TestEnv::start().await;
    let tenant_a = env.tenant("tenant-a").await;
    let tenant_b = env.tenant("tenant-b").await;
    let tenant_c = env.tenant("tenant-c").await;
    let alice = env.alice(tenant_a).await;
    let bob_email = "bob.other@example.test";
    let bob = env
        .member(tenant_a, bob_email, Some(PASSWORD), None, false)
        .await;
    let now = env.clock.now();

    // Populate Alice across tenant-a and tenant-b (NEVER tenant-c).
    env.pg
        .rename(alice.person_id, "Alice Export", now)
        .await
        .unwrap();
    env.pg
        .set_locale(alice.person_id, Some("ru"), now)
        .await
        .unwrap();
    env.pg
        .add_member(
            alice.person_id,
            NewMembership {
                tenant_id: tenant_b,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    let alice_phone =
        Contact::parse("+12025550106", "KZ".parse::<DefaultCountry>().unwrap()).unwrap();
    let added_phone = env
        .pg
        .add_contact(alice.person_id, &alice_phone, now)
        .await
        .unwrap();
    env.pg
        .confirm_contact(alice.person_id, added_phone.id, &Occasion::at(now))
        .await
        .unwrap();
    seed_consents(&env, tenant_a, alice.person_id).await;
    env.pg
        .link_external(
            PersonHere {
                person_id: alice.person_id,
                tenant_id: tenant_a,
                session: None,
            },
            &ExternalAccount {
                provider_kind: OAuthProviderKind::Google,
                issuer: "https://accounts.google.com".to_owned(),
                subject: "google-alice-export-99".to_owned(),
            },
            &Occasion::at(now),
        )
        .await
        .unwrap();
    env.pg
        .link_external(
            PersonHere {
                person_id: alice.person_id,
                tenant_id: tenant_a,
                session: None,
            },
            &ExternalAccount {
                provider_kind: OAuthProviderKind::GenericOidc,
                issuer: "https://idp.northwind.example".to_owned(),
                subject: "oidc-alice-export-100".to_owned(),
            },
            &Occasion::at(now + Duration::seconds(1)),
        )
        .await
        .unwrap();

    // Populate Bob in tenant-a and tenant-c to prove zero cross-person / cross-org leakage.
    env.pg
        .rename(bob.person_id, "Bob Private Stranger", now)
        .await
        .unwrap();
    env.pg
        .add_member(
            bob.person_id,
            NewMembership {
                tenant_id: tenant_c,
                requires_second_factor: false,
                role: None,
            },
            now,
        )
        .await
        .unwrap();
    env.pg
        .link_external(
            PersonHere {
                person_id: bob.person_id,
                tenant_id: tenant_a,
                session: None,
            },
            &ExternalAccount {
                provider_kind: OAuthProviderKind::GitHub,
                issuer: "https://github.com".to_owned(),
                subject: "github-bob-private-42".to_owned(),
            },
            &Occasion::at(now),
        )
        .await
        .unwrap();
    env.pg
        .add_passkey(
            PasskeyRecord {
                id: Uuid::now_v7(),
                person_id: bob.person_id,
                rp_id: "oxi.ai".to_owned(),
                credential_id: "bob-cred-id".to_owned(),
                credential_json: serde_json::json!({ "k": "bob-raw-key" }),
                sign_count: 1,
                backup_eligible: false,
                backup_state: false,
                label: "Bob's Secret Key".to_owned(),
                created_at: now,
                last_used_at: None,
                revoked_at: None,
            },
            &Occasion::at(now),
        )
        .await
        .unwrap();
    let _bob_session = sign_in(&env.app, tenant_a, bob_email, PASSWORD).await;

    // 1. Unauthenticated -> 401.
    let (st, _, _) = send_get(&env.app, "/v1/auth/privacy/export", &[]).await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // 2. M2M service token -> 403 interactive_principal_required.
    let service_bearer = m2m_token(&env, tenant_a, "export-probe-svc").await;
    let (st, _, err) = send_get(
        &env.app,
        "/v1/auth/privacy/export",
        &[(AUTHORIZATION.as_str(), &service_bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{err}");
    assert_eq!(err["error"], "interactive_principal_required");

    // 3. Stale session (past `step_up_max_age`) -> 403 step_up_required!
    let (alice_totp, alice_recovery, alice_old_bearer) = enroll_totp(&env, tenant_a, ALICE).await;
    // Add Alice's passkey after enrolling TOTP so TOTP enrollment uses Alice's initial password session.
    let passkey_raw_secret = "SUPER_SECRET_WEBAUTHN_COSE_KEY_MATERIAL_DO_NOT_EXPORT";
    let passkey_cred_id = "CREDENTIAL_ID_BLOB_DO_NOT_EXPORT";
    let alice_pk_now = env.clock.now();
    env.pg
        .add_passkey(
            PasskeyRecord {
                id: Uuid::now_v7(),
                person_id: alice.person_id,
                rp_id: "oxi.ai".to_owned(),
                credential_id: passkey_cred_id.to_owned(),
                credential_json: serde_json::json!({ "secret_cose": passkey_raw_secret }),
                sign_count: 3,
                backup_eligible: true,
                backup_state: true,
                label: "Alice's MacBook".to_owned(),
                created_at: alice_pk_now,
                last_used_at: None,
                revoked_at: None,
            },
            &Occasion::at(alice_pk_now),
        )
        .await
        .unwrap();
    // Log out all of Alice's prior sessions so we also verify revoked sessions are excluded!
    let (st, _, _) = send_json(
        &env.app,
        "POST",
        "/v1/auth/logout",
        &[(AUTHORIZATION.as_str(), &alice_old_bearer)],
        serde_json::json!({ "revoke_all_sessions": true }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Grab an app session with refresh token so we can test staleness cleanly via refresh.
    let stale_email = "stale.export@example.test";
    let _stale_member = env
        .member(tenant_a, stale_email, Some(PASSWORD), None, false)
        .await;
    let (st, _, stale_login) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": stale_email,
            "password": PASSWORD,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "stale login failed: {stale_login}");
    env.clock.advance(Duration::minutes(6));
    let (st, _, refreshed) = send_json(
        &env.app,
        "POST",
        "/v1/auth/refresh",
        &[],
        serde_json::json!({ "refresh_token": stale_login["refresh_token"] }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "refresh failed: {refreshed}");
    let stale_bearer = format!("Bearer {}", refreshed["access_token"].as_str().unwrap());
    let (st, _, err) = send_get(
        &env.app,
        "/v1/auth/privacy/export",
        &[(AUTHORIZATION.as_str(), &stale_bearer)],
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "stale session must be denied: {err}"
    );
    assert_eq!(err["error"], "step_up_required");

    // 4. Freshly authenticated Alice (with TOTP) succeeds!
    env.clock.advance(Duration::seconds(31));
    let (st, _, challenge) = send_json(
        &env.app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant_a,
            "identifier": ALICE,
            "password": PASSWORD,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{challenge}");
    let totp_code = env
        .state
        .totp()
        .generate_code(&alice_totp, env.clock.now())
        .unwrap();
    let (st, _, mfa_done) = send_json(
        &env.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({
            "mfa_challenge_id": challenge["mfa_challenge_id"],
            "code": totp_code,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{mfa_done}");
    let alice_access = mfa_done["access_token"].as_str().unwrap().to_owned();
    let alice_refresh = mfa_done["refresh_token"].as_str().unwrap().to_owned();
    let alice_session_id = mfa_done["session_id"].as_str().unwrap().to_owned();
    let alice_bearer = format!("Bearer {alice_access}");

    let (st, headers, export) = send_get(
        &env.app,
        "/v1/auth/privacy/export",
        &[(AUTHORIZATION.as_str(), &alice_bearer)],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "export failed: {export}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");

    // Profile
    assert_eq!(export["profile"]["person_id"], alice.person_id.to_string());
    assert_eq!(export["profile"]["status"], "active");
    assert_eq!(export["profile"]["display_name"], "Alice Export");
    assert_eq!(export["profile"]["locale"], "ru");
    assert!(export["profile"]["created_at"].is_string());

    // Contacts (email + phone)
    let contacts = export["contacts"].as_array().unwrap();
    assert_eq!(contacts.len(), 2, "{contacts:?}");
    assert!(
        contacts
            .iter()
            .any(|c| c["value"] == ALICE && c["kind"] == "email")
    );
    assert!(
        contacts
            .iter()
            .any(|c| c["value"] == "+12025550106" && c["kind"] == "phone")
    );

    // Memberships: ONLY tenant-a and tenant-b (never tenant-c!)
    let memberships = export["memberships"].as_array().unwrap();
    let member_tenants: BTreeSet<String> = memberships
        .iter()
        .map(|m| m["tenant_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        member_tenants,
        BTreeSet::from([tenant_a.to_string(), tenant_b.to_string()])
    );

    // Consents
    let consents = export["consents"].as_array().unwrap();
    assert_eq!(consents.len(), 2, "{consents:?}");
    assert!(consents.iter().any(|c| c["code"] == "privacy_policy"));
    assert!(
        consents.iter().any(|c| {
            c["code"] == "library_rules" && c["organization_id"] == tenant_a.to_string()
        })
    );

    // Active sessions (metadata only; revoked sessions excluded; contains only Alice's live session)
    let sessions = export["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1, "{sessions:?}");
    assert_eq!(sessions[0]["session_id"], alice_session_id);
    assert_eq!(sessions[0]["tenant_id"], tenant_a.to_string());
    for s in sessions {
        assert!(s.get("refresh_salt").is_none());
        assert!(s.get("refresh_token").is_none());
        assert!(s.get("sender_binding_hash").is_none());
    }

    // External identities (Alice's Google and GenericOidc; DB `"oidc"` serializes as `"generic_oidc"`).
    let externals = export["external_identities"].as_array().unwrap();
    assert_eq!(externals.len(), 2, "{externals:?}");
    assert_eq!(externals[0]["provider_kind"], "google");
    assert_eq!(externals[0]["subject"], "google-alice-export-99");
    assert_eq!(externals[1]["provider_kind"], "generic_oidc");
    assert_eq!(externals[1]["subject"], "oidc-alice-export-100");

    // Passkeys (label & metadata only, zero raw key JSON or credential ID)
    let passkeys = export["passkeys"].as_array().unwrap();
    assert_eq!(passkeys.len(), 1, "{passkeys:?}");
    assert_eq!(passkeys[0]["label"], "Alice's MacBook");
    assert_eq!(passkeys[0]["rp_id"], "oxi.ai");
    assert_eq!(passkeys[0]["backup_eligible"], true);
    assert_eq!(passkeys[0]["backup_state"], true);

    // Strict zero-secret & zero-cross-tenant / zero-other-person leakage check on full raw JSON!
    let raw = serde_json::to_string(&export).unwrap();
    let totp_b32 = alice_totp.to_base32().expose_secret().to_owned();
    for forbidden in [
        "$argon2",
        PASSWORD,
        totp_b32.as_str(),
        alice_access.as_str(),
        alice_refresh.as_str(),
        "oxi_rt_",
        "refresh_salt",
        "sender_binding_hash",
        "credential_json",
        "credential_id",
        passkey_raw_secret,
        passkey_cred_id,
        &tenant_c.to_string(),
        &bob.person_id.to_string(),
        bob_email,
        "Bob Private Stranger",
        "github-bob-private-42",
        "Bob's Secret Key",
    ] {
        assert!(
            !raw.contains(forbidden),
            "export leaked forbidden value `{forbidden}` in: {raw}"
        );
    }
    for code in &alice_recovery {
        assert!(!raw.contains(code), "export leaked recovery code in: {raw}");
    }

    // Audit log recorded `auth.personal_data_exported` with Alice's actor & session!
    let audit_rows = env
        .pg
        .read_audit(tenant_a, AuditQuery::new(AuditAbout::Everything, 100))
        .await
        .unwrap();
    let expected_sid = Uuid::parse_str(&alice_session_id).unwrap();
    assert!(
        audit_rows.iter().any(|r| {
            r.action == "auth.personal_data_exported"
                && r.actor_kind == "person"
                && r.actor_id == Some(alice.person_id)
                && r.session_id == Some(expected_sid)
        }),
        "expected auth.personal_data_exported in audit_log: {audit_rows:?}"
    );
}

#[tokio::test]
async fn cancel_erasure_recovery_code_bypasses_totp_lockout_and_reopens_unknown_devices() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("cancel-recovery-org").await;
    let _alice = env.alice(tenant).await;
    let bob_email = "bob.recovery-cancel@example.test";
    let bob = env
        .member(tenant, bob_email, Some(PASSWORD), None, false)
        .await;

    let strict = RateLimitPolicy::new(5, 900).unwrap();
    let net = RateLimitPolicy::new(200, 900).unwrap();
    let app =
        env.app_with(|b| b.second_factor_limits(GuessLimits::new(strict, strict, net, 3).unwrap()));

    let (bob_totp, bob_recovery, bob_bearer) = enroll_totp(&env, tenant, bob_email).await;
    let (st, _, asked) = send_json(
        &app,
        "POST",
        "/v1/auth/privacy/erasure",
        &[(AUTHORIZATION.as_str(), &bob_bearer)],
        serde_json::json!({ "grace_secs": 3600 }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{asked}");
    let erasure_id = Uuid::parse_str(asked["erasure_id"].as_str().unwrap()).unwrap();
    let cancel_path = format!("/v1/auth/privacy/erasure/{erasure_id}/cancel");

    // Exhaust TOTP unknown-device failure lockout (3 wrong codes -> 4th is locked).
    for _ in 0..3 {
        let (st, _, err) = send_json(
            &app,
            "POST",
            &cancel_path,
            &[],
            serde_json::json!({
                "tenant_id": tenant,
                "identifier": bob_email,
                "password": PASSWORD,
                "totp_code": "000000",
            }),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{err}");
    }
    let (st, _, locked_err) = send_json(
        &app,
        "POST",
        &cancel_path,
        &[],
        serde_json::json!({
            "tenant_id": tenant,
            "identifier": bob_email,
            "password": PASSWORD,
            "totp_code": "000000",
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "TOTP unknown devices must lock after 3 failures: {locked_err}"
    );
    assert_eq!(locked_err["error"], "second_factor_locked");

    // Immediately (same instant), a 128-bit recovery code bypasses the TOTP lockout, cancels the
    // erasure, AND reopens unknown devices for second-factor sign-in.
    let (st, _, cancelled) = send_json(
        &app,
        "POST",
        &cancel_path,
        &[],
        serde_json::json!({
            "tenant_id": tenant,
            "identifier": bob_email,
            "password": PASSWORD,
            "recovery_code": bob_recovery[0],
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "recovery code must bypass TOTP lockout when cancelling erasure: {cancelled}"
    );
    assert_eq!(cancelled["stage"], "came_back");
    assert_eq!(
        env.pg
            .find_person(bob.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Active
    );

    // Verify unknown devices are reopened for GuessMethod::SecondFactor: Bob signs in from a fresh
    // unknown device with password + live TOTP without hitting second_factor_locked.
    env.clock.advance(Duration::seconds(31));
    let (st, _, challenge) = send_json(
        &app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({
            "tenant_id": tenant,
            "identifier": bob_email,
            "password": PASSWORD,
            "client": "app",
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{challenge}");
    let live_code = env
        .state
        .totp()
        .generate_code(&bob_totp, env.clock.now())
        .unwrap();
    let (st, _, completed) = send_json(
        &app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        serde_json::json!({
            "mfa_challenge_id": challenge["mfa_challenge_id"],
            "code": live_code,
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "unknown devices must be reopened after successful recovery cancel: {completed}"
    );
}

#[tokio::test]
async fn cancel_erasure_enforces_password_rule_and_blocks_password_only_when_passkey_or_second_step_required()
 {
    let env = TestEnv::start().await;
    let tenant = env.tenant("cancel-policy-org").await;
    let _alice = env.alice(tenant).await;
    let now = env.clock.now();

    // 1. Account with an active passkey (and NO TOTP) cannot be cancelled with password alone.
    let carol_email = "carol.passkey@example.test";
    let carol = env
        .member(tenant, carol_email, Some(PASSWORD), None, false)
        .await;
    env.pg
        .add_passkey(
            PasskeyRecord {
                id: Uuid::now_v7(),
                person_id: carol.person_id,
                rp_id: "oxi.ai".to_owned(),
                credential_id: "carol-passkey-id".to_owned(),
                credential_json: serde_json::json!({ "k": "carol-pk" }),
                sign_count: 1,
                backup_eligible: true,
                backup_state: false,
                label: "Carol Key".to_owned(),
                created_at: now,
                last_used_at: None,
                revoked_at: None,
            },
            &Occasion::at(now),
        )
        .await
        .unwrap();
    let carol_erasure = Uuid::new_v4();
    env.pg
        .request_erasure(
            ErasureAsk {
                id: carol_erasure,
                person: carol.person_id,
                by: By::Operator,
                grace: Grace::Lasts(Duration::hours(24)),
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();

    let (st, _, err) = send_json(
        &env.app,
        "POST",
        &format!("/v1/auth/privacy/erasure/{carol_erasure}/cancel"),
        &[],
        serde_json::json!({
            "tenant_id": tenant,
            "identifier": carol_email,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "passkey-protected account must refuse password-only cancel: {err}"
    );
    assert_eq!(err["error"], "step_up_required");
    assert_eq!(
        env.pg
            .find_person(carol.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Leaving
    );

    // 2. Membership with `requires_second_factor = true` (and NO TOTP) refuses password-only cancel.
    let dave_email = "dave.mfa-req@example.test";
    let dave = env
        .member(tenant, dave_email, Some(PASSWORD), None, true)
        .await;
    let dave_erasure = Uuid::new_v4();
    env.pg
        .request_erasure(
            ErasureAsk {
                id: dave_erasure,
                person: dave.person_id,
                by: By::Operator,
                grace: Grace::Lasts(Duration::hours(24)),
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();

    let (st, _, err) = send_json(
        &env.app,
        "POST",
        &format!("/v1/auth/privacy/erasure/{dave_erasure}/cancel"),
        &[],
        serde_json::json!({
            "tenant_id": tenant,
            "identifier": dave_email,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "second-factor-required member must refuse password-only cancel: {err}"
    );
    assert_eq!(err["error"], "step_up_required");
    assert_eq!(
        env.pg
            .find_person(dave.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Leaving
    );

    // 3. Disabling `FirstStep::Password` in `SignInRules` refuses password cancel with `way_turned_off`.
    let eve_email = "eve.no-pwd@example.test";
    let eve = env
        .member(tenant, eve_email, Some(PASSWORD), None, false)
        .await;
    let eve_erasure = Uuid::new_v4();
    env.pg
        .request_erasure(
            ErasureAsk {
                id: eve_erasure,
                person: eve.person_id,
                by: By::Operator,
                grace: Grace::Lasts(Duration::hours(24)),
                due_by: None,
            },
            now,
        )
        .await
        .unwrap();
    let no_pwd_app = env.app_with(|b| {
        b.sign_in_rules(SignInRules {
            ways: vec![FirstStep::EmailCode, FirstStep::Passkey],
            ..SignInRules::default()
        })
    });
    let (st, _, err) = send_json(
        &no_pwd_app,
        "POST",
        &format!("/v1/auth/privacy/erasure/{eve_erasure}/cancel"),
        &[],
        serde_json::json!({
            "tenant_id": tenant,
            "identifier": eve_email,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "disabled password sign-in must refuse password cancel: {err}"
    );
    assert_eq!(err["error"], "way_turned_off");
    assert_eq!(
        env.pg
            .find_person(eve.person_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        PersonStatus::Leaving
    );
}

#[tokio::test]
async fn personal_data_export_bounds_large_collections_to_max_export_items() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("export-bounds-org").await;
    let alice = env.alice(tenant).await;
    let start = env.clock.now();
    let bulk_count = i64::try_from(MAX_EXPORT_ITEMS + 20).unwrap();
    let salt = [0xCD_u8; 32];

    // Seed > MAX_EXPORT_ITEMS older active sessions and > MAX_EXPORT_ITEMS external identities.
    env.execute_as_identity(
        sqlx::query(
            r#"
            INSERT INTO session (
                id, tenant_id, place_id, membership_id, person_id, origin, platform, client_id,
                person_epoch, membership_epoch, methods, authenticated_at, confirmed_at,
                refresh_salt, refresh_counter, refresh_retries, rotated_at, created_at,
                last_seen_at, idle_expires_at, expires_at
            )
            SELECT uuidv7(), $1, $1, $2, $3, 'https://auth.example.test', 'browser',
                   'bulk-' || lpad(i::text, 4, '0'),
                   $4, $5, ARRAY['pwd']::text[],
                   $6 + make_interval(secs => i),
                   $6 + make_interval(secs => i),
                   $7, 1, 0,
                   $6 + make_interval(secs => i),
                   $6 + make_interval(secs => i),
                   $6 + make_interval(secs => i),
                   $8, $9
            FROM generate_series(0, $10 - 1) AS i
            "#,
        )
        .bind(tenant)
        .bind(alice.membership_id)
        .bind(alice.person_id)
        .bind(i64::try_from(alice.person_epoch).unwrap())
        .bind(i64::try_from(alice.session_epoch).unwrap())
        .bind(start)
        .bind(salt.as_slice())
        .bind(start + Duration::days(7))
        .bind(start + Duration::days(30))
        .bind(bulk_count),
    )
    .await
    .unwrap();

    env.execute_as_identity(
        sqlx::query(
            r#"
            INSERT INTO external_identity (id, person_id, provider_kind, issuer, subject, use, linked_at)
            SELECT uuidv7(), $1, 'oidc', 'https://bulk.example', 'bulk-ext-' || lpad(i::text, 4, '0'),
                   'sign_in', $2 + make_interval(secs => i)
            FROM generate_series(0, $3 - 1) AS i
            "#,
        )
        .bind(alice.person_id)
        .bind(start)
        .bind(bulk_count),
    )
    .await
    .unwrap();

    // Advance past all bulk timestamps so Alice's live session is strictly the newest.
    env.clock.advance(Duration::seconds(bulk_count + 10));
    let current = sign_in(&env.app, tenant, ALICE, PASSWORD).await;

    let (st, headers, export) = send_get(
        &env.app,
        "/v1/auth/privacy/export",
        &[(AUTHORIZATION.as_str(), current.bearer.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "export failed: {export}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");

    let sessions = export["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), MAX_EXPORT_ITEMS);
    assert_eq!(
        sessions[0]["session_id"], current.session_id,
        "newest current session must appear first in bounded export"
    );

    let externals = export["external_identities"].as_array().unwrap();
    assert_eq!(externals.len(), MAX_EXPORT_ITEMS);
    assert_eq!(externals[0]["subject"], "bulk-ext-0000");
    assert_eq!(
        externals[MAX_EXPORT_ITEMS - 1]["subject"],
        format!("bulk-ext-{:04}", MAX_EXPORT_ITEMS - 1)
    );
}
