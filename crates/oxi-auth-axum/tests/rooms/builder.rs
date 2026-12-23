//! What a project gets from the builder without asking for anything.

use std::sync::{Arc, RwLock};

use axum::http::StatusCode;
use chrono::Duration;
use oxi_auth_axum::{
    AuthBuilder, AuthRouterState, AuthSetup, PreflightStatus, Sites, build_router,
};
use oxi_auth_core::consent::{Demand, DocumentKey, WithdrawalRule};
use oxi_auth_core::keys::{
    Ed25519KeyPair, Ed25519KeyRing, KeyDomain, KeyRings, KeyState, SigningAlgorithm, SigningKeyPair,
};
use oxi_auth_core::letters::Occasion;
use oxi_auth_core::people::PeopleRules;
use oxi_auth_core::ports::{
    ConsentPolicy, FactorStore, PersonFinder, Representation, SigningKeyMetadata, TypedName,
};
use oxi_auth_core::rate_limit::RateLimitPolicy;
use oxi_auth_core::secret::{SealingKey, SealingKeyRing, SecretString};
use oxi_auth_core::sign_in::{FirstStep, SignInRules};
use oxi_auth_core::totp::{PendingTotpEnrollment, TotpAlgorithm, TotpSecret};
use oxi_auth_core::{AuthError, AuthResult, Clock};
use oxi_auth_pg::PgAuthStore;
use oxi_auth_providers::{PasskeyConfig, StandardProviders};
use uuid::Uuid;

use crate::support::{
    ALICE, LogCapture, PASSWORD, TestEnv, listen, mail_over_resend, send_get, send_json, sign_in,
};

const ADDRESS: &str = "https://one.example/auth/people";

fn ring(kid: &str, domain: KeyDomain) -> Arc<RwLock<Ed25519KeyRing>> {
    let key = Ed25519KeyPair::from_seed(kid, domain, [7; 32]).unwrap();
    Arc::new(RwLock::new(Ed25519KeyRing::new(key)))
}

fn keys(access: &str, id: &str) -> Result<KeyRings, AuthError> {
    let secret = |id, byte| {
        let key = SealingKey::from_bytes(id, [byte; 32]).unwrap();
        Arc::new(RwLock::new(SealingKeyRing::new(key)))
    };
    KeyRings::new(
        ring(access, KeyDomain::AccessJwt),
        ring(id, KeyDomain::IdJwt),
        secret("seal", 8),
        secret("refresh", 9),
    )
}

fn unconfigured(env: &TestEnv, salt: &str) -> AuthBuilder<PgAuthStore, StandardProviders> {
    let passkeys = PasskeyConfig::new("one.example", "https://one.example", "One").unwrap();
    AuthRouterState::builder(AuthSetup {
        store: env.pg.clone(),
        providers: StandardProviders::new(&passkeys).unwrap(),
        keys: keys("access", "id").unwrap(),
        pseudonym_salt: SecretString::new(salt),
        password_gate: env.state.password_gate().clone(),
        public_base_url: ADDRESS.to_owned(),
        sites: Sites::single(ADDRESS).unwrap(),
        title: "One".to_owned(),
        session_cookie: "__Host-one".to_owned(),
        phone_country: "KZ".parse().unwrap(),
    })
}

const SALT: &str = "sixteen characters";

#[tokio::test]
async fn a_person_signs_in_with_nothing_but_the_required() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("one").await;
    env.alice(tenant).await;
    let state = builder(&env, SALT)
        .clock(Arc::new(env.clock.clone()))
        .build()
        .unwrap();
    // Nobody is trusted and nothing is shared before the project says so.
    assert_eq!(state.jwt().issuer(), ADDRESS);
    assert_eq!(state.jwt().audience(), ADDRESS);
    assert_eq!(state.deployment_realm(), ADDRESS);
    assert!(state.trusted_proxies().is_empty());
    assert!(state.oauth_provider_ids().next().is_none());
    assert!(state.telegram_bot_ids().next().is_none());
    assert!(state.bff_key_ids().next().is_none());
    assert!(!state.has_mail_sender());
    assert_eq!(state.refresh_cookie().name(), "__Host-one");

    let app = build_router(state);
    let session = sign_in(&app, tenant, ALICE, PASSWORD).await;
    let bearer = [("authorization", session.bearer.as_str())];
    let (status, _, me) = send_get(&app, "/v1/auth/me", &bearer).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    // Without a sender the answer is an error and never a letter that got lost.
    let start = serde_json::json!({
        "tenant_id": tenant, "email": ALICE, "purpose": "sign_in",
    });
    let (status, _, _) = send_json(&app, "POST", "/v1/auth/email-otp/start", &[], start).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn settings_that_cannot_be_safe_are_refused() {
    let env = TestEnv::start().await;
    let refused = |builder: AuthBuilder<PgAuthStore, StandardProviders>| {
        matches!(builder.build(), Err(AuthError::InvalidConfig(_)))
    };
    let ready = || builder(&env, SALT);
    assert!(!refused(ready()));
    assert!(refused(builder(&env, "too short")));
    assert!(refused(ready().access_token_ttl(Duration::hours(2))));
    assert!(refused(ready().sign_in_rules(SignInRules {
        ways: Vec::new(),
        ..SignInRules::default()
    })));
    assert!(refused(ready().access_token_ttl(Duration::zero())));
    let day = Duration::days(1);
    assert!(refused(ready().session_length(Duration::seconds(1), day)));
    assert!(refused(ready().session_length(day, Duration::seconds(1))));
    assert!(refused(ready().session_length(day, Duration::days(366))));
    assert!(refused(
        ready().session_length(Duration::days(366), Duration::days(366))
    ));
    assert!(refused(ready().session_length(Duration::days(400), day)));
    assert!(refused(ready().session_length(day, Duration::days(400))));
    assert!(refused(
        ready().session_length(Duration::MAX, Duration::MAX)
    ));
    assert!(refused(ready().deployment_realm("")));
    assert!(refused(ready().deployment_realm("   ")));
    assert!(refused(ready().deployment_realm(" padded-realm ")));
    assert!(refused(ready().deployment_realm("bad\nrealm")));
    assert!(refused(ready().own_name_rate_limit(RateLimitPolicy {
        max_requests: 0,
        window_secs: 900,
    })));
    assert!(refused(ready().own_name_network_limit(RateLimitPolicy {
        max_requests: 300,
        window_secs: 0,
    })));

    // Masked email without tells_unknown_address must refuse to start.
    assert!(refused(ready().people_rules(PeopleRules {
        shows_masked_email: true,
        ..PeopleRules::default()
    })));
    assert!(!refused(ready().people_rules(PeopleRules {
        tells_unknown_address: true,
        shows_masked_email: true,
        ..PeopleRules::default()
    })));

    // FirstStep::Own requires both a person_finder and FirstStep::EmailCode; a finder requires Own.
    struct EmptyFinder;
    impl PersonFinder for EmptyFinder {
        async fn find(
            &self,
            _tenant_id: uuid::Uuid,
            _name: &TypedName,
        ) -> oxi_auth_core::AuthResult<Option<uuid::Uuid>> {
            Ok(None)
        }
    }
    let own_and_code = SignInRules {
        ways: vec![FirstStep::Own, FirstStep::EmailCode, FirstStep::Password],
        ..SignInRules::default()
    };
    let own_without_code = SignInRules {
        ways: vec![FirstStep::Own, FirstStep::Password],
        ..SignInRules::default()
    };
    assert!(refused(ready().sign_in_rules(own_and_code.clone())));
    assert!(refused(ready().person_finder("card", EmptyFinder)));
    assert!(refused(
        ready()
            .sign_in_rules(own_without_code)
            .person_finder("card", EmptyFinder)
    ));
    for bad_way in ["", "a/b", "a:b", "Card", "card 1"] {
        assert!(
            refused(
                ready()
                    .sign_in_rules(own_and_code.clone())
                    .person_finder(bad_way, EmptyFinder)
            ),
            "way '{bad_way}' must be refused"
        );
    }
    assert!(!refused(
        ready()
            .sign_in_rules(own_and_code)
            .person_finder("card", EmptyFinder)
            .own_name_rate_limit(RateLimitPolicy::new(10, 900).unwrap())
            .own_name_network_limit(RateLimitPolicy::new(300, 900).unwrap())
    ));
}

/// A policy of a project that differs from none at all in one answer.
struct Documents;

impl ConsentPolicy for Documents {
    async fn demands(&self, _: Option<Uuid>, _: Uuid) -> AuthResult<Vec<Demand>> {
        Ok(Vec::new())
    }

    async fn withdrawal_rule(&self, _: Uuid, _: &DocumentKey) -> AuthResult<WithdrawalRule> {
        Ok(WithdrawalRule::Mandatory)
    }

    async fn representation(&self, _: Uuid, _: Uuid) -> AuthResult<Option<Representation>> {
        Ok(None)
    }

    fn early_consents_wait(&self) -> Duration {
        Duration::minutes(7)
    }
}

#[tokio::test]
async fn documents_are_asked_for_only_by_the_policy_of_the_project() {
    let env = TestEnv::start().await;
    let silent = builder(&env, SALT).build().unwrap();
    let demands = silent.consent_policy().demands(None, Uuid::nil()).await;
    assert_eq!(demands.unwrap(), []);
    let named = builder(&env, SALT)
        .consent_policy(Documents)
        .build()
        .unwrap();
    let wait = named.consent_policy().early_consents_wait();
    assert_eq!(wait, Duration::minutes(7));
}

/// Every field of `AuthRouterState` stays closed (`pub(crate)` or private), so adding new
/// configuration or ports after `0.2.0` can never break downstream projects.
#[test]
fn auth_router_state_has_no_public_fields() {
    let source = include_str!("../../src/state.rs");
    let (_, after_head) = source
        .split_once("pub struct AuthRouterState {")
        .expect("AuthRouterState struct definition");
    let (body, _) = after_head
        .split_once("\n}")
        .expect("AuthRouterState closing brace");

    let mut field_count = 0usize;
    let mut public_fields = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        field_count += 1;
        if trimmed.starts_with("pub ") {
            public_fields.push(trimmed.to_owned());
        }
    }

    assert!(field_count > 20, "expected AuthRouterState fields");
    assert!(
        public_fields.is_empty(),
        "AuthRouterState must not expose bare `pub` fields: {public_fields:?}"
    );
}

/// The database keeps the names of all keys in one list. The mistake is named before it gets there.
#[test]
fn one_name_for_two_keys_is_refused() {
    assert!(keys("access", "id").is_ok());
    let Err(AuthError::KeyRotationMismatch(text)) = keys("first", "first") else {
        panic!("two keys share a name");
    };
    assert_eq!(
        text,
        "kid 'first' is used for access tokens and for ID tokens"
    );
}

#[tokio::test]
async fn builder_warns_when_mail_sender_or_trusted_proxies_are_missing_and_stays_quiet_when_set() {
    let env = TestEnv::start().await;

    let log = LogCapture::default();
    let listening = listen(&log);
    builder(&env, SALT).build().unwrap();
    drop(listening);
    let lines = log.lines().join("\n");
    assert!(
        lines.contains("no mail sender"),
        "expected mail_not_configured warning: {lines}"
    );
    assert!(
        lines.contains("no trusted proxies"),
        "expected trusted_proxies_empty warning: {lines}"
    );

    let log = LogCapture::default();
    let listening = listen(&log);
    builder(&env, SALT)
        .mail_sender(mail_over_resend(&env.ext_server.uri(), &[]))
        .trusted_proxies(vec!["127.0.0.1/32".parse().unwrap()])
        .build()
        .unwrap();
    drop(listening);
    let lines = log.lines().join("\n");
    assert!(
        !lines.contains("no mail sender"),
        "unexpected mail_not_configured warning: {lines}"
    );
    assert!(
        !lines.contains("no trusted proxies"),
        "unexpected trusted_proxies_empty warning: {lines}"
    );
}

#[tokio::test]
async fn auth_builder_and_state_preflight_verify_config_cookie_budget_ports_db_and_totp() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("preflight-org").await;
    let alice = env.alice(tenant).await;

    let find = |report: &oxi_auth_axum::PreflightReport, id: &str| {
        report
            .checks
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("missing preflight check `{id}` in {report:?}"))
            .clone()
    };

    // 1. Healthy builder passes preflight (Warn on missing mail sender still leaves ok == true).
    let healthy_builder = builder(&env, SALT)
        .clock(Arc::new(env.clock.clone()))
        .mail_sender(mail_over_resend(&env.ext_server.uri(), &[]));
    let report = healthy_builder.preflight().await;
    assert!(report.ok, "expected healthy preflight ok: {report:?}");
    for expected_id in [
        "deployment_realm",
        "pseudonym_salt",
        "token_and_session_ttls",
        "signing_key_rings",
        "cookie_budget",
        "sign_in_rules",
        "database_and_migrations",
        "erasure_readiness",
        "sealed_totp_samples",
    ] {
        assert_eq!(
            find(&report, expected_id).status,
            PreflightStatus::Pass,
            "expected {expected_id} to Pass: {report:?}"
        );
    }
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains(SALT), "preflight JSON leaked salt: {json}");
    assert!(
        !format!("{report:?}").contains(SALT),
        "preflight Debug leaked salt"
    );

    // 2. Built AuthRouterState::preflight() also succeeds cleanly.
    let state = healthy_builder.build().unwrap();
    let state_report = state.preflight().await;
    assert!(
        state_report.ok,
        "expected state preflight ok: {state_report:?}"
    );

    // 3. Invalid deployment_realm fails deployment_realm + skips sealed_totp_samples cleanly.
    let bad_realm = builder(&env, SALT)
        .deployment_realm(" bad\nrealm ")
        .preflight()
        .await;
    assert!(!bad_realm.ok);
    assert_eq!(
        find(&bad_realm, "deployment_realm").status,
        PreflightStatus::Fail
    );
    assert_eq!(
        find(&bad_realm, "deployment_realm").code,
        "invalid_deployment_realm"
    );

    // 4. FirstStep::Own without PersonFinder fails sign_in_rules.
    let missing_finder = builder(&env, SALT)
        .sign_in_rules(SignInRules {
            ways: vec![FirstStep::Own, FirstStep::EmailCode, FirstStep::Password],
            ..SignInRules::default()
        })
        .preflight()
        .await;
    assert!(!missing_finder.ok);
    assert_eq!(
        find(&missing_finder, "sign_in_rules").status,
        PreflightStatus::Fail
    );
    assert_eq!(
        find(&missing_finder, "sign_in_rules").code,
        "missing_person_finder"
    );

    // 5. FirstStep::PhoneCode without PhoneSender fails sign_in_rules.
    let missing_phone = builder(&env, SALT)
        .sign_in_rules(SignInRules {
            ways: vec![FirstStep::PhoneCode, FirstStep::Password],
            ..SignInRules::default()
        })
        .preflight()
        .await;
    assert!(!missing_phone.ok);
    assert_eq!(
        find(&missing_phone, "sign_in_rules").status,
        PreflightStatus::Fail
    );
    assert_eq!(
        find(&missing_phone, "sign_in_rules").code,
        "missing_phone_sender"
    );

    // 6. Oversized issuer (> 4096 B worst-case browser cookie) fails cookie_budget.
    let huge_issuer = format!("https://auth.example.org/{}", "a".repeat(3000));
    let huge_cookie = builder(&env, SALT).issuer(&huge_issuer).preflight().await;
    assert!(!huge_cookie.ok);
    assert_eq!(
        find(&huge_cookie, "cookie_budget").status,
        PreflightStatus::Fail
    );
    assert_eq!(
        find(&huge_cookie, "cookie_budget").code,
        "cookie_budget_exceeded"
    );
    assert!(
        !find(&huge_cookie, "cookie_budget")
            .remediation
            .contains(&"a".repeat(32))
    );

    // 7. Revoked signing key ring with no replacement fails signing_key_rings.
    let now = env.clock.now();
    let revoked_keys = keys("access-revoked", "id-ok").unwrap();
    assert!(
        revoked_keys
            .access()
            .write()
            .unwrap()
            .reconcile_persisted_metadata(&[SigningKeyMetadata {
                kid: "access-revoked".to_owned(),
                domain: KeyDomain::AccessJwt,
                public_x_b64: String::new(),
                state: KeyState::Revoked,
                set_generation: 2,
                created_at: now,
                promoted_at: None,
                retired_at: None,
                revoked_at: Some(now),
            }])
            .is_err()
    );
    let revoked_report = builder(&env, SALT).keys(revoked_keys).preflight().await;
    assert!(!revoked_report.ok);
    assert_eq!(
        find(&revoked_report, "signing_key_rings").status,
        PreflightStatus::Fail
    );
    assert_eq!(
        find(&revoked_report, "signing_key_rings").code,
        "missing_active_access_key"
    );

    // 8. Mismatched erasure_base_mark fails erasure_readiness.
    let wrong_mark = builder(&env, SALT)
        .erasure_base_mark(Uuid::now_v7())
        .preflight()
        .await;
    assert!(!wrong_mark.ok);
    assert_eq!(
        find(&wrong_mark, "erasure_readiness").status,
        PreflightStatus::Fail
    );
    assert_eq!(
        find(&wrong_mark, "erasure_readiness").code,
        "erasure_base_mark_mismatch"
    );

    // 9. Stored TOTP secret sealed under realm A fails sealed_totp_samples when builder uses realm B.
    let sealing_keys = keys("access", "id").unwrap();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    let envelope = secret
        .seal_at_rest(
            &sealing_keys.sealing().read().unwrap(),
            "realm-alpha",
            alice.person_id,
            1,
        )
        .unwrap();
    let enrollment_id = Uuid::now_v7();
    env.pg
        .stage_pending_totp(PendingTotpEnrollment {
            enrollment_id,
            person_id: alice.person_id,
            next_credential_version: 1,
            algorithm: TotpAlgorithm::Sha1,
            encrypted_seed: envelope,
            recovery_code_hashes: vec!["h1".to_owned()],
            created_at: now,
            expires_at: now + Duration::minutes(15),
        })
        .await
        .unwrap();
    env.pg
        .confirm_pending_totp(alice.person_id, enrollment_id, 1, &Occasion::at(now))
        .await
        .unwrap();

    let realm_ok = builder(&env, SALT)
        .keys(sealing_keys.clone())
        .deployment_realm("realm-alpha")
        .clock(Arc::new(env.clock.clone()))
        .preflight()
        .await;
    assert_eq!(
        find(&realm_ok, "sealed_totp_samples").status,
        PreflightStatus::Pass,
        "{realm_ok:?}"
    );

    let realm_mismatch = builder(&env, SALT)
        .keys(sealing_keys)
        .deployment_realm("realm-beta")
        .clock(Arc::new(env.clock.clone()))
        .preflight()
        .await;
    assert!(!realm_mismatch.ok);
    assert_eq!(
        find(&realm_mismatch, "sealed_totp_samples").status,
        PreflightStatus::Fail
    );
    assert_eq!(
        find(&realm_mismatch, "sealed_totp_samples").code,
        "unreadable_sealed_totp"
    );

    // 10. Out-of-range access token and session TTLs MUST fail preflight instead of clamping.
    let bad_access_ttl = builder(&env, SALT)
        .access_token_ttl(Duration::hours(2))
        .preflight()
        .await;
    assert!(!bad_access_ttl.ok);
    assert_eq!(
        find(&bad_access_ttl, "token_and_session_ttls").status,
        PreflightStatus::Fail
    );
    assert_eq!(
        find(&bad_access_ttl, "token_and_session_ttls").code,
        "invalid_access_token_ttl"
    );
    assert_eq!(
        find(&bad_access_ttl, "cookie_budget").status,
        PreflightStatus::Fail
    );
    assert_eq!(
        find(&bad_access_ttl, "cookie_budget").code,
        "invalid_access_token_ttl"
    );

    let zero_access_ttl = builder(&env, SALT)
        .access_token_ttl(Duration::zero())
        .preflight()
        .await;
    assert!(!zero_access_ttl.ok);
    assert_eq!(
        find(&zero_access_ttl, "token_and_session_ttls").code,
        "invalid_access_token_ttl"
    );

    let short_idle_ttl = builder(&env, SALT)
        .session_length(Duration::seconds(1), Duration::days(1))
        .preflight()
        .await;
    assert!(!short_idle_ttl.ok);
    assert_eq!(
        find(&short_idle_ttl, "token_and_session_ttls").status,
        PreflightStatus::Fail
    );
    assert_eq!(
        find(&short_idle_ttl, "token_and_session_ttls").code,
        "invalid_session_ttl"
    );

    let zero_cookie_ttl = builder(&env, SALT)
        .session_length(Duration::seconds(0), Duration::days(1))
        .preflight()
        .await;
    assert!(!zero_cookie_ttl.ok);
    assert_eq!(
        find(&zero_cookie_ttl, "token_and_session_ttls").code,
        "invalid_session_ttl"
    );
    assert_eq!(
        find(&zero_cookie_ttl, "cookie_budget").status,
        PreflightStatus::Fail
    );
    assert_eq!(
        find(&zero_cookie_ttl, "cookie_budget").code,
        "invalid_session_cookie_ttl"
    );

    let long_absolute_ttl = builder(&env, SALT)
        .session_length(Duration::days(1), Duration::days(366))
        .preflight()
        .await;
    assert!(!long_absolute_ttl.ok);
    assert_eq!(
        find(&long_absolute_ttl, "token_and_session_ttls").status,
        PreflightStatus::Fail
    );
    assert_eq!(
        find(&long_absolute_ttl, "token_and_session_ttls").code,
        "invalid_session_ttl"
    );
}

#[tokio::test]
async fn mldsa65_rejected_for_browser_cookie_transport_and_allowed_for_bearer_only() {
    use axum::http::header::{AUTHORIZATION, COOKIE, SET_COOKIE, WWW_AUTHENTICATE};
    use oxi_auth_core::dpop::DpopMode;

    let env = TestEnv::start().await;
    let tenant = env.tenant("cookie-pqc-org").await;
    env.alice(tenant).await;

    let make_keys = |kid: &str, alg: SigningAlgorithm| {
        let secret = |id, byte| {
            let key = SealingKey::from_bytes(id, [byte; 32]).unwrap();
            Arc::new(RwLock::new(SealingKeyRing::new(key)))
        };
        let access = SigningKeyPair::from_seed(kid, KeyDomain::AccessJwt, alg, [0x41; 32]).unwrap();
        let id = SigningKeyPair::from_seed("id-pqc", KeyDomain::IdJwt, alg, [0x42; 32]).unwrap();
        KeyRings::new(
            Arc::new(RwLock::new(Ed25519KeyRing::new(access))),
            Arc::new(RwLock::new(Ed25519KeyRing::new(id))),
            secret("seal", 8),
            secret("refresh", 9),
        )
        .unwrap()
    };

    // 1. ML-DSA-65 + browser access-token cookie MUST fail closed on build() AND preflight().
    let mldsa65_cookie_builder = builder(&env, SALT)
        .issuer("https://auth.example.test")
        .audience("oxi-api")
        .keys(make_keys("access-2026-12", SigningAlgorithm::MlDsa65))
        .access_token_cookie("__Host-oxi_access");
    let preflight_65 = mldsa65_cookie_builder.preflight().await;
    assert!(!preflight_65.ok, "{preflight_65:?}");
    assert_eq!(
        preflight_65
            .checks
            .iter()
            .find(|c| c.id == "cookie_budget")
            .unwrap()
            .code,
        "cookie_budget_exceeded"
    );
    let err = mldsa65_cookie_builder.build().unwrap_err();
    assert!(matches!(err, AuthError::InvalidConfig(_)), "{err}");

    // 2. Held/pending ML-DSA-65 (as loaded from KeyFile before DB sync) MUST also fail closed.
    let held_keys = make_keys("access-2026-12", SigningAlgorithm::MlDsa65);
    held_keys
        .access()
        .write()
        .unwrap()
        .hold_unconfirmed_signer();
    let err = builder(&env, SALT)
        .issuer("https://auth.example.test")
        .audience("oxi-api")
        .keys(held_keys)
        .access_token_cookie("__Host-oxi_access")
        .build()
        .unwrap_err();
    assert!(matches!(err, AuthError::InvalidConfig(_)), "{err}");

    // 3. ML-DSA-65 WITHOUT browser cookie transport (Bearer / DPoP headers only) MUST succeed
    //    in both build() and preflight()!
    let bearer_only_builder = builder(&env, SALT)
        .issuer("https://auth.example.test")
        .audience("oxi-api")
        .keys(make_keys("access-2026-12", SigningAlgorithm::MlDsa65));
    let preflight_bearer_65 = bearer_only_builder.preflight().await;
    assert!(preflight_bearer_65.ok, "{preflight_bearer_65:?}");
    let bearer_only = bearer_only_builder.build().unwrap();
    assert!(bearer_only.access_token_cookie().is_none());

    // 4. ML-DSA-44 + access_token_cookie with oversized issuer / audience / kid MUST fail closed
    //    on build() AND preflight() (never 500 at login time!).
    let oversized_44_builder = builder(&env, SALT)
        .issuer("https://auth.very-long-production-subdomain.example.org/tenant")
        .audience("oxi-api")
        .keys(make_keys("access-2026-12", SigningAlgorithm::MlDsa44))
        .access_token_cookie("__Host-oxi_access");
    let preflight_44_oversized = oversized_44_builder.preflight().await;
    assert!(!preflight_44_oversized.ok, "{preflight_44_oversized:?}");
    assert_eq!(
        preflight_44_oversized
            .checks
            .iter()
            .find(|c| c.id == "cookie_budget")
            .unwrap()
            .code,
        "cookie_budget_exceeded"
    );
    assert!(matches!(
        oversized_44_builder.build(),
        Err(AuthError::InvalidConfig(_))
    ));

    let oversized_kid_44 = builder(&env, SALT)
        .issuer("https://auth.example.test")
        .audience("oxi-api")
        .keys(make_keys(&"k".repeat(64), SigningAlgorithm::MlDsa44))
        .access_token_cookie("__Host-oxi_access");
    assert!(matches!(
        oversized_kid_44.build(),
        Err(AuthError::InvalidConfig(_))
    ));

    // 5. Compact ML-DSA-44 AND EdDSA with `--access-token-cookie`:
    //    - pass build() and preflight()
    //    - emit Set-Cookie: __Host-oxi_access=... (<= 4096 B)
    //    - authenticate GET /v1/auth/me with ONLY Cookie: __Host-oxi_access=... (no Authorization!)
    //    - reject oversized / quoted / backslash client_id with 400 BEFORE opening a session
    //    - keep strict Authorization priority and reject duplicate cookies
    for (label, alg) in [
        ("EdDSA", SigningAlgorithm::EdDsa),
        ("ML-DSA-44", SigningAlgorithm::MlDsa44),
    ] {
        let cookie_builder = builder(&env, SALT)
            .clock(Arc::new(env.clock.clone()))
            .issuer("https://auth.example.test")
            .audience("oxi-api")
            .keys(make_keys("access-2026-12", alg))
            .access_token_cookie("__Host-oxi_access");
        let pf = cookie_builder.preflight().await;
        assert!(pf.ok, "{label} preflight must pass: {pf:?}");
        let state = cookie_builder.build().unwrap();
        assert_eq!(
            state.access_token_cookie().unwrap().name(),
            "__Host-oxi_access"
        );
        let app = build_router(state);

        // Quotes and backslashes in client_id are refused with 400 before session creation.
        for bad_client_id in ["bad\"client", "bad\\client"] {
            let (st, _, err) = send_json(
                &app,
                "POST",
                "/v1/auth/login",
                &[],
                serde_json::json!({
                    "tenant_id": tenant,
                    "identifier": ALICE,
                    "password": PASSWORD,
                    "client_id": bad_client_id,
                }),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "{label} {bad_client_id}: {err}"
            );
            assert_eq!(err["error"], "invalid_request");
        }

        // Under ML-DSA-44 + access_token_cookie, a 128-byte client_id is rejected with 400 BEFORE
        // opening a session (never 500 invalid_cookie).
        if alg == SigningAlgorithm::MlDsa44 {
            let (st, _, err) = send_json(
                &app,
                "POST",
                "/v1/auth/login",
                &[],
                serde_json::json!({
                    "tenant_id": tenant,
                    "identifier": ALICE,
                    "password": PASSWORD,
                    "client_id": "c".repeat(128),
                }),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "ML-DSA-44 128B client_id: {err}"
            );
            assert_eq!(err["error"], "invalid_request");
        }

        let (st, hdrs, login_body) = send_json(
            &app,
            "POST",
            "/v1/auth/login",
            &[],
            serde_json::json!({
                "tenant_id": tenant,
                "identifier": ALICE,
                "password": PASSWORD,
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{label} login: {login_body}");
        let set_cookie = hdrs
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|raw| raw.starts_with("__Host-oxi_access="))
            .unwrap_or_else(|| panic!("{label}: missing __Host-oxi_access Set-Cookie"))
            .to_owned();
        assert!(
            set_cookie.len() <= oxi_auth_axum::MAX_BROWSER_COOKIE_BYTES,
            "{label}: cookie {} B exceeded 4096 B",
            set_cookie.len()
        );
        let cookie_pair = set_cookie.split(';').next().unwrap();

        // Cookie-only GET /v1/auth/me (NO Authorization header!) returns 200 OK.
        let (st, _, me) = send_get(&app, "/v1/auth/me", &[(COOKIE.as_str(), cookie_pair)]).await;
        assert_eq!(st, StatusCode::OK, "{label} cookie-only /me: {me}");
        assert_eq!(me["principal_kind"], "interactive");

        // Authorization takes strict priority: invalid Authorization + valid cookie fails with 401
        // instead of silently falling back to the cookie.
        let (st, _, err) = send_get(
            &app,
            "/v1/auth/me",
            &[
                (AUTHORIZATION.as_str(), "Bearer invalid.jwt.token"),
                (COOKIE.as_str(), cookie_pair),
            ],
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{label} auth priority: {err}");

        // Duplicate __Host-oxi_access cookies fail closed with 401.
        let dup_cookie = format!("{cookie_pair}; {cookie_pair}");
        let (st, _, err) = send_get(&app, "/v1/auth/me", &[(COOKIE.as_str(), &dup_cookie)]).await;
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "{label} duplicate cookie: {err}"
        );
    }

    // 6. DPoP-bound token (`cnf.jkt`) presented in access-token cookie MUST fail closed with
    //    401 `invalid_dpop_proof` + `WWW-Authenticate: DPoP` (cookie = Bearer-only transport!).
    let dpop_cookie_state = builder(&env, SALT)
        .clock(Arc::new(env.clock.clone()))
        .issuer("https://auth.example.test")
        .audience("oxi-api")
        .keys(make_keys("access-ed-dpop", SigningAlgorithm::EdDsa))
        .dpop_mode(DpopMode::Optional)
        .access_token_cookie("__Host-oxi_access")
        .build()
        .unwrap();
    let dpop_app = build_router(dpop_cookie_state);

    let dpop_key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
    let x = base64::Engine::encode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        dpop_key.verifying_key().as_bytes(),
    );
    let make_proof = |htm: &str, htu: &str, jti: &str, ath: Option<&str>| {
        let hdr = serde_json::json!({
            "typ": "dpop+jwt",
            "alg": "EdDSA",
            "jwk": { "kty": "OKP", "crv": "Ed25519", "x": x },
        });
        let mut pl = serde_json::json!({
            "htm": htm,
            "htu": htu,
            "jti": jti,
            "iat": env.clock.now().timestamp(),
        });
        if let Some(tok) = ath {
            pl["ath"] = serde_json::json!(oxi_auth_core::dpop::compute_ath(tok));
        }
        let h = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            serde_json::to_vec(&hdr).unwrap(),
        );
        let p = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            serde_json::to_vec(&pl).unwrap(),
        );
        let input = format!("{h}.{p}");
        let sig = ed25519_dalek::Signer::sign(&dpop_key, input.as_bytes());
        format!(
            "{input}.{}",
            base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                sig.to_bytes()
            )
        )
    };
    let login_proof = make_proof(
        "POST",
        "https://one.example/v1/auth/login",
        "jti-cookie-dpop-login",
        None,
    );
    let (st, hdrs, body) = send_json(
        &dpop_app,
        "POST",
        "/v1/auth/login",
        &[(oxi_auth_axum::DPOP_HEADER, login_proof.as_str())],
        serde_json::json!({
            "tenant_id": tenant,
            "identifier": ALICE,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["token_type"], "DPoP");
    let dpop_tok = body["access_token"].as_str().unwrap();
    let dpop_cookie_pair = format!("__Host-oxi_access={dpop_tok}");

    // Sending DPoP-bound token in Cookie (with or without a DPoP header) fails closed with 401!
    let me_proof = make_proof(
        "GET",
        "https://one.example/v1/auth/me",
        "jti-cookie-dpop-me",
        Some(dpop_tok),
    );
    for extra in [
        vec![(COOKIE.as_str(), dpop_cookie_pair.as_str())],
        vec![
            (COOKIE.as_str(), dpop_cookie_pair.as_str()),
            (oxi_auth_axum::DPOP_HEADER, me_proof.as_str()),
        ],
    ] {
        let (st, resp_hdrs, err) = send_get(&dpop_app, "/v1/auth/me", &extra).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "DPoP token in cookie: {err}");
        assert_eq!(err["error"], "invalid_dpop_proof", "{err}");
        assert_eq!(
            resp_hdrs
                .get(WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("DPoP error=\"invalid_dpop_proof\"")
        );
    }
    super::dpop_and_challenge::assert_dpop_browser_response(&hdrs, &body, "__Host-one");
}

fn builder(env: &TestEnv, salt: &str) -> AuthBuilder<PgAuthStore, StandardProviders> {
    unconfigured(env, salt)
        .issuer(ADDRESS)
        .audience(ADDRESS)
        .deployment_realm(ADDRESS)
}

#[tokio::test]
async fn preflight_and_build_require_each_identity_setting() {
    let env = TestEnv::start().await;
    let bare = || unconfigured(&env, SALT);
    for (field, incomplete) in [
        ("deployment_realm", bare().issuer(ADDRESS).audience(ADDRESS)),
        ("issuer", bare().deployment_realm(ADDRESS).audience(ADDRESS)),
        ("audience", bare().deployment_realm(ADDRESS).issuer(ADDRESS)),
        ("issuer", builder(&env, SALT).issuer("  ")),
        ("audience", builder(&env, SALT).audience("")),
    ] {
        let report = incomplete.preflight().await;
        assert!(!report.ok);
        assert!(report.failures().any(|c| c.id == field));
        assert!(matches!(
            incomplete.build(),
            Err(AuthError::InvalidConfig(_))
        ));
    }
}
