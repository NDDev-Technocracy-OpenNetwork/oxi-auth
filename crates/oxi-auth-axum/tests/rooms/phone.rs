//! Phone code sign-in and verification: voice call with automatic SMS fallback, anti-pumping rate
//! limits, anti-enumeration, and `WayTurnedOff` gating.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration as StdDuration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::{AUTHORIZATION, COOKIE, RETRY_AFTER};
use axum::http::{HeaderMap, Request, StatusCode};
use chrono::Duration;
use http_body_util::BodyExt;
use oxi_auth_axum::{AuthRouterState, AuthSetup, DEVICE_COOKIE, Sites};
use oxi_auth_core::AuthError;
use oxi_auth_core::audit::{AuditAbout, AuditQuery};
use oxi_auth_core::clock::Clock;
use oxi_auth_core::contact::{Contact, ContactKind, DefaultCountry, Phone};
use oxi_auth_core::erasure::{By as ErasureBy, Grace};
use oxi_auth_core::keys::{Ed25519KeyPair, Ed25519KeyRing, KeyDomain, KeyRings};
use oxi_auth_core::people::{Member, NewContact, NewMembership, NewPerson, PeopleRules};
use oxi_auth_core::phone::{PhoneChannel, PhoneDelay, PhoneError};
use oxi_auth_core::ports::{
    AuditStore, ByServer, ContactStore, ErasureAsk, ErasureStore, MembershipStore, PeopleStore,
    TrustedPlaceStore,
};
use oxi_auth_core::secret::{SealingKey, SealingKeyRing, SecretString};
use oxi_auth_core::sign_in::{FirstStep, Network, SignInRules};
use oxi_auth_pg::store::{create_member, redeem_address_proof};
use oxi_auth_providers::phone::{FallbackPhoneConfig, FallbackPhoneSender, ScriptedPhoneChannel};
use oxi_auth_providers::{PasskeyConfig, StandardProviders};
use serde_json::{Value, json};
use tower::ServiceExt;
use uuid::Uuid;

use crate::support::{
    ALICE, LogCapture, PASSWORD, TestEnv, code_in, enroll_totp, extract_named_cookie_pair,
    letter_to, listen, send_get, send_json, sign_in, totp_code,
};

const START_PATH: &str = "/v1/auth/phone-code/start";
const VERIFY_PATH: &str = "/v1/auth/phone-code/verify";
// NANPA reserves 555-0100 through 555-0199 for fictional use.
// https://nanpa.com/numbering/555-line-numbers
const ALICE_PHONE_E164: &str = "+12025550100";
const BOB_PHONE_E164: &str = "+12025550101";

/// Holds a test phone delivery pipeline alongside its `TestEnv`.
/// `env` MUST stay the last field so `TestEnv` (and its `TestDatabase`) drops last.
struct PhoneRig {
    tenant: Uuid,
    voice: ScriptedPhoneChannel,
    sms: ScriptedPhoneChannel,
    sender: FallbackPhoneSender<ScriptedPhoneChannel, ScriptedPhoneChannel>,
    app: Router,
    env: TestEnv,
}

fn rules_with_phone(enabled: bool) -> SignInRules {
    let mut rules = SignInRules::default();
    if enabled {
        rules.ways.push(FirstStep::PhoneCode);
    }
    rules.validate().unwrap();
    rules
}

impl PhoneRig {
    async fn start(
        voice: ScriptedPhoneChannel,
        sms: ScriptedPhoneChannel,
        config: FallbackPhoneConfig,
        phone_sign_in_enabled: bool,
        tells_unknown_address: bool,
    ) -> Self {
        let env = TestEnv::start().await;
        let tenant = env.tenant("phone-org").await;
        let sender = FallbackPhoneSender::new(voice.clone(), sms.clone(), config).unwrap();
        let app = env.app_with(|builder| {
            builder
                .sign_in_rules(rules_with_phone(phone_sign_in_enabled))
                .people_rules(PeopleRules {
                    tells_unknown_address,
                    ..PeopleRules::default()
                })
                .phone_sender(sender.clone())
        });
        Self {
            tenant,
            voice,
            sms,
            sender,
            app,
            env,
        }
    }

    async fn member_with_phone(&self, tenant_id: Uuid, raw_phone: &str, mfa: bool) -> Member {
        let kz: DefaultCountry = "KZ".parse().unwrap();
        let phone = Phone::parse(raw_phone, kz).unwrap();
        let person = NewPerson {
            contacts: vec![NewContact::imported(phone.into(), self.env.clock.now())],
            ..NewPerson::default()
        };
        let membership = NewMembership {
            tenant_id,
            requires_second_factor: mfa,
            role: None,
        };
        self.env
            .pg
            .create_member(person, membership, self.env.clock.now())
            .await
            .unwrap()
    }
}

async fn send_json_from_ip(
    router: &Router,
    ip: Ipv4Addr,
    uri: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(IpAddr::V4(ip), 40_000)));
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, resp_headers, parsed)
}

#[tokio::test]
async fn voice_call_failure_falls_back_to_sms_and_signs_in() {
    // KZ national dialing needs local examples from libphonenumber (territory KZ).
    // https://github.com/google/libphonenumber/blob/master/resources/PhoneNumberMetadata.xml
    const KZ_TYPED: &str = "8 (771) 000-99-98";
    const KZ_E164: &str = "+77710009998";

    let voice = ScriptedPhoneChannel::always_fail(PhoneError::later(PhoneDelay::NoAnswer));
    let sms = ScriptedPhoneChannel::always_deliver();
    let rig = PhoneRig::start(voice, sms, FallbackPhoneConfig::default(), true, false).await;
    let member = rig.member_with_phone(rig.tenant, KZ_E164, false).await;

    let log = LogCapture::default();
    let listening = listen(&log);

    // Typed in local KZ format without `+`: normalized using `phone_country = KZ`.
    let (st, _, started) = send_json(
        &rig.app,
        "POST",
        START_PATH,
        &[],
        json!({
            "tenant_id": rig.tenant,
            "phone": KZ_TYPED,
            "language": "kk-KZ"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    assert_eq!(started["mfa_credit"], false);
    assert_eq!(started["expires_in_secs"], 600);
    let challenge_id = started["challenge_id"].as_str().unwrap().to_owned();

    // Wait deterministically for the spawned voice->SMS fallback delivery to finish.
    let delivered = rig
        .sms
        .wait_for_delivered(1, StdDuration::from_secs(3))
        .await
        .expect("fallback SMS must be delivered");
    drop(listening);

    assert_eq!(rig.voice.attempts().len(), 1);
    assert!(rig.voice.delivered().is_empty());
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].channel, PhoneChannel::Sms);
    assert_eq!(delivered[0].recipient_e164, KZ_E164);
    assert_eq!(delivered[0].code.len(), 8);

    let stats = rig.sender.stats();
    assert_eq!(stats.voice_attempts, 1);
    assert_eq!(stats.voice_failed, 1);
    assert_eq!(stats.voice_timed_out, 0);
    assert_eq!(stats.sms_fallbacks, 1);
    assert_eq!(stats.sms_succeeded, 1);

    // Structured log recorded fallback without leaking phone number or OTP code.
    let lines = log.lines();
    assert!(
        lines
            .iter()
            .any(|line| line.contains("falling back to sms")),
        "{lines:?}"
    );
    for line in &lines {
        assert!(
            !line.contains(KZ_TYPED) && !line.contains(&KZ_E164[2..]),
            "phone leaked in log: {line}"
        );
        assert!(
            !line.contains(&delivered[0].code),
            "code leaked in log: {line}"
        );
    }

    // Verify code and complete interactive sign-in on real PostgreSQL.
    let (st, headers, signed_in) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": challenge_id,
            "code": delivered[0].code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{signed_in}");
    assert_eq!(signed_in["person_id"], json!(member.person_id));
    assert_eq!(signed_in["tenant_id"], json!(rig.tenant));
    assert!(headers.get("set-cookie").is_some());

    let bearer = format!("Bearer {}", signed_in["access_token"].as_str().unwrap());
    let (st, _, me) = send_get(
        &rig.app,
        "/v1/auth/me",
        &[(AUTHORIZATION.as_str(), bearer.as_str())],
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{me}");
    assert_eq!(me["person"]["person_id"], json!(member.person_id));
    assert_eq!(me["amr"], json!(["phone_code"]));

    // Replaying the same code fails.
    let (st, _, _) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": challenge_id,
            "code": delivered[0].code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn voice_call_timeout_falls_back_to_sms_and_enforces_mfa() {
    let voice = ScriptedPhoneChannel::always_delay(StdDuration::from_secs(5), Ok(()));
    let sms = ScriptedPhoneChannel::always_deliver();
    let cfg =
        FallbackPhoneConfig::new(StdDuration::from_millis(40), StdDuration::from_secs(2)).unwrap();
    let rig = PhoneRig::start(voice, sms, cfg, true, false).await;
    let member = rig
        .member_with_phone(rig.tenant, ALICE_PHONE_E164, false)
        .await;

    let (st, _, started) = send_json(
        &rig.app,
        "POST",
        START_PATH,
        &[],
        json!({
            "tenant_id": rig.tenant,
            "phone": ALICE_PHONE_E164
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");

    let delivered = rig
        .sms
        .wait_for_delivered(1, StdDuration::from_secs(3))
        .await
        .expect("SMS fallback after voice timeout");
    let stats = rig.sender.stats();
    assert_eq!(stats.voice_attempts, 1);
    assert_eq!(stats.voice_timed_out, 1);
    assert_eq!(stats.sms_fallbacks, 1);
    assert_eq!(stats.sms_succeeded, 1);

    // App client receives refresh_token in response body.
    let (st, _, signed_in) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": started["challenge_id"],
            "code": delivered[0].code,
            "client": "app"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{signed_in}");
    assert_eq!(signed_in["person_id"], json!(member.person_id));
    assert!(signed_in["refresh_token"].as_str().is_some());

    // A member whose membership requires MFA is never granted a session by phone code alone.
    let mfa_member = rig
        .member_with_phone(rig.tenant, BOB_PHONE_E164, true)
        .await;
    let (st, _, started) = send_json(
        &rig.app,
        "POST",
        START_PATH,
        &[],
        json!({
            "tenant_id": rig.tenant,
            "phone": BOB_PHONE_E164
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let delivered = rig
        .sms
        .wait_for_delivered(2, StdDuration::from_secs(3))
        .await
        .expect("second SMS delivery");
    let bob_code = delivered
        .iter()
        .find(|d| d.recipient_e164 == BOB_PHONE_E164)
        .unwrap();
    let (st, _, answer) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": started["challenge_id"],
            "code": bob_code.code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{answer}");
    assert_eq!(answer["mfa_enrollment_required"], true);
    assert_eq!(answer["person_id"], json!(mfa_member.person_id));
}

#[tokio::test]
async fn voice_call_success_does_not_trigger_sms() {
    let rig = PhoneRig::start(
        ScriptedPhoneChannel::always_deliver(),
        ScriptedPhoneChannel::always_deliver(),
        FallbackPhoneConfig::default(),
        true,
        false,
    )
    .await;
    let member = rig
        .member_with_phone(rig.tenant, ALICE_PHONE_E164, false)
        .await;

    let (st, _, started) = send_json(
        &rig.app,
        "POST",
        START_PATH,
        &[],
        json!({
            "tenant_id": rig.tenant,
            "phone": ALICE_PHONE_E164
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");

    let delivered = rig
        .voice
        .wait_for_delivered(1, StdDuration::from_secs(3))
        .await
        .expect("voice call delivery");
    assert_eq!(delivered[0].channel, PhoneChannel::VoiceCall);
    assert!(rig.sms.attempts().is_empty());
    assert_eq!(rig.sender.stats().voice_succeeded, 1);
    assert_eq!(rig.sender.stats().sms_fallbacks, 0);

    let (st, _, signed_in) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": started["challenge_id"],
            "code": delivered[0].code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{signed_in}");
    assert_eq!(signed_in["person_id"], json!(member.person_id));
}

#[tokio::test]
async fn disabled_phone_sign_in_returns_way_turned_off_and_builder_rejects_missing_sender() {
    let env = TestEnv::start().await;
    let tenant = env.tenant("northwind").await;

    // Default state: phone sign-in is disabled and returns 403 way_turned_off.
    let (st, _, body) = send_json(
        &env.app,
        "POST",
        START_PATH,
        &[],
        json!({
            "tenant_id": tenant,
            "phone": ALICE_PHONE_E164
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "way_turned_off");

    let (st, _, body) = send_json(
        &env.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": "potp_fake",
            "code": "12345678"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "way_turned_off");

    // Even when a phone_sender IS attached, omitting FirstStep::PhoneCode still refuses with WayTurnedOff.
    let sender = FallbackPhoneSender::with_defaults(
        ScriptedPhoneChannel::always_deliver(),
        ScriptedPhoneChannel::always_deliver(),
    );
    let disabled_with_sender = env.app_with(|builder| {
        builder
            .sign_in_rules(rules_with_phone(false))
            .phone_sender(sender)
    });
    let (st, _, body) = send_json(
        &disabled_with_sender,
        "POST",
        START_PATH,
        &[],
        json!({
            "tenant_id": tenant,
            "phone": ALICE_PHONE_E164
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "way_turned_off");

    // AuthBuilder refuses enabling FirstStep::PhoneCode without a phone_sender.
    let ring = |kid: &str, domain: KeyDomain| {
        let key = Ed25519KeyPair::from_seed(kid, domain, [7; 32]).unwrap();
        Arc::new(RwLock::new(Ed25519KeyRing::new(key)))
    };
    let secret = |id, byte| {
        let key = SealingKey::from_bytes(id, [byte; 32]).unwrap();
        Arc::new(RwLock::new(SealingKeyRing::new(key)))
    };
    let keys = KeyRings::new(
        ring("acc", KeyDomain::AccessJwt),
        ring("id", KeyDomain::IdJwt),
        secret("seal", 8),
        secret("refresh", 9),
    )
    .unwrap();
    let passkeys = PasskeyConfig::new("one.example", "https://one.example", "One").unwrap();
    let built = AuthRouterState::builder(AuthSetup {
        store: env.pg.clone(),
        providers: StandardProviders::new(&passkeys).unwrap(),
        keys,
        pseudonym_salt: SecretString::new("sixteen characters"),
        password_gate: env.state.password_gate().clone(),
        public_base_url: "https://one.example".to_owned(),
        sites: Sites::single("https://one.example").unwrap(),
        title: "One".to_owned(),
        session_cookie: "__Host-one".to_owned(),
        phone_country: "KZ".parse().unwrap(),
    })
    .issuer("https://auth.example.test")
    .audience("https://api.example.test")
    .deployment_realm("test-realm")
    .sign_in_rules(rules_with_phone(true))
    .build();
    assert!(matches!(built, Err(AuthError::InvalidConfig(_))));
}

#[tokio::test]
async fn anti_enumeration_hides_unknown_and_unproved_numbers_unless_disclosed() {
    let rig = PhoneRig::start(
        ScriptedPhoneChannel::always_deliver(),
        ScriptedPhoneChannel::always_deliver(),
        FallbackPhoneConfig::default(),
        true,
        false,
    )
    .await;
    let other_tenant = rig.env.tenant("other-org").await;
    let alice = rig
        .member_with_phone(rig.tenant, ALICE_PHONE_E164, false)
        .await;
    rig.member_with_phone(other_tenant, BOB_PHONE_E164, false)
        .await;
    let kz: DefaultCountry = "KZ".parse().unwrap();
    let unproved = Phone::parse("+12025550107", kz).unwrap();
    rig.env
        .pg
        .add_contact(alice.person_id, &unproved.into(), rig.env.clock.now())
        .await
        .unwrap();

    let mut answers = Vec::new();
    for phone in [
        BOB_PHONE_E164,
        "+12025550107",
        "+12025550108",
        ALICE_PHONE_E164,
    ] {
        let (st, _, mut body) = send_json(
            &rig.app,
            "POST",
            START_PATH,
            &[],
            json!({
                "tenant_id": rig.tenant,
                "phone": phone
            }),
        )
        .await;
        assert!(body["challenge_id"].take().is_string());
        answers.push((st, body));
    }
    assert!(answers.iter().all(|answer| *answer == answers[0]));
    assert_eq!(answers[0].0, StatusCode::OK);

    // Alice was requested last, so if any earlier number triggered a delivery it would be here.
    let delivered = rig
        .voice
        .wait_for_delivered(1, StdDuration::from_secs(3))
        .await
        .expect("Alice delivery");
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].recipient_e164, ALICE_PHONE_E164);
    assert!(rig.sms.attempts().is_empty());

    // When PeopleRules::tells_unknown_address is true, unknown numbers get 404 address_unknown.
    let disclosing = rig.env.app_with(|builder| {
        builder
            .sign_in_rules(rules_with_phone(true))
            .people_rules(PeopleRules {
                tells_unknown_address: true,
                ..PeopleRules::default()
            })
            .phone_sender(rig.sender.clone())
    });
    let (st, _, body) = send_json(
        &disclosing,
        "POST",
        START_PATH,
        &[],
        json!({
            "tenant_id": rig.tenant,
            "phone": "+12025550109"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(body["error"], "address_unknown");
}

#[tokio::test]
async fn anti_pumping_rate_limits_block_phone_daily_prefix_and_ip_abuse() {
    let rig = PhoneRig::start(
        ScriptedPhoneChannel::always_deliver(),
        ScriptedPhoneChannel::always_deliver(),
        FallbackPhoneConfig::default(),
        true,
        false,
    )
    .await;
    let second_tenant = rig.env.tenant("second-org").await;

    // 1. Per-phone + IP cap (2 per 15m): 3rd request from same IP to same phone is refused.
    let ip1 = Ipv4Addr::new(10, 0, 0, 1);
    for expected in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let (st, headers, body) = send_json_from_ip(
            &rig.app,
            ip1,
            START_PATH,
            &[],
            json!({
                "tenant_id": rig.tenant,
                "phone": "+12025550110"
            }),
        )
        .await;
        assert_eq!(st, expected, "{body}");
        if expected == StatusCode::TOO_MANY_REQUESTS {
            assert_eq!(body["error"], "rate_limited");
            assert!(headers.contains_key(RETRY_AFTER));
        }
    }

    // 2. Per-phone lasting daily cap (5 per 24h) across distinct IPs and tenants.
    let cross_ip_requests = [
        (Ipv4Addr::new(10, 0, 1, 1), rig.tenant, StatusCode::OK),
        (Ipv4Addr::new(10, 0, 1, 1), second_tenant, StatusCode::OK),
        (Ipv4Addr::new(10, 0, 1, 2), rig.tenant, StatusCode::OK),
        (Ipv4Addr::new(10, 0, 1, 2), second_tenant, StatusCode::OK),
        (Ipv4Addr::new(10, 0, 1, 3), rig.tenant, StatusCode::OK),
        (
            Ipv4Addr::new(10, 0, 1, 4),
            second_tenant,
            StatusCode::TOO_MANY_REQUESTS,
        ),
    ];
    for (ip, tenant, expected) in cross_ip_requests {
        let (st, _, body) = send_json_from_ip(
            &rig.app,
            ip,
            START_PATH,
            &[],
            json!({
                "tenant_id": tenant,
                "phone": "+12025550111"
            }),
        )
        .await;
        assert_eq!(st, expected, "ip={ip} body={body}");
    }

    // 3. The sixth number in one area code hits the prefix + IP cap (5 per 15m).
    let ip_pumper = Ipv4Addr::new(10, 0, 2, 1);
    for idx in 1..=6u32 {
        let phone = format!("+1202555012{idx}");
        let expected = if idx <= 5 {
            StatusCode::OK
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        let (st, _, body) = send_json_from_ip(
            &rig.app,
            ip_pumper,
            START_PATH,
            &[],
            json!({
                "tenant_id": rig.tenant,
                "phone": phone
            }),
        )
        .await;
        assert_eq!(st, expected, "prefix idx={idx} body={body}");
    }

    // 4. Per-IP burst cap across all prefixes (10 per 15m):
    // The rejected sixth request also spent an IP slot. Four in a second area code
    // bring the total to ten. Even a fresh third prefix must then hit phone_code_ip.
    for idx in 1..=5u32 {
        let phone = if idx <= 4 {
            format!("+1212555013{idx}")
        } else {
            "+12135550140".to_owned()
        };
        let expected = if idx <= 4 {
            StatusCode::OK
        } else {
            StatusCode::TOO_MANY_REQUESTS
        };
        let (st, _, body) = send_json_from_ip(
            &rig.app,
            ip_pumper,
            START_PATH,
            &[],
            json!({
                "tenant_id": rig.tenant,
                "phone": phone
            }),
        )
        .await;
        assert_eq!(st, expected, "ip cap idx={idx} body={body}");
    }
}

#[tokio::test]
async fn phone_and_email_channels_are_isolated_and_codes_expire() {
    let rig = PhoneRig::start(
        ScriptedPhoneChannel::always_deliver(),
        ScriptedPhoneChannel::always_deliver(),
        FallbackPhoneConfig::default(),
        true,
        false,
    )
    .await;
    rig.member_with_phone(rig.tenant, ALICE_PHONE_E164, false)
        .await;
    rig.env.alice(rig.tenant).await;

    // Issue a phone code and try redeeming it on the email OTP verify endpoint -> rejected.
    let (st, _, started_phone) = send_json(
        &rig.app,
        "POST",
        START_PATH,
        &[],
        json!({
            "tenant_id": rig.tenant,
            "phone": ALICE_PHONE_E164
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started_phone}");
    let phone_code = rig
        .voice
        .wait_for_delivered(1, StdDuration::from_secs(3))
        .await
        .unwrap()[0]
        .code
        .clone();

    let (st, _, _) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/login/code",
        &[],
        json!({
            "challenge_id": started_phone["challenge_id"],
            "code": phone_code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Issue an email code and try redeeming it on the phone verify endpoint -> rejected.
    let (st, _, started_email) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/email-otp/start",
        &[],
        json!({
            "tenant_id": rig.tenant,
            "email": ALICE,
            "purpose": "sign_in"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started_email}");
    let email_code = code_in(&letter_to(&rig.env, ALICE).await);
    let (st, _, _) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": started_email["challenge_id"],
            "purpose": "sign_in",
            "code": email_code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Phone code expires after 10 minutes.
    rig.env.clock.advance(Duration::minutes(10));
    let (st, _, _) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": started_phone["challenge_id"],
            "code": phone_code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn address_validation_proves_new_and_existing_phone_contacts() {
    let rig = PhoneRig::start(
        ScriptedPhoneChannel::always_fail(PhoneError::later(PhoneDelay::Busy)),
        ScriptedPhoneChannel::always_deliver(),
        FallbackPhoneConfig::default(),
        false,
        false,
    )
    .await;

    // 1. Visitor proves a brand-new phone number before signup (even with phone sign-in off).
    let (st, _, started) = send_json(
        &rig.app,
        "POST",
        START_PATH,
        &[],
        json!({
            "tenant_id": rig.tenant,
            "phone": BOB_PHONE_E164,
            "purpose": "address_validation"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let sms = rig.sms.delivered_to(BOB_PHONE_E164);
    assert_eq!(sms.len(), 1);
    let (st, _, answer) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": started["challenge_id"],
            "purpose": "address_validation",
            "code": sms[0].code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{answer}");
    assert_eq!(answer["verified"], true);
    assert_eq!(answer["satisfies_mfa"], false);
    assert_eq!(answer["existing_account"], false);
    let token = answer["address_proof"].as_str().unwrap();

    let now = rig.env.clock.now();
    let mut tx = rig.env.pg.db().identity_write().await.unwrap();
    let proved = redeem_address_proof(&mut tx, rig.tenant, token, now)
        .await
        .unwrap();
    let created = create_member(
        &mut tx,
        NewPerson {
            contacts: vec![NewContact::proved(proved)],
            ..NewPerson::default()
        },
        NewMembership {
            tenant_id: rig.tenant,
            requires_second_factor: false,
            role: None,
        },
        now,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let kz: DefaultCountry = "KZ".parse().unwrap();
    let bob_contact = Contact::from(Phone::parse(BOB_PHONE_E164, kz).unwrap());
    let owner = rig.env.pg.find_by_contact(&bob_contact).await.unwrap();
    assert_eq!(owner.map(|c| c.person_id), Some(created.person_id));

    // 2. Signed-in Alice adds and confirms her own phone contact by contact_id.
    let alice = rig.env.alice(rig.tenant).await;
    let signed = sign_in(&rig.app, rig.tenant, ALICE, PASSWORD).await;
    let bearer = [(AUTHORIZATION.as_str(), signed.bearer.as_str())];
    let alice_phone = Contact::from(Phone::parse(ALICE_PHONE_E164, kz).unwrap());
    let added = rig
        .env
        .pg
        .add_contact(alice.person_id, &alice_phone, now)
        .await
        .unwrap();

    let (st, _, started) = send_json(
        &rig.app,
        "POST",
        START_PATH,
        &bearer,
        json!({
            "tenant_id": rig.tenant,
            "contact_id": added.id,
            "purpose": "address_validation"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started}");
    let sms = rig.sms.delivered_to(ALICE_PHONE_E164);
    assert_eq!(sms.len(), 1);
    let (st, _, answer) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": started["challenge_id"],
            "purpose": "address_validation",
            "code": sms[0].code
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{answer}");
    assert_eq!(answer["contact_id"], json!(added.id));
    let proved_owner = rig
        .env
        .pg
        .find_by_contact(&alice_phone)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(proved_owner.person_id, alice.person_id);
}

#[tokio::test]
async fn sign_in_methods_reflects_phone_code_order_and_hides_account_state() {
    let rig = PhoneRig::start(
        ScriptedPhoneChannel::always_deliver(),
        ScriptedPhoneChannel::always_deliver(),
        FallbackPhoneConfig::default(),
        false,
        false,
    )
    .await;

    // Default `SignInRules` omits `phone_code`.
    let (st, _, default_methods) = send_get(&rig.env.app, "/v1/auth/sign-in/methods", &[]).await;
    assert_eq!(st, StatusCode::OK, "{default_methods}");
    let default_ways = default_methods["ways"].as_array().unwrap();
    assert!(!default_ways.iter().any(|w| w == "phone_code"));

    // Custom order with `FirstStep::PhoneCode` first is preserved identically regardless of query.
    let custom_rules = SignInRules {
        ways: vec![FirstStep::PhoneCode, FirstStep::Password],
        addresses: vec![ContactKind::Phone, ContactKind::Email],
        email_code_counts: false,
        ..SignInRules::default()
    };
    custom_rules.validate().unwrap();
    let custom = rig.env.app_with(|builder| {
        builder
            .sign_in_rules(custom_rules)
            .phone_sender(rig.sender.clone())
    });
    let (st_a, _, methods_a) = send_get(
        &custom,
        "/v1/auth/sign-in/methods?phone=%2B12025550100",
        &[],
    )
    .await;
    let (st_b, _, methods_b) = send_get(&custom, "/v1/auth/sign-in/methods", &[]).await;
    assert_eq!(st_a, StatusCode::OK, "{methods_a}");
    assert_eq!((st_a, &methods_a), (st_b, &methods_b));
    assert_eq!(methods_a["ways"], json!(["phone_code", "password"]));
    assert_eq!(methods_a["addresses"], json!(["phone", "email"]));
}

#[tokio::test]
async fn phone_code_enforces_decide_trusted_places_and_never_weakens_2fa() {
    let rig = PhoneRig::start(
        ScriptedPhoneChannel::always_deliver(),
        ScriptedPhoneChannel::always_deliver(),
        FallbackPhoneConfig::default(),
        true,
        false,
    )
    .await;
    let kz: DefaultCountry = "KZ".parse().unwrap();

    // 1. `purpose: "second_step"` is refused on both phone-code routes.
    let (st, _, body) = send_json(
        &rig.app,
        "POST",
        START_PATH,
        &[],
        json!({
            "tenant_id": rig.tenant,
            "phone": ALICE_PHONE_E164,
            "purpose": "second_step"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "purpose_not_allowed");
    let (st, _, body) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": "potp_fake",
            "purpose": "second_step",
            "code": "12345678"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "purpose_not_allowed");

    // 2. Trusted places: member with `only_from_trusted = true` is refused from untrusted IP and
    // admitted from a trusted network.
    let trusted_member = rig
        .member_with_phone(rig.tenant, ALICE_PHONE_E164, false)
        .await;
    rig.env
        .pg
        .set_member_only_from_trusted(
            rig.tenant,
            trusted_member.person_id,
            true,
            rig.env.clock.now(),
        )
        .await
        .unwrap();
    let office_net: Network = "198.51.100.0/24".parse().unwrap();
    rig.env
        .pg
        .add_network(
            rig.tenant,
            office_net,
            "Office".to_owned(),
            None,
            rig.env.clock.now(),
        )
        .await
        .unwrap();

    let issue_phone_code = async |phone: &str, count: usize| {
        let (st, _, started) = send_json(
            &rig.app,
            "POST",
            START_PATH,
            &[],
            json!({ "tenant_id": rig.tenant, "phone": phone }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let delivered = rig
            .voice
            .wait_for_delivered(count, StdDuration::from_secs(3))
            .await
            .expect("phone code delivery");
        let code = delivered.last().unwrap().code.clone();
        (started["challenge_id"].as_str().unwrap().to_owned(), code)
    };

    let (ch1, code1) = {
        let (st, _, started) = send_json_from_ip(
            &rig.app,
            Ipv4Addr::new(198, 51, 100, 42),
            START_PATH,
            &[],
            json!({ "tenant_id": rig.tenant, "phone": ALICE_PHONE_E164 }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let delivered = rig
            .voice
            .wait_for_delivered(1, StdDuration::from_secs(3))
            .await
            .expect("phone code delivery from trusted network");
        let code = delivered.last().unwrap().code.clone();
        (started["challenge_id"].as_str().unwrap().to_owned(), code)
    };
    let (st, _, body) = send_json_from_ip(
        &rig.app,
        Ipv4Addr::new(203, 0, 113, 5),
        VERIFY_PATH,
        &[],
        json!({ "challenge_id": ch1, "code": code1 }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["error"], "not_from_trusted_place");

    let (ch2, code2) = {
        let (st, _, started) = send_json_from_ip(
            &rig.app,
            Ipv4Addr::new(198, 51, 100, 42),
            START_PATH,
            &[],
            json!({ "tenant_id": rig.tenant, "phone": ALICE_PHONE_E164 }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{started}");
        let delivered = rig
            .voice
            .wait_for_delivered(2, StdDuration::from_secs(3))
            .await
            .expect("second phone code delivery from trusted network");
        let code = delivered.last().unwrap().code.clone();
        (started["challenge_id"].as_str().unwrap().to_owned(), code)
    };
    let (st, _, body) = send_json_from_ip(
        &rig.app,
        Ipv4Addr::new(198, 51, 100, 42),
        VERIFY_PATH,
        &[],
        json!({ "challenge_id": ch2, "code": code2 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    assert_eq!(body["person_id"], json!(trusted_member.person_id));

    // 3. User with TOTP enrolled: phone code requires TOTP (`methods: ["totp", "recovery_code"]`),
    // refuses password/email bypass, and completes with TOTP.
    let alice = rig.env.alice(rig.tenant).await;
    let alice_phone = Contact::from(Phone::parse("+12025550112", kz).unwrap());
    let added = rig
        .env
        .pg
        .add_contact(alice.person_id, &alice_phone, rig.env.clock.now())
        .await
        .unwrap();
    rig.env
        .pg
        .confirm_contact(
            alice.person_id,
            added.id,
            &oxi_auth_core::letters::Occasion::at(rig.env.clock.now()),
        )
        .await
        .unwrap();
    let s_alice = sign_in(&rig.env.app, rig.tenant, ALICE, PASSWORD).await;
    let (secret, _) = enroll_totp(&rig.env, &s_alice.bearer).await;
    rig.env.clock.advance(Duration::seconds(31));

    let (ch3, code3) = issue_phone_code("+12025550112", 3).await;
    let (st, _, mfa_step) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({ "challenge_id": ch3, "code": code3 }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{mfa_step}");
    assert_eq!(mfa_step["mfa_required"], true);
    assert_eq!(mfa_step["methods"], json!(["totp", "recovery_code"]));

    // Password cannot satisfy the TOTP challenge.
    let (st, _, bad) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": mfa_step["mfa_challenge_id"],
            "method": "password",
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{bad}");

    // TOTP completes cleanly.
    let (st, _, done) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/mfa/complete",
        &[],
        json!({
            "mfa_challenge_id": mfa_step["mfa_challenge_id"],
            "method": "totp",
            "code": totp_code(&rig.env, &secret),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{done}");
    assert_eq!(done["person_id"], json!(alice.person_id));

    // 4. Staff with `requires_second_factor = true`, password + verified email + default
    // `email_code_counts = true` (no TOTP/passkey): phone code STILL demands strong MFA enrollment
    // (`mfa_enrollment_required: true`, `allowed_methods: ["totp", "passkey"]`) and never weakens 2FA.
    let staff = rig
        .env
        .member(
            rig.tenant,
            "staff-phone@example.test",
            Some(PASSWORD),
            None,
            true,
        )
        .await;
    let staff_phone = Contact::from(Phone::parse("+12025550113", kz).unwrap());
    let staff_contact = rig
        .env
        .pg
        .add_contact(staff.person_id, &staff_phone, rig.env.clock.now())
        .await
        .unwrap();
    rig.env
        .pg
        .confirm_contact(
            staff.person_id,
            staff_contact.id,
            &oxi_auth_core::letters::Occasion::at(rig.env.clock.now()),
        )
        .await
        .unwrap();

    let (ch4, code4) = issue_phone_code("+12025550113", 4).await;
    let (st, _, enroll_resp) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({ "challenge_id": ch4, "code": code4 }),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "{enroll_resp}");
    assert_eq!(enroll_resp["mfa_enrollment_required"], true);
    assert_eq!(enroll_resp["allowed_methods"], json!(["totp", "passkey"]));

    // Completing TOTP enrollment with the phone-code `mfa-enroll+jwt` token goes through
    // `verify_enrollment_upgrade` + `decide()` and upgrades cleanly to a live session.
    let enroll_bearer = format!(
        "Bearer {}",
        enroll_resp["enrollment_token"].as_str().unwrap()
    );
    let (st, _, staged) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/totp/enroll",
        &[(AUTHORIZATION.as_str(), enroll_bearer.as_str())],
        json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{staged}");
    let staff_secret =
        oxi_auth_core::totp::TotpSecret::from_base32(staged["secret_base32"].as_str().unwrap())
            .unwrap();
    let (st, _, confirmed) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/totp/confirm",
        &[(AUTHORIZATION.as_str(), enroll_bearer.as_str())],
        json!({
            "enrollment_id": staged["enrollment_id"],
            "code": totp_code(&rig.env, &staff_secret),
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{confirmed}");
    assert_eq!(confirmed["session"]["person_id"], json!(staff.person_id));

    // 5. Turning off `ContactKind::Phone` in `SignInRules.addresses` refuses every phone-code route
    // (including `address_validation`) without touching the phone sender.
    let no_phone_rules = SignInRules {
        addresses: vec![ContactKind::Email],
        ..SignInRules::default()
    };
    no_phone_rules.validate().unwrap();
    let no_phones = rig.env.app_with(|builder| {
        builder
            .sign_in_rules(no_phone_rules)
            .phone_sender(rig.sender.clone())
    });
    let attempts_before = rig.voice.attempts().len() + rig.sms.attempts().len();
    for (path, body) in [
        (
            START_PATH,
            json!({
                "tenant_id": rig.tenant,
                "phone": BOB_PHONE_E164,
                "purpose": "address_validation"
            }),
        ),
        (
            VERIFY_PATH,
            json!({
                "challenge_id": "potp_fake",
                "purpose": "address_validation",
                "code": "12345678"
            }),
        ),
    ] {
        let (st, _, resp) = send_json(&no_phones, "POST", path, &[], body).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{path}: {resp}");
        assert_eq!(resp["error"], "way_turned_off", "{path}");
    }
    assert_eq!(
        rig.voice.attempts().len() + rig.sms.attempts().len(),
        attempts_before
    );
}

#[tokio::test]
async fn known_devices_share_daily_phone_code_cap() {
    let rig = PhoneRig::start(
        ScriptedPhoneChannel::always_deliver(),
        ScriptedPhoneChannel::always_deliver(),
        FallbackPhoneConfig::default(),
        true,
        false,
    )
    .await;
    let kz: DefaultCountry = "KZ".parse().unwrap();
    let alice = rig.env.alice(rig.tenant).await;
    let phone = Contact::from(Phone::parse(ALICE_PHONE_E164, kz).unwrap());
    let added = rig
        .env
        .pg
        .add_contact(alice.person_id, &phone, rig.env.clock.now())
        .await
        .unwrap();
    rig.env
        .pg
        .confirm_contact(
            alice.person_id,
            added.id,
            &oxi_auth_core::letters::Occasion::at(rig.env.clock.now()),
        )
        .await
        .unwrap();

    // First exhaust the anonymous 5/day cap across distinct networks so we also confirm strangers
    // cannot starve Alice's known devices.
    for (ip, expected) in [
        (Ipv4Addr::new(10, 1, 0, 1), StatusCode::OK),
        (Ipv4Addr::new(10, 1, 0, 1), StatusCode::OK),
        (Ipv4Addr::new(10, 1, 0, 2), StatusCode::OK),
        (Ipv4Addr::new(10, 1, 0, 2), StatusCode::OK),
        (Ipv4Addr::new(10, 1, 0, 3), StatusCode::OK),
        (Ipv4Addr::new(10, 1, 0, 4), StatusCode::TOO_MANY_REQUESTS),
    ] {
        let (st, _, body) = send_json_from_ip(
            &rig.app,
            ip,
            START_PATH,
            &[],
            json!({ "tenant_id": rig.tenant, "phone": ALICE_PHONE_E164 }),
        )
        .await;
        assert_eq!(st, expected, "anon ip={ip} body={body}");
    }

    // Mint two distinct recognized device cookies for Alice.
    let mut cookies = Vec::new();
    for _ in 0..2 {
        let (st, hdrs, body) = send_json(
            &rig.app,
            "POST",
            "/v1/auth/login",
            &[],
            json!({ "tenant_id": rig.tenant, "identifier": ALICE, "password": PASSWORD }),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "{body}");
        cookies.push(extract_named_cookie_pair(&hdrs, DEVICE_COOKIE));
    }

    // Device 1 spends its 3-per-15m burst (3 of 5 shared daily known-device calls).
    let dev1 = [(COOKIE.as_str(), cookies[0].as_str())];
    for expected in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let (st, _, body) = send_json_from_ip(
            &rig.app,
            Ipv4Addr::new(10, 1, 1, 1),
            START_PATH,
            &dev1,
            json!({ "tenant_id": rig.tenant, "phone": ALICE_PHONE_E164 }),
        )
        .await;
        assert_eq!(st, expected, "dev1 body={body}");
    }

    // Device 2 on a fresh IP gets only the remaining 2 of the shared 5/day cap; its 3rd request
    // (6th across known devices today) MUST be refused even though device 2's own burst is 3.
    let dev2 = [(COOKIE.as_str(), cookies[1].as_str())];
    for (idx, expected) in [
        (1, StatusCode::OK),
        (2, StatusCode::OK),
        (3, StatusCode::TOO_MANY_REQUESTS),
    ] {
        let (st, _, body) = send_json_from_ip(
            &rig.app,
            Ipv4Addr::new(10, 1, 1, 2),
            START_PATH,
            &dev2,
            json!({ "tenant_id": rig.tenant, "phone": ALICE_PHONE_E164 }),
        )
        .await;
        assert_eq!(st, expected, "dev2 attempt={idx} body={body}");
    }
}

#[tokio::test]
async fn anonymous_phone_flood_cannot_exhaust_authenticated_owners_contact_verification() {
    let rig = PhoneRig::start(
        ScriptedPhoneChannel::always_deliver(),
        ScriptedPhoneChannel::always_deliver(),
        FallbackPhoneConfig::default(),
        true,
        false,
    )
    .await;
    let kz: DefaultCountry = "KZ".parse().unwrap();
    let alice = rig.env.alice(rig.tenant).await;
    let target_phone = Contact::from(Phone::parse(BOB_PHONE_E164, kz).unwrap());
    let added = rig
        .env
        .pg
        .add_contact(alice.person_id, &target_phone, rig.env.clock.now())
        .await
        .unwrap();

    // Anonymous flood across distinct IPs exhausts the 5/day anonymous bucket for BOB_PHONE_E164.
    for (ip, expected) in [
        (Ipv4Addr::new(10, 2, 0, 1), StatusCode::OK),
        (Ipv4Addr::new(10, 2, 0, 1), StatusCode::OK),
        (Ipv4Addr::new(10, 2, 0, 2), StatusCode::OK),
        (Ipv4Addr::new(10, 2, 0, 2), StatusCode::OK),
        (Ipv4Addr::new(10, 2, 0, 3), StatusCode::OK),
        (Ipv4Addr::new(10, 2, 0, 4), StatusCode::TOO_MANY_REQUESTS),
    ] {
        let (st, _, body) = send_json_from_ip(
            &rig.app,
            ip,
            START_PATH,
            &[],
            json!({
                "tenant_id": rig.tenant,
                "phone": BOB_PHONE_E164,
                "purpose": "address_validation"
            }),
        )
        .await;
        assert_eq!(st, expected, "anon ip={ip} body={body}");
    }

    // Sign in as Alice to get both her Bearer token and a recognized device cookie.
    let (st, hdrs, login_body) = send_json(
        &rig.app,
        "POST",
        "/v1/auth/login",
        &[],
        json!({ "tenant_id": rig.tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{login_body}");
    let bearer = format!("Bearer {}", login_body["access_token"].as_str().unwrap());
    let device_cookie = extract_named_cookie_pair(&hdrs, DEVICE_COOKIE);

    let owner_body = json!({
        "tenant_id": rig.tenant,
        "contact_id": added.id,
        "purpose": "address_validation"
    });
    let owner_ip = Ipv4Addr::new(10, 2, 1, 1);

    // 1. Authenticated owner WITHOUT device cookie still succeeds (isolated owner quota).
    let (st, _, body) = send_json_from_ip(
        &rig.app,
        owner_ip,
        START_PATH,
        &[(AUTHORIZATION.as_str(), bearer.as_str())],
        owner_body.clone(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "owner without device cookie must bypass anonymous flood: {body}"
    );

    // 2. Authenticated owner WITH recognized device cookie also succeeds.
    let (st, _, body) = send_json_from_ip(
        &rig.app,
        owner_ip,
        START_PATH,
        &[
            (AUTHORIZATION.as_str(), bearer.as_str()),
            (COOKIE.as_str(), device_cookie.as_str()),
        ],
        owner_body.clone(),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "owner with device cookie must bypass anonymous flood: {body}"
    );

    // 3. Owner's own 3-per-15m cap still applies across both cookie and no-cookie requests.
    let (st, _, body) = send_json_from_ip(
        &rig.app,
        owner_ip,
        START_PATH,
        &[(AUTHORIZATION.as_str(), bearer.as_str())],
        owner_body.clone(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
    let (st, _, body) = send_json_from_ip(
        &rig.app,
        owner_ip,
        START_PATH,
        &[
            (AUTHORIZATION.as_str(), bearer.as_str()),
            (COOKIE.as_str(), device_cookie.as_str()),
        ],
        owner_body,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::TOO_MANY_REQUESTS,
        "owner must still be bounded by their own burst cap: {body}"
    );
}

#[tokio::test]
async fn phone_code_start_enforces_only_from_trusted_without_delivering() {
    let rig = PhoneRig::start(
        ScriptedPhoneChannel::always_deliver(),
        ScriptedPhoneChannel::always_deliver(),
        FallbackPhoneConfig::default(),
        true,
        false,
    )
    .await;
    let now = rig.env.clock.now();
    let restricted = rig
        .member_with_phone(rig.tenant, ALICE_PHONE_E164, false)
        .await;
    let unrestricted = rig
        .member_with_phone(rig.tenant, BOB_PHONE_E164, false)
        .await;
    rig.env
        .pg
        .set_member_only_from_trusted(rig.tenant, restricted.person_id, true, now)
        .await
        .unwrap();
    let office_net: Network = "198.51.100.0/24".parse().unwrap();
    rig.env
        .pg
        .add_network(rig.tenant, office_net, "Office".to_owned(), None, now)
        .await
        .unwrap();

    // 1. Default (`tells_unknown_address = false`): untrusted start returns a dummy 200 OK
    //    indistinguishable from an unknown phone and triggers ZERO calls/SMS.
    let (st_restricted, _, mut body_restricted) = send_json_from_ip(
        &rig.app,
        Ipv4Addr::new(203, 0, 113, 5),
        START_PATH,
        &[],
        json!({ "tenant_id": rig.tenant, "phone": ALICE_PHONE_E164 }),
    )
    .await;
    let (st_unknown, _, mut body_unknown) = send_json_from_ip(
        &rig.app,
        Ipv4Addr::new(203, 0, 113, 6),
        START_PATH,
        &[],
        json!({ "tenant_id": rig.tenant, "phone": "+12025550114" }),
    )
    .await;
    assert_eq!(st_restricted, StatusCode::OK, "{body_restricted}");
    assert_eq!(st_unknown, StatusCode::OK, "{body_unknown}");
    assert!(body_restricted["challenge_id"].take().is_string());
    assert!(body_unknown["challenge_id"].take().is_string());
    assert_eq!(body_restricted, body_unknown);

    // 2. Explicit (`tells_unknown_address = true`): untrusted start returns 403
    //    `not_from_trusted_place` and triggers ZERO calls/SMS.
    let disclosing = rig.env.app_with(|builder| {
        builder
            .sign_in_rules(rules_with_phone(true))
            .people_rules(PeopleRules {
                tells_unknown_address: true,
                ..PeopleRules::default()
            })
            .phone_sender(rig.sender.clone())
    });
    let (st_explicit, _, body_explicit) = send_json_from_ip(
        &disclosing,
        Ipv4Addr::new(203, 0, 113, 7),
        START_PATH,
        &[],
        json!({ "tenant_id": rig.tenant, "phone": ALICE_PHONE_E164 }),
    )
    .await;
    assert_eq!(st_explicit, StatusCode::FORBIDDEN, "{body_explicit}");
    assert_eq!(body_explicit["error"], "not_from_trusted_place");

    // Trigger a real delivery for the unrestricted member to flush spawned delivery tasks
    // deterministically, then verify Alice received ZERO voice/SMS attempts.
    let (st_bob, _, body_bob) = send_json_from_ip(
        &rig.app,
        Ipv4Addr::new(203, 0, 113, 8),
        START_PATH,
        &[],
        json!({ "tenant_id": rig.tenant, "phone": BOB_PHONE_E164 }),
    )
    .await;
    assert_eq!(st_bob, StatusCode::OK, "{body_bob}");
    let delivered = rig
        .voice
        .wait_for_delivered(1, StdDuration::from_secs(3))
        .await
        .expect("unrestricted member delivery");
    assert_eq!(delivered.len(), 1);
    assert_eq!(delivered[0].recipient_e164, BOB_PHONE_E164);
    assert!(
        rig.voice
            .attempts()
            .iter()
            .all(|attempt| attempt.recipient_e164 != ALICE_PHONE_E164),
        "restricted member must receive zero calls from untrusted IPs: {:?}",
        rig.voice.attempts()
    );
    assert!(rig.sms.attempts().is_empty());

    // 3. From the trusted office network, start succeeds, delivers, and verifies cleanly.
    let (st_trusted, _, started_trusted) = send_json_from_ip(
        &disclosing,
        Ipv4Addr::new(198, 51, 100, 42),
        START_PATH,
        &[],
        json!({ "tenant_id": rig.tenant, "phone": ALICE_PHONE_E164 }),
    )
    .await;
    assert_eq!(st_trusted, StatusCode::OK, "{started_trusted}");
    let delivered = rig
        .voice
        .wait_for_delivered(2, StdDuration::from_secs(3))
        .await
        .expect("trusted member delivery from office network");
    assert_eq!(delivered[1].recipient_e164, ALICE_PHONE_E164);
    let (st_verify, _, verified) = send_json_from_ip(
        &disclosing,
        Ipv4Addr::new(198, 51, 100, 42),
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": started_trusted["challenge_id"],
            "code": delivered[1].code
        }),
    )
    .await;
    assert_eq!(st_verify, StatusCode::OK, "{verified}");
    assert_eq!(verified["person_id"], json!(restricted.person_id));
    let _ = unrestricted;
}

#[tokio::test]
async fn suspended_or_leaving_member_writes_no_phone_code_verified_audit_entry() {
    let rig = PhoneRig::start(
        ScriptedPhoneChannel::always_deliver(),
        ScriptedPhoneChannel::always_deliver(),
        FallbackPhoneConfig::default(),
        true,
        false,
    )
    .await;
    let kz: DefaultCountry = "KZ".parse().unwrap();

    // 1. Suspended member: phone code was issued while active, then member is suspended before
    //    verify -> refused with 401 and ZERO `phone_code_verified` rows in `audit_log`.
    let suspended = rig
        .member_with_phone(rig.tenant, ALICE_PHONE_E164, false)
        .await;
    let (st, _, started_susp) = send_json(
        &rig.app,
        "POST",
        START_PATH,
        &[],
        json!({ "tenant_id": rig.tenant, "phone": ALICE_PHONE_E164 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started_susp}");
    let code_susp = rig
        .voice
        .wait_for_delivered(1, StdDuration::from_secs(3))
        .await
        .expect("suspended member initial code")[0]
        .code
        .clone();
    rig.env
        .pg
        .suspend_member(
            ByServer,
            rig.tenant,
            suspended.membership_id,
            rig.env.clock.now(),
        )
        .await
        .unwrap();

    let (st, _, body) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": started_susp["challenge_id"],
            "code": code_susp
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    // 2. Leaving member (erasure requested): verify is refused with 401 and ZERO
    //    `phone_code_verified` rows in `audit_log`.
    let leaving = rig
        .member_with_phone(rig.tenant, BOB_PHONE_E164, false)
        .await;
    let (st, _, started_leave) = send_json(
        &rig.app,
        "POST",
        START_PATH,
        &[],
        json!({ "tenant_id": rig.tenant, "phone": BOB_PHONE_E164 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started_leave}");
    let code_leave = rig
        .voice
        .wait_for_delivered(2, StdDuration::from_secs(3))
        .await
        .expect("leaving member initial code")[1]
        .code
        .clone();
    rig.env
        .pg
        .request_erasure(
            ErasureAsk {
                id: Uuid::now_v7(),
                person: leaving.person_id,
                by: ErasureBy::Operator,
                grace: Grace::None,
                due_by: None,
            },
            rig.env.clock.now(),
        )
        .await
        .unwrap();

    let (st, _, body) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": started_leave["challenge_id"],
            "code": code_leave
        }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED, "{body}");

    // 3. Failing `confirm_contact` branch (contact taken by another account before verify) also
    //    writes ZERO `phone_code_verified` rows.
    let contested_raw = "+12025550115";
    let contested_contact = Contact::from(Phone::parse(contested_raw, kz).unwrap());
    let alice = rig.env.alice(rig.tenant).await;
    let signed_alice = sign_in(&rig.app, rig.tenant, ALICE, PASSWORD).await;
    let added = rig
        .env
        .pg
        .add_contact(alice.person_id, &contested_contact, rig.env.clock.now())
        .await
        .unwrap();
    let (st, _, started_conf) = send_json(
        &rig.app,
        "POST",
        START_PATH,
        &[(AUTHORIZATION.as_str(), signed_alice.bearer.as_str())],
        json!({
            "tenant_id": rig.tenant,
            "contact_id": added.id,
            "purpose": "address_validation"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started_conf}");
    let code_conf = rig.voice.delivered_to(contested_raw)[0].code.clone();

    // Another member claims and confirms the contested phone first.
    rig.member_with_phone(rig.tenant, contested_raw, false)
        .await;
    let (st, _, body) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": started_conf["challenge_id"],
            "purpose": "address_validation",
            "code": code_conf
        }),
    )
    .await;
    assert_eq!(st, StatusCode::CONFLICT, "{body}");

    let verified_before = rig
        .env
        .pg
        .read_audit(rig.tenant, AuditQuery::new(AuditAbout::Everything, 200))
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.action == "auth.phone_code_verified")
        .collect::<Vec<_>>();
    assert!(
        verified_before.is_empty(),
        "refused/failed phone verify calls must record ZERO phone_code_verified audit rows: {verified_before:?}"
    );

    // 4. Positive sanity check: an active member completing sign-in DOES record `phone_code_verified`.
    let active = rig
        .member_with_phone(rig.tenant, "+12025550116", false)
        .await;
    let (st, _, started_ok) = send_json(
        &rig.app,
        "POST",
        START_PATH,
        &[],
        json!({ "tenant_id": rig.tenant, "phone": "+12025550116" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{started_ok}");
    let delivered_ok = rig
        .voice
        .wait_for_delivered(4, StdDuration::from_secs(3))
        .await
        .expect("active member code");
    let code_ok = delivered_ok
        .iter()
        .find(|d| d.recipient_e164 == "+12025550116")
        .unwrap()
        .code
        .clone();
    let (st, _, signed_ok) = send_json(
        &rig.app,
        "POST",
        VERIFY_PATH,
        &[],
        json!({
            "challenge_id": started_ok["challenge_id"],
            "code": code_ok
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{signed_ok}");
    let verified_after = rig
        .env
        .pg
        .read_audit(rig.tenant, AuditQuery::new(AuditAbout::Everything, 200))
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.action == "auth.phone_code_verified")
        .collect::<Vec<_>>();
    assert_eq!(verified_after.len(), 1, "{verified_after:?}");
    assert_eq!(verified_after[0].actor_id, Some(active.person_id));
}
