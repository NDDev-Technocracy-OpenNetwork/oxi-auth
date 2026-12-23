//! What the module issues: access tokens by the contract, and two kinds that never pass for one.

use std::sync::{Arc, RwLock};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::claims::{AccessTokenSpec, IdTokenSpec, MfaEnrollmentSpec};
use oxi_auth_core::jwt::{Ed25519JwtEngine, JwkSet, PublicJwk};
use oxi_auth_core::keys::{
    Ed25519KeyPair, Ed25519KeyRing, KeyDomain, SigningAlgorithm, SigningKeyPair,
};
use oxi_auth_core::{AuthError, AuthResult};
use oxi_auth_verify_core::{
    AccessPolicy, Algorithm, KeySet, MAX_TOKEN_BYTES, PrincipalKind, verify_access_token,
};
use serde_json::{Value, json};
use uuid::Uuid;

const ISSUER: &str = "https://auth.example.test";
const API: &str = "https://api.example.test";
const TENANT: Uuid = Uuid::from_u128(0x0b9d_6c1e_52f4_4c0a_8a57_1d3e_5f7a_9b01);
const PERSON: Uuid = Uuid::from_u128(0x6f1c_2a30_0b7e_4c55_9d1e_2f6b_8a7c_4d01);

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}

fn key(kid: &str, domain: KeyDomain) -> Ed25519KeyPair {
    let seed = [u8::try_from(kid.len()).unwrap(); 32];
    Ed25519KeyPair::from_seed(kid, domain, seed).unwrap()
}

fn engine() -> Ed25519JwtEngine {
    let ring = |kid, domain| Arc::new(RwLock::new(Ed25519KeyRing::new(key(kid, domain))));
    let access = ring("access-1", KeyDomain::AccessJwt);
    Ed25519JwtEngine::new(access, ring("id-1", KeyDomain::IdJwt), ISSUER, API).unwrap()
}

fn spec(kind: PrincipalKind) -> AccessTokenSpec {
    let is_service = kind == PrincipalKind::Service;
    let is_person = kind == PrincipalKind::Interactive;
    AccessTokenSpec {
        sub: match kind {
            PrincipalKind::Service => "service:report".to_owned(),
            PrincipalKind::Interactive => PERSON.to_string(),
        },
        client_id: "report".to_owned(),
        audience: is_service.then(|| "https://reports.example.test".to_owned()),
        tenant_id: TENANT,
        place_id: TENANT,
        principal_kind: kind,
        sid: (!is_service).then(|| "session-1".to_owned()),
        membership_ver: is_person.then_some(7),
        auth_time: is_person.then(now),
        scopes: vec!["profile".to_owned()],
        amr: vec!["pwd".to_owned()],
        cnf: None,
    }
}

fn issue(spec: &AccessTokenSpec) -> AuthResult<String> {
    engine().issue_access_token(spec, now(), Duration::minutes(15))
}

fn part(token: &str, number: usize) -> Value {
    let part = token.split('.').nth(number).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

fn key_set(published: &JwkSet) -> KeySet {
    KeySet::from_json(&serde_json::to_vec(published).unwrap()).unwrap()
}

fn reason<T: std::fmt::Debug>(answer: AuthResult<T>) -> &'static str {
    match answer.unwrap_err() {
        AuthError::TokenRefused { reason } => reason,
        other => panic!("not a refusal: {other}"),
    }
}

/// Any token signed with this key, also one that the module would never issue.
fn forge(signer: &Ed25519KeyPair, header: &Value, payload: &Value) -> String {
    let [header, payload] = [header, payload].map(|v| URL_SAFE_NO_PAD.encode(v.to_string()));
    let signature = signer.sign(format!("{header}.{payload}").as_bytes());
    let signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    format!("{header}.{payload}.{signature}")
}

#[test]
fn access_token_of_a_person_has_exactly_the_fields_of_the_contract() {
    let token = issue(&spec(PrincipalKind::Interactive)).unwrap();
    assert_eq!(
        part(&token, 0),
        json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": "access-1" })
    );
    let mut payload = part(&token, 1);
    let jti = payload.as_object_mut().unwrap().remove("jti").unwrap();
    assert!(jti.as_str().unwrap().parse::<Uuid>().is_ok());
    assert_eq!(
        payload,
        json!({
            "iss": ISSUER,
            "aud": API,
            "sub": PERSON,
            "client_id": "report",
            "token_use": "access",
            "principal_kind": "interactive",
            "tenant_id": TENANT,
            "place_id": TENANT,
            "sid": "session-1",
            "membership_ver": 7,
            "auth_time": 1_800_000_000,
            "iat": 1_800_000_000,
            "nbf": 1_800_000_000,
            "exp": 1_800_000_900,
            "scopes": ["profile"],
            "amr": ["pwd"]
        })
    );
}

#[test]
fn every_kind_is_accepted_with_the_published_keys_and_only_for_its_audience() {
    let keys = key_set(&engine().access_jwks().unwrap());
    for kind in PrincipalKind::ALL {
        let spec = spec(kind);
        let token = issue(&spec).unwrap();
        for audience in [API, "https://reports.example.test"] {
            let policy = AccessPolicy::new(ISSUER, audience, &[kind]).unwrap();
            let now = now().timestamp();
            let answer = verify_access_token(token.as_bytes(), &policy, |kid| keys.get(kid), now);
            let expected = spec.audience.as_deref().unwrap_or(API) == audience;
            assert_eq!(answer.is_ok(), expected, "{kind:?} for {audience}");
        }
    }
}

#[test]
fn token_that_no_verifier_accepts_is_not_issued() {
    let refused = |change: &dyn Fn(&mut AccessTokenSpec), kind| {
        let mut spec = spec(kind);
        change(&mut spec);
        let error = issue(&spec).unwrap_err();
        assert!(matches!(error, AuthError::InvalidConfig(_)), "{error}");
        error.to_string()
    };
    let service = PrincipalKind::Service;
    let person = PrincipalKind::Interactive;

    // 64 scopes are allowed, but these do not fit in the longest token.
    let long: Vec<String> = (0..64).map(|n| format!("{n:0>90}")).collect();
    let error = refused(&|spec| spec.scopes = long.clone(), service);
    assert!(error.ends_with("token_size"), "{error}");
    let error = refused(&|spec| spec.scopes = vec!["two words".to_owned()], service);
    assert!(error.ends_with("scopes_invalid"), "{error}");
    let error = refused(&|spec| spec.sid = Some("s".to_owned()), service);
    assert!(error.ends_with("sid_forbidden"), "{error}");
    let error = refused(&|spec| spec.client_id = "other".to_owned(), service);
    assert!(error.ends_with("sub_kind_mismatch"), "{error}");
    let error = refused(&|spec| spec.sid = None, person);
    assert!(error.ends_with("sid_missing"), "{error}");
    let error = refused(&|spec| spec.client_id = " web".to_owned(), person);
    assert!(error.ends_with("client_id_invalid"), "{error}");

    for ttl in [0, 3601] {
        let spec = spec(person);
        let answer = engine().issue_access_token(&spec, now(), Duration::seconds(ttl));
        assert!(
            matches!(answer, Err(AuthError::InvalidConfig(_))),
            "{ttl} s"
        );
    }
}

#[test]
fn longest_token_is_issued_and_one_more_byte_is_not() {
    let mut spec = spec(PrincipalKind::Service);
    let mut longest = 0;
    let refused = loop {
        spec.scopes[0].push('a');
        match issue(&spec) {
            Ok(token) => longest = longest.max(token.len()),
            Err(error) => break error.to_string(),
        }
    };
    assert!(refused.ends_with("token_size"), "{refused}");
    assert!((MAX_TOKEN_BYTES - 1..=MAX_TOKEN_BYTES).contains(&longest));
}

#[test]
fn both_names_of_the_algorithm_are_accepted() {
    let payload = part(&issue(&spec(PrincipalKind::Interactive)).unwrap(), 1);
    let signer = key("access-1", KeyDomain::AccessJwt);
    for alg in ["EdDSA", "Ed25519"] {
        let header = json!({ "alg": alg, "typ": "at+jwt", "kid": "access-1" });
        let token = forge(&signer, &header, &payload);
        assert!(engine().verify_access_token(&token, now()).is_ok(), "{alg}");
    }
}

#[test]
fn key_for_id_tokens_opens_no_api() {
    let engine = engine();
    let payload = part(&issue(&spec(PrincipalKind::Interactive)).unwrap(), 1);
    let signer = key("id-1", KeyDomain::IdJwt);
    let header = json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": "id-1" });
    let token = forge(&signer, &header, &payload);
    assert_eq!(
        reason(engine.verify_access_token(&token, now())),
        "key_unknown"
    );

    // The same for somebody who knows only the published keys.
    let published = key_set(&engine.access_jwks().unwrap());
    let policy = AccessPolicy::new(ISSUER, API, &PrincipalKind::ALL).unwrap();
    let now = now().timestamp();
    let answer = verify_access_token(token.as_bytes(), &policy, |kid| published.get(kid), now);
    assert_eq!(answer.unwrap_err().reason().as_str(), "key_unknown");
    let for_ids = key_set(&engine.id_jwks().unwrap());
    assert!(published.kids().eq(["access-1"]) && for_ids.kids().eq(["id-1"]));
}

fn id_token() -> String {
    let spec = IdTokenSpec {
        person_id: PERSON,
        tenant_id: TENANT,
        client_id: "web".to_owned(),
        nonce: Some("n-1".to_owned()),
        auth_time: now(),
        amr: vec!["pwd".to_owned()],
    };
    engine()
        .issue_id_token(spec, now(), Duration::minutes(15))
        .unwrap()
}

fn enrollment_token() -> String {
    let spec = MfaEnrollmentSpec {
        person_id: PERSON,
        tenant_id: TENANT,
        client_id: "web".to_owned(),
        enrollment_sid: "mfae_1".to_owned(),
        primary_amr: vec!["pwd".to_owned()],
        auth_time: now(),
    };
    engine()
        .issue_mfa_enrollment_token(spec, now(), Duration::minutes(10))
        .unwrap()
}

#[test]
fn no_kind_of_token_passes_for_another() {
    let engine = engine();
    let access = issue(&spec(PrincipalKind::Interactive)).unwrap();
    let (id, enrollment) = (id_token(), enrollment_token());
    let as_id = |token: &str| engine.verify_id_token(token, "web", Some("n-1"), now());
    let as_enrollment = |token: &str| engine.verify_mfa_enrollment_token(token, now());

    assert!(engine.verify_access_token(&access, now()).is_ok());
    assert_eq!(as_id(&id).unwrap().sub, PERSON);
    assert_eq!(as_enrollment(&enrollment).unwrap().enrollment_sid, "mfae_1");
    for token in [&id, &enrollment] {
        assert_eq!(
            reason(engine.verify_access_token(token, now())),
            "header_typ"
        );
    }
    for token in [&access, &enrollment] {
        assert_eq!(reason(as_id(token)), "header_typ");
    }
    for token in [&access, &id] {
        assert_eq!(reason(as_enrollment(token)), "header_typ");
    }
}

#[test]
fn id_token_is_only_for_its_application_and_its_time() {
    let engine = engine();
    let token = id_token();
    let check = |client, nonce, seconds| {
        let at = now() + Duration::seconds(seconds);
        engine.verify_id_token(&token, client, nonce, at)
    };
    assert!(check("web", None, 0).is_ok());
    assert!(check("web", Some("n-1"), 929).is_ok());
    assert_eq!(reason(check("web", Some("n-1"), 930)), "expired");
    assert!(check("web", Some("n-1"), -30).is_ok());
    assert_eq!(reason(check("web", Some("n-1"), -31)), "iat_in_future");
    assert_eq!(reason(check("other", Some("n-1"), 0)), "aud_mismatch");
    assert_eq!(reason(check("web", Some("n-2"), 0)), "nonce_mismatch");
}

/// Payloads that only the holder of our keys can sign. They are a second line of defence.
#[test]
fn wrong_fields_of_our_own_tokens_are_refused() {
    let engine = engine();
    let cases = [
        ("iss", json!("https://other.example.test"), "iss_mismatch"),
        ("aud", json!("other"), "aud_mismatch"),
        ("token_use", json!("access"), "token_use_mismatch"),
        ("exp", json!(1_800_000_000), "time_order"),
        ("exp", json!(1_800_003_601), "lifetime"),
        ("auth_time", json!(1_800_000_031), "auth_time_in_future"),
        ("sub", json!("service:report"), "payload_fields"),
        ("tenant_id", json!("main"), "payload_fields"),
        ("iat", json!("now"), "payload_fields"),
    ];
    for (field, value, expected) in cases {
        for (typ, kid, domain, token) in [
            ("JWT", "id-1", KeyDomain::IdJwt, id_token()),
            (
                "mfa-enroll+jwt",
                "access-1",
                KeyDomain::AccessJwt,
                enrollment_token(),
            ),
        ] {
            let mut payload = part(&token, 1);
            payload[field] = value.clone();
            let header = json!({ "alg": "EdDSA", "typ": typ, "kid": kid });
            let token = forge(&key(kid, domain), &header, &payload);
            let answer = match typ {
                "JWT" => engine.verify_id_token(&token, "web", None, now()).map(drop),
                _ => engine.verify_mfa_enrollment_token(&token, now()).map(drop),
            };
            assert_eq!(reason(answer), expected, "{typ}: {field} = {value}");
        }
    }

    // A token for enrolling a second factor lives 10 minutes at most.
    let mut payload = part(&enrollment_token(), 1);
    payload["exp"] = json!(1_800_000_601);
    let header = json!({ "alg": "EdDSA", "typ": "mfa-enroll+jwt", "kid": "access-1" });
    let token = forge(&key("access-1", KeyDomain::AccessJwt), &header, &payload);
    let answer = engine.verify_mfa_enrollment_token(&token, now());
    assert_eq!(reason(answer), "lifetime");
}

#[test]
fn refusal_does_not_tell_the_reason() {
    let error = engine().verify_access_token("junk", now()).unwrap_err();
    assert_eq!(error.to_string(), "invalid token");
    assert_eq!(error.code(), "invalid_token");
}

/// Only `interactive` and `service` are valid principal kinds; removed/unknown kinds are refused.
#[test]
fn all_supported_principal_kinds_are_accepted() {
    let engine = engine();
    for kind in PrincipalKind::ALL {
        let mut spec = spec(kind);
        spec.audience = None;
        let token = engine
            .issue_access_token(&spec, now(), Duration::minutes(15))
            .unwrap();
        let answer = engine.verify_access_token(&token, now());
        assert!(answer.is_ok(), "{kind:?}: {answer:?}");
    }

    let base_token = issue(&spec(PrincipalKind::Interactive)).unwrap();
    for unknown_kind in ["guest", "kiosk", "admin"] {
        let mut payload = part(&base_token, 1);
        payload["principal_kind"] = json!(unknown_kind);
        let header = json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": "access-1" });
        let forged = forge(&key("access-1", KeyDomain::AccessJwt), &header, &payload);
        let answer = engine.verify_access_token(&forged, now());
        assert_eq!(
            reason(answer),
            "principal_kind_unknown",
            "unknown principal_kind `{unknown_kind}` must be refused"
        );
    }
}

#[test]
fn mldsa44_and_mldsa65_issue_verify_all_token_types_and_publish_mixed_rfc9964_jwks() {
    for alg in [
        SigningAlgorithm::EdDsa,
        SigningAlgorithm::MlDsa44,
        SigningAlgorithm::MlDsa65,
    ] {
        let acc_kid = format!("acc-{}", alg.as_jws_alg().to_ascii_lowercase());
        let id_kid = format!("id-{}", alg.as_jws_alg().to_ascii_lowercase());
        let acc_key =
            SigningKeyPair::from_seed(&acc_kid, KeyDomain::AccessJwt, alg, [0x21; 32]).unwrap();
        let id_key = SigningKeyPair::from_seed(&id_kid, KeyDomain::IdJwt, alg, [0x42; 32]).unwrap();
        let engine = Ed25519JwtEngine::new(
            Arc::new(RwLock::new(Ed25519KeyRing::new(acc_key))),
            Arc::new(RwLock::new(Ed25519KeyRing::new(id_key))),
            ISSUER,
            API,
        )
        .unwrap();

        // 1. Access token (`at+jwt`)
        let access = engine
            .issue_access_token(
                &spec(PrincipalKind::Interactive),
                now(),
                Duration::minutes(15),
            )
            .unwrap();
        assert_eq!(
            part(&access, 0),
            json!({ "alg": alg.as_jws_alg(), "typ": "at+jwt", "kid": acc_kid })
        );
        let verified_access = engine.verify_access_token(&access, now()).unwrap();
        assert_eq!(verified_access.kid, acc_kid);
        assert_eq!(verified_access.sub, PERSON.to_string());

        // 2. ID token (`JWT`)
        let id_tok = engine
            .issue_id_token(
                IdTokenSpec {
                    person_id: PERSON,
                    tenant_id: TENANT,
                    client_id: "web".to_owned(),
                    nonce: Some("n-pqc".to_owned()),
                    auth_time: now(),
                    amr: vec!["pwd".to_owned()],
                },
                now(),
                Duration::minutes(15),
            )
            .unwrap();
        assert_eq!(
            part(&id_tok, 0),
            json!({ "alg": alg.as_jws_alg(), "typ": "JWT", "kid": id_kid })
        );
        let verified_id = engine
            .verify_id_token(&id_tok, "web", Some("n-pqc"), now())
            .unwrap();
        assert_eq!(verified_id.sub, PERSON);

        // 3. MFA enrollment token (`mfa-enroll+jwt`)
        let mfa_tok = engine
            .issue_mfa_enrollment_token(
                MfaEnrollmentSpec {
                    person_id: PERSON,
                    tenant_id: TENANT,
                    client_id: "web".to_owned(),
                    enrollment_sid: "mfae-pqc".to_owned(),
                    primary_amr: vec!["pwd".to_owned()],
                    auth_time: now(),
                },
                now(),
                Duration::minutes(10),
            )
            .unwrap();
        assert_eq!(
            part(&mfa_tok, 0),
            json!({ "alg": alg.as_jws_alg(), "typ": "mfa-enroll+jwt", "kid": acc_kid })
        );
        let verified_mfa = engine.verify_mfa_enrollment_token(&mfa_tok, now()).unwrap();
        assert_eq!(verified_mfa.enrollment_sid, "mfae-pqc");

        // 4. Cross-token confusion fails for every algorithm.
        assert_eq!(
            reason(engine.verify_access_token(&id_tok, now())),
            "header_typ"
        );
        assert_eq!(
            reason(engine.verify_access_token(&mfa_tok, now())),
            "header_typ"
        );
    }

    // 5. Mixed EdDSA + ML-DSA-44 + ML-DSA-65 key ring publishes RFC 8037 OKP + RFC 9964 AKP
    //    simultaneously, round-trips through JwkSet serde and verifier-core KeySet::from_json,
    //    and verifies tokens signed under all three keys concurrently during rotation.
    let k_ed = SigningKeyPair::from_seed(
        "rot-ed",
        KeyDomain::AccessJwt,
        SigningAlgorithm::EdDsa,
        [1; 32],
    )
    .unwrap();
    let k_44 = SigningKeyPair::from_seed(
        "rot-44",
        KeyDomain::AccessJwt,
        SigningAlgorithm::MlDsa44,
        [2; 32],
    )
    .unwrap();
    let k_65 = SigningKeyPair::from_seed(
        "rot-65",
        KeyDomain::AccessJwt,
        SigningAlgorithm::MlDsa65,
        [3; 32],
    )
    .unwrap();
    let id_ed =
        SigningKeyPair::from_seed("id-rot", KeyDomain::IdJwt, SigningAlgorithm::EdDsa, [4; 32])
            .unwrap();

    let access_ring = Arc::new(RwLock::new(Ed25519KeyRing::new(k_ed)));
    let id_ring = Arc::new(RwLock::new(Ed25519KeyRing::new(id_ed)));
    let engine = Ed25519JwtEngine::new(Arc::clone(&access_ring), id_ring, ISSUER, API).unwrap();

    let tok_ed = engine
        .issue_access_token(
            &spec(PrincipalKind::Interactive),
            now(),
            Duration::minutes(15),
        )
        .unwrap();
    access_ring.write().unwrap().rotate(k_44).unwrap();
    let tok_44 = engine
        .issue_access_token(
            &spec(PrincipalKind::Interactive),
            now(),
            Duration::minutes(15),
        )
        .unwrap();
    access_ring.write().unwrap().rotate(k_65).unwrap();
    let tok_65 = engine
        .issue_access_token(
            &spec(PrincipalKind::Interactive),
            now(),
            Duration::minutes(15),
        )
        .unwrap();

    let jwks = engine.access_jwks().unwrap();
    assert_eq!(jwks.keys.len(), 3);
    let jwks_json = serde_json::to_vec(&jwks).unwrap();
    let round_tripped: JwkSet = serde_json::from_slice(&jwks_json).unwrap();
    assert_eq!(round_tripped, jwks);

    for jwk in &jwks.keys {
        match jwk.kid() {
            "rot-ed" => {
                let okp = jwk.as_okp().expect("EdDSA key must serialize as OKP");
                assert_eq!(okp.kty, "OKP");
                assert_eq!(okp.crv, "Ed25519");
                assert_eq!(okp.alg, "EdDSA");
            }
            "rot-44" => {
                let akp = jwk.as_akp().expect("ML-DSA-44 key must serialize as AKP");
                assert_eq!(akp.kty, "AKP");
                assert_eq!(akp.alg, "ML-DSA-44");
                assert_eq!(akp.key_use, "sig");
                assert_eq!(akp.key_ops, vec!["verify"]);
                assert!(!akp.pub_key.is_empty());
            }
            "rot-65" => {
                let akp = jwk.as_akp().expect("ML-DSA-65 key must serialize as AKP");
                assert_eq!(akp.kty, "AKP");
                assert_eq!(akp.alg, "ML-DSA-65");
                assert_eq!(akp.key_use, "sig");
                assert_eq!(akp.key_ops, vec!["verify"]);
                assert!(!akp.pub_key.is_empty());
            }
            other => panic!("unexpected kid: {other}"),
        }
        assert!(matches!(jwk, PublicJwk::Okp(_) | PublicJwk::Akp(_)));
    }

    // Wire JSON must contain `"pub"` (RFC 9964) for AKP keys and never leak private fields.
    let raw_value: Value = serde_json::from_slice(&jwks_json).unwrap();
    let akp_44 = raw_value["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == "rot-44")
        .unwrap();
    assert_eq!(akp_44["kty"], "AKP");
    assert!(akp_44["pub"].is_string());
    assert!(akp_44.get("priv").is_none());
    assert!(akp_44.get("x").is_none());

    // verifier-core KeySet parses all 3 keys and verifies all 3 active/retired tokens.
    let published = key_set(&jwks);
    assert_eq!(
        published.get("rot-ed").unwrap().algorithm(),
        Algorithm::Ed25519
    );
    assert_eq!(
        published.get("rot-44").unwrap().algorithm(),
        Algorithm::MlDsa44
    );
    assert_eq!(
        published.get("rot-65").unwrap().algorithm(),
        Algorithm::MlDsa65
    );
    let policy = AccessPolicy::new(ISSUER, API, &PrincipalKind::ALL).unwrap();
    for (label, tok, expected_kid) in [
        ("EdDSA", &tok_ed, "rot-ed"),
        ("ML-DSA-44", &tok_44, "rot-44"),
        ("ML-DSA-65", &tok_65, "rot-65"),
    ] {
        let verified = verify_access_token(
            tok.as_bytes(),
            &policy,
            |kid| published.get(kid),
            now().timestamp(),
        )
        .unwrap_or_else(|e| panic!("{label} verification failed: {e}"));
        assert_eq!(verified.kid, expected_kid);
        assert!(engine.verify_access_token(tok, now()).is_ok(), "{label}");
    }

    // Algorithm confusion: signing a token claiming `alg: "ML-DSA-44"` with an EdDSA kid (or vice
    // versa) MUST be rejected as invalid signature.
    let confused_header = URL_SAFE_NO_PAD
        .encode(json!({ "alg": "ML-DSA-44", "typ": "at+jwt", "kid": "rot-ed" }).to_string());
    let payload_b64 = tok_44.split('.').nth(1).unwrap();
    let sig_b64 = tok_44.split('.').nth(2).unwrap();
    let confused = format!("{confused_header}.{payload_b64}.{sig_b64}");
    assert_eq!(
        reason(engine.verify_access_token(&confused, now())),
        "signature"
    );

    let confused_44_with_65 = URL_SAFE_NO_PAD
        .encode(json!({ "alg": "ML-DSA-65", "typ": "at+jwt", "kid": "rot-44" }).to_string());
    let confused_pq = format!(
        "{confused_44_with_65}.{}.{}",
        tok_65.split('.').nth(1).unwrap(),
        tok_65.split('.').nth(2).unwrap()
    );
    assert_eq!(
        reason(engine.verify_access_token(&confused_pq, now())),
        "signature"
    );
}
