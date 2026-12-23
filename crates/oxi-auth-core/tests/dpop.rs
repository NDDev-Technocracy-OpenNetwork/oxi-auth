//! RFC 9449 DPoP proof verification and RFC 7638 JWK thumbprint unit & contract tests.

use std::sync::{Arc, RwLock};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use oxi_auth_core::AuthError;
use oxi_auth_core::claims::AccessTokenSpec;
use oxi_auth_core::dpop::{
    ConfirmationClaim, DPOP_JTI_TTL_SECS, DPOP_MAX_CLOCK_SKEW_SECS, DPOP_TYP, DpopCheck,
    MAX_DPOP_PROOF_BYTES, canonicalize_htu, compute_ath, ed25519_jwk_thumbprint,
    p256_jwk_thumbprint, verify_dpop_proof_stateless,
};
use oxi_auth_core::jwt::Ed25519JwtEngine;
use oxi_auth_core::keys::{Ed25519KeyPair, Ed25519KeyRing, KeyDomain};
use oxi_auth_verify_core::PrincipalKind;
use serde_json::{Value, json};
use uuid::Uuid;

fn now() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 0).unwrap()
}

fn sign_ed25519_proof(key: &SigningKey, header: &Value, payload: &Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(header.to_string());
    let p = URL_SAFE_NO_PAD.encode(payload.to_string());
    let signing_input = format!("{h}.{p}");
    let sig = key.sign(signing_input.as_bytes());
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

fn ed25519_jwk(key: &SigningKey) -> Value {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes()),
    })
}

fn sign_es256_proof(key: &EcdsaKeyPair, header: &Value, payload: &Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(header.to_string());
    let p = URL_SAFE_NO_PAD.encode(payload.to_string());
    let signing_input = format!("{h}.{p}");
    let rng = SystemRandom::new();
    let sig = key.sign(&rng, signing_input.as_bytes()).unwrap();
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

fn es256_key_and_jwk() -> (EcdsaKeyPair, Value, String) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let pub_bytes = key.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 65);
    assert_eq!(pub_bytes[0], 0x04);
    let x: [u8; 32] = pub_bytes[1..33].try_into().unwrap();
    let y: [u8; 32] = pub_bytes[33..65].try_into().unwrap();
    let jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
    });
    let jkt = p256_jwk_thumbprint(&x, &y);
    (key, jwk, jkt)
}

#[test]
fn rfc7638_jwk_thumbprint_matches_rfc8037_vector_and_p256_canonical_json() {
    // RFC 8037 Appendix A.3 official Ed25519 JWK Thumbprint test vector.
    let x_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        ed25519_jwk_thumbprint(&x_bytes),
        "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
    );

    // Canonical htu normalization: lowercase scheme/host, strip default ports, reject query/fragment/userinfo.
    assert_eq!(
        canonicalize_htu("HTTPS://Auth.Example.TEST:443/v1/auth/me").unwrap(),
        "https://auth.example.test/v1/auth/me"
    );
    assert_eq!(
        canonicalize_htu("http://localhost:80/v1/auth/login").unwrap(),
        "http://localhost/v1/auth/login"
    );
    assert_eq!(
        canonicalize_htu("https://auth.example.test:8443/v1/auth/me").unwrap(),
        "https://auth.example.test:8443/v1/auth/me"
    );
    for bad in [
        "https://auth.example.test/v1/auth/me?foo=bar",
        "https://auth.example.test/v1/auth/me?",
        "https://auth.example.test/v1/auth/me#frag",
        "https://user:pass@auth.example.test/v1/auth/me",
        "ftp://auth.example.test/v1/auth/me",
        "not-a-url",
    ] {
        assert!(
            matches!(canonicalize_htu(bad), Err(AuthError::InvalidDpopProof)),
            "expected InvalidDpopProof for {bad}"
        );
    }
}

#[test]
fn dpop_accepts_valid_eddsa_and_es256_proofs_for_issuance_and_resource_requests() {
    let ts = now();
    let htu = "https://auth.example.test/v1/auth/login";
    let me_htu = "https://auth.example.test/v1/auth/me";
    let token = "sample-access-token-value";

    // EdDSA issuance (no ath) and resource request (with ath + jkt).
    let ed_key = SigningKey::from_bytes(&[0x42; 32]);
    let ed_jkt = ed25519_jwk_thumbprint(ed_key.verifying_key().as_bytes());
    let ed_header = json!({ "typ": DPOP_TYP, "alg": "EdDSA", "jwk": ed25519_jwk(&ed_key) });
    let ed_issue_proof = sign_ed25519_proof(
        &ed_key,
        &ed_header,
        &json!({ "jti": "ed-1", "htm": "POST", "htu": htu, "iat": ts.timestamp() }),
    );
    let verified = verify_dpop_proof_stateless(&DpopCheck {
        proof: &ed_issue_proof,
        expected_method: "POST",
        expected_htu: htu,
        expected_access_token: None,
        expected_jkt: None,
        now: ts,
    })
    .unwrap();
    assert_eq!(verified.jkt, ed_jkt);
    assert_eq!(verified.alg, "EdDSA");
    assert_eq!(verified.jti, "ed-1");

    let ed_me_proof = sign_ed25519_proof(
        &ed_key,
        &ed_header,
        &json!({
            "jti": "ed-2",
            "htm": "GET",
            "htu": "HTTPS://AUTH.EXAMPLE.TEST:443/v1/auth/me",
            "iat": ts.timestamp(),
            "ath": compute_ath(token),
        }),
    );
    let verified = verify_dpop_proof_stateless(&DpopCheck {
        proof: &ed_me_proof,
        expected_method: "GET",
        expected_htu: me_htu,
        expected_access_token: Some(token),
        expected_jkt: Some(&ed_jkt),
        now: ts,
    })
    .unwrap();
    assert_eq!(verified.jkt, ed_jkt);

    // ES256 (P-256 via aws-lc-rs) issuance and resource request.
    let (ec_key, ec_jwk, ec_jkt) = es256_key_and_jwk();
    let ec_header = json!({ "typ": DPOP_TYP, "alg": "ES256", "jwk": ec_jwk });
    let ec_issue_proof = sign_es256_proof(
        &ec_key,
        &ec_header,
        &json!({ "jti": "ec-1", "htm": "POST", "htu": htu, "iat": ts.timestamp() }),
    );
    let verified = verify_dpop_proof_stateless(&DpopCheck {
        proof: &ec_issue_proof,
        expected_method: "POST",
        expected_htu: htu,
        expected_access_token: None,
        expected_jkt: None,
        now: ts,
    })
    .unwrap();
    assert_eq!(verified.jkt, ec_jkt);
    assert_eq!(verified.alg, "ES256");

    let ec_me_proof = sign_es256_proof(
        &ec_key,
        &ec_header,
        &json!({
            "jti": "ec-2",
            "htm": "GET",
            "htu": me_htu,
            "iat": ts.timestamp(),
            "ath": compute_ath(token),
        }),
    );
    let verified = verify_dpop_proof_stateless(&DpopCheck {
        proof: &ec_me_proof,
        expected_method: "GET",
        expected_htu: me_htu,
        expected_access_token: Some(token),
        expected_jkt: Some(&ec_jkt),
        now: ts,
    })
    .unwrap();
    assert_eq!(verified.jkt, ec_jkt);
}

#[test]
fn dpop_rejects_all_rfc9449_edge_and_attack_cases() {
    let ts = now();
    let htu = "https://auth.example.test/v1/auth/me";
    let token = "access-token-abc";
    let ed_key = SigningKey::from_bytes(&[0x55; 32]);
    let other_key = SigningKey::from_bytes(&[0x66; 32]);
    let ed_jkt = ed25519_jwk_thumbprint(ed_key.verifying_key().as_bytes());
    let base_header = json!({ "typ": DPOP_TYP, "alg": "EdDSA", "jwk": ed25519_jwk(&ed_key) });
    let base_payload = json!({
        "jti": "jti-1",
        "htm": "GET",
        "htu": htu,
        "iat": ts.timestamp(),
        "ath": compute_ath(token),
    });

    // Exact ±60s clock skew boundaries: ±60s accepted, ±61s rejected.
    for delta in [-DPOP_MAX_CLOCK_SKEW_SECS, DPOP_MAX_CLOCK_SKEW_SECS] {
        let mut payload = base_payload.clone();
        payload["iat"] = json!(ts.timestamp() + delta);
        let proof = sign_ed25519_proof(&ed_key, &base_header, &payload);
        assert!(
            verify_dpop_proof_stateless(&DpopCheck {
                proof: &proof,
                expected_method: "GET",
                expected_htu: htu,
                expected_access_token: Some(token),
                expected_jkt: Some(&ed_jkt),
                now: ts,
            })
            .is_ok(),
            "delta {delta}s must be accepted"
        );
    }
    for delta in [
        -(DPOP_MAX_CLOCK_SKEW_SECS + 1),
        DPOP_MAX_CLOCK_SKEW_SECS + 1,
    ] {
        let mut payload = base_payload.clone();
        payload["iat"] = json!(ts.timestamp() + delta);
        let proof = sign_ed25519_proof(&ed_key, &base_header, &payload);
        assert!(
            matches!(
                verify_dpop_proof_stateless(&DpopCheck {
                    proof: &proof,
                    expected_method: "GET",
                    expected_htu: htu,
                    expected_access_token: Some(token),
                    expected_jkt: Some(&ed_jkt),
                    now: ts,
                }),
                Err(AuthError::InvalidDpopProof)
            ),
            "delta {delta}s must be rejected"
        );
    }

    // Wrong typ, unsupported alg, crit header, private JWK members, mismatched key, wrong htm/htu/ath/jkt.
    let bad_headers = [
        json!({ "typ": "JWT", "alg": "EdDSA", "jwk": ed25519_jwk(&ed_key) }),
        json!({ "typ": "at+jwt", "alg": "EdDSA", "jwk": ed25519_jwk(&ed_key) }),
        json!({ "typ": DPOP_TYP, "alg": "none", "jwk": ed25519_jwk(&ed_key) }),
        json!({ "typ": DPOP_TYP, "alg": "HS256", "jwk": ed25519_jwk(&ed_key) }),
        json!({ "typ": DPOP_TYP, "alg": "eddsa", "jwk": ed25519_jwk(&ed_key) }),
        json!({ "typ": DPOP_TYP, "alg": "EdDSA", "crit": ["exp"], "jwk": ed25519_jwk(&ed_key) }),
        json!({ "typ": DPOP_TYP, "alg": "EdDSA" }),
        json!({ "typ": DPOP_TYP, "alg": "EdDSA", "jwk": { "kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(ed_key.verifying_key().as_bytes()), "d": "c2VjcmV0" } }),
        json!({ "typ": DPOP_TYP, "alg": "EdDSA", "jwk": { "kty": "oct", "k": "c2VjcmV0" } }),
        json!({ "typ": DPOP_TYP, "alg": "ES256", "jwk": ed25519_jwk(&ed_key) }),
    ];
    for hdr in bad_headers {
        let proof = sign_ed25519_proof(&ed_key, &hdr, &base_payload);
        assert!(
            matches!(
                verify_dpop_proof_stateless(&DpopCheck {
                    proof: &proof,
                    expected_method: "GET",
                    expected_htu: htu,
                    expected_access_token: Some(token),
                    expected_jkt: Some(&ed_jkt),
                    now: ts,
                }),
                Err(AuthError::InvalidDpopProof)
            ),
            "bad header must be rejected: {hdr}"
        );
    }

    // Signed by wrong private key for the embedded JWK.
    let wrong_sig = sign_ed25519_proof(&other_key, &base_header, &base_payload);
    assert!(matches!(
        verify_dpop_proof_stateless(&DpopCheck {
            proof: &wrong_sig,
            expected_method: "GET",
            expected_htu: htu,
            expected_access_token: Some(token),
            expected_jkt: Some(&ed_jkt),
            now: ts,
        }),
        Err(AuthError::InvalidDpopProof)
    ));

    // Wrong htm, htu with query, wrong ath, missing ath on resource, unexpected ath on issuance, wrong jkt.
    for payload in [
        json!({ "jti": "1", "htm": "POST", "htu": htu, "iat": ts.timestamp(), "ath": compute_ath(token) }),
        json!({ "jti": "1", "htm": "GET", "htu": format!("{htu}?x=1"), "iat": ts.timestamp(), "ath": compute_ath(token) }),
        json!({ "jti": "1", "htm": "GET", "htu": htu, "iat": ts.timestamp(), "ath": compute_ath("other") }),
        json!({ "jti": "1", "htm": "GET", "htu": htu, "iat": ts.timestamp() }),
        json!({ "jti": "", "htm": "GET", "htu": htu, "iat": ts.timestamp(), "ath": compute_ath(token) }),
    ] {
        let proof = sign_ed25519_proof(&ed_key, &base_header, &payload);
        assert!(
            matches!(
                verify_dpop_proof_stateless(&DpopCheck {
                    proof: &proof,
                    expected_method: "GET",
                    expected_htu: htu,
                    expected_access_token: Some(token),
                    expected_jkt: Some(&ed_jkt),
                    now: ts,
                }),
                Err(AuthError::InvalidDpopProof)
            ),
            "bad payload must be rejected: {payload}"
        );
    }

    // Unexpected `ath` on issuance (expected_access_token = None) and wrong `expected_jkt`.
    let valid_proof = sign_ed25519_proof(&ed_key, &base_header, &base_payload);
    assert!(matches!(
        verify_dpop_proof_stateless(&DpopCheck {
            proof: &valid_proof,
            expected_method: "GET",
            expected_htu: htu,
            expected_access_token: None,
            expected_jkt: None,
            now: ts,
        }),
        Err(AuthError::InvalidDpopProof)
    ));
    let other_jkt = ed25519_jwk_thumbprint(other_key.verifying_key().as_bytes());
    assert!(matches!(
        verify_dpop_proof_stateless(&DpopCheck {
            proof: &valid_proof,
            expected_method: "GET",
            expected_htu: htu,
            expected_access_token: Some(token),
            expected_jkt: Some(&other_jkt),
            now: ts,
        }),
        Err(AuthError::InvalidDpopProof)
    ));

    // Duplicate JSON keys in payload must be rejected.
    let dup_payload = format!(
        r#"{{"jti":"1","htm":"POST","htm":"GET","htu":"{htu}","iat":{},"ath":"{}"}}"#,
        ts.timestamp(),
        compute_ath(token)
    );
    let h = URL_SAFE_NO_PAD.encode(base_header.to_string());
    let p = URL_SAFE_NO_PAD.encode(dup_payload);
    let sig = ed_key.sign(format!("{h}.{p}").as_bytes());
    let dup_proof = format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
    assert!(matches!(
        verify_dpop_proof_stateless(&DpopCheck {
            proof: &dup_proof,
            expected_method: "GET",
            expected_htu: htu,
            expected_access_token: Some(token),
            expected_jkt: Some(&ed_jkt),
            now: ts,
        }),
        Err(AuthError::InvalidDpopProof)
    ));

    // Oversized proof (> MAX_DPOP_PROOF_BYTES) fails fast.
    let giant = "a".repeat(MAX_DPOP_PROOF_BYTES + 1);
    assert!(matches!(
        verify_dpop_proof_stateless(&DpopCheck {
            proof: &giant,
            expected_method: "GET",
            expected_htu: htu,
            expected_access_token: Some(token),
            expected_jkt: Some(&ed_jkt),
            now: ts,
        }),
        Err(AuthError::InvalidDpopProof)
    ));
}

#[test]
fn access_token_cnf_is_omitted_when_none_and_round_trips_when_present() {
    let ts = now();
    let access_key =
        Ed25519KeyPair::from_seed("access-1", KeyDomain::AccessJwt, [0x11; 32]).unwrap();
    let id_key = Ed25519KeyPair::from_seed("id-1", KeyDomain::IdJwt, [0x22; 32]).unwrap();
    let engine = Ed25519JwtEngine::new(
        Arc::new(RwLock::new(Ed25519KeyRing::new(access_key))),
        Arc::new(RwLock::new(Ed25519KeyRing::new(id_key))),
        "https://auth.example.test",
        "https://api.example.test",
    )
    .unwrap();
    let tenant = Uuid::now_v7();
    let person = Uuid::now_v7();
    let base_spec = AccessTokenSpec {
        sub: person.to_string(),
        client_id: "web".to_owned(),
        audience: None,
        tenant_id: tenant,
        place_id: tenant,
        principal_kind: PrincipalKind::Interactive,
        sid: Some("sid-1".to_owned()),
        membership_ver: Some(1),
        auth_time: Some(ts),
        scopes: vec!["openid".to_owned()],
        amr: vec!["pwd".to_owned()],
        cnf: None,
    };

    // Unbound token (DpopMode::Disabled / no DPoP): zero `cnf` key in JWT JSON.
    let unbound = engine
        .issue_access_token(&base_spec, ts, Duration::minutes(15))
        .unwrap();
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(unbound.split('.').nth(1).unwrap())
        .unwrap();
    let payload_json: Value = serde_json::from_slice(&payload_bytes).unwrap();
    assert!(
        payload_json.get("cnf").is_none(),
        "unbound token must not emit cnf: {payload_json}"
    );
    let (unbound_claims, cnf) = engine.verify_access_token_with_cnf(&unbound, ts).unwrap();
    assert!(unbound_claims.cnf_jkt.is_none());
    assert!(cnf.is_none());

    // DPoP-bound token: passes oxi-auth-verify-core AND populates `claims.cnf_jkt` directly.
    let jkt = ed25519_jwk_thumbprint(&[0x33; 32]);
    let mut bound_spec = base_spec;
    bound_spec.cnf = Some(ConfirmationClaim { jkt: jkt.clone() });
    let bound = engine
        .issue_access_token(&bound_spec, ts, Duration::minutes(15))
        .unwrap();
    let direct_claims = engine.verify_access_token(&bound, ts).unwrap();
    assert_eq!(direct_claims.cnf_jkt.as_deref(), Some(jkt.as_str()));
    let (claims, extracted) = engine.verify_access_token_with_cnf(&bound, ts).unwrap();
    assert_eq!(claims.sub, person.to_string());
    assert_eq!(claims.cnf_jkt.as_deref(), Some(jkt.as_str()));
    assert_eq!(extracted, Some(ConfirmationClaim { jkt }));

    // Forged token with malformed `cnf` (extra key or wrong length) is refused by verifier-core.
    let signer = Ed25519KeyPair::from_seed("access-1", KeyDomain::AccessJwt, [0x11; 32]).unwrap();
    for bad_cnf in [
        json!({ "jkt": "too-short" }),
        json!({ "jkt": ed25519_jwk_thumbprint(&[0x33; 32]), "extra": true }),
        json!("not-an-object"),
    ] {
        let mut forged_payload = payload_json.clone();
        forged_payload["cnf"] = bad_cnf;
        let h = URL_SAFE_NO_PAD
            .encode(json!({ "alg": "EdDSA", "typ": "at+jwt", "kid": "access-1" }).to_string());
        let p = URL_SAFE_NO_PAD.encode(forged_payload.to_string());
        let sig = signer.sign(format!("{h}.{p}").as_bytes());
        let forged = format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
        assert!(matches!(
            engine.verify_access_token(&forged, ts),
            Err(AuthError::TokenRefused {
                reason: "cnf_invalid"
            })
        ));
    }

    // Malformed cnf.jkt is refused at issuance.
    let mut bad_spec = bound_spec;
    bad_spec.cnf = Some(ConfirmationClaim {
        jkt: "too-short".to_owned(),
    });
    assert!(matches!(
        engine.issue_access_token(&bad_spec, ts, Duration::minutes(15)),
        Err(AuthError::InvalidClaims(_))
    ));
}

#[test]
fn dpop_jti_ttl_covers_double_clock_skew_window_plus_drift_margin() {
    assert_eq!(DPOP_JTI_TTL_SECS, 180);
    let min_required = u64::try_from(DPOP_MAX_CLOCK_SKEW_SECS * 2 + 60).unwrap();
    assert!(
        DPOP_JTI_TTL_SECS >= min_required,
        "DPOP_JTI_TTL_SECS ({DPOP_JTI_TTL_SECS}) must cover 2 * skew + 60s ({min_required})"
    );
}
