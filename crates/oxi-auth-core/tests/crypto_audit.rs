//! Cryptographic audit regression suite covering entropy, constant-time comparisons,
//! RFC 6238 TOTP replay/skew edge cases, HKDF+AEAD nonce/AAD isolation, and Debug redaction.

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

use chrono::{Duration, TimeZone, Utc};
use oxi_auth_core::AuthError;
use oxi_auth_core::access_key::{
    Door, Holder, HolderKeys, HolderStatus, PresentedKey, StoredKey, check_key,
};
use oxi_auth_core::claims::IdTokenSpec;
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::clock::OsEntropy;
use oxi_auth_core::consent::PendingSecret;
use oxi_auth_core::contact::Email;
use oxi_auth_core::delegation::Actor;
use oxi_auth_core::device::{DeviceLevel, DeviceMark};
use oxi_auth_core::factors::{PasskeyCeremonyPurpose, StoredPasskeyChallenge};
use oxi_auth_core::invitation::new_invitation_token;
use oxi_auth_core::jwt::Ed25519JwtEngine;
use oxi_auth_core::keys::{
    Ed25519KeyPair, Ed25519KeyRing, KeyDomain, SigningAlgorithm, SigningKeyPair,
};
use oxi_auth_core::oauth::{
    OAuthClientAuth, OAuthCodeProtection, OAuthFlowIntent, OAuthProviderConfig, OAuthProviderKind,
    OAuthStateRecord, PkcePair,
};
use oxi_auth_core::one_time::AddressProof;
use oxi_auth_core::password::{Argon2Policy, PasswordHasher};
use oxi_auth_core::recovery::{RecoveryOrigin, RecoveryPass};
use oxi_auth_core::refresh::RefreshRow;
use oxi_auth_core::secret::{
    SealingKey, SealingKeyRing, SealingKeyScope, SecretBytes, SecretString, ct_eq_bytes, ct_eq_str,
};
use oxi_auth_core::session::BffSigningKey;
use oxi_auth_core::totp::{
    ActiveTotpCredential, MfaChallengeRecord, MfaEnrollmentSessionRecord, PendingTotpEnrollment,
    RecoveryCodeSet, TotpAlgorithm, TotpConfig, TotpEngine, TotpSecret,
};
use serde_json::json;
use url::Url;
use uuid::Uuid;

fn fixed_now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0)
        .single()
        .expect("valid fixed timestamp")
}

#[test]
fn totp_replay_within_window_skew_boundaries_and_overflow_guard() {
    let engine = TotpEngine::new(TotpConfig::new("OxiAuth", TotpAlgorithm::Sha1).unwrap());
    let secret = TotpSecret::from_bytes(vec![0x37; 20]).unwrap();
    let now = fixed_now();
    let step_now = u64::try_from(now.timestamp()).unwrap() / 30;

    let code_prev = engine
        .generate_code(&secret, now - Duration::seconds(30))
        .unwrap();
    let code_now = engine.generate_code(&secret, now).unwrap();
    let code_next = engine
        .generate_code(&secret, now + Duration::seconds(30))
        .unwrap();
    let code_plus_2 = engine
        .generate_code(&secret, now + Duration::seconds(60))
        .unwrap();

    // Exact current step succeeds on first use.
    let accepted = engine
        .verify_code_pure(&secret, &code_now, now, None)
        .unwrap();
    assert_eq!(accepted, step_now);

    // Replaying the exact same step within the same 30s window is rejected.
    assert!(matches!(
        engine.verify_code_pure(&secret, &code_now, now, Some(accepted)),
        Err(AuthError::TotpReplayDetected)
    ));
    assert!(matches!(
        engine.verify_code_pure(
            &secret,
            &code_now,
            now + Duration::seconds(29),
            Some(accepted)
        ),
        Err(AuthError::TotpReplayDetected)
    ));

    // Backward-skew step (T-1) is also rejected after T was accepted.
    assert!(matches!(
        engine.verify_code_pure(&secret, &code_prev, now, Some(accepted)),
        Err(AuthError::TotpReplayDetected)
    ));

    // Forward-skew step (T+1) is accepted while at time T, then neither T nor T+1 can be replayed.
    let accepted_next = engine
        .verify_code_pure(&secret, &code_next, now, Some(accepted))
        .unwrap();
    assert_eq!(accepted_next, step_now + 1);
    assert!(matches!(
        engine.verify_code_pure(&secret, &code_next, now, Some(accepted_next)),
        Err(AuthError::TotpReplayDetected)
    ));
    assert!(matches!(
        engine.verify_code_pure(
            &secret,
            &code_now,
            now + Duration::seconds(30),
            Some(accepted_next)
        ),
        Err(AuthError::TotpReplayDetected)
    ));

    // Step T+2 is rejected at time T (outside +/-1 skew) and accepted once clock advances to T+30s.
    assert!(matches!(
        engine.verify_code_pure(&secret, &code_plus_2, now, Some(accepted_next)),
        Err(AuthError::InvalidTotpCode)
    ));
    let accepted_plus_2 = engine
        .verify_code_pure(
            &secret,
            &code_plus_2,
            now + Duration::seconds(30),
            Some(accepted_next),
        )
        .unwrap();
    assert_eq!(accepted_plus_2, step_now + 2);

    // Wrong length or non-digit codes are rejected without panic.
    for bad in ["", "12345", "1234567", "abcdef", "000000 "] {
        let res = engine.verify_code_pure(&secret, bad, now, None);
        if bad.trim() != code_now && bad.trim() != code_prev && bad.trim() != code_next {
            assert!(matches!(res, Err(AuthError::InvalidTotpCode)), "{bad:?}");
        }
    }

    // Epoch-0 boundary does not underflow when skew_steps = 1.
    let epoch = Utc.timestamp_opt(0, 0).single().unwrap();
    let code_epoch = engine.generate_code(&secret, epoch).unwrap();
    let step_zero = engine
        .verify_code_pure(&secret, &code_epoch, epoch, None)
        .unwrap();
    assert_eq!(step_zero, 0);
    assert!(matches!(
        engine.verify_code_pure(&secret, &code_epoch, epoch, Some(0)),
        Err(AuthError::TotpReplayDetected)
    ));
}

#[test]
fn totp_consecutive_step_code_collision_accepts_fresh_step_after_prior_step_used() {
    // Deterministically find two consecutive 30s steps whose 6-digit RFC 6238 code collides.
    // A naive `window.find(...)` stops at the already-used step (T-1) and falsely reports replay
    // when the user presents the valid code for step T.
    let engine = TotpEngine::new(TotpConfig::new("OxiAuth", TotpAlgorithm::Sha1).unwrap());
    let secret = TotpSecret::from_bytes(vec![0x42; 20]).unwrap();
    let mut prev_code = engine
        .generate_code(&secret, Utc.timestamp_opt(0, 0).single().unwrap())
        .unwrap();
    let mut collided_step = None;
    for step in 1_u64..2_500_000 {
        let at = Utc
            .timestamp_opt(i64::try_from(step * 30).unwrap(), 0)
            .single()
            .unwrap();
        let code = engine.generate_code(&secret, at).unwrap();
        if code == prev_code {
            collided_step = Some((step, code));
            break;
        }
        prev_code = code;
    }
    let (step, code) = collided_step.expect("expected a consecutive-step collision within search");
    let at_step = Utc
        .timestamp_opt(i64::try_from(step * 30).unwrap(), 0)
        .single()
        .unwrap();

    // Step `step - 1` was already accepted. At `at_step`, presenting `code` MUST match the fresh
    // step `step` rather than falsely failing on `step - 1`.
    let accepted = engine
        .verify_code_pure(&secret, &code, at_step, Some(step - 1))
        .unwrap();
    assert_eq!(accepted, step);

    // Once `step` itself is recorded, replaying `code` at `at_step` MUST fail as replay.
    assert!(matches!(
        engine.verify_code_pure(&secret, &code, at_step, Some(step)),
        Err(AuthError::TotpReplayDetected)
    ));
}

#[test]
fn aead_nonces_are_unique_and_cross_person_version_purpose_deadline_swaps_fail() {
    let now = fixed_now();
    let ring = SealingKeyRing::generate("seal-audit-1").unwrap();
    let alice = Uuid::now_v7();
    let bob = Uuid::now_v7();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha256);

    // 64 repeated seals of the exact same TOTP secret produce 64 distinct nonces and ciphertexts.
    let mut nonces = BTreeSet::new();
    let mut ciphertexts = BTreeSet::new();
    for _ in 0..64 {
        let env = secret.seal_at_rest(&ring, "realm-a", alice, 1).unwrap();
        assert!(nonces.insert(env.nonce_b64));
        assert!(ciphertexts.insert(env.ciphertext_b64));
    }

    // Cross-person, cross-version, and cross-realm TOTP ciphertext swaps MUST fail AEAD verification.
    let alice_v1 = secret.seal_at_rest(&ring, "realm-a", alice, 1).unwrap();
    assert!(TotpSecret::open_from_rest(&ring, &alice_v1, "realm-a", alice, 1, now).is_ok());
    assert!(matches!(
        TotpSecret::open_from_rest(&ring, &alice_v1, "realm-b", alice, 1, now),
        Err(AuthError::SealingError(_))
    ));
    assert!(matches!(
        TotpSecret::open_from_rest(&ring, &alice_v1, "realm-a", bob, 1, now),
        Err(AuthError::SealingError(_))
    ));
    assert!(matches!(
        TotpSecret::open_from_rest(&ring, &alice_v1, "realm-a", alice, 2, now),
        Err(AuthError::SealingError(_))
    ));

    // Cross-table/cross-purpose, cross-realm, and deadline tampering MUST fail AEAD verification.
    let scope_a = SealingKeyScope {
        deployment_realm: "realm-a",
        purpose: "table-a",
        tenant_id: "tenant-1",
        family_id: "fam-1",
        generation: 1,
    };
    let scope_b = SealingKeyScope {
        purpose: "table-b",
        ..scope_a.clone()
    };
    let scope_other_realm = SealingKeyScope {
        deployment_realm: "realm-b",
        ..scope_a.clone()
    };
    let deadline = (now + Duration::seconds(60)).timestamp_millis();
    let sealed = ring
        .seal(&scope_a, &[b"person-a"], b"payload", Some(deadline))
        .unwrap();
    assert!(matches!(
        ring.open(&sealed, &scope_b, &[b"person-a"], now),
        Err(AuthError::SealingError(_))
    ));
    assert!(matches!(
        ring.open(&sealed, &scope_other_realm, &[b"person-a"], now),
        Err(AuthError::SealingError(_))
    ));

    let mut tampered_deadline = sealed.clone();
    tampered_deadline.deadline_unix_ms = Some(deadline + 60_000);
    assert!(matches!(
        ring.open(&tampered_deadline, &scope_a, &[b"person-a"], now),
        Err(AuthError::SealingError(_))
    ));
    let mut cleared_deadline = sealed;
    cleared_deadline.deadline_unix_ms = None;
    assert!(matches!(
        ring.open(&cleared_deadline, &scope_a, &[b"person-a"], now),
        Err(AuthError::SealingError(_))
    ));
}

#[test]
fn deployment_realm_is_bound_without_field_boundary_collisions_and_empty_realm_is_refused() {
    let now = fixed_now();
    let key1 = SealingKey::from_bytes("seal-1", [0x44; 32]).unwrap();
    let key2 = SealingKey::from_bytes("seal-2", [0x55; 32]).unwrap();
    let ring1 = SealingKeyRing::new(key1.clone());
    let mut overlap = SealingKeyRing::new(key2.clone());
    overlap.add_decryption_key(key1).unwrap();
    let ring2 = SealingKeyRing::new(key2);

    let person = Uuid::now_v7();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha256);

    // 1. Cross-realm TOTP open and rewrap MUST fail closed; matching realm succeeds.
    let sealed_a = secret.seal_at_rest(&ring1, "realm-a", person, 1).unwrap();
    assert_eq!(sealed_a.version, 2);
    assert!(matches!(
        TotpSecret::open_from_rest(&ring1, &sealed_a, "realm-b", person, 1, now),
        Err(AuthError::SealingError(_))
    ));
    assert!(matches!(
        TotpSecret::rewrap_at_rest(&overlap, &sealed_a, "realm-b", person, 1, now),
        Err(AuthError::SealingError(_))
    ));
    let rewrapped_a = TotpSecret::rewrap_at_rest(&overlap, &sealed_a, "realm-a", person, 1, now)
        .expect("rewrap with matching deployment_realm must succeed");
    assert!(TotpSecret::open_from_rest(&ring2, &rewrapped_a, "realm-a", person, 1, now).is_ok());
    assert!(matches!(
        TotpSecret::open_from_rest(&ring2, &rewrapped_a, "realm-b", person, 1, now),
        Err(AuthError::SealingError(_))
    ));

    // Legacy version 1 envelope (pre-realm-binding) is refused cleanly.
    let mut legacy_v1 = sealed_a.clone();
    legacy_v1.version = 1;
    assert!(matches!(
        TotpSecret::open_from_rest(&ring1, &legacy_v1, "realm-a", person, 1, now),
        Err(AuthError::SealingError(_))
    ));

    // 2. Empty, whitespace-only, padded, control-char, or oversized realms are always refused.
    let too_long = "r".repeat(oxi_auth_core::MAX_DEPLOYMENT_REALM_BYTES + 1);
    for bad_realm in [
        "",
        "   ",
        " realm-a",
        "realm-a ",
        "realm\na",
        "realm\0a",
        too_long.as_str(),
    ] {
        assert!(
            matches!(
                secret.seal_at_rest(&ring1, bad_realm, person, 1),
                Err(AuthError::InvalidConfig(_))
            ),
            "seal_at_rest must refuse {bad_realm:?}"
        );
        assert!(
            matches!(
                TotpSecret::open_from_rest(&ring1, &sealed_a, bad_realm, person, 1, now),
                Err(AuthError::InvalidConfig(_))
            ),
            "open_from_rest must refuse {bad_realm:?}"
        );
        assert!(
            matches!(
                TotpSecret::rewrap_at_rest(&overlap, &sealed_a, bad_realm, person, 1, now),
                Err(AuthError::InvalidConfig(_))
            ),
            "rewrap_at_rest must refuse {bad_realm:?}"
        );
    }

    // 3. Field-boundary shifts across `(deployment_realm, purpose, tenant_id, family_id, aad)`
    //    MUST NOT collide because every field is length-prefixed in both HKDF info and AEAD AAD.
    let scope = SealingKeyScope {
        deployment_realm: "realm-a",
        purpose: "totp",
        tenant_id: "t1",
        family_id: "f1",
        generation: 1,
    };
    let sealed = ring1
        .seal(&scope, &[b"extra"], b"seed-bytes", None)
        .unwrap();
    assert_eq!(
        ring1
            .open(&sealed, &scope, &[b"extra"], now)
            .unwrap()
            .expose_secret(),
        b"seed-bytes"
    );

    let shifted_cases: &[(SealingKeyScope<'_>, &[&[u8]])] = &[
        (
            SealingKeyScope {
                deployment_realm: "realm-",
                purpose: "atotp",
                tenant_id: "t1",
                family_id: "f1",
                generation: 1,
            },
            &[b"extra"],
        ),
        (
            SealingKeyScope {
                deployment_realm: "realm-at",
                purpose: "otp",
                tenant_id: "t1",
                family_id: "f1",
                generation: 1,
            },
            &[b"extra"],
        ),
        (
            SealingKeyScope {
                deployment_realm: "realm-a",
                purpose: "totpt",
                tenant_id: "1",
                family_id: "f1",
                generation: 1,
            },
            &[b"extra"],
        ),
        (
            SealingKeyScope {
                deployment_realm: "realm-a",
                purpose: "totp",
                tenant_id: "t1f",
                family_id: "1",
                generation: 1,
            },
            &[b"extra"],
        ),
        (
            SealingKeyScope {
                deployment_realm: "realm-ae",
                purpose: "totp",
                tenant_id: "t1",
                family_id: "f1",
                generation: 1,
            },
            &[b"xtra"],
        ),
        (
            SealingKeyScope {
                deployment_realm: "realm-",
                purpose: "totp",
                tenant_id: "t1",
                family_id: "f1",
                generation: 1,
            },
            &[b"aextra"],
        ),
    ];
    for (shifted_scope, shifted_aad) in shifted_cases {
        assert!(
            matches!(
                ring1.open(&sealed, shifted_scope, shifted_aad, now),
                Err(AuthError::SealingError(_))
            ),
            "field-boundary shift must not open sealed envelope: scope={shifted_scope:?}"
        );
    }
}

#[test]
fn bearer_and_secret_tokens_carry_csprng_entropy_and_never_collide() {
    let now = fixed_now();
    let ring = SealingKeyRing::generate("refresh-audit-1").unwrap();
    let tenant = Uuid::now_v7();
    let person = Uuid::now_v7();
    let email = Email::parse("alice@example.org").unwrap().into();

    let mut refresh_tokens = BTreeSet::new();
    let mut invitations = BTreeSet::new();
    let mut pending_secrets = BTreeSet::new();
    let mut pkce_verifiers = BTreeSet::new();
    let mut recovery_passes = BTreeSet::new();
    let mut address_proofs = BTreeSet::new();
    let mut mfa_challenges = BTreeSet::new();
    let mut mfa_enrolls = BTreeSet::new();
    let mut device_marks = BTreeSet::new();

    for _ in 0..32 {
        let row = RefreshRow::open(
            Uuid::now_v7(),
            "https://a.example".to_owned(),
            &OsEntropy,
            now,
        )
        .unwrap();
        let refresh = row.issue(&ring).unwrap();
        assert!(refresh.len() >= 80);
        assert!(refresh_tokens.insert(refresh.expose_secret().to_owned()));

        let (inv, _) = new_invitation_token();
        assert!(inv.len() >= 43); // 256 bits base64url
        assert!(invitations.insert(inv.expose_secret().to_owned()));

        let pending = PendingSecret::generate();
        assert!(pending.expose().len() >= 43); // 256 bits base64url
        assert!(pending_secrets.insert(pending.expose().to_owned()));

        let pkce = PkcePair::generate_s256();
        assert!(pkce.code_verifier.len() >= 43);
        assert!(pkce_verifiers.insert(pkce.code_verifier.expose_secret().to_owned()));

        let rec = RecoveryPass::new(
            tenant,
            person,
            RecoveryOrigin::OwnContact {
                contact_id: Uuid::now_v7(),
            },
            None,
            now,
        );
        assert!(rec.token().len() >= 47); // rec_ + 43 chars
        assert!(recovery_passes.insert(rec.token().to_owned()));

        let addr = AddressProof::new(tenant, &email, now);
        assert!(addr.token().len() >= 48); // addr_ + 43 chars
        assert!(address_proofs.insert(addr.token().to_owned()));

        let mfa = MfaChallengeRecord::generate_id();
        assert!(mfa.len() >= 36); // mfa_ + 32 chars (192 bits)
        assert!(mfa_challenges.insert(mfa));

        let mfae = MfaEnrollmentSessionRecord::generate_sid();
        assert!(mfae.len() >= 37); // mfae_ + 32 chars (192 bits)
        assert!(mfa_enrolls.insert(mfae));

        let mark = DeviceMark::default()
            .remember(&ring, person, DeviceLevel::FirstStep, &OsEntropy, now)
            .unwrap()
            .encode();
        assert!(mark.len() >= 70);
        assert!(device_marks.insert(mark.expose_secret().to_owned()));
    }

    // Access keys carry 256 random bits (43 base62 chars) and verify via constant-time digest.
    let holder = Holder::Service {
        organization: tenant,
        service: Uuid::now_v7(),
    };
    let keys = HolderKeys::new(holder, HolderStatus::Active, vec![]).unwrap();
    let issued = keys
        .issue(
            Uuid::now_v7(),
            None,
            Actor::Service {
                service: Uuid::now_v7(),
            },
            now,
        )
        .unwrap();
    let presented = PresentedKey::parse(issued.key.text.expose_secret()).unwrap();
    let stored = StoredKey {
        row: issued.row,
        digest: issued.key.digest,
        holder_status: HolderStatus::Active,
    };
    assert!(check_key(&presented, Some(&stored), Door::Public, now).is_ok());

    let mut wrong_digest = *stored.digest.as_bytes();
    wrong_digest[31] ^= 0x01;
    let tampered = StoredKey {
        digest: wrong_digest.into(),
        ..stored
    };
    assert!(check_key(&presented, Some(&tampered), Door::Public, now).is_err());
}

#[test]
fn constant_time_comparisons_and_id_token_nonce_verification() {
    assert!(ct_eq_bytes(b"secret-bytes", b"secret-bytes"));
    assert!(!ct_eq_bytes(b"secret-bytes", b"secret-bytez"));
    assert!(!ct_eq_bytes(b"secret-bytes", b"secret-byte"));
    assert!(ct_eq_str("same", "same"));
    assert!(!ct_eq_str("same", "samx"));

    let now = fixed_now();
    let access_ring = Arc::new(RwLock::new(
        Ed25519KeyRing::generate("acc-1", KeyDomain::AccessJwt).unwrap(),
    ));
    let id_ring = Arc::new(RwLock::new(
        Ed25519KeyRing::generate("id-1", KeyDomain::IdJwt).unwrap(),
    ));
    let engine = Ed25519JwtEngine::new(access_ring, id_ring, "https://auth.test", "api").unwrap();
    let nonce = "high-entropy-oidc-nonce-value-123456";
    let token = engine
        .issue_id_token(
            IdTokenSpec {
                person_id: Uuid::now_v7(),
                tenant_id: Uuid::now_v7(),
                client_id: "web-app".to_owned(),
                nonce: Some(nonce.to_owned()),
                auth_time: now,
                amr: vec!["pwd".to_owned()],
            },
            now,
            Duration::minutes(5),
        )
        .unwrap();
    assert!(
        engine
            .verify_id_token(&token, "web-app", Some(nonce), now)
            .is_ok()
    );
    assert!(matches!(
        engine.verify_id_token(
            &token,
            "web-app",
            Some("high-entropy-oidc-nonce-value-123457"),
            now
        ),
        Err(AuthError::TokenRefused {
            reason: "nonce_mismatch"
        })
    ));
}

#[test]
fn debug_formatting_redacts_secrets_and_hashes_across_crypto_types() {
    let now = fixed_now();
    let canary_hex = "ab".repeat(32);
    let canary_secret = "SUPER_SECRET_CANARY_VALUE_987654321";

    let key_pair =
        Ed25519KeyPair::from_seed_hex("ed-k1", KeyDomain::AccessJwt, &canary_hex).unwrap();
    assert!(!format!("{key_pair:?}").contains(&canary_hex));
    let key_ring = Ed25519KeyRing::new(key_pair);
    assert!(!format!("{key_ring:?}").contains(&canary_hex));

    for alg in [SigningAlgorithm::MlDsa44, SigningAlgorithm::MlDsa65] {
        let pq_pair = SigningKeyPair::from_seed_hex_secret(
            "pq-audit-k1",
            KeyDomain::AccessJwt,
            alg,
            SecretString::new(canary_hex.clone()),
        )
        .unwrap();
        let pq_dbg = format!("{pq_pair:?}");
        assert!(pq_dbg.contains("[REDACTED]"), "{pq_dbg}");
        assert!(!pq_dbg.contains(&canary_hex), "{pq_dbg}");
        let pq_ring = Ed25519KeyRing::new(pq_pair);
        assert!(!format!("{pq_ring:?}").contains(&canary_hex));
    }

    let sealing_key = SealingKey::from_hex("seal-k1", &canary_hex).unwrap();
    assert!(!format!("{sealing_key:?}").contains(&canary_hex));
    let sealing_ring = SealingKeyRing::new(sealing_key);
    assert!(!format!("{sealing_ring:?}").contains(&canary_hex));

    let secret_str = SecretString::new(canary_secret);
    assert!(!format!("{secret_str:?}").contains(canary_secret));
    assert!(!format!("{secret_str}").contains(canary_secret));
    let secret_bytes = SecretBytes::new(canary_secret.as_bytes().to_vec());
    assert!(!format!("{secret_bytes:?}").contains(canary_secret));

    let totp_secret = TotpSecret::from_bytes(canary_secret.as_bytes().to_vec()).unwrap();
    let totp_b32 = totp_secret.to_base32();
    assert!(!format!("{totp_secret:?}").contains(totp_b32.expose_secret()));
    assert!(!format!("{totp_secret:?}").contains(canary_secret));

    let env = totp_secret
        .seal_at_rest(&sealing_ring, "audit-realm", Uuid::now_v7(), 1)
        .unwrap();
    assert!(!format!("{env:?}").contains(&env.ciphertext_b64));

    let (_, recovery_set) = RecoveryCodeSet::generate(4).unwrap();
    let first_hash = recovery_set.hashes()[0].clone();
    let pending_totp = PendingTotpEnrollment {
        enrollment_id: Uuid::now_v7(),
        person_id: Uuid::now_v7(),
        next_credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: env.clone(),
        recovery_code_hashes: vec![first_hash.clone()],
        created_at: now,
        expires_at: now + Duration::minutes(10),
    };
    assert!(
        !format!("{pending_totp:?}").contains(&first_hash),
        "PendingTotpEnrollment Debug leaked recovery hash"
    );

    let active_totp = ActiveTotpCredential {
        person_id: Uuid::now_v7(),
        credential_version: 1,
        algorithm: TotpAlgorithm::Sha1,
        encrypted_seed: env,
        recovery_code_hashes: vec![first_hash.clone()],
        last_accepted_step: Some(1),
        activated_at: now,
    };
    assert!(
        !format!("{active_totp:?}").contains(&first_hash),
        "ActiveTotpCredential Debug leaked recovery hash"
    );

    let passkey_challenge = StoredPasskeyChallenge {
        challenge_id: format!("pk_reg_{canary_secret}"),
        tenant_id: Uuid::now_v7(),
        person_id: Some(Uuid::now_v7()),
        initiating_sid: Some("sid-1".to_owned()),
        rp_id: "auth.example".to_owned(),
        purpose: PasskeyCeremonyPurpose::Registration,
        client: ClientKind::Browser,
        state_json: json!({ "state": canary_secret }),
        expires_at: now + Duration::minutes(5),
    };
    assert!(
        !format!("{passkey_challenge:?}").contains(canary_secret),
        "StoredPasskeyChallenge Debug leaked challenge_id or state_json"
    );

    let oauth_state = OAuthStateRecord {
        state: format!("oauth_{canary_secret}"),
        tenant_id: Uuid::now_v7(),
        provider_id: "google".to_owned(),
        redirect_uri: "https://app.example/cb".to_owned(),
        nonce: canary_secret.to_owned(),
        code_verifier: Some(canary_secret.to_owned()),
        browser_binding_hash: canary_secret.to_owned(),
        intent: OAuthFlowIntent::Login,
        client: ClientKind::Browser,
        is_new_person: false,
        form_received: false,
        suggested_name: None,
        created_at: now,
        expires_at: now + Duration::minutes(5),
    };
    assert!(!format!("{oauth_state:?}").contains(canary_secret));

    let client_auth = OAuthClientAuth::ApplePrivateKey {
        team_id: "TEAM123".to_owned(),
        key_id: "KEY123".to_owned(),
        private_key_pem: SecretString::new(canary_secret),
    };
    assert!(!format!("{client_auth:?}").contains(canary_secret));

    let provider_cfg = OAuthProviderConfig {
        provider_id: "apple".to_owned(),
        kind: OAuthProviderKind::Apple,
        issuer: "https://appleid.apple.com".to_owned(),
        authorization_endpoint: Url::parse("https://appleid.apple.com/auth/authorize").unwrap(),
        token_endpoint: Url::parse("https://appleid.apple.com/auth/token").unwrap(),
        userinfo_endpoint: None,
        jwks_uri: Some(Url::parse("https://appleid.apple.com/auth/keys").unwrap()),
        client_id: "app.example".to_owned(),
        client_auth,
        code_protection: OAuthCodeProtection::OidcNonce,
        allowed_id_token_algs: BTreeSet::new(),
        allowed_redirect_uris: BTreeSet::new(),
        allowed_scopes: BTreeSet::new(),
    };
    assert!(!format!("{provider_cfg:?}").contains(canary_secret));

    let bff_key = BffSigningKey {
        bff_id: "bff-1".to_owned(),
        secret: SecretString::new(canary_secret),
    };
    assert!(!format!("{bff_key:?}").contains(canary_secret));

    let hasher = PasswordHasher::new(Argon2Policy::owasp_default());
    assert!(!format!("{hasher:?}").contains(canary_secret));

    let pending_secret = PendingSecret::generate();
    assert!(!format!("{pending_secret:?}").contains(pending_secret.expose()));

    let recovery_pass = RecoveryPass::new(
        Uuid::now_v7(),
        Uuid::now_v7(),
        RecoveryOrigin::OwnContact {
            contact_id: Uuid::now_v7(),
        },
        None,
        now,
    );
    assert!(!format!("{recovery_pass:?}").contains(recovery_pass.token()));

    let addr_proof = AddressProof::new(
        Uuid::now_v7(),
        &Email::parse("alice@example.org").unwrap().into(),
        now,
    );
    assert!(!format!("{addr_proof:?}").contains(addr_proof.token()));

    let holder = Holder::Operator;
    let keys = HolderKeys::new(holder, HolderStatus::Active, vec![]).unwrap();
    let issued = keys
        .issue(
            Uuid::now_v7(),
            None,
            Actor::Service {
                service: Uuid::now_v7(),
            },
            now,
        )
        .unwrap();
    let presented = PresentedKey::parse(issued.key.text.expose_secret()).unwrap();
    let stored = StoredKey {
        row: issued.row,
        digest: issued.key.digest,
        holder_status: HolderStatus::Active,
    };
    assert!(!format!("{:?}", issued.key).contains(issued.key.text.expose_secret()));
    assert!(!format!("{presented:?}").contains(issued.key.text.expose_secret()));
    assert!(!format!("{stored:?}").contains(issued.key.text.expose_secret()));
    assert!(serde_json::to_string(&issued.key.digest).is_err());
}
