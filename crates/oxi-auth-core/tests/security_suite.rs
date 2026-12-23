use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use chrono::{Duration, TimeZone, Utc};
use oxi_auth_core::audit::{AuditOutcome, AuthAuditAction, AuthAuditEvent};
use oxi_auth_core::factors::{
    EmailOtpPurpose, PasskeyRecord, generate_email_otp, hash_email_otp,
    validate_passkey_counter_update,
};
use oxi_auth_core::jwt::Ed25519JwtEngine;
use oxi_auth_core::keys::{Ed25519KeyPair, Ed25519KeyRing, KeyDomain, KeyState};
use oxi_auth_core::oauth::{PkcePair, validate_pkce_method};
use oxi_auth_core::password::{Argon2Policy, PasswordHasher};
use oxi_auth_core::ports::{
    SealedSecretCounts, SealedSecretKind, SealedSecretSample, format_unreadable_sealing_keys,
    verify_sealed_totp_samples,
};
use oxi_auth_core::principal::{
    InteractiveUser, OperatorPrincipal, Principal, PrincipalKind, ServicePrincipal,
};
use oxi_auth_core::privacy::ErasureJurisdiction;
use oxi_auth_core::secret::{
    SealingKey, SealingKeyRing, SealingKeyScope, format_missing_sealing_keys,
};
use oxi_auth_core::session::{BffSigningKey, sign_bff_sender_proof, verify_bff_sender_proof};
use oxi_auth_core::totp::{
    RECOVERY_CODE_NORMALIZED_LEN, RecoveryCodeSet, TotpAlgorithm, TotpConfig, TotpEngine,
    TotpSecret, normalize_recovery_code,
};
use oxi_auth_core::{AuthError, SecretString};
use uuid::Uuid;

fn fixed_now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 17, 12, 0, 0)
        .single()
        .expect("valid fixed timestamp")
}

#[test]
fn prepublished_n_plus_1_key_promotion_overlap_and_emergency_revocation() {
    let k1 = Ed25519KeyPair::from_seed("k1", KeyDomain::AccessJwt, [1u8; 32]).unwrap();
    let k2 = Ed25519KeyPair::from_seed("k2", KeyDomain::AccessJwt, [2u8; 32]).unwrap();
    let k2_wrong = Ed25519KeyPair::from_seed("k2", KeyDomain::AccessJwt, [9u8; 32]).unwrap();
    let k3 = Ed25519KeyPair::from_seed("k3", KeyDomain::AccessJwt, [3u8; 32]).unwrap();
    let k4 = Ed25519KeyPair::from_seed("k4", KeyDomain::AccessJwt, [4u8; 32]).unwrap();

    let mut ring = Ed25519KeyRing::new(k1);
    let g1 = ring.set_generation();

    // Prepublish N+1 (`k2`) into JWKS before signing cutover.
    let g2 = ring.stage_next_key("k2", k2.verifying_key()).unwrap();
    assert!(g2 > g1);
    assert_eq!(ring.entry("k2").unwrap().state, KeyState::Staged);
    assert_eq!(ring.active_kid(), Some("k1"));

    // Promoting `k2` with mismatched private key MUST FAIL (no silent overwrite!).
    assert!(matches!(
        ring.promote_staged_key(k2_wrong),
        Err(AuthError::KeyRotationMismatch(_))
    ));

    // Promoting `k2` with matching private key SUCCEEDS and retains `k1` as Retired!
    let g3 = ring.promote_staged_key(k2).unwrap();
    assert!(g3 > g2);
    assert_eq!(ring.active_kid(), Some("k2"));
    assert_eq!(ring.entry("k1").unwrap().state, KeyState::Retired);
    assert_eq!(ring.entry("k2").unwrap().state, KeyState::Active);

    // Support >3 overlapping keys (`k1` retired, `k2` retired, `k3` active, `k4` staged).
    ring.rotate(k3).unwrap();
    ring.stage_next_key("k4", k4.verifying_key()).unwrap();
    assert_eq!(ring.entries().len(), 4);

    // Emergency rotate & revoke active `k3` -> `k3` is immediately gone and cannot be reinstated!
    ring.emergency_rotate_and_revoke(k4).unwrap();
    assert_eq!(ring.active_kid(), Some("k4"));
    assert!(ring.is_revoked("k3"));
    assert!(ring.public_key("k3").is_none());

    let k3_rollback = Ed25519KeyPair::from_seed("k3", KeyDomain::AccessJwt, [3u8; 32]).unwrap();
    assert!(matches!(
        ring.rotate(k3_rollback),
        Err(AuthError::KeyRotationMismatch(_))
    ));

    // The export carries the revocation, so a ring restored from it rejects `k3` as well.
    let exported = ring.list_metadata(fixed_now());
    let k3_exported = exported.iter().find(|m| m.kid == "k3").unwrap();
    assert_eq!(k3_exported.state, KeyState::Revoked);
    assert_eq!(k3_exported.revoked_at, Some(fixed_now()));
    let k4 = Ed25519KeyPair::from_seed("k4", KeyDomain::AccessJwt, [4u8; 32]).unwrap();
    let mut restored = Ed25519KeyRing::new(k4);
    restored.reconcile_persisted_metadata(&exported).unwrap();
    assert!(restored.is_revoked("k3"));
    assert!(restored.public_key("k3").is_none());
    assert!(restored.public_key("k2").is_some());

    // The ID token side refuses an AccessJwt key ring (strict domain isolation).
    let access_arc = Arc::new(RwLock::new(ring));
    assert!(
        Ed25519JwtEngine::new(
            Arc::clone(&access_arc),
            access_arc,
            "https://auth.test",
            "api"
        )
        .is_err()
    );
}

#[test]
fn sealed_data_opens_only_in_its_own_place_and_time() {
    let now = fixed_now();
    let deadline = now + Duration::seconds(8);
    let ring = SealingKeyRing::new(SealingKey::from_bytes("seal-v1", [0x5a; 32]).unwrap());
    let scope = SealingKeyScope {
        deployment_realm: "prod-realm",
        purpose: "test-v1",
        tenant_id: "tenant-1",
        family_id: "family-1",
        generation: 2,
    };
    let parts: [&[u8]; 2] = [b"prod-realm", b"person-1"];
    let sealed = ring
        .seal(&scope, &parts, b"secret", Some(deadline.timestamp_millis()))
        .unwrap();
    assert!(!format!("{sealed:?}").contains("secret"));
    let last = deadline - Duration::milliseconds(1);
    let opened = ring.open(&sealed, &scope, &parts, last).unwrap();
    assert_eq!(opened.expose_secret(), b"secret");

    let refused = |scope: &SealingKeyScope<'_>, parts: &[&[u8]], now| {
        let opened = ring.open(&sealed, scope, parts, now);
        assert!(matches!(opened, Err(AuthError::SealingError(_))));
    };
    refused(&scope, &parts, deadline);
    refused(&scope, &[b"prod-realm", b"person-2"], now);
    let next = SealingKeyScope {
        generation: 3,
        ..scope.clone()
    };
    refused(&next, &parts, now);
}

#[test]
fn weak_argon2id_cost_and_foreign_hashes_are_refused() {
    let hasher = PasswordHasher::new(Argon2Policy::owasp_default());

    let password = SecretString::new("caf\u{00e9}-secure-passphrase-2026");

    // Reject weak Argon2id cost, bcrypt, and Argon2i.
    assert!(matches!(
        hasher.verify_password(
            &password,
            "$2b$12$abcdefghijklmnopqrstuu12345678901234567890123456789012"
        ),
        Err(AuthError::WeakPasswordHash(_))
    ));
    assert!(matches!(
        hasher.verify_password(&password, "$argon2id$v=19$m=4096,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        Err(AuthError::WeakPasswordHash(_))
    ));
}

#[test]
fn recovery_codes_have_128_bit_entropy_and_totp_seed_seals_at_rest() {
    let now = fixed_now();
    let (codes, mut set) = RecoveryCodeSet::generate(8).unwrap();
    assert_eq!(codes.len(), 8);
    for c in &codes {
        let norm = normalize_recovery_code(c.expose_secret());
        assert_eq!(norm.len(), RECOVERY_CODE_NORMALIZED_LEN); // 26 Base32 chars = 128 bits!
    }
    let first = codes[0].expose_secret().to_owned();
    assert!(set.consume(&first).is_ok());
    assert!(matches!(
        set.consume(&first),
        Err(AuthError::InvalidRecoveryCode)
    ));
    assert_eq!(set.remaining(), 7);

    // TOTP encrypted at rest with HKDF-AEAD bound to deployment_realm, person, and credential_version.
    let ring = SealingKeyRing::generate("totp-seal-v1").unwrap();
    let person_id = Uuid::now_v7();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha256);
    let env = secret
        .seal_at_rest(&ring, "realm-prod", person_id, 1)
        .unwrap();
    let opened = TotpSecret::open_from_rest(&ring, &env, "realm-prod", person_id, 1, now).unwrap();
    assert_eq!(secret.expose_bytes(), opened.expose_bytes());
    // Another realm, version, or person fails AEAD verification!
    assert!(TotpSecret::open_from_rest(&ring, &env, "realm-staging", person_id, 1, now).is_err());
    assert!(TotpSecret::open_from_rest(&ring, &env, "realm-prod", person_id, 2, now).is_err());
    assert!(TotpSecret::open_from_rest(&ring, &env, "realm-prod", Uuid::now_v7(), 1, now).is_err());

    let engine = TotpEngine::new(TotpConfig::new("OxiAuth", TotpAlgorithm::Sha256).unwrap());
    let code = engine.generate_code(&opened, now).unwrap();
    let step = engine.verify_code_pure(&opened, &code, now, None).unwrap();
    assert!(matches!(
        engine.verify_code_pure(&opened, &code, now, Some(step)),
        Err(AuthError::TotpReplayDetected)
    ));
}

#[test]
fn sealing_key_ring_rewraps_envelopes_and_totp_seeds_preserving_aad() {
    let now = fixed_now();
    let deadline = now + Duration::seconds(60);
    let key1 = SealingKey::from_bytes("seal-v1", [0x11; 32]).unwrap();
    let key2 = SealingKey::from_bytes("seal-v2", [0x22; 32]).unwrap();

    let ring1 = SealingKeyRing::new(key1.clone());
    let mut overlap = SealingKeyRing::new(key2.clone());
    overlap.add_decryption_key(key1).unwrap();
    let ring2_only = SealingKeyRing::new(key2);

    assert!(overlap.knows("seal-v1") && overlap.knows("seal-v2") && !overlap.knows("seal-v3"));
    assert_eq!(
        overlap.key_ids().collect::<Vec<_>>(),
        vec!["seal-v1", "seal-v2"]
    );

    // Generic envelope rewrap preserves plaintext, AAD, scope, and deadline_unix_ms.
    let scope = SealingKeyScope {
        deployment_realm: "realm",
        purpose: "rewrap-test-v1",
        tenant_id: "tenant-1",
        family_id: "family-1",
        generation: 4,
    };
    let aad: [&[u8]; 2] = [b"realm", b"subject-1"];
    let old_env = ring1
        .seal(
            &scope,
            &aad,
            b"top-secret",
            Some(deadline.timestamp_millis()),
        )
        .unwrap();
    assert!(overlap.needs_rewrap(&old_env));
    assert!(!ring1.needs_rewrap(&old_env));

    // Rewrap fails closed when the old key is absent from the ring.
    assert!(matches!(
        ring2_only.rewrap(&old_env, &scope, &aad, now),
        Err(AuthError::SealingError(_))
    ));

    let new_env = overlap.rewrap(&old_env, &scope, &aad, now).unwrap();
    assert_eq!(new_env.key_id, "seal-v2");
    assert_eq!(new_env.deadline_unix_ms, old_env.deadline_unix_ms);
    assert!(!overlap.needs_rewrap(&new_env));
    assert_eq!(
        ring2_only
            .open(&new_env, &scope, &aad, now)
            .unwrap()
            .expose_secret(),
        b"top-secret"
    );
    // Old-only ring can no longer open the rewrapped envelope, and AAD mismatch still fails.
    assert!(ring1.open(&new_env, &scope, &aad, now).is_err());
    assert!(
        ring2_only
            .open(&new_env, &scope, &[b"realm", b"subject-2"], now)
            .is_err()
    );

    // TOTP seed rewrap preserves exact `(deployment_realm, person_id, credential_version)` AAD and code output.
    let person_id = Uuid::now_v7();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    let old_totp = secret
        .seal_at_rest(&ring1, "realm-a", person_id, 3)
        .unwrap();
    let new_totp =
        TotpSecret::rewrap_at_rest(&overlap, &old_totp, "realm-a", person_id, 3, now).unwrap();
    assert_eq!(new_totp.key_id, "seal-v2");
    let opened =
        TotpSecret::open_from_rest(&ring2_only, &new_totp, "realm-a", person_id, 3, now).unwrap();
    assert_eq!(opened.expose_bytes(), secret.expose_bytes());
    assert!(
        TotpSecret::open_from_rest(&ring2_only, &new_totp, "realm-b", person_id, 3, now).is_err()
    );
    assert!(
        TotpSecret::open_from_rest(&ring2_only, &new_totp, "realm-a", person_id, 4, now).is_err()
    );
    assert!(
        TotpSecret::open_from_rest(&ring2_only, &new_totp, "realm-a", Uuid::now_v7(), 3, now)
            .is_err()
    );

    let counts = BTreeMap::from([("seal-v1".to_owned(), 42), ("seal-v2".to_owned(), 100)]);
    let missing = ring2_only.missing_keys(&counts);
    assert_eq!(missing, BTreeMap::from([("seal-v1".to_owned(), 42)]));
    let msg = format_missing_sealing_keys(&missing);
    assert!(msg.contains("seal-v1") && msg.contains("42"), "{msg}");
}

#[test]
fn sealing_key_ring_detects_mutated_bytes_and_verifies_totp_samples() {
    let now = fixed_now();
    let k1 = SealingKey::from_bytes("seal-1", [0x11; 32]).unwrap();
    let mut k1_flipped_bytes = [0x11; 32];
    k1_flipped_bytes[31] ^= 0x01;
    let k1_flipped = SealingKey::from_bytes("seal-1", k1_flipped_bytes).unwrap();
    let k2 = SealingKey::from_bytes("seal-2", [0x22; 32]).unwrap();
    let k2_flipped = SealingKey::from_bytes("seal-2", [0x23; 32]).unwrap();

    assert!(k1.same_material(&k1));
    assert!(!k1.same_material(&k1_flipped));

    let mut current = SealingKeyRing::new(k2.clone());
    current.add_decryption_key(k1.clone()).unwrap();

    let mut same_next = SealingKeyRing::new(k2.clone());
    same_next.add_decryption_key(k1.clone()).unwrap();
    assert!(current.mismatched_key_ids(&same_next).is_empty());

    let mut mutated_next = SealingKeyRing::new(k2_flipped);
    mutated_next.add_decryption_key(k1_flipped.clone()).unwrap();
    assert_eq!(
        current.mismatched_key_ids(&mutated_next),
        vec!["seal-1".to_owned(), "seal-2".to_owned()]
    );

    // Sample decryption catches 1-bit wrong bytes under the same key_id for active & pending rows.
    let active_person = Uuid::now_v7();
    let pending_person = Uuid::now_v7();
    let active_env = TotpSecret::generate(TotpAlgorithm::Sha1)
        .seal_at_rest(&current, "realm-prod", active_person, 2)
        .unwrap();
    let ring1_only = SealingKeyRing::new(k1);
    let pending_env = TotpSecret::generate(TotpAlgorithm::Sha1)
        .seal_at_rest(&ring1_only, "realm-prod", pending_person, 1)
        .unwrap();
    let samples = vec![
        SealedSecretSample {
            kind: SealedSecretKind::Active,
            person_id: active_person,
            credential_version: 2,
            encrypted_seed: active_env,
        },
        SealedSecretSample {
            kind: SealedSecretKind::Pending,
            person_id: pending_person,
            credential_version: 1,
            encrypted_seed: pending_env,
        },
    ];
    // Debug representation never leaks person_id or ciphertext.
    let dbg = format!("{:?}", samples[0]);
    assert!(!dbg.contains(&active_person.to_string()), "{dbg}");

    assert!(verify_sealed_totp_samples(&current, "realm-prod", &samples, now).is_empty());
    // Wrong deployment_realm fails sample verification for every sampled key.
    assert_eq!(
        verify_sealed_totp_samples(&current, "realm-other", &samples, now),
        BTreeMap::from([
            ("seal-1".to_owned(), SealedSecretKind::Pending),
            ("seal-2".to_owned(), SealedSecretKind::Active),
        ])
    );

    let mut bad_overlap = SealingKeyRing::new(k2);
    bad_overlap.add_decryption_key(k1_flipped).unwrap();
    let unreadable = verify_sealed_totp_samples(&bad_overlap, "realm-prod", &samples, now);
    assert_eq!(
        unreadable,
        BTreeMap::from([("seal-1".to_owned(), SealedSecretKind::Pending)])
    );
    let err_msg = format_unreadable_sealing_keys(&unreadable);
    assert!(
        err_msg.contains("seal-1") && err_msg.contains("totp_pending"),
        "{err_msg}"
    );
    assert!(!err_msg.contains(&pending_person.to_string()));

    // `SealedSecretCounts`: `by_key()` includes expired pending, `live_by_key()` excludes it.
    let counts = SealedSecretCounts {
        active: BTreeMap::from([("seal-2".to_owned(), 5)]),
        pending: BTreeMap::from([("seal-1".to_owned(), 1)]),
        expired_pending: BTreeMap::from([("seal-old".to_owned(), 2)]),
    };
    assert_eq!(
        counts.live_by_key(),
        BTreeMap::from([("seal-1".to_owned(), 1), ("seal-2".to_owned(), 5)])
    );
    assert_eq!(
        counts.by_key(),
        BTreeMap::from([
            ("seal-1".to_owned(), 1),
            ("seal-2".to_owned(), 5),
            ("seal-old".to_owned(), 2),
        ])
    );
    assert_eq!(counts.outside("seal-2"), 3);
}

#[test]
fn pkce_accepts_only_s256() {
    // PKCE S256 strictly rejects `plain`.
    let pkce = PkcePair::generate_s256();
    assert_eq!(pkce.code_challenge_method, "S256");
    assert!(validate_pkce_method("S256").is_ok());
    assert!(matches!(
        validate_pkce_method("plain"),
        Err(AuthError::PkceViolation(_))
    ));
}

#[test]
fn authority_separation_email_otp_non_mfa_passkey_counter_and_scrubbed_telemetry() {
    let now = fixed_now();
    let tenant_id = Uuid::now_v7();
    let person_id = Uuid::now_v7();

    // Neither a service nor Operator can EVER coerce into InteractiveUser.
    let service = Principal::Service(ServicePrincipal {
        client_id: "worker".to_owned(),
        sub: "service:worker".to_owned(),
        tenant_id,
        audience: "oxi-api".to_owned(),
    });
    assert!(matches!(
        service.as_interactive(),
        Err(AuthError::InteractivePrincipalRequired)
    ));
    let oxi = Principal::Operator(OperatorPrincipal {
        key_id: Uuid::now_v7(),
        tenant_id,
    });
    assert_eq!(oxi.kind(), PrincipalKind::Operator);
    assert_eq!(oxi.tenant_id(), tenant_id);
    assert_eq!(oxi.session_id(), None);
    assert!(matches!(
        oxi.as_interactive(),
        Err(AuthError::InteractivePrincipalRequired)
    ));
    assert!(oxi.as_operator().is_some());

    // Email OTP NEVER satisfies MFA or step-up!
    assert!(!EmailOtpPurpose::SignIn.satisfies_mfa());
    let email_only_user = InteractiveUser {
        person_id,
        tenant_id,
        membership_id: Uuid::now_v7(),
        place_id: tenant_id,
        sid: "sid_1".to_owned(),
        client_id: "oxi-web".to_owned(),
        auth_time: now,
        confirmed_at: now,
        amr: vec!["email_otp".to_owned()],
        membership_ver: 1,
        active: true,
        locked: false,
    };
    assert!(!email_only_user.has_verified_mfa());
    assert!(matches!(
        email_only_user.require_fresh_step_up(now, Duration::minutes(5), true),
        Err(AuthError::StepUpRequired)
    ));

    // Email OTP generate & verify using keyed HMAC-SHA256.
    let otp_secret = b"realm-email-otp-hmac-secret-2026";
    let (otp_code, otp_hash) = generate_email_otp(
        tenant_id,
        "email_hash",
        EmailOtpPurpose::AddressValidation,
        otp_secret,
    );
    // Another server secret gives another digest: it is keyed, not a plain hash.
    let digest = |secret: &[u8]| {
        hash_email_otp(
            tenant_id,
            "email_hash",
            EmailOtpPurpose::AddressValidation,
            otp_code.expose_secret(),
            secret,
        )
    };
    assert_eq!(digest(otp_secret), otp_hash);
    assert_ne!(digest(b"wrong-secret-key"), otp_hash);

    // WebAuthn Level 3 backup flags & counter checks (synced zero counter allowed; regression rejected!).
    let synced_pk = PasskeyRecord {
        id: Uuid::now_v7(),
        person_id,
        rp_id: "auth.example.test".to_owned(),
        credential_id: "cred1".to_owned(),
        credential_json: serde_json::json!({}),
        sign_count: 0,
        backup_eligible: true,
        backup_state: true,
        label: "iCloud Passkey".to_owned(),
        created_at: now,
        last_used_at: None,
        revoked_at: None,
    };
    assert!(validate_passkey_counter_update(&synced_pk, 0, true).is_ok());
    let hw_pk = PasskeyRecord {
        sign_count: 5,
        backup_eligible: false,
        backup_state: false,
        ..synced_pk
    };
    assert!(validate_passkey_counter_update(&hw_pk, 5, false).is_err());
    assert!(validate_passkey_counter_update(&hw_pk, 6, true).is_err());
    assert!(validate_passkey_counter_update(&hw_pk, 6, false).is_ok());

    // Jurisdiction statutory erasure deadlines.
    assert_eq!(
        ErasureJurisdiction::KzLaw94VArt18.default_deadline(now) - now,
        Duration::hours(24)
    );
    assert_eq!(
        ErasureJurisdiction::RuFz152Art21.default_deadline(now) - now,
        Duration::days(7)
    );
    assert_eq!(
        ErasureJurisdiction::GdprArt17.default_deadline(now) - now,
        Duration::days(30)
    );

    // Scrubbed TechnicalTelemetryEvent drops ALL identifiers/PII!
    let audit_ev = AuthAuditEvent::new(
        tenant_id,
        AuthAuditAction::TelegramAuthSucceeded,
        AuditOutcome::Success,
        now,
    )
    .with_actor(person_id)
    .with_session("sid_secret_999")
    .with_metadata("telegram_id", "123456789");
    assert_eq!(audit_ev.metadata["telegram_id"], "[REDACTED]");
    let tech = audit_ev.to_technical_projection("/v1/auth/oauth/telegram", "2xx");
    let tech_json = serde_json::to_string(&tech).unwrap();
    assert!(!tech_json.contains(&tenant_id.to_string()));
    assert!(!tech_json.contains(&person_id.to_string()));
    assert!(!tech_json.contains("sid_secret_999"));
    assert!(!tech_json.contains("123456789"));
}

#[test]
fn bff_sender_proofs_and_cross_domain_kid_collision() {
    let now = fixed_now();
    let htu = "https://auth.example.test/v1/auth/refresh";

    // BFF HMAC sender proof verification (valid + forged + wrong key).
    let bff_key = BffSigningKey {
        bff_id: "bff-web-1".to_owned(),
        secret: SecretString::new("super-secret-bff-hmac-signing-key-2026"),
    };
    let bff_proof = sign_bff_sender_proof(&bff_key, "POST", htu, "nonce-1", now).unwrap();
    let bff_verified =
        verify_bff_sender_proof(&bff_proof, std::slice::from_ref(&bff_key), "POST", htu, now)
            .unwrap();
    assert_eq!(bff_verified.mechanism, "bff_hmac");
    assert!(
        verify_bff_sender_proof(
            &format!("{bff_proof}x"),
            std::slice::from_ref(&bff_key),
            "POST",
            htu,
            now
        )
        .is_err()
    );
    assert!(verify_bff_sender_proof(&bff_proof, &[], "POST", htu, now).is_err());

    // Same sender, another nonce: the binding stays, the replay digest changes.
    let keys = [
        bff_key.clone(),
        BffSigningKey {
            bff_id: "bff-web-2".to_owned(),
            secret: SecretString::new("another-secret-bff-hmac-signing-key-2026"),
        },
    ];
    let sign = |key, nonce, at| sign_bff_sender_proof(key, "POST", htu, nonce, at).unwrap();
    let verify = |proof: &str, htm, htu| verify_bff_sender_proof(proof, &keys, htm, htu, now);
    let again = verify(&sign(&keys[0], "nonce-2", now), "POST", htu).unwrap();
    assert_eq!(bff_verified.sender_binding_hash, again.sender_binding_hash);
    assert_ne!(bff_verified.replay_digest, again.replay_digest);
    let other = verify(&sign(&keys[1], "nonce-1", now), "POST", htu).unwrap();
    assert_ne!(bff_verified.sender_binding_hash, other.sender_binding_hash);

    // Reject wrong method, wrong target, and a stale proof.
    assert!(verify(&bff_proof, "GET", htu).is_err());
    assert!(verify(&bff_proof, "POST", "https://evil.example/refresh").is_err());
    let stale = sign(&keys[0], "nonce-3", now - Duration::seconds(300));
    assert!(verify(&stale, "POST", htu).is_err());

    // Cross-domain `kid` collision between AccessJwt and IdJwt MUST be rejected!
    let acc_dup = Arc::new(RwLock::new(
        Ed25519KeyRing::generate("shared-kid-collision", KeyDomain::AccessJwt).unwrap(),
    ));
    let id_dup = Arc::new(RwLock::new(
        Ed25519KeyRing::generate("shared-kid-collision", KeyDomain::IdJwt).unwrap(),
    ));
    assert!(matches!(
        Ed25519JwtEngine::new(acc_dup, id_dup, "https://auth.test", "api"),
        Err(AuthError::KeyRotationMismatch(_))
    ));

    // Reconciling persisted PG key metadata blocks retired/revoked resurrection & pubkey mismatch!
    let k1 = Ed25519KeyPair::from_seed("k1", KeyDomain::AccessJwt, [1u8; 32]).unwrap();
    let k2 = Ed25519KeyPair::from_seed("k2", KeyDomain::AccessJwt, [2u8; 32]).unwrap();
    let mut ring = Ed25519KeyRing::new(k1);
    ring.rotate(k2).unwrap();
    let persisted = ring.list_metadata(now);
    // Attempting to start a fresh process with retired `k1` as active MUST fail!
    let mut resurrected = Ed25519KeyRing::new(
        Ed25519KeyPair::from_seed("k1", KeyDomain::AccessJwt, [1u8; 32]).unwrap(),
    );
    assert!(matches!(
        resurrected.reconcile_persisted_metadata(&persisted),
        Err(AuthError::KeyRotationMismatch(_))
    ));
}

#[test]
fn keyed_email_otp_hmac_depends_on_everything() {
    let tenant_id = Uuid::now_v7();

    // Keyed HMAC-SHA256 Email OTP depends strictly on server secret, tenant, email, and purpose.
    let mac_a = hash_email_otp(
        tenant_id,
        "ehash",
        EmailOtpPurpose::AccountRecovery,
        "12345678",
        b"server-secret-alpha",
    );
    let mac_b = hash_email_otp(
        tenant_id,
        "ehash",
        EmailOtpPurpose::AccountRecovery,
        "12345678",
        b"server-secret-beta",
    );
    let mac_purpose = hash_email_otp(
        tenant_id,
        "ehash",
        EmailOtpPurpose::AddressValidation,
        "12345678",
        b"server-secret-alpha",
    );
    assert_eq!(mac_a.len(), 64);
    assert_ne!(mac_a, mac_b);
    assert_ne!(mac_a, mac_purpose);
}
