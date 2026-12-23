//! Rotating sealing keys on the live server binary: batched `rewrap-secrets`, mid-run
//! interruption and repeat, live HTTP TOTP sign-in before/during/after rewrap, and refusal with
//! exact remaining secret counts when attempting to remove a sealing key still in use.

use chrono::{Duration, Utc};
use oxi_auth_core::secret::{SealingKey, SealingKeyRing};
use oxi_auth_core::totp::{TotpAlgorithm, TotpConfig, TotpEngine, TotpSecret};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::{Connection, PgConnection};
use uuid::Uuid;

use crate::support::{IDENTIFIER, Installation, PASSWORD, Server, eventually};

fn totp_engine() -> TotpEngine {
    TotpEngine::new(TotpConfig::new("oxi-auth", TotpAlgorithm::Sha1).unwrap())
}

/// Wait briefly if we are at the very end of a 30-second TOTP window so steps `(now - 30s)`,
/// `now`, and `(now + 30s)` all stay inside the server's `[-1, +1]` skew window during the test.
async fn align_totp_window() -> chrono::DateTime<Utc> {
    let rem = Utc::now().timestamp().rem_euclid(30);
    if rem >= 20 {
        tokio::time::sleep(std::time::Duration::from_secs(
            u64::try_from(31 - rem).unwrap(),
        ))
        .await;
    }
    Utc::now()
}

async fn enroll_alice_totp(
    site: &Installation,
    server: &Server,
    confirm_at: chrono::DateTime<Utc>,
) -> TotpSecret {
    let token = site.sign_in(server).await;
    let resp = site
        .http
        .post(format!("{}/v1/auth/totp/enroll", server.url))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let enrolled: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
    let enrollment_id = enrolled["enrollment_id"].as_str().unwrap().to_owned();
    let secret = TotpSecret::from_base32(enrolled["secret_base32"].as_str().unwrap()).unwrap();

    let code = totp_engine().generate_code(&secret, confirm_at).unwrap();
    let resp = site
        .http
        .post(format!("{}/v1/auth/totp/confirm", server.url))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(json!({ "enrollment_id": enrollment_id, "code": code }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    secret
}

async fn sign_in_with_totp(
    site: &Installation,
    server: &Server,
    secret: &TotpSecret,
    code_at: chrono::DateTime<Utc>,
) -> String {
    let login = site
        .http
        .post(format!("{}/v1/auth/login", server.url))
        .header("content-type", "application/json")
        .body(
            json!({
                "tenant_id": site.tenant,
                "identifier": IDENTIFIER,
                "password": PASSWORD
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), StatusCode::ACCEPTED);
    let challenge: Value = serde_json::from_slice(&login.bytes().await.unwrap()).unwrap();
    let challenge_id = challenge["mfa_challenge_id"].as_str().unwrap();

    let code = totp_engine().generate_code(secret, code_at).unwrap();
    let complete = site
        .http
        .post(format!("{}/v1/auth/mfa/complete", server.url))
        .header("content-type", "application/json")
        .body(json!({ "mfa_challenge_id": challenge_id, "code": code }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(complete.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(&complete.bytes().await.unwrap()).unwrap();
    body["access_token"].as_str().unwrap().to_owned()
}

async fn seed_extra_totp_secrets(site: &Installation, count: usize, sealing_number: u8) {
    let ring = SealingKeyRing::new(
        SealingKey::from_bytes(
            format!("seal-{sealing_number}"),
            [200u8.wrapping_add(sealing_number); 32],
        )
        .unwrap(),
    );
    let now = Utc::now();
    let mut person_ids = Vec::with_capacity(count);
    let mut versions = Vec::with_capacity(count);
    let mut seeds = Vec::with_capacity(count);
    for _ in 0..count {
        let id = Uuid::now_v7();
        let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
        let env = secret.seal_at_rest(&ring, "prod-realm", id, 1).unwrap();
        person_ids.push(id);
        versions.push(1_i64);
        seeds.push(serde_json::to_value(&env).unwrap());
    }
    let mut connection = PgConnection::connect(&site.database.identity_dsn)
        .await
        .unwrap();
    let mut tx = connection.begin().await.unwrap();
    sqlx::query("SELECT set_config('role', 'auth_identity', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth.person (id) SELECT id FROM unnest($1::uuid[]) AS p (id)")
        .bind(&person_ids)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        r#"
        INSERT INTO auth.totp_active (
            person_id, credential_version, algorithm, encrypted_seed,
            recovery_code_hashes, activated_at
        )
        SELECT t.person_id, t.credential_version, 'SHA1', t.encrypted_seed,
               '["h1"]'::jsonb, $4
        FROM unnest($1::uuid[], $2::bigint[], $3::jsonb[])
             AS t (person_id, credential_version, encrypted_seed)
        "#,
    )
    .bind(&person_ids)
    .bind(&versions)
    .bind(&seeds)
    .bind(now)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn sealing_key_rotation_rewraps_in_batches_keeps_totp_live_and_blocks_early_removal() {
    let site = Installation::with_alice().await;
    site.write_keys_with_sealing("keys", 1, &[], 1, &[]);
    let server = site.serve("keys").await;

    let base_now = align_totp_window().await;
    // Step S-1: enroll & confirm Alice's TOTP under `seal-1`.
    let alice_secret = enroll_alice_totp(&site, &server, base_now - Duration::seconds(30)).await;
    // Add 1,000 additional synthetic TOTP secrets under `seal-1` (1,001 total).
    seed_extra_totp_secrets(&site, 1_000, 1).await;

    // 1. Attempting to drop `seal-1` before rewrapping is refused everywhere with exact count 1001.
    site.write_keys_with_sealing("seal2_only", 1, &[], 2, &[]);

    // 1a. Refused on `SIGHUP` reload of the running server (retains `seal-1` in memory).
    site.write_keys_with_sealing("keys", 1, &[], 2, &[]);
    server.signal("HUP");
    eventually!(
        "SIGHUP rejects removing seal-1 with remaining count",
        server
            .journal()
            .contains("sealing key 'seal-1' cannot be removed: 1001 secrets are still sealed")
    );
    assert_eq!(server.readiness().await.0, StatusCode::OK);

    // 1b. Refused on fresh server startup.
    let refused_start = site
        .command()
        .args(["--rp-origin", "http://localhost:8085"])
        .arg("--keyring-file")
        .arg(site.dir.join("seal2_only"))
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .args(["--bind", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!refused_start.status.success());
    let start_err = String::from_utf8_lossy(&refused_start.stderr);
    assert!(
        start_err.contains("seal-1") && start_err.contains("1001"),
        "{start_err}"
    );

    // 1c. Refused by `rewrap-secrets --check` and `rewrap-secrets` when `seal-1` is missing.
    for extra in [&["--check"][..], &[][..]] {
        let out = site.rewrap("seal2_only", extra);
        assert!(!out.status.success());
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["missing_keys"]["seal-1"], 1001);
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("seal-1") && err.contains("1001"), "{err}");
    }

    // 2. Roll out `seal-2` active + `seal-1` overlap via SIGHUP so running copies read both keys.
    site.write_keys_with_sealing("keys", 1, &[], 2, &[1]);
    server.signal("HUP");
    eventually!(
        "server reloads overlap sealing keys",
        server.journal().contains("key_file_reloaded")
    );

    // 3. Partial run (`--max-batches 2` at batch size 200 -> 400 rewrapped, 601 remaining on seal-1).
    let partial = site.rewrap("keys", &["--batch-size", "200", "--max-batches", "2"]);
    assert!(!partial.status.success());
    let partial_json: Value = serde_json::from_slice(&partial.stdout).unwrap();
    assert_eq!(partial_json["completed"], false);
    assert_eq!(partial_json["batches"], 2);
    assert_eq!(partial_json["rewrapped_active"], 400);
    assert_eq!(partial_json["remaining_by_key"]["seal-2"], 400);
    assert_eq!(partial_json["remaining_by_key"]["seal-1"], 601);
    assert_eq!(partial_json["other_keys_remaining"], 601);

    // Dropping `seal-1` mid-rewrap still fails, now reporting 601 remaining.
    let mid_check = site.rewrap("seal2_only", &["--check"]);
    assert!(!mid_check.status.success());
    let mid_err = String::from_utf8_lossy(&mid_check.stderr);
    assert!(
        mid_err.contains("seal-1") && mid_err.contains("601"),
        "{mid_err}"
    );

    // 4. Resume `rewrap-secrets` while Alice signs in with TOTP (Step S) concurrently!
    let rewrap_keys_path = site.dir.join("keys");
    let mut rewrap_cmd = site.command();
    rewrap_cmd
        .arg("rewrap-secrets")
        .arg("--keyring-file")
        .arg(rewrap_keys_path)
        .args(["--batch-size", "100"]);
    let rewrap_handle = tokio::task::spawn_blocking(move || rewrap_cmd.output().unwrap());
    let during_token = sign_in_with_totp(&site, &server, &alice_secret, base_now).await;
    assert!(server.accepts(&during_token).await);

    let finished = rewrap_handle.await.unwrap();
    assert!(finished.status.success(), "{finished:?}");
    let finished_json: Value = serde_json::from_slice(&finished.stdout).unwrap();
    assert_eq!(finished_json["completed"], true);
    assert_eq!(finished_json["rewrapped_active"], 601);
    assert_eq!(finished_json["other_keys_remaining"], 0);
    assert_eq!(finished_json["remaining_by_key"], json!({ "seal-2": 1001 }));

    // 5. Repeating `rewrap-secrets` is idempotent and `--check` succeeds.
    let repeat = site.rewrap("keys", &["--batch-size", "200"]);
    assert!(repeat.status.success(), "{repeat:?}");
    let repeat_json: Value = serde_json::from_slice(&repeat.stdout).unwrap();
    assert_eq!(repeat_json["completed"], true);
    assert_eq!(repeat_json["rewrapped_active"], 0);
    assert_eq!(repeat_json["batches"], 0);
    assert_eq!(repeat_json["other_keys_remaining"], 0);

    let check_ok = site.rewrap("seal2_only", &["--check"]);
    assert!(check_ok.status.success(), "{check_ok:?}");

    // 6. Now removing `seal-1` succeeds on SIGHUP AND after restart, and Alice's TOTP sign-in
    //    (Step S+1) works with ONLY `seal-2`.
    site.write_keys_with_sealing("keys", 1, &[], 2, &[]);
    server.signal("HUP");
    eventually!(
        "server accepts removing seal-1 once 0 secrets remain",
        server.journal().matches("key_file_reloaded").count() >= 2
    );
    server.stop();

    let restarted = site.serve("keys").await;
    assert_eq!(restarted.readiness().await.0, StatusCode::OK);
    let after_token = sign_in_with_totp(
        &site,
        &restarted,
        &alice_secret,
        base_now + Duration::seconds(30),
    )
    .await;
    assert!(restarted.accepts(&after_token).await);
}

fn write_custom_sealing_keys(
    site: &Installation,
    file: &str,
    active: (&str, [u8; 32]),
    overlap: &[(&str, [u8; 32])],
    refresh_active: (&str, [u8; 32]),
) {
    let overlap_json: Vec<Value> = overlap
        .iter()
        .map(|(id, bytes)| json!({ "key_id": id, "key_hex": hex::encode(bytes) }))
        .collect();
    let content = json!({
        "access_jwt": {
            "active_kid": "k1",
            "active_seed_hex": hex::encode([1u8; 32]),
            "retired_public_keys": []
        },
        "id_jwt": { "active_kid": "id-1", "active_seed_hex": hex::encode([200u8; 32]) },
        "refresh_keys": {
            "active_key_id": refresh_active.0,
            "active_key_hex": hex::encode(refresh_active.1)
        },
        "sealing_keys": {
            "active_key_id": active.0,
            "active_key_hex": hex::encode(active.1),
            "overlap_keys": overlap_json
        }
    });
    crate::support::write_secret_file(&site.dir.join(file), &content.to_string());
}

async fn insert_pending_totp_row(
    site: &Installation,
    key_id: &str,
    key_bytes: [u8; 32],
    expires_at: chrono::DateTime<Utc>,
) {
    let ring = SealingKeyRing::new(SealingKey::from_bytes(key_id, key_bytes).unwrap());
    let person_id = Uuid::now_v7();
    let enrollment_id = Uuid::now_v7();
    let secret = TotpSecret::generate(TotpAlgorithm::Sha1);
    let env = secret
        .seal_at_rest(&ring, "prod-realm", person_id, 1)
        .unwrap();
    let mut connection = PgConnection::connect(&site.database.identity_dsn)
        .await
        .unwrap();
    let mut tx = connection.begin().await.unwrap();
    sqlx::query("SELECT set_config('role', 'auth_identity', true)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO auth.person (id) VALUES ($1)")
        .bind(person_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        r#"
        INSERT INTO auth.totp_pending (
            person_id, enrollment_id, next_credential_version, algorithm,
            encrypted_seed, recovery_code_hashes, created_at, expires_at
        )
        VALUES ($1, $2, 1, 'SHA1', $3, '["h1"]'::jsonb, $4, $5)
        "#,
    )
    .bind(person_id)
    .bind(enrollment_id)
    .bind(serde_json::to_value(&env).unwrap())
    .bind(Utc::now() - Duration::minutes(20))
    .bind(expires_at)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn wrong_sealing_key_bytes_fail_closed_on_reload_startup_and_rewrap_check() {
    let site = Installation::with_alice().await;
    let good_seal1 = [201u8; 32];
    let mut bad_seal1 = good_seal1;
    bad_seal1[0] ^= 0x01; // 1-bit typo under the same key_id
    let good_seal2 = [202u8; 32];
    let good_refresh = [202u8; 32];
    let mut bad_refresh = good_refresh;
    bad_refresh[0] ^= 0x01;
    let bad_seal1_hex = hex::encode(bad_seal1);
    let good_seal1_hex = hex::encode(good_seal1);

    write_custom_sealing_keys(
        &site,
        "keys",
        ("seal-1", good_seal1),
        &[],
        ("refresh-1", good_refresh),
    );
    let server = site.serve("keys").await;

    let base_now = align_totp_window().await;
    let alice_secret = enroll_alice_totp(&site, &server, base_now - Duration::seconds(30)).await;

    // 1. SIGHUP with mutated bytes under the same `seal-1` key_id must be refused and keep the
    //    good key in memory so Alice's TOTP continues working.
    write_custom_sealing_keys(
        &site,
        "keys",
        ("seal-1", bad_seal1),
        &[],
        ("refresh-1", good_refresh),
    );
    server.signal("HUP");
    eventually!(
        "SIGHUP refuses mutated seal-1 bytes",
        server.journal().contains("key_file_key_refused") && server.journal().contains("seal-1")
    );
    assert!(!server.journal().contains(&bad_seal1_hex));
    assert!(!server.journal().contains(&good_seal1_hex));

    // 1b. SIGHUP rotating to `seal-2` active + `seal-1` overlap with mutated `seal-1` bytes must
    //     also be refused.
    write_custom_sealing_keys(
        &site,
        "keys",
        ("seal-2", good_seal2),
        &[("seal-1", bad_seal1)],
        ("refresh-1", good_refresh),
    );
    server.signal("HUP");
    eventually!(
        "SIGHUP refuses mutated overlap seal-1 bytes",
        server.journal().matches("key_file_key_refused").count() >= 2
    );

    // 1c. SIGHUP mutating `refresh-1` bytes under the same key_id must also be refused.
    write_custom_sealing_keys(
        &site,
        "keys",
        ("seal-1", good_seal1),
        &[],
        ("refresh-1", bad_refresh),
    );
    server.signal("HUP");
    eventually!(
        "SIGHUP refuses mutated refresh-1 bytes",
        server.journal().matches("key_file_key_refused").count() >= 3
            && server.journal().contains("refresh-1")
    );

    // Alice's TOTP sign-in still succeeds because none of the rejected reloads took effect.
    let live_token = sign_in_with_totp(&site, &server, &alice_secret, base_now).await;
    assert!(server.accepts(&live_token).await);

    // 2. Fresh server startup with wrong `seal-1` bytes (same key_id) must fail closed via DB
    //    sample decryption self-test, without leaking key bytes.
    write_custom_sealing_keys(
        &site,
        "bad_seal1",
        ("seal-1", bad_seal1),
        &[],
        ("refresh-1", good_refresh),
    );
    let refused_start = site
        .command()
        .args(["--rp-origin", "http://localhost:8085"])
        .arg("--keyring-file")
        .arg(site.dir.join("bad_seal1"))
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .args(["--bind", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!refused_start.status.success());
    let start_err = String::from_utf8_lossy(&refused_start.stderr);
    assert!(
        start_err.contains("seal-1") && start_err.contains("totp_active"),
        "expected seal-1 totp_active decryption self-test failure, got: {start_err}"
    );
    assert!(!start_err.contains(&bad_seal1_hex));

    // 3. `rewrap-secrets --check` AND `rewrap-secrets` with wrong `seal-1` bytes must fail closed.
    for extra in [&["--check"][..], &[][..]] {
        let out = site.rewrap("bad_seal1", extra);
        assert!(
            !out.status.success(),
            "rewrap {extra:?} must reject wrong key bytes"
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["unreadable_keys"]["seal-1"], "totp_active");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("seal-1") && err.contains("totp_active"),
            "{err}"
        );
        assert!(!err.contains(&bad_seal1_hex));
    }

    // 4. Wrong bytes for a key used ONLY in `totp_pending` also fail closed on startup & `--check`.
    let good_pending = [215u8; 32];
    let mut bad_pending = good_pending;
    bad_pending[31] ^= 0x80;
    insert_pending_totp_row(
        &site,
        "seal-pending",
        good_pending,
        Utc::now() + Duration::minutes(10),
    )
    .await;
    write_custom_sealing_keys(
        &site,
        "bad_pending",
        ("seal-1", good_seal1),
        &[("seal-pending", bad_pending)],
        ("refresh-1", good_refresh),
    );

    let refused_pending_start = site
        .command()
        .args(["--rp-origin", "http://localhost:8085"])
        .arg("--keyring-file")
        .arg(site.dir.join("bad_pending"))
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .args(["--bind", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!refused_pending_start.status.success());
    let pending_start_err = String::from_utf8_lossy(&refused_pending_start.stderr);
    assert!(
        pending_start_err.contains("seal-pending") && pending_start_err.contains("totp_pending"),
        "{pending_start_err}"
    );

    let pending_check = site.rewrap("bad_pending", &["--check"]);
    assert!(!pending_check.status.success());
    let pending_report: Value = serde_json::from_slice(&pending_check.stdout).unwrap();
    assert_eq!(
        pending_report["unreadable_keys"]["seal-pending"],
        "totp_pending"
    );

    server.stop();
}

#[tokio::test]
async fn expired_pending_totp_blocks_key_removal_until_rewrap_purges_it() {
    let site = Installation::with_alice().await;
    site.write_keys_with_sealing("keys", 1, &[], 1, &[]);
    let server = site.serve("keys").await;

    // Insert ONLY an expired `totp_pending` row sealed under `seal-1` (0 active, 0 live pending).
    insert_pending_totp_row(
        &site,
        "seal-1",
        [201u8; 32],
        Utc::now() - Duration::minutes(5),
    )
    .await;

    site.write_keys_with_sealing("seal2_only", 1, &[], 2, &[]);
    site.write_keys_with_sealing("overlap", 1, &[], 2, &[1]);

    // 1. `rewrap-secrets --check` must refuse both `seal2_only` (missing) and `overlap` (other key)
    //    so operators cannot delete `seal-1` while expired `totp_pending` ciphertext still uses it.
    let check_missing = site.rewrap("seal2_only", &["--check"]);
    assert!(!check_missing.status.success());
    let report_missing: Value = serde_json::from_slice(&check_missing.stdout).unwrap();
    assert_eq!(report_missing["expired_pending_by_key"]["seal-1"], 1);
    assert_eq!(report_missing["missing_keys"]["seal-1"], 1);

    let check_overlap = site.rewrap("overlap", &["--check"]);
    assert!(!check_overlap.status.success());
    let report_overlap: Value = serde_json::from_slice(&check_overlap.stdout).unwrap();
    assert_eq!(report_overlap["expired_pending_by_key"]["seal-1"], 1);
    assert_eq!(report_overlap["other_keys_remaining"], 1);

    // 2. SIGHUP and fresh startup with `seal2_only` refuse dropping `seal-1` before cleanup.
    site.write_keys_with_sealing("keys", 1, &[], 2, &[]);
    server.signal("HUP");
    eventually!(
        "SIGHUP refuses dropping seal-1 while expired totp_pending remains",
        server
            .journal()
            .contains("sealing key 'seal-1' cannot be removed: 1 secret is still sealed")
    );

    let refused_start = site
        .command()
        .args(["--rp-origin", "http://localhost:8085"])
        .arg("--keyring-file")
        .arg(site.dir.join("seal2_only"))
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .args(["--bind", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(!refused_start.status.success());

    // 3. Running `rewrap-secrets` (even with `seal2_only` since no live secret needs `seal-1`)
    //    purges the expired `totp_pending` row, leaving zero `seal-1` ciphertexts in the DB.
    let purge = site.rewrap("seal2_only", &[]);
    assert!(
        purge.status.success(),
        "rewrap-secrets must purge expired pending row: {}",
        String::from_utf8_lossy(&purge.stderr)
    );
    let purge_json: Value = serde_json::from_slice(&purge.stdout).unwrap();
    assert_eq!(purge_json["expired_pending_removed"], 1);
    assert_eq!(purge_json["other_keys_remaining"], 0);
    assert_eq!(purge_json["remaining_by_key"], json!({}));

    // 4. Now `--check`, SIGHUP, and restart with `seal2_only` all succeed.
    let check_after = site.rewrap("seal2_only", &["--check"]);
    assert!(
        check_after.status.success(),
        "{}",
        String::from_utf8_lossy(&check_after.stderr)
    );

    server.signal("HUP");
    eventually!(
        "SIGHUP accepts seal2_only once expired pending row is purged",
        server.journal().contains("key_file_reloaded")
    );
    server.stop();

    let restarted = site.serve("seal2_only").await;
    assert_eq!(restarted.readiness().await.0, StatusCode::OK);
}

#[tokio::test]
async fn deployment_realm_isolates_totp_secrets_across_startup_sighup_and_rewrap() {
    let site = Installation::with_alice().await;
    site.write_keys_with_sealing("keys", 1, &[], 1, &[]);
    let server_a = site
        .serve_with("keys", &["--deployment-realm", "realm-a"])
        .await;

    let base_now = align_totp_window().await;
    let alice_secret = enroll_alice_totp(&site, &server_a, base_now - Duration::seconds(30)).await;

    // 1. Another server copy with the exact same database and sealing keyring, but a different
    //    `--deployment-realm`, MUST refuse to start via stored-secret decryption self-test.
    let refused_b = site
        .command()
        .args(["--deployment-realm", "realm-b"])
        .args(["--rp-origin", "http://localhost:8085"])
        .arg("--keyring-file")
        .arg(site.dir.join("keys"))
        .arg("--pseudonym-salt-file")
        .arg(site.dir.join("salt"))
        .args(["--bind", "127.0.0.1:0"])
        .output()
        .unwrap();
    assert!(
        !refused_b.status.success(),
        "server with mismatched deployment_realm must refuse startup"
    );
    let refused_b_err = String::from_utf8_lossy(&refused_b.stderr);
    assert!(
        refused_b_err.contains("seal-1")
            && refused_b_err.contains("totp_active")
            && refused_b_err.contains("deployment_realm"),
        "expected realm mismatch self-test refusal, got: {refused_b_err}"
    );

    // 2. Roll out `seal-2` active + `seal-1` overlap on server A (`realm-a`) via SIGHUP.
    site.write_keys_with_sealing("keys", 1, &[], 2, &[1]);
    site.write_keys_with_sealing("seal2_only", 1, &[], 2, &[]);
    server_a.signal("HUP");
    eventually!(
        "server A reloads overlap sealing keys under realm-a",
        server_a.journal().contains("key_file_reloaded")
    );

    // 3. `rewrap-secrets` (both normal and `--check`) with a mismatched `--deployment-realm`
    //    (including the fixture's explicit `prod-realm` != `realm-a`) MUST fail closed.
    for extra in [
        &["--deployment-realm", "realm-b", "--check"][..],
        &["--deployment-realm", "realm-b", "--batch-size", "100"][..],
        &["--check"][..],
    ] {
        let out = site.rewrap("keys", extra);
        assert!(
            !out.status.success(),
            "rewrap {extra:?} must reject mismatched deployment_realm"
        );
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["unreadable_keys"]["seal-1"], "totp_active");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("deployment_realm"), "{err}");
    }

    // 4. `rewrap-secrets` with the matching `--deployment-realm realm-a` succeeds cleanly and
    //    preserves the `realm-a` AAD binding on `seal-2`.
    let rewrap_ok = site.rewrap(
        "keys",
        &["--deployment-realm", "realm-a", "--batch-size", "100"],
    );
    assert!(
        rewrap_ok.status.success(),
        "rewrap under matching realm-a failed: {}",
        String::from_utf8_lossy(&rewrap_ok.stderr)
    );
    let rewrap_json: Value = serde_json::from_slice(&rewrap_ok.stdout).unwrap();
    assert_eq!(rewrap_json["completed"], true);
    assert_eq!(rewrap_json["rewrapped_active"], 1);
    assert_eq!(rewrap_json["remaining_by_key"], json!({ "seal-2": 1 }));

    // Rewrapped secret STILL rejects `realm-b` and accepts `realm-a`.
    let check_b = site.rewrap("seal2_only", &["--deployment-realm", "realm-b", "--check"]);
    assert!(!check_b.status.success());
    let check_b_json: Value = serde_json::from_slice(&check_b.stdout).unwrap();
    assert_eq!(check_b_json["unreadable_keys"]["seal-2"], "totp_active");

    let check_a = site.rewrap("seal2_only", &["--deployment-realm", "realm-a", "--check"]);
    assert!(
        check_a.status.success(),
        "check under realm-a failed: {}",
        String::from_utf8_lossy(&check_a.stderr)
    );

    // 5. Server A drops `seal-1` via SIGHUP and verifies Alice's live TOTP under `realm-a`.
    site.write_keys_with_sealing("keys", 1, &[], 2, &[]);
    server_a.signal("HUP");
    eventually!(
        "server A drops seal-1 cleanly under realm-a",
        server_a.journal().matches("key_file_reloaded").count() >= 2
    );
    let token = sign_in_with_totp(&site, &server_a, &alice_secret, base_now).await;
    assert!(server_a.accepts(&token).await);

    server_a.stop();
}
