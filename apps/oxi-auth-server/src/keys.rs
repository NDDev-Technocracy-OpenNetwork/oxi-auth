//! Key maintenance commands: signing key revocation and sealing key secret rewrapping.
//! Reading and following the key file is `oxi_auth_providers::KeyFile`.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::PoisonError;
use std::sync::atomic::{AtomicBool, Ordering};

use chrono::Utc;
use clap::Args;
use oxi_auth_core::AuthError;
use oxi_auth_core::ports::{
    FactorStore, KeyMetadataStore, SealedSecretKind, SealedSecretSample,
    format_unreadable_sealing_keys, verify_sealed_totp_samples,
};
use oxi_auth_core::secret::{format_missing_sealing_keys, validate_deployment_realm};
use oxi_auth_pg::PgAuthStore;
use oxi_auth_pg::store::{DEFAULT_REWRAP_BATCH_SIZE, MAX_REWRAP_BATCH_SIZE};
use oxi_auth_providers::KeyFile;

#[derive(Args, Debug)]
pub struct RevokeKeyArgs {
    /// Key id to revoke. This cannot be undone.
    #[arg(long)]
    pub(crate) kid: String,

    /// Revoke the active key even though no published key can replace it. Nobody can sign in
    /// until a new key arrives.
    #[arg(long)]
    force: bool,
}

#[derive(Args, Debug)]
pub struct RewrapSecretsArgs {
    /// Number of stored TOTP secrets to rewrap per database transaction.
    #[arg(
        long,
        default_value_t = DEFAULT_REWRAP_BATCH_SIZE as u64,
        value_parser = clap::value_parser!(u64).range(1..=MAX_REWRAP_BATCH_SIZE as u64)
    )]
    pub batch_size: u64,

    /// Optional cap on the number of batches to commit before stopping. Repeat the command to
    /// continue from where it left off.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub max_batches: Option<u64>,

    /// Count stored secrets by sealing key without modifying anything. Exits non-zero when any
    /// secret is sealed with a key other than the active one or missing from the key file.
    #[arg(long)]
    pub check: bool,
}

/// `revoke-key`: withdraw a signing key from every running copy, for good.
pub async fn revoke_key(store: &PgAuthStore, args: &RevokeKeyArgs) -> Result<(), String> {
    let revoked = store
        .revoke_key(&args.kid, args.force, Utc::now())
        .await
        .map_err(|e| match e {
            AuthError::Conflict(reason) => {
                format!("{reason}; publish a replacement first or repeat with --force")
            }
            other => format!("failed revoking signing key: {other}"),
        })?;
    let summary = serde_json::json!({
        "revoked": true,
        "kid": revoked.kid,
        "domain": revoked.domain,
        "previous_state": revoked.previous_state,
        "revoked_at": revoked.revoked_at,
    });
    println!("{summary}");
    Ok(())
}

/// `rewrap-secrets`: re-encrypt stored TOTP secrets under the active sealing key in batches, or
/// (`--check`) inspect remaining counts per sealing key without writing.
pub async fn rewrap_secrets(
    store: &PgAuthStore,
    keys: &KeyFile,
    deployment_realm: &str,
    args: &RewrapSecretsArgs,
) -> Result<(), String> {
    let deployment_realm = validate_deployment_realm(deployment_realm)
        .map_err(|e| format!("--deployment-realm: {e}"))?;
    let sealing = keys
        .rings()
        .sealing()
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let active_key_id = sealing.active_key_id().to_owned();
    let now = Utc::now();

    if args.check {
        let counts = store
            .sealed_secret_counts(now)
            .await
            .map_err(|e| format!("failed counting sealed secrets: {e}"))?;
        let remaining_by_key = counts.by_key();
        let missing = sealing.missing_keys(&remaining_by_key);
        let outside = counts.outside_by_key(&active_key_id);
        let other_remaining: u64 = outside.values().copied().sum();
        let samples = store
            .sealed_secret_samples(now)
            .await
            .map_err(|e| format!("failed sampling sealed secrets: {e}"))?;
        let present_samples: Vec<SealedSecretSample> = samples
            .into_iter()
            .filter(|sample| sealing.knows(&sample.encrypted_seed.key_id))
            .collect();
        let unreadable =
            verify_sealed_totp_samples(&sealing, deployment_realm, &present_samples, now);
        let summary = serde_json::json!({
            "active_key_id": active_key_id,
            "remaining_by_key": remaining_by_key,
            "active_by_key": counts.active,
            "pending_by_key": counts.pending,
            "expired_pending_by_key": counts.expired_pending,
            "other_keys_remaining": other_remaining,
            "missing_keys": missing,
            "unreadable_keys": unreadable,
        });
        println!("{summary}");
        if !missing.is_empty() {
            return Err(format_missing_sealing_keys(&missing));
        }
        if !unreadable.is_empty() {
            return Err(format_unreadable_sealing_keys(&unreadable));
        }
        if other_remaining > 0 {
            return Err(format_other_sealing_keys(&active_key_id, &outside));
        }
        return Ok(());
    }

    let batch_size =
        usize::try_from(args.batch_size).map_err(|_| "invalid --batch-size value".to_owned())?;

    // Check missing live keys and verify sample decryption before doing any work so we print exact
    // JSON diagnostics even on refusal.
    let before = store
        .sealed_secret_counts(now)
        .await
        .map_err(|e| format!("failed counting sealed secrets: {e}"))?;
    let before_by_key = before.by_key();
    let missing_live = sealing.missing_keys(&before.live_by_key());
    if !missing_live.is_empty() {
        let missing_before = sealing.missing_keys(&before_by_key);
        let summary = serde_json::json!({
            "active_key_id": active_key_id,
            "rewrapped_active": 0,
            "rewrapped_pending": 0,
            "expired_pending_removed": 0,
            "batches": 0,
            "completed": false,
            "remaining_by_key": before_by_key,
            "active_by_key": before.active,
            "pending_by_key": before.pending,
            "expired_pending_by_key": before.expired_pending,
            "other_keys_remaining": before.outside(&active_key_id),
            "missing_keys": missing_before,
            "unreadable_keys": {},
        });
        println!("{summary}");
        return Err(format_missing_sealing_keys(&missing_before));
    }

    let before_samples = store
        .sealed_secret_samples(now)
        .await
        .map_err(|e| format!("failed sampling sealed secrets: {e}"))?;
    let testable_samples: Vec<SealedSecretSample> = before_samples
        .into_iter()
        .filter(|sample| {
            sample.kind != SealedSecretKind::ExpiredPending
                || sealing.knows(&sample.encrypted_seed.key_id)
        })
        .collect();
    let unreadable_before =
        verify_sealed_totp_samples(&sealing, deployment_realm, &testable_samples, now);
    if !unreadable_before.is_empty() {
        let summary = serde_json::json!({
            "active_key_id": active_key_id,
            "rewrapped_active": 0,
            "rewrapped_pending": 0,
            "expired_pending_removed": 0,
            "batches": 0,
            "completed": false,
            "remaining_by_key": before_by_key,
            "active_by_key": before.active,
            "pending_by_key": before.pending,
            "expired_pending_by_key": before.expired_pending,
            "other_keys_remaining": before.outside(&active_key_id),
            "missing_keys": {},
            "unreadable_keys": unreadable_before,
        });
        println!("{summary}");
        return Err(format_unreadable_sealing_keys(&unreadable_before));
    }

    let stopped = Arc::new(AtomicBool::new(false));
    let signal_task = {
        let stopped = Arc::clone(&stopped);
        tokio::spawn(async move {
            wait_for_interrupt().await;
            stopped.store(true, Ordering::Relaxed);
        })
    };

    let max_batches = args.max_batches;
    let outcome = store
        .rewrap_totp_secrets_with(&sealing, deployment_realm, batch_size, now, |progress| {
            if stopped.load(Ordering::Relaxed)
                || max_batches.is_some_and(|limit| progress.batches >= limit)
            {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .await;
    signal_task.abort();

    let report = outcome.map_err(|e| format!("failed rewrapping secrets: {e}"))?;
    let remaining_by_key = report.remaining.by_key();
    let missing_after = sealing.missing_keys(&remaining_by_key);
    let outside_after = report.remaining.outside_by_key(&report.active_key_id);
    let other_remaining: u64 = outside_after.values().copied().sum();

    let summary = serde_json::json!({
        "active_key_id": report.active_key_id,
        "rewrapped_active": report.rewrapped_active,
        "rewrapped_pending": report.rewrapped_pending,
        "expired_pending_removed": report.expired_pending_removed,
        "batches": report.batches,
        "completed": report.completed,
        "remaining_by_key": remaining_by_key,
        "active_by_key": report.remaining.active,
        "pending_by_key": report.remaining.pending,
        "expired_pending_by_key": report.remaining.expired_pending,
        "other_keys_remaining": other_remaining,
        "missing_keys": missing_after,
        "unreadable_keys": {},
    });
    println!("{summary}");

    if !missing_after.is_empty() {
        return Err(format_missing_sealing_keys(&missing_after));
    }
    if !report.completed {
        return Err(format!(
            "rewrap interrupted after {} batch(es); {other_remaining} secrets remain sealed \
             with other keys; run rewrap-secrets again",
            report.batches
        ));
    }
    if other_remaining > 0 {
        return Err(format_other_sealing_keys(
            &report.active_key_id,
            &outside_after,
        ));
    }
    Ok(())
}

fn format_other_sealing_keys(active_key_id: &str, outside: &BTreeMap<String, u64>) -> String {
    let total: u64 = outside.values().copied().sum();
    let list = outside
        .iter()
        .map(|(key_id, count)| format!("'{key_id}' ({count})"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{total} secrets are still sealed with keys other than '{active_key_id}': {list}; \
         ensure every server copy uses '{active_key_id}' and run rewrap-secrets again"
    )
}

async fn wait_for_interrupt() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

#[cfg(test)]
#[path = "../../../crates/oxi-auth-axum/tests/support/infra.rs"]
mod infra;

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use oxi_auth_core::keys::{
        Ed25519KeyPair, KeyDomain, SIGNING_START_DELAY_SECS, SharedKeyRing, SigningStatus,
    };
    use oxi_auth_providers::KeyFile;

    use super::infra::SharedInfra;
    use super::*;

    #[tokio::test]
    async fn keyring_file_loads_and_reloads_prepublished_n_plus_1_key_safely() {
        let database = SharedInfra::get().await.create_database().await;
        let store = database.connect(4, 4).await;
        let now = Utc::now();
        let tmp =
            std::env::temp_dir().join(format!("operator-keyring-{}.json", std::process::id()));
        let access_n =
            Ed25519KeyPair::from_seed("access-v1", KeyDomain::AccessJwt, [1u8; 32]).unwrap();
        let access_n1 =
            Ed25519KeyPair::from_seed("access-v2", KeyDomain::AccessJwt, [2u8; 32]).unwrap();
        let id_n = Ed25519KeyPair::from_seed("id-v1", KeyDomain::IdJwt, [3u8; 32]).unwrap();

        let initial_json = serde_json::json!({
            "access_jwt": {
                "active_kid": "access-v1",
                "active_seed_hex": "01".repeat(32),
                "staged_public_keys": [
                    { "kid": "access-v2", "public_x_hex": hex::encode(access_n1.verifying_key().as_bytes()) }
                ]
            },
            "id_jwt": {
                "active_kid": "id-v1",
                "active_seed_hex": "03".repeat(32)
            },
            "refresh_keys": { "active_key_id": "refresh-v1", "active_key_hex": "cc".repeat(32) },
            "sealing_keys": {
                "active_key_id": "seal-v1",
                "active_key_hex": "aa".repeat(32)
            }
        });
        std::fs::write(&tmp, initial_json.to_string()).unwrap();

        let keys = KeyFile::open(&tmp).unwrap();
        let rings = keys.rings();
        // Whoever forgets to ask the database cannot sign anything.
        assert_ne!(
            rings.access().read().unwrap().signing_status(),
            SigningStatus::Active
        );
        assert!(rings.access().read().unwrap().active_signing_key().is_err());
        keys.sync(&store, "test-realm", now).await.unwrap();
        let active = |ring: &SharedKeyRing| ring.read().unwrap().active_kid().map(str::to_owned);
        assert_eq!(active(rings.access()).as_deref(), Some(access_n.kid()));
        assert!(rings.access().read().unwrap().entry("access-v2").is_some());
        assert_eq!(active(rings.id()).as_deref(), Some(id_n.kid()));

        // Promote staged N+1 key via reload + rotate sealing key!
        let promoted_json = serde_json::json!({
            "access_jwt": {
                "active_kid": "access-v2",
                "active_seed_hex": "02".repeat(32)
            },
            "id_jwt": {
                "active_kid": "id-v1",
                "active_seed_hex": "03".repeat(32)
            },
            "refresh_keys": {
                "active_key_id": "refresh-v2",
                "active_key_hex": "dd".repeat(32),
                "overlap_keys": [{ "key_id": "refresh-v1", "key_hex": "cc".repeat(32) }]
            },
            "sealing_keys": {
                "active_key_id": "seal-v2",
                "active_key_hex": "bb".repeat(32),
                "overlap_keys": [
                    { "key_id": "seal-v1", "key_hex": "aa".repeat(32) }
                ]
            }
        });
        std::fs::write(&tmp, promoted_json.to_string()).unwrap();

        // A reload that comes too early keeps the current key signing.
        keys.reload(&store, "test-realm", now).await.unwrap();
        assert_eq!(active(rings.access()).as_deref(), Some("access-v1"));
        assert_eq!(
            rings.refresh().read().unwrap().active_key_id(),
            "refresh-v2"
        );
        let later = now + Duration::seconds(SIGNING_START_DELAY_SECS);
        keys.reload(&store, "test-realm", later).await.unwrap();
        assert_eq!(active(rings.access()).as_deref(), Some("access-v2"));
        assert!(
            rings
                .access()
                .read()
                .unwrap()
                .public_key("access-v1")
                .is_some()
        );

        // Same-kid pubkey mismatch MUST fail closed!
        let bad_mismatch_json = serde_json::json!({
            "access_jwt": {
                "active_kid": "access-v2",
                "active_seed_hex": "09".repeat(32)
            },
            "id_jwt": {
                "active_kid": "id-v1",
                "active_seed_hex": "03".repeat(32)
            },
            "refresh_keys": { "active_key_id": "refresh-v1", "active_key_hex": "cc".repeat(32) },
            "sealing_keys": {
                "active_key_id": "seal-v2",
                "active_key_hex": "bb".repeat(32)
            }
        });
        std::fs::write(&tmp, bad_mismatch_json.to_string()).unwrap();
        assert!(keys.reload(&store, "test-realm", later).await.is_err());
        assert_eq!(active(rings.access()).as_deref(), Some("access-v2"));

        // Mutating bytes of an already-loaded sealing_keys or refresh_keys key_id MUST fail closed
        // even when the database has zero stored TOTP secrets!
        let bad_sealing_active = serde_json::json!({
            "access_jwt": { "active_kid": "access-v2", "active_seed_hex": "02".repeat(32) },
            "id_jwt": { "active_kid": "id-v1", "active_seed_hex": "03".repeat(32) },
            "refresh_keys": {
                "active_key_id": "refresh-v2",
                "active_key_hex": "dd".repeat(32),
                "overlap_keys": [{ "key_id": "refresh-v1", "key_hex": "cc".repeat(32) }]
            },
            "sealing_keys": {
                "active_key_id": "seal-v2",
                "active_key_hex": "be".repeat(32),
                "overlap_keys": [{ "key_id": "seal-v1", "key_hex": "aa".repeat(32) }]
            }
        });
        std::fs::write(&tmp, bad_sealing_active.to_string()).unwrap();
        let err = keys.reload(&store, "test-realm", later).await.unwrap_err();
        assert!(err.text.contains("sealing_keys") && err.text.contains("seal-v2"));

        let bad_sealing_overlap = serde_json::json!({
            "access_jwt": { "active_kid": "access-v2", "active_seed_hex": "02".repeat(32) },
            "id_jwt": { "active_kid": "id-v1", "active_seed_hex": "03".repeat(32) },
            "refresh_keys": {
                "active_key_id": "refresh-v2",
                "active_key_hex": "dd".repeat(32),
                "overlap_keys": [{ "key_id": "refresh-v1", "key_hex": "cc".repeat(32) }]
            },
            "sealing_keys": {
                "active_key_id": "seal-v2",
                "active_key_hex": "bb".repeat(32),
                "overlap_keys": [{ "key_id": "seal-v1", "key_hex": "ab".repeat(32) }]
            }
        });
        std::fs::write(&tmp, bad_sealing_overlap.to_string()).unwrap();
        let err = keys.reload(&store, "test-realm", later).await.unwrap_err();
        assert!(err.text.contains("sealing_keys") && err.text.contains("seal-v1"));

        let bad_refresh = serde_json::json!({
            "access_jwt": { "active_kid": "access-v2", "active_seed_hex": "02".repeat(32) },
            "id_jwt": { "active_kid": "id-v1", "active_seed_hex": "03".repeat(32) },
            "refresh_keys": {
                "active_key_id": "refresh-v2",
                "active_key_hex": "de".repeat(32),
                "overlap_keys": [{ "key_id": "refresh-v1", "key_hex": "cc".repeat(32) }]
            },
            "sealing_keys": {
                "active_key_id": "seal-v2",
                "active_key_hex": "bb".repeat(32),
                "overlap_keys": [{ "key_id": "seal-v1", "key_hex": "aa".repeat(32) }]
            }
        });
        std::fs::write(&tmp, bad_refresh.to_string()).unwrap();
        let err = keys.reload(&store, "test-realm", later).await.unwrap_err();
        assert!(err.text.contains("refresh_keys") && err.text.contains("refresh-v2"));

        let _ = std::fs::remove_file(&tmp);
    }
}
