//! Life of a signing key: rotation, revocation, and several server copies over one database.

use std::sync::{Arc, RwLock};
use std::time::{Duration as StdDuration, Instant};

use axum::Router;
use axum::http::StatusCode;
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration};
use oxi_auth_core::claims::AccessTokenSpec;
use oxi_auth_core::clock::Clock;
use oxi_auth_core::jwt::Ed25519JwtEngine;
use oxi_auth_core::keys::{
    Ed25519KeyPair, Ed25519KeyRing, JWKS_MAX_AGE_SECS, KEY_SYNC_INTERVAL_SECS, KeyDomain, KeyState,
    KeySyncReport, RETIRED_KEY_RETENTION_SECS, RETIRED_SIGNING_SECS, SIGNING_START_DELAY_SECS,
    SigningStatus, sync_key_ring,
};
use oxi_auth_core::ports::{KeyMetadataStore, SigningKeyMetadata};
use oxi_auth_core::{AuthError, AuthResult};
use oxi_auth_pg::PgAuthStore;
use oxi_auth_providers::watch_signing_keys;
use oxi_auth_verify_core::PrincipalKind;
use uuid::Uuid;

use crate::support::{ALICE, AUDIENCE, ISSUER, PASSWORD, TestEnv, send_get, send_json, sign_in};

type SharedRing = Arc<RwLock<Ed25519KeyRing>>;

/// Private key whose seed follows from its number: `k1`, `k2`, ...
fn key(number: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(format!("k{number}"), KeyDomain::AccessJwt, [number; 32]).unwrap()
}

/// One running server: its own memory and connections over the shared database.
struct ServerCopy {
    pg: PgAuthStore,
    access: SharedRing,
    app: Router,
}

impl ServerCopy {
    /// Load the key file, but do not touch the database yet.
    async fn load(env: &TestEnv, active: u8, retired: &[u8]) -> Self {
        let mut ring = Ed25519KeyRing::new(key(active));
        for number in retired {
            let old = key(*number);
            ring.add_historical_verifying_key(old.kid(), old.verifying_key())
                .unwrap();
        }
        let access = Arc::new(RwLock::new(ring));
        let keys = env.keys_with_access(Arc::clone(&access));
        Self {
            pg: env.second_replica().await.pg,
            access,
            app: env.app_with(|b| b.keys(keys)),
        }
    }

    async fn start(env: &TestEnv, active: u8, retired: &[u8]) -> Self {
        let copy = Self::load(env, active, retired).await;
        copy.sync(env).await.unwrap();
        copy
    }

    async fn sync(&self, env: &TestEnv) -> AuthResult<KeySyncReport> {
        sync_key_ring(&self.pg, &self.access, env.clock.now()).await
    }

    /// The key file now names another active key.
    async fn reload(&self, env: &TestEnv, active: u8) -> AuthResult<KeySyncReport> {
        self.access
            .write()
            .unwrap()
            .offer_signing_key(key(active))?;
        self.sync(env).await
    }

    fn signs_with(&self) -> Option<String> {
        self.access.read().unwrap().active_kid().map(str::to_owned)
    }

    async fn accepts(&self, bearer: &str) -> bool {
        let (status, _, body) = send_get(
            &self.app,
            "/v1/auth/me",
            &[(AUTHORIZATION.as_str(), bearer)],
        )
        .await;
        if status != StatusCode::OK {
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
            assert_eq!(body["error"], "invalid_token");
        }
        status == StatusCode::OK
    }

    async fn publishes(&self, kid: &str) -> bool {
        let (_, _, jwks) = send_get(&self.app, "/.well-known/jwks.json", &[]).await;
        let keys = jwks["keys"].as_array().unwrap();
        keys.iter().any(|k| k["kid"] == kid)
    }

    async fn readiness(&self) -> (StatusCode, String) {
        let (status, _, body) = send_get(&self.app, "/readyz", &[]).await;
        let signer = body["checks"]["active_ed25519_signer"].as_str().unwrap();
        (status, signer.to_owned())
    }

    /// Keep the copy up to date the way a server does.
    fn watch(&self, env: &TestEnv) -> tokio::task::JoinHandle<()> {
        let (pg, ring) = (self.pg.clone(), Arc::clone(&self.access));
        let clock = Arc::new(env.clock.clone());
        tokio::spawn(async move { watch_signing_keys(&pg, &[ring], &*clock).await })
    }
}

async fn tenant_with_alice(env: &TestEnv) -> Uuid {
    let tenant = env.tenant("keys").await;
    env.alice(tenant).await;
    tenant
}

async fn bearer(copy: &ServerCopy, tenant: Uuid) -> String {
    sign_in(&copy.app, tenant, ALICE, PASSWORD).await.bearer
}

/// The same caller in a token issued right now and signed with `signer`, as the holder of that key
/// could do.
fn reissue(env: &TestEnv, bearer: &str, signer: Ed25519KeyPair) -> String {
    let payload = bearer.split('.').nth(1).unwrap();
    let claims: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    let text = |name: &str| claims[name].as_str().unwrap().to_owned();
    let list = |name: &str| serde_json::from_value(claims[name].clone()).unwrap();
    let id = Arc::clone(env.state.jwt().id_key_ring());
    let access = Arc::new(RwLock::new(Ed25519KeyRing::new(signer)));
    let token = Ed25519JwtEngine::new(access, id, ISSUER, AUDIENCE)
        .unwrap()
        .issue_access_token(
            &AccessTokenSpec {
                sub: text("sub"),
                client_id: text("client_id"),
                audience: None,
                tenant_id: text("tenant_id").parse().unwrap(),
                place_id: text("place_id").parse().unwrap(),
                principal_kind: PrincipalKind::Interactive,
                sid: Some(text("sid")),
                membership_ver: claims["membership_ver"].as_u64(),
                auth_time: DateTime::from_timestamp(claims["auth_time"].as_i64().unwrap(), 0),
                scopes: list("scopes"),
                amr: list("amr"),
                cnf: None,
            },
            env.clock.now(),
            Duration::minutes(15),
        )
        .unwrap();
    format!("Bearer {token}")
}

async fn stored(env: &TestEnv, kid: &str) -> SigningKeyMetadata {
    let rows = env
        .pg
        .list_key_metadata(KeyDomain::AccessJwt)
        .await
        .unwrap();
    rows.into_iter().find(|row| row.kid == kid).unwrap()
}

fn seconds(secs: i64) -> Duration {
    Duration::seconds(secs)
}

/// `k1` signed first, then `k2` took over after the pause.
async fn rotated(env: &TestEnv) -> ServerCopy {
    let copy = ServerCopy::start(env, 1, &[]).await;
    copy.reload(env, 2).await.unwrap();
    env.clock.advance(seconds(SIGNING_START_DELAY_SECS));
    copy.sync(env).await.unwrap();
    assert_eq!(copy.signs_with().as_deref(), Some("k2"));
    copy
}

#[tokio::test]
async fn revoked_key_stays_rejected_after_restart() {
    let env = TestEnv::start().await;
    let tenant = tenant_with_alice(&env).await;
    let first = ServerCopy::start(&env, 1, &[]).await;
    let old_token = bearer(&first, tenant).await;
    drop(first);
    let running = rotated(&env).await;
    assert!(running.accepts(&old_token).await, "overlap after rotation");

    let revoked = env
        .pg
        .revoke_key("k1", false, env.clock.now())
        .await
        .unwrap();
    assert_eq!(revoked.previous_state, KeyState::Retired);

    // The key file of the restarted server still lists the revoked key.
    let restarted = ServerCopy::start(&env, 2, &[1]).await;
    assert!(!restarted.accepts(&old_token).await);
    assert!(!restarted.publishes("k1").await);
    assert!(restarted.publishes("k2").await);
    assert!(restarted.accepts(&bearer(&restarted, tenant).await).await);

    // Nor does it start with the revoked key as the active one.
    let rolled_back = ServerCopy::load(&env, 1, &[]).await;
    assert!(matches!(
        rolled_back.sync(&env).await,
        Err(AuthError::KeyRotationMismatch(_))
    ));
    assert_eq!(rolled_back.signs_with(), None);

    // Repeating the revocation keeps the first date.
    env.clock.advance(seconds(60));
    let again = env
        .pg
        .revoke_key("k1", false, env.clock.now())
        .await
        .unwrap();
    assert_eq!(again.previous_state, KeyState::Revoked);
    assert_eq!(again.revoked_at, revoked.revoked_at);
    assert!(matches!(
        env.pg.revoke_key("k9", true, env.clock.now()).await,
        Err(AuthError::NotFound(_))
    ));
}

#[tokio::test]
async fn running_copies_learn_of_a_revocation_by_themselves() {
    let env = TestEnv::start().await;
    let tenant = tenant_with_alice(&env).await;
    let first = ServerCopy::start(&env, 1, &[]).await;
    let old_token = bearer(&first, tenant).await;
    let one = rotated(&env).await;
    let two = ServerCopy::start(&env, 2, &[]).await;
    assert!(one.accepts(&old_token).await && two.accepts(&old_token).await);
    let watchers = [one.watch(&env), two.watch(&env)];
    // Just after a pass is the worst moment to revoke.
    tokio::time::sleep(StdDuration::from_millis(500)).await;

    let started = Instant::now();
    one.pg
        .revoke_key("k1", false, env.clock.now())
        .await
        .unwrap();
    while one.accepts(&old_token).await || two.accepts(&old_token).await {
        assert!(
            started.elapsed() < StdDuration::from_secs(3 * KEY_SYNC_INTERVAL_SECS.unsigned_abs()),
            "a running copy still accepts the revoked key"
        );
        tokio::time::sleep(StdDuration::from_millis(20)).await;
    }
    println!("revocation reached both copies in {:?}", started.elapsed());
    assert!(!one.publishes("k1").await && !two.publishes("k1").await);
    for watcher in watchers {
        watcher.abort();
    }
}

#[tokio::test]
async fn outdated_copy_cannot_undo_a_revocation() {
    let env = TestEnv::start().await;
    let copy = rotated(&env).await;
    let outdated = copy.access.read().unwrap().list_metadata(env.clock.now());
    assert_eq!(outdated.len(), 2);

    copy.pg
        .revoke_key("k1", false, env.clock.now())
        .await
        .unwrap();
    copy.pg
        .revoke_key("k2", true, env.clock.now())
        .await
        .unwrap();
    env.clock.advance(seconds(60));
    for meta in outdated {
        env.pg.upsert_key_metadata(meta).await.unwrap();
    }
    for kid in ["k1", "k2"] {
        let row = stored(&env, kid).await;
        assert_eq!(row.state, KeyState::Revoked, "{kid}");
        assert_eq!(
            row.revoked_at.unwrap(),
            stored(&env, "k1").await.revoked_at.unwrap()
        );
    }
}

#[tokio::test]
async fn revocation_wins_over_a_simultaneous_reload() {
    let env = TestEnv::start().await;
    let copy = rotated(&env).await;
    // Every round revokes the key that the reload is about to bring in.
    for number in 3..15 {
        let next = key(number);
        copy.access
            .write()
            .unwrap()
            .stage_next_key(next.kid(), next.verifying_key())
            .unwrap();
        copy.sync(&env).await.unwrap();
        env.clock.advance(seconds(SIGNING_START_DELAY_SECS));

        let (reloaded, revoked) = tokio::join!(
            copy.reload(&env, number),
            env.pg.revoke_key(next.kid(), true, env.clock.now())
        );
        revoked.unwrap();
        // The reload either lost the race and says so, or won it and learns on the next pass.
        if let Err(err) = reloaded {
            assert!(matches!(err, AuthError::KeyRotationMismatch(_)), "{err}");
        }
        copy.sync(&env).await.ok();
        assert_eq!(stored(&env, next.kid()).await.state, KeyState::Revoked);
        assert_ne!(copy.signs_with().as_deref(), Some(next.kid()));
        assert!(!copy.publishes(next.kid()).await);
    }
}

#[tokio::test]
async fn revoked_active_key_stops_signing_until_a_new_key_arrives() {
    let env = TestEnv::start().await;
    let tenant = tenant_with_alice(&env).await;
    let copy = ServerCopy::start(&env, 1, &[]).await;
    let token = bearer(&copy, tenant).await;
    assert_eq!(copy.readiness().await, (StatusCode::OK, "ok".to_owned()));

    // Nothing could replace the key, so the revocation has to be forced.
    let refused = env.pg.revoke_key("k1", false, env.clock.now()).await;
    assert!(matches!(refused, Err(AuthError::Conflict(_))));
    assert_eq!(stored(&env, "k1").await.state, KeyState::Active);
    env.pg
        .revoke_key("k1", true, env.clock.now())
        .await
        .unwrap();

    let report = copy.sync(&env).await.unwrap();
    assert_eq!(report.signing, SigningStatus::Missing);
    assert!(!copy.accepts(&token).await);
    let (status, signer) = copy.readiness().await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(signer, "unavailable: no key is allowed to sign");
    let (status, _, _) = send_json(
        &copy.app,
        "POST",
        "/v1/auth/login",
        &[],
        serde_json::json!({ "tenant_id": tenant, "identifier": ALICE, "password": PASSWORD }),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    // In an emergency the new key does not wait for cached key sets to expire.
    copy.reload(&env, 2).await.unwrap();
    assert_eq!(copy.readiness().await, (StatusCode::OK, "ok".to_owned()));
    assert!(copy.accepts(&bearer(&copy, tenant).await).await);
}

#[tokio::test]
async fn readiness_covers_the_id_token_key() {
    let env = TestEnv::start().await;
    let id = env.state.jwt().id_key_ring();
    sync_key_ring(&env.pg, id, env.clock.now()).await.unwrap();
    env.pg
        .revoke_key("id-v1", true, env.clock.now())
        .await
        .unwrap();
    sync_key_ring(&env.pg, id, env.clock.now()).await.unwrap();
    let (status, _, body) = send_get(&env.app, "/readyz", &[]).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["checks"]["active_ed25519_signer"], "ok");
    assert_eq!(
        body["checks"]["id_token_ed25519_signer"],
        "unavailable: no key is allowed to sign"
    );
}

#[tokio::test]
async fn waiting_key_takes_over_in_the_pass_that_sees_the_revocation() {
    let env = TestEnv::start().await;
    let copy = ServerCopy::start(&env, 1, &[]).await;
    copy.reload(&env, 2).await.unwrap();
    assert_eq!(copy.signs_with().as_deref(), Some("k1"));

    // The replacement is published, so no force is needed.
    env.pg
        .revoke_key("k1", false, env.clock.now())
        .await
        .unwrap();
    let report = copy.sync(&env).await.unwrap();
    assert_eq!(report.signing, SigningStatus::Active);
    assert_eq!(copy.signs_with().as_deref(), Some("k2"));
    assert_eq!(copy.readiness().await, (StatusCode::OK, "ok".to_owned()));
}

#[tokio::test]
async fn new_key_waits_until_cached_key_sets_expire() {
    let env = TestEnv::start().await;
    let tenant = tenant_with_alice(&env).await;
    let old = ServerCopy::start(&env, 1, &[]).await;

    // The next version starts with a key nobody has published. It has only that private key.
    let new = ServerCopy::start(&env, 2, &[]).await;
    assert_eq!(new.signs_with(), None);
    assert_eq!(
        new.readiness().await,
        (
            StatusCode::SERVICE_UNAVAILABLE,
            format!(
                "waiting: the new key is published and starts signing in {SIGNING_START_DELAY_SECS} s"
            )
        )
    );
    assert!(new.publishes("k2").await && new.publishes("k1").await);
    assert!(new.accepts(&bearer(&old, tenant).await).await);

    // The old version goes on as before and helps to publish the new key.
    old.sync(&env).await.unwrap();
    assert!(old.publishes("k2").await);
    assert_eq!(old.readiness().await, (StatusCode::OK, "ok".to_owned()));

    env.clock.advance(seconds(SIGNING_START_DELAY_SECS - 1));
    new.sync(&env).await.unwrap();
    assert_eq!(new.signs_with(), None, "started before the pause was over");
    assert_eq!(stored(&env, "k1").await.state, KeyState::Active);

    env.clock.advance(seconds(1));
    new.sync(&env).await.unwrap();
    assert_eq!(new.signs_with().as_deref(), Some("k2"));
    assert_eq!(new.readiness().await, (StatusCode::OK, "ok".to_owned()));
    assert!(old.accepts(&bearer(&new, tenant).await).await);

    // The pause is longer than the caching time the endpoint announces.
    let (_, headers, _) = send_get(&new.app, "/.well-known/jwks.json", &[]).await;
    assert_eq!(
        headers[CACHE_CONTROL],
        format!("private, max-age={JWKS_MAX_AGE_SECS}")
    );
    assert_eq!(SIGNING_START_DELAY_SECS, JWKS_MAX_AGE_SECS + 10);
}

#[tokio::test]
async fn new_version_stopped_during_the_pause_leaves_the_old_one_alone() {
    let env = TestEnv::start().await;
    let old = ServerCopy::start(&env, 1, &[]).await;
    let refused = ServerCopy::start(&env, 2, &[1]).await;
    assert_eq!(refused.signs_with(), None);
    refused.pg.close().await;
    drop(refused);

    env.clock.advance(seconds(10 * SIGNING_START_DELAY_SECS));
    let report = old.sync(&env).await.unwrap();
    assert_eq!(report.signing, SigningStatus::Active);
    assert_eq!(old.signs_with().as_deref(), Some("k1"));
    let restarted = ServerCopy::start(&env, 1, &[]).await;
    assert_eq!(restarted.signs_with().as_deref(), Some("k1"));

    // The key has been public long enough by now, so the second attempt starts at once.
    let second = ServerCopy::start(&env, 2, &[1]).await;
    assert_eq!(second.readiness().await, (StatusCode::OK, "ok".to_owned()));
    assert_eq!(second.signs_with().as_deref(), Some("k2"));
}

#[tokio::test]
async fn key_file_cannot_retire_the_active_key() {
    let env = TestEnv::start().await;
    let old = ServerCopy::start(&env, 1, &[]).await;
    // An operator moves the old key to the retired ones in the same step.
    let new = ServerCopy::start(&env, 2, &[1]).await;
    assert_eq!(stored(&env, "k1").await.state, KeyState::Active);
    assert_eq!(stored(&env, "k2").await.state, KeyState::Staged);
    assert_eq!(new.signs_with(), None);

    // Not even a direct write moves a known key, and an unknown one never starts as active.
    let mut meta = stored(&env, "k1").await;
    meta.state = KeyState::Retired;
    meta.retired_at = Some(env.clock.now());
    env.pg.upsert_key_metadata(meta.clone()).await.unwrap();
    assert_eq!(stored(&env, "k1").await.state, KeyState::Active);
    meta.kid = "k7".to_owned();
    meta.state = KeyState::Active;
    env.pg.upsert_key_metadata(meta).await.unwrap();
    assert_eq!(stored(&env, "k7").await.state, KeyState::Staged);

    old.sync(&env).await.unwrap();
    assert_eq!(old.signs_with().as_deref(), Some("k1"));
}

#[tokio::test]
async fn simultaneous_first_starts_leave_one_active_key() {
    let env = TestEnv::start().await;
    for round in 0..10 {
        let numbers = [10 + 2 * round, 11 + 2 * round];
        let (a, b) = tokio::join!(
            ServerCopy::load(&env, numbers[0], &[]),
            ServerCopy::load(&env, numbers[1], &[])
        );
        let (first, second) = tokio::join!(a.sync(&env), b.sync(&env));
        first.unwrap();
        second.unwrap();
        let rows = env
            .pg
            .list_key_metadata(KeyDomain::AccessJwt)
            .await
            .unwrap();
        let active: Vec<_> = rows
            .iter()
            .filter(|r| r.state == KeyState::Active)
            .collect();
        assert_eq!(active.len(), 1, "{rows:?}");
        assert_eq!(
            usize::from(a.signs_with().is_some()) + usize::from(b.signs_with().is_some()),
            1
        );
        // The next round starts without an active key again.
        for row in &rows {
            env.pg
                .revoke_key(&row.kid, true, env.clock.now())
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
async fn retired_key_verifies_until_its_deadline_and_never_again() {
    let env = TestEnv::start().await;
    let tenant = tenant_with_alice(&env).await;
    // The previous version stays warm for a rollback with its old key file.
    let warm = ServerCopy::start(&env, 1, &[]).await;
    let new = rotated(&env).await;
    let retired_at = stored(&env, "k1").await.retired_at.unwrap();

    env.clock.advance(seconds(RETIRED_SIGNING_SECS - 1));
    let report = warm.sync(&env).await.unwrap();
    assert_eq!(
        report.signing,
        SigningStatus::Retired {
            stops_at: retired_at + seconds(RETIRED_SIGNING_SECS)
        }
    );
    assert_eq!(warm.readiness().await, (StatusCode::OK, "ok".to_owned()));
    let last = bearer(&warm, tenant).await;
    env.clock.advance(seconds(1));
    let report = warm.sync(&env).await.unwrap();
    assert_eq!(report.signing, SigningStatus::Missing);
    assert_eq!(warm.readiness().await.0, StatusCode::SERVICE_UNAVAILABLE);

    // One second before the deadline the key still counts, whoever signs with it.
    env.clock.advance(seconds(
        RETIRED_KEY_RETENTION_SECS - RETIRED_SIGNING_SECS - 1,
    ));
    new.sync(&env).await.unwrap();
    let token = reissue(&env, &last, key(1));
    assert!(new.accepts(&token).await);
    assert!(new.publishes("k1").await);

    env.clock.advance(seconds(1));
    new.sync(&env).await.unwrap();
    assert!(!new.accepts(&token).await);
    assert!(!new.publishes("k1").await);

    // The deadline counts from the date in the database, not from the restart.
    let restarted = ServerCopy::start(&env, 2, &[1]).await;
    assert!(!restarted.accepts(&token).await);
    assert!(!restarted.publishes("k1").await);
    assert_eq!(stored(&env, "k1").await.state, KeyState::Retired);

    // The kid is spent, even for other key material.
    let reused = Ed25519KeyPair::from_seed("k1", KeyDomain::AccessJwt, [99; 32]).unwrap();
    let mut ring = restarted.access.write().unwrap();
    assert!(ring.offer_signing_key(reused).is_err());
    assert!(ring.offer_signing_key(key(1)).is_err());
}

#[tokio::test]
async fn deadlines_apply_while_the_database_is_unreachable() {
    let env = TestEnv::start().await;
    let copy = rotated(&env).await;
    copy.pg.close().await;
    assert!(matches!(
        copy.sync(&env).await,
        Err(AuthError::StoreUnavailable(_))
    ));
    assert_eq!(copy.signs_with().as_deref(), Some("k2"));
    assert!(copy.publishes("k1").await);

    env.clock.advance(seconds(RETIRED_KEY_RETENTION_SECS));
    assert!(copy.sync(&env).await.is_err());
    assert!(!copy.publishes("k1").await);
    assert_eq!(copy.signs_with().as_deref(), Some("k2"));
}
