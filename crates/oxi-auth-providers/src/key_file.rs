//! Signing and sealing keys from a file: reading it, taking over a changed one, and following what
//! the other copies of the server do to the keys.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use oxi_auth_core::jwt::validate_browser_cookie_algorithm;
use oxi_auth_core::keys::{
    Ed25519KeyRing, KEY_SYNC_INTERVAL_SECS, KeyDomain, KeyRings, KeyState, KeySyncReport,
    PublicSigningKey, SharedKeyRing, SigningAlgorithm, SigningKeyPair, SigningStatus,
    seconds_until, sync_key_ring, validate_kid,
};
use oxi_auth_core::ports::{
    FactorStore, KeyMetadataStore, format_unreadable_sealing_keys, verify_sealed_totp_samples,
};
use oxi_auth_core::preflight::{CookieBudgetPolicy, validate_cookie_budget};
use oxi_auth_core::secret::{
    SealingKey, SealingKeyRing, SecretString, format_missing_sealing_keys,
    validate_deployment_realm,
};
use oxi_auth_core::{AuthError, AuthResult, Clock};
use serde::{Deserialize, Serialize, Serializer};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

use crate::config_file::{self, ConfigError, Problem};

/// A condition that lasts is logged again after this time instead of on every pass.
const NOTICE_REPEAT: Duration = Duration::from_secs(600);

const fn is_eddsa(alg: &SigningAlgorithm) -> bool {
    matches!(alg, SigningAlgorithm::EdDsa)
}

fn serialize_secret_string<S: Serializer>(
    secret: &SecretString,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(secret.expose_secret())
}

/// SOPS-rendered tmpfs multi-`kid` keyring file schema.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyringFileSchema {
    access_jwt: DomainKeyBundle,
    id_jwt: DomainKeyBundle,
    sealing_keys: SealingBundle,
    /// Sign refresh tokens. A new key is added to `overlap_keys` of every copy first and becomes
    /// the active one later: a copy that has not seen it would refuse good tokens.
    refresh_keys: SealingBundle,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainKeyBundle {
    /// Omitted on serialization when `EdDSA` so `EdDSA`-only keyfiles remain 100% readable by
    /// `0.2.1` servers with `deny_unknown_fields`. Written explicitly for `ML-DSA-44`/`ML-DSA-65`.
    #[serde(default, skip_serializing_if = "is_eddsa")]
    alg: SigningAlgorithm,
    active_kid: String,
    #[serde(serialize_with = "serialize_secret_string")]
    active_seed_hex: SecretString,
    #[serde(default)]
    staged_public_keys: Vec<PublicKeyEntry>,
    #[serde(default)]
    retired_public_keys: Vec<PublicKeyEntry>,
}

/// Public key entry in a keyring file (`staged_public_keys` / `retired_public_keys`).
///
/// Omits `"alg"` when serializing `EdDSA` keys so `EdDSA`-only keyfiles remain readable by
/// `0.2.1` servers (`deny_unknown_fields`). Writes `"alg"` explicitly for `ML-DSA-44`/`ML-DSA-65`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyEntry {
    pub kid: String,
    #[serde(default, skip_serializing_if = "is_eddsa")]
    pub alg: SigningAlgorithm,
    pub public_x_hex: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealingBundle {
    active_key_id: String,
    #[serde(serialize_with = "serialize_secret_string")]
    active_key_hex: SecretString,
    #[serde(default)]
    overlap_keys: Vec<OverlapSealingEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OverlapSealingEntry {
    key_id: String,
    #[serde(serialize_with = "serialize_secret_string")]
    key_hex: SecretString,
}

/// The keys of one server and the file they come from.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use oxi_auth_core::{SystemClock, ports::{FactorStore, KeyMetadataStore}};
/// # use oxi_auth_providers::KeyFile;
/// # async fn start(store: impl KeyMetadataStore + FactorStore + 'static) -> Result<(), Box<dyn std::error::Error>> {
/// let keys = KeyFile::open("/run/secrets/keys.json")?;
/// // Give `keys.rings()` to the router. Then, right before it serves:
/// keys.follow(store, "https://app.example/auth", Arc::new(SystemClock)).await?;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct KeyFile {
    path: PathBuf,
    rings: KeyRings,
    enforce_browser_cookie_budget: bool,
    cookie_budget_policy: Option<CookieBudgetPolicy>,
}

impl KeyFile {
    /// Read the file. The keys check and open, but they sign nothing before [`Self::follow`]: only
    /// the database decides which key may.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let path = path.into();
        let file: KeyringFileSchema = config_file::read(&path)?;
        let rings = build_rings(file)
            .map_err(|text| format!("invalid {}: {text}", path.display()))
            .map_err(ConfigError::because(Problem::WrongValue))?;
        Ok(Self {
            path,
            rings,
            enforce_browser_cookie_budget: false,
            cookie_budget_policy: None,
        })
    }

    /// Reject `ML-DSA-65` access-token keys during `SIGHUP` / [`Self::reload`] when browser cookie
    /// transport for access tokens is enabled (RFC 6265 4096-byte per-cookie limit).
    #[must_use]
    pub const fn enforce_browser_cookie_budget(mut self, enabled: bool) -> Self {
        self.enforce_browser_cookie_budget = enabled;
        self
    }

    /// Enforce the full unified 4096-byte browser cookie budget (`cookie_name`, `issuer`,
    /// `audience`, `kid`, `algorithm`, `amr`, `membership_ver = u64::MAX`, optional `cnf.jkt`)
    /// during `SIGHUP` / [`Self::reload`]. Rejects both `ML-DSA-65` and oversized `ML-DSA-44`
    /// `kid`s before mutating any live ring.
    #[must_use]
    pub fn with_cookie_budget(mut self, policy: CookieBudgetPolicy) -> Self {
        self.enforce_browser_cookie_budget = true;
        self.cookie_budget_policy = Some(policy);
        self
    }

    #[must_use]
    pub fn rings(&self) -> KeyRings {
        self.rings.clone()
    }

    /// Ask the database which key signs, then keep up with it: a revocation or a rotation by another
    /// copy arrives within seconds, and `SIGHUP` reads the file again.
    ///
    /// This may retire the previous key, so call it after everything else that can stop the start.
    /// The work goes on in the background, also when the returned handle is dropped.
    pub async fn follow<S>(
        &self,
        store: S,
        deployment_realm: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> Result<JoinHandle<()>, ConfigError>
    where
        S: KeyMetadataStore + FactorStore + 'static,
    {
        let (keep_alive, stop) = watch::channel(false);
        let handle = self
            .follow_until(store, deployment_realm, clock, stop)
            .await?;
        Ok(tokio::spawn(async move {
            let _keep_alive = keep_alive;
            let _ = handle.await;
        }))
    }

    /// Like [`Self::follow`], stopping cleanly once `stop` turns `true` (or its sender is dropped).
    ///
    /// On Unix, installs the `SIGHUP` handler synchronously before returning so an early reload
    /// signal cannot terminate the process before the background loop runs, and serializes `SIGHUP`
    /// reloads with periodic database key syncs in a single event loop.
    pub async fn follow_until<S>(
        &self,
        store: S,
        deployment_realm: impl Into<String>,
        clock: Arc<dyn Clock>,
        mut stop: watch::Receiver<bool>,
    ) -> Result<JoinHandle<()>, ConfigError>
    where
        S: KeyMetadataStore + FactorStore + 'static,
    {
        let deployment_realm = deployment_realm.into();
        validate_deployment_realm(&deployment_realm)
            .map_err(|e| ConfigError::because(Problem::WrongValue)(e.to_string()))?;
        self.sync(&store, &deployment_realm, clock.now()).await?;
        let mut sighup = install_sighup();
        let file = self.clone();
        Ok(tokio::spawn(async move {
            let signing = file.rings.signing();
            let period = Duration::from_secs(KEY_SYNC_INTERVAL_SECS.unsigned_abs());
            let mut ticks = tokio::time::interval_at(Instant::now() + period, period);
            ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut reported = vec![None; signing.len()];
            while !is_stopped(&stop) {
                tokio::select! {
                    biased;
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    received = recv_sighup(&mut sighup) => {
                        if !received {
                            sighup = None;
                            continue;
                        }
                        handle_sighup(
                            &file,
                            &store,
                            &deployment_realm,
                            &signing,
                            &*clock,
                            period,
                            &mut reported,
                        )
                        .await;
                    }
                    _ = ticks.tick() => {
                        sync_signing_once(&store, &signing, &*clock, period, &mut reported).await;
                    }
                }
            }
        }))
    }

    /// Bring the rings in line with the database once, refusing if any stored secret still
    /// relies on a sealing key missing from the file or fails decryption under `deployment_realm`.
    pub async fn sync<S: KeyMetadataStore + FactorStore>(
        &self,
        store: &S,
        deployment_realm: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ConfigError> {
        let deployment_realm = validate_deployment_realm(deployment_realm)
            .map_err(|e| ConfigError::because(Problem::WrongValue)(e.to_string()))?;
        let sealing = self
            .rings
            .sealing()
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        check_sealing_keys(store, &sealing, deployment_realm, now).await?;
        self.sync_signing(store, now).await
    }

    async fn sync_signing<S: KeyMetadataStore>(
        &self,
        store: &S,
        now: DateTime<Utc>,
    ) -> Result<(), ConfigError> {
        for ring in self.rings.signing() {
            sync_key_ring(store, &ring, now).await.map_err(|e| {
                store_config_error(
                    "signing keys cannot be read from PostgreSQL",
                    "signing key synchronization failed",
                    e,
                )
            })?;
        }
        Ok(())
    }

    /// Take over a changed file atomically. Validates all four rings (including cross-domain `kid`
    /// disjointness between `access_jwt` and `id_jwt`) before mutating any live ring so a rejected
    /// reload never leaves partially applied keys. Refuses to drop any sealing key still in use.
    pub async fn reload<S: KeyMetadataStore + FactorStore>(
        &self,
        store: &S,
        deployment_realm: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ConfigError> {
        self.reload_rings(store, deployment_realm, now).await?;
        self.sync_signing(store, now).await
    }

    /// Validate and atomically commit all four in-memory key rings without running `sync_signing`.
    /// If this returns `Err`, zero live rings were mutated.
    async fn reload_rings<S: FactorStore>(
        &self,
        store: &S,
        deployment_realm: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ConfigError> {
        let wrong_value = || ConfigError::because(Problem::WrongValue);
        let deployment_realm = validate_deployment_realm(deployment_realm)
            .map_err(|e| wrong_value()(e.to_string()))?;
        let file: KeyringFileSchema = config_file::read(&self.path)?;
        let sealing = secret_ring("sealing_keys", file.sealing_keys).map_err(wrong_value())?;
        let refresh = secret_ring("refresh_keys", file.refresh_keys).map_err(wrong_value())?;
        let access_bundle = prepare_bundle(file.access_jwt, KeyDomain::AccessJwt)?;
        if let Some(policy) = &self.cookie_budget_policy {
            let mut candidates: Vec<(&str, SigningAlgorithm)> =
                Vec::with_capacity(1 + access_bundle.staged.len());
            candidates.push((access_bundle.active.kid(), access_bundle.active.algorithm()));
            for (_, kid, key) in &access_bundle.staged {
                candidates.push((kid.as_str(), key.algorithm()));
            }
            validate_cookie_budget(policy, &candidates)
                .map_err(|e| format!("access_jwt: {e}"))
                .map_err(wrong_value())?;
        } else if self.enforce_browser_cookie_budget {
            validate_browser_cookie_algorithm(access_bundle.active.algorithm())
                .map_err(|e| format!("access_jwt.alg: {e}"))
                .map_err(wrong_value())?;
            for (place, _, key) in &access_bundle.staged {
                validate_browser_cookie_algorithm(key.algorithm())
                    .map_err(|e| format!("{place}.alg: {e}"))
                    .map_err(wrong_value())?;
            }
        }
        let id_bundle = prepare_bundle(file.id_jwt, KeyDomain::IdJwt)?;
        check_unchanged_secret_keys("sealing_keys", self.rings.sealing(), &sealing)?;
        check_unchanged_secret_keys("refresh_keys", self.rings.refresh(), &refresh)?;
        check_sealing_keys(store, &sealing, deployment_realm, now).await?;

        // Lock both signing rings in fixed order, validate completely, then commit without partial
        // updates.
        {
            let mut access_ring = self
                .rings
                .access()
                .write()
                .map_err(|_| "signing key ring lock poisoned".to_owned())
                .map_err(ConfigError::because(Problem::KeyRefused))?;
            let mut id_ring = self
                .rings
                .id()
                .write()
                .map_err(|_| "signing key ring lock poisoned".to_owned())
                .map_err(ConfigError::because(Problem::KeyRefused))?;

            validate_bundle(&access_ring, &id_ring, &access_bundle, &id_bundle)?;
            validate_bundle(&id_ring, &access_ring, &id_bundle, &access_bundle)?;

            commit_bundle(&mut access_ring, access_bundle)?;
            commit_bundle(&mut id_ring, id_bundle)?;
        }

        // A poisoned lock guards nothing here: the whole ring is replaced.
        for (ring, next) in [
            (self.rings.sealing(), sealing),
            (self.rings.refresh(), refresh),
        ] {
            *ring.write().unwrap_or_else(PoisonError::into_inner) = next;
        }
        Ok(())
    }
}

/// Process one `SIGHUP`: validate and commit local key rings first, log `key_file_reloaded` once
/// committed, and only then run PostgreSQL signing-key synchronization so a transient DB sync
/// failure never logs a false `"rejected invalid keyring reload"` after live rings already changed.
async fn handle_sighup<S: KeyMetadataStore + FactorStore>(
    file: &KeyFile,
    store: &S,
    deployment_realm: &str,
    signing: &[SharedKeyRing],
    clock: &dyn Clock,
    period: Duration,
    reported: &mut [Option<(Notice, Instant)>],
) {
    match file
        .reload_rings(store, deployment_realm, clock.now())
        .await
    {
        Ok(()) => {
            tracing::info!(
                name: "key_file_reloaded",
                target: "oxi_auth.lifecycle",
                "reloaded multi-kid signing and sealing keyrings from tmpfs"
            );
            // Always surface any immediate DB sync outcome right after an operator SIGHUP.
            reported.fill(None);
            sync_signing_once(store, signing, clock, period, reported).await;
        }
        Err(error) => report_rejected(&error),
    }
}

fn is_stopped(stop: &watch::Receiver<bool>) -> bool {
    *stop.borrow() || stop.has_changed().is_err()
}

#[cfg(unix)]
type HangupSignal = tokio::signal::unix::Signal;

#[cfg(not(unix))]
type HangupSignal = ();

#[cfg(unix)]
fn install_sighup() -> Option<HangupSignal> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok()
}

#[cfg(not(unix))]
fn install_sighup() -> Option<HangupSignal> {
    None
}

#[cfg(unix)]
async fn recv_sighup(sighup: &mut Option<HangupSignal>) -> bool {
    match sighup {
        Some(signal) => signal.recv().await.is_some(),
        None => std::future::pending().await,
    }
}

#[cfg(not(unix))]
async fn recv_sighup(_: &mut Option<HangupSignal>) -> bool {
    std::future::pending().await
}

/// Follow what other copies of the server do to the keys, for keys that do not come from a file.
/// Never returns.
pub async fn watch_signing_keys<S: KeyMetadataStore>(
    store: &S,
    rings: &[SharedKeyRing],
    clock: &dyn Clock,
) {
    let period = Duration::from_secs(KEY_SYNC_INTERVAL_SECS.unsigned_abs());
    let mut ticks = tokio::time::interval(period);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut reported = vec![None; rings.len()];
    loop {
        ticks.tick().await;
        sync_signing_once(store, rings, clock, period, &mut reported).await;
    }
}

async fn sync_signing_once<S: KeyMetadataStore>(
    store: &S,
    rings: &[SharedKeyRing],
    clock: &dyn Clock,
    period: Duration,
    reported: &mut [Option<(Notice, Instant)>],
) {
    for (ring, reported) in rings.iter().zip(reported) {
        let now = clock.now();
        let outcome = tokio::time::timeout(period, sync_key_ring(store, ring, now))
            .await
            .unwrap_or_else(|_| {
                Err(AuthError::StoreUnavailable(
                    "signing key read timed out".to_owned(),
                ))
            });
        report_outcome(ring, &outcome, now, reported);
    }
}

fn build_rings(file: KeyringFileSchema) -> Result<KeyRings, String> {
    let share = |mut ring: Ed25519KeyRing| {
        ring.hold_unconfirmed_signer();
        Arc::new(RwLock::new(ring))
    };
    KeyRings::new(
        share(build_domain_ring(file.access_jwt, KeyDomain::AccessJwt)?),
        share(build_domain_ring(file.id_jwt, KeyDomain::IdJwt)?),
        Arc::new(RwLock::new(secret_ring("sealing_keys", file.sealing_keys)?)),
        Arc::new(RwLock::new(secret_ring("refresh_keys", file.refresh_keys)?)),
    )
    .map_err(|_| "id_jwt: a kid is used in access_jwt as well, every key needs its own".to_owned())
}

/// What is worth telling the operator about a key ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Notice {
    StoreUnreadable,
    KeyRejected,
    NoKey,
    NewKeyWaits,
    SignsWithRetiredKey,
    NextKeyWaits,
}

fn report_outcome(
    ring: &RwLock<Ed25519KeyRing>,
    outcome: &AuthResult<KeySyncReport>,
    now: DateTime<Utc>,
    reported: &mut Option<(Notice, Instant)>,
) {
    let (notice, category, text) = match outcome {
        Err(AuthError::StoreUnavailable(_)) => (
            Notice::StoreUnreadable,
            "database",
            "signing keys cannot be read; working with the last known ones".to_owned(),
        ),
        Err(err) => (
            Notice::KeyRejected,
            "config",
            format!("signing key rejected: {err}"),
        ),
        Ok(report) => match (report.signing, report.next_key_starts_at) {
            (SigningStatus::Missing, _) => (
                Notice::NoKey,
                "config",
                "no key is allowed to sign; put a new one into the key file".to_owned(),
            ),
            (SigningStatus::Waiting { starts_at }, _) => (
                Notice::NewKeyWaits,
                "config",
                format!(
                    "not ready: the new key is published and starts signing in {} s",
                    seconds_until(starts_at, now)
                ),
            ),
            (SigningStatus::Retired { stops_at }, _) => (
                Notice::SignsWithRetiredKey,
                "config",
                format!(
                    "still signing with a retired key; it stops in {} s",
                    seconds_until(stops_at, now)
                ),
            ),
            (SigningStatus::Active, Some(starts_at)) => (
                Notice::NextKeyWaits,
                "config",
                format!(
                    "the next key is published and starts signing in {} s",
                    seconds_until(starts_at, now)
                ),
            ),
            (SigningStatus::Active, None) => {
                if reported.take().is_some() {
                    tracing::info!(
                        name: "signing_keys_in_order",
                        target: "oxi_auth.lifecycle",
                        "signing keys are in order again"
                    );
                }
                return;
            }
        },
    };
    if reported.is_some_and(|(last, at)| last == notice && at.elapsed() < NOTICE_REPEAT) {
        return;
    }
    *reported = Some((notice, Instant::now()));
    let domain = ring.read().map_or("unknown", |ring| ring.domain().as_str());
    // An event needs its name at compile time.
    macro_rules! tell {
        ($level:ident, name: $name:literal) => {
            tracing::$level!(
                name: $name,
                target: "oxi_auth.lifecycle",
                error_category = category,
                "{domain}: {text}"
            )
        };
    }
    match notice {
        Notice::StoreUnreadable => tell!(error, name: "signing_keys_unreadable"),
        Notice::KeyRejected => tell!(error, name: "signing_key_rejected"),
        Notice::NoKey => tell!(error, name: "no_signing_key"),
        Notice::NewKeyWaits => tell!(warn, name: "new_key_waits"),
        Notice::SignsWithRetiredKey => tell!(warn, name: "signing_with_retired_key"),
        Notice::NextKeyWaits => tell!(info, name: "next_key_waits"),
    }
}

fn report_rejected(error: &ConfigError) {
    let reason = &error.text;
    // An event needs its name at compile time.
    macro_rules! tell {
        (name: $name:literal, $category:literal) => {
            tracing::error!(
                name: $name,
                target: "oxi_auth.lifecycle",
                error_category = $category,
                "rejected invalid keyring reload; retaining active signing keys: {reason}"
            )
        };
    }
    match error.problem {
        Problem::Unreadable => tell!(name: "key_file_unreadable", "config"),
        Problem::Syntax => tell!(name: "key_file_syntax_error", "config"),
        Problem::UnknownField => tell!(name: "key_file_unknown_field", "config"),
        Problem::MissingField => tell!(name: "key_file_missing_field", "config"),
        Problem::WrongValue => tell!(name: "key_file_wrong_value", "config"),
        Problem::KeyRefused => tell!(name: "key_file_key_refused", "config"),
        Problem::StoreUnreadable => tracing::error!(
            name: "signing_keys_unreadable",
            target: "oxi_auth.lifecycle",
            error_category = "database",
            "aborted keyring reload before applying changes because PostgreSQL could not be checked; \
             retaining active keys: {reason}"
        ),
    }
}

fn check_unchanged_secret_keys(
    section: &str,
    current: &RwLock<SealingKeyRing>,
    next: &SealingKeyRing,
) -> Result<(), ConfigError> {
    let changed = current
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .mismatched_key_ids(next);
    if changed.is_empty() {
        return Ok(());
    }
    let text = if changed.len() == 1 {
        format!(
            "{section}: key_id '{}' changed key bytes; create a new key_id to rotate instead of \
             modifying an existing key",
            changed[0]
        )
    } else {
        let list = changed
            .iter()
            .map(|id| format!("'{id}'"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{section}: key_ids {list} changed key bytes; create a new key_id to rotate instead \
             of modifying existing keys"
        )
    };
    Err(ConfigError {
        problem: Problem::KeyRefused,
        text,
    })
}

async fn check_sealing_keys<S: FactorStore>(
    store: &S,
    sealing: &SealingKeyRing,
    deployment_realm: &str,
    now: DateTime<Utc>,
) -> Result<(), ConfigError> {
    let map_store_err = |e: AuthError| {
        store_config_error(
            "sealing keys cannot be checked against PostgreSQL",
            "sealing key check failed",
            e,
        )
    };
    let counts = store
        .sealed_secret_counts(now)
        .await
        .map_err(map_store_err)?;
    let missing = sealing.missing_keys(&counts.by_key());
    if !missing.is_empty() {
        return Err(ConfigError {
            problem: Problem::KeyRefused,
            text: format_missing_sealing_keys(&missing),
        });
    }
    let samples = store
        .sealed_secret_samples(now)
        .await
        .map_err(map_store_err)?;
    let unreadable = verify_sealed_totp_samples(sealing, deployment_realm, &samples, now);
    if !unreadable.is_empty() {
        return Err(ConfigError {
            problem: Problem::KeyRefused,
            text: format_unreadable_sealing_keys(&unreadable),
        });
    }
    Ok(())
}

/// Never echo raw driver/SQL errors from `StoreUnavailable` into reload logs.
fn store_config_error(
    store_text: &'static str,
    domain_prefix: &'static str,
    err: AuthError,
) -> ConfigError {
    match err {
        AuthError::StoreUnavailable(_) => ConfigError {
            problem: Problem::StoreUnreadable,
            text: store_text.to_owned(),
        },
        other => ConfigError {
            problem: Problem::KeyRefused,
            text: format!("{domain_prefix}: {other}"),
        },
    }
}

fn secret_ring(section: &str, bundle: SealingBundle) -> Result<SealingKeyRing, String> {
    let mut ring = SealingKeyRing::new(sealing_key(
        &format!("{section}.active_"),
        bundle.active_key_id,
        bundle.active_key_hex,
    )?);
    for (index, overlap) in bundle.overlap_keys.into_iter().enumerate() {
        let place = format!("{section}.overlap_keys[{index}].");
        ring.add_decryption_key(sealing_key(&place, overlap.key_id, overlap.key_hex)?)
            .map_err(|_| format!("{place}key_id: listed twice"))?;
    }
    Ok(ring)
}

/// `place` is the beginning of the names of both fields.
fn sealing_key(place: &str, key_id: String, key_hex: SecretString) -> Result<SealingKey, String> {
    SealingKey::from_hex(&key_id, key_hex.expose_secret()).map_err(|_| {
        if SealingKey::from_bytes(key_id, [0; 32]).is_ok() {
            format!("{place}key_hex: must be 64 hexadecimal digits")
        } else {
            format!("{place}key_id: not a valid key id")
        }
    })
}

fn active_key(
    alg: SigningAlgorithm,
    active_kid: String,
    active_seed_hex: SecretString,
    domain: KeyDomain,
) -> Result<SigningKeyPair, String> {
    let section = domain.as_str();
    let kid = validate_kid(active_kid).map_err(|e| format!("{section}.active_kid: {e}"))?;
    SigningKeyPair::from_seed_hex_secret(kid, domain, alg, active_seed_hex)
        .map_err(|_| format!("{section}.active_seed_hex: must be 64 hexadecimal digits"))
}

fn build_domain_ring(bundle: DomainKeyBundle, domain: KeyDomain) -> Result<Ed25519KeyRing, String> {
    let mut ring = Ed25519KeyRing::new(active_key(
        bundle.alg,
        bundle.active_kid,
        bundle.active_seed_hex,
        domain,
    )?);
    let section = domain.as_str();
    for (index, staged) in bundle.staged_public_keys.into_iter().enumerate() {
        let place = format!("{section}.staged_public_keys[{index}]");
        let (kid, key) = public_key(&place, staged)?;
        ring.stage_next_key(kid, key)
            .map_err(|_| format!("{place}: weak key, or this kid is listed twice"))?;
    }
    for (index, retired) in bundle.retired_public_keys.into_iter().enumerate() {
        let place = format!("{section}.retired_public_keys[{index}]");
        let (kid, key) = public_key(&place, retired)?;
        ring.add_historical_verifying_key(kid, key)
            .map_err(|_| format!("{place}: weak key, or this kid belongs to another key"))?;
    }
    Ok(ring)
}

fn public_key(place: &str, entry: PublicKeyEntry) -> Result<(String, PublicSigningKey), String> {
    let kid = validate_kid(entry.kid).map_err(|e| format!("{place}.kid: {e}"))?;
    let key = parse_public_key_hex(entry.alg, &entry.public_x_hex)
        .map_err(|e| format!("{place}.public_x_hex: {e}"))?;
    Ok((kid, key))
}

struct PreparedBundle {
    active: SigningKeyPair,
    staged: Vec<(String, String, PublicSigningKey)>,
    retired: Vec<(String, String, PublicSigningKey)>,
}

fn prepare_bundle(
    bundle: DomainKeyBundle,
    domain: KeyDomain,
) -> Result<PreparedBundle, ConfigError> {
    let wrong_value = || ConfigError::because(Problem::WrongValue);
    let active = active_key(
        bundle.alg,
        bundle.active_kid,
        bundle.active_seed_hex,
        domain,
    )
    .map_err(wrong_value())?;
    let mut staged = Vec::with_capacity(bundle.staged_public_keys.len());
    for (index, entry) in bundle.staged_public_keys.into_iter().enumerate() {
        let place = format!("{}.staged_public_keys[{index}]", domain.as_str());
        let (kid, key) = public_key(&place, entry).map_err(wrong_value())?;
        if key.is_weak() {
            return Err(ConfigError {
                problem: Problem::WrongValue,
                text: format!("{place}: weak key"),
            });
        }
        staged.push((place, kid, key));
    }
    let mut retired = Vec::with_capacity(bundle.retired_public_keys.len());
    for (index, entry) in bundle.retired_public_keys.into_iter().enumerate() {
        let place = format!("{}.retired_public_keys[{index}]", domain.as_str());
        let (kid, key) = public_key(&place, entry).map_err(wrong_value())?;
        if key.is_weak() {
            return Err(ConfigError {
                problem: Problem::WrongValue,
                text: format!("{place}: weak key"),
            });
        }
        retired.push((place, kid, key));
    }
    Ok(PreparedBundle {
        active,
        staged,
        retired,
    })
}

fn validate_bundle(
    ring: &Ed25519KeyRing,
    other_ring: &Ed25519KeyRing,
    bundle: &PreparedBundle,
    other_bundle: &PreparedBundle,
) -> Result<(), ConfigError> {
    let cross_domain_err = || ConfigError {
        problem: Problem::WrongValue,
        text: "id_jwt: a kid is used in access_jwt as well, every key needs its own".to_owned(),
    };
    let mut other_new_kids: BTreeSet<&str> = other_bundle
        .staged
        .iter()
        .chain(&other_bundle.retired)
        .map(|(_, kid, _)| kid.as_str())
        .collect();
    other_new_kids.insert(other_bundle.active.kid());

    let mut newly_staged: BTreeMap<&str, &PublicSigningKey> = BTreeMap::new();
    for (place, kid, key) in &bundle.staged {
        if other_ring.knows(kid) || other_new_kids.contains(kid.as_str()) {
            return Err(cross_domain_err());
        }
        if !ring.knows(kid) && newly_staged.insert(kid.as_str(), key).is_some() {
            return Err(ConfigError {
                problem: Problem::WrongValue,
                text: format!("{place}: this kid is listed twice"),
            });
        }
    }

    let active_public = bundle.active.public_signing_key();
    let mut newly_retired: BTreeMap<&str, &PublicSigningKey> = BTreeMap::new();
    for (place, kid, key) in &bundle.retired {
        if other_ring.knows(kid) || other_new_kids.contains(kid.as_str()) {
            return Err(cross_domain_err());
        }
        if let Some(existing) = ring.entry(kid) {
            if existing.public_key != *key {
                return Err(ConfigError {
                    problem: Problem::KeyRefused,
                    text: format!("{place}: conflicting public key material for kid '{kid}'"),
                });
            }
            continue;
        }
        if ring.knows(kid) {
            // Already revoked or retired-and-removed: do not reinstate and do not block new keys.
            continue;
        }
        if let Some(staged_key) = newly_staged.get(kid.as_str()) {
            if **staged_key != *key {
                return Err(ConfigError {
                    problem: Problem::KeyRefused,
                    text: format!("{place}: conflicting public key material for kid '{kid}'"),
                });
            }
            continue;
        }
        if bundle.active.kid() == kid.as_str() {
            if active_public != *key {
                return Err(ConfigError {
                    problem: Problem::KeyRefused,
                    text: format!("{place}: conflicting public key material for kid '{kid}'"),
                });
            }
            continue;
        }
        if newly_retired.insert(kid.as_str(), key).is_some() {
            return Err(ConfigError {
                problem: Problem::WrongValue,
                text: format!("{place}: this kid is listed twice"),
            });
        }
    }

    let active_kid = bundle.active.kid();
    if other_ring.knows(active_kid) || other_new_kids.contains(active_kid) {
        return Err(cross_domain_err());
    }
    if let Some(staged_key) = newly_staged.get(active_kid) {
        if **staged_key != active_public {
            return Err(ConfigError {
                problem: Problem::KeyRefused,
                text: format!(
                    "public key material for kid '{active_kid}' does not match private signer"
                ),
            });
        }
        return Ok(());
    }
    match ring.entry(active_kid) {
        Some(entry) if entry.public_key != active_public => Err(ConfigError {
            problem: Problem::KeyRefused,
            text: format!(
                "public key material for kid '{active_kid}' does not match private signer"
            ),
        }),
        Some(_) if ring.active_kid() == Some(active_kid) => Ok(()),
        Some(entry) if entry.state == KeyState::Retired => Err(ConfigError {
            problem: Problem::KeyRefused,
            text: format!("refusing to reinstate previously retired kid '{active_kid}'"),
        }),
        Some(_) => Ok(()),
        None if ring.knows(active_kid) => Err(ConfigError {
            problem: Problem::KeyRefused,
            text: format!("kid '{active_kid}' was already retired or revoked and cannot be reused"),
        }),
        None => Ok(()),
    }
}

fn commit_bundle(ring: &mut Ed25519KeyRing, bundle: PreparedBundle) -> Result<(), ConfigError> {
    let wrong_value = || ConfigError::because(Problem::WrongValue);
    for (place, kid, key) in bundle.staged {
        // The file may still list a key that has been used up or revoked since. That must not
        // block the new key next to it.
        if !ring.knows(&kid) {
            ring.stage_next_key(kid, key)
                .map_err(|_| format!("{place}: weak key"))
                .map_err(wrong_value())?;
        }
    }
    ring.offer_signing_key(bundle.active)
        .map_err(|e| e.to_string())
        .map_err(ConfigError::because(Problem::KeyRefused))?;
    for (place, kid, key) in bundle.retired {
        if !ring.knows(&kid) {
            ring.add_historical_verifying_key(kid, key)
                .map_err(|e| format!("{place}: {e}"))
                .map_err(ConfigError::because(Problem::KeyRefused))?;
        }
    }
    Ok(())
}

fn parse_public_key_hex(alg: SigningAlgorithm, hex_str: &str) -> Result<PublicSigningKey, String> {
    let expected_bytes = alg.public_key_len();
    let expected_hex = expected_bytes * 2;
    let raw = hex::decode(hex_str.trim())
        .map_err(|_| format!("must be {expected_hex} hexadecimal digits"))?;
    if raw.len() != expected_bytes {
        return Err(format!("must be {expected_hex} hexadecimal digits"));
    }
    PublicSigningKey::from_raw_bytes(alg, &raw)
        .map_err(|_| format!("is not a valid {} public key", alg.as_jws_alg()))
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;
    use std::sync::{Arc, Mutex};

    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};

    use super::*;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<String>>);

    impl Visit for Capture {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            writeln!(self.0.lock().unwrap(), "{field}={value:?}").unwrap();
        }
    }

    impl Subscriber for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            writeln!(self.0.lock().unwrap(), "event={}", event.metadata().name()).unwrap();
            event.record(&mut self.clone());
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    #[test]
    fn store_unavailable_reload_errors_never_log_raw_driver_details() {
        let leaked = AuthError::StoreUnavailable(
            "postgres error: password=SuperSecretDbPass host=db.example.test email=alice@example.com"
                .to_owned(),
        );
        let config_err = store_config_error(
            "signing keys cannot be read from PostgreSQL",
            "signing key synchronization failed",
            leaked,
        );
        assert_eq!(config_err.problem, Problem::StoreUnreadable);

        let log = Capture::default();
        let _second = tracing::Dispatch::new(log.clone());
        let _guard = tracing::subscriber::set_default(log.clone());
        report_rejected(&config_err);

        let written = log.0.lock().unwrap().clone();
        assert!(
            written.contains("event=signing_keys_unreadable"),
            "{written}"
        );
        assert!(written.contains("error_category=\"database\""), "{written}");
        for hidden in ["SuperSecretDbPass", "db.example.test", "alice@example.com"] {
            assert!(!written.contains(hidden), "{hidden} leaked in: {written}");
        }
    }

    struct FixedClock(DateTime<Utc>);
    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            self.0
        }
    }

    /// Minimal probe controlling store availability for `KeyFile::reload_rings` and `handle_sighup`
    /// unit tests inside `oxi-auth-providers`.
    struct ReloadProbe {
        fail_sealing_check: bool,
        fail_signing_sync: bool,
    }

    impl FactorStore for ReloadProbe {
        async fn ways_of(
            &self,
            _: uuid::Uuid,
            _: uuid::Uuid,
        ) -> AuthResult<Option<oxi_auth_core::sign_in::Ways>> {
            Ok(None)
        }
        async fn stage_pending_totp(
            &self,
            _: oxi_auth_core::totp::PendingTotpEnrollment,
        ) -> AuthResult<()> {
            Ok(())
        }
        async fn get_pending_totp(
            &self,
            _: uuid::Uuid,
            _: uuid::Uuid,
            _: DateTime<Utc>,
        ) -> AuthResult<Option<oxi_auth_core::totp::PendingTotpEnrollment>> {
            Ok(None)
        }
        async fn confirm_pending_totp(
            &self,
            _: uuid::Uuid,
            _: uuid::Uuid,
            _: u64,
            _: &oxi_auth_core::letters::Occasion,
        ) -> AuthResult<oxi_auth_core::totp::ActiveTotpCredential> {
            Err(AuthError::StoreUnavailable("unused in test".to_owned()))
        }
        async fn get_active_totp(
            &self,
            _: uuid::Uuid,
        ) -> AuthResult<Option<oxi_auth_core::totp::ActiveTotpCredential>> {
            Ok(None)
        }
        async fn record_totp_step_durable(&self, _: uuid::Uuid, _: u64, _: u64) -> AuthResult<()> {
            Ok(())
        }
        async fn burn_recovery_code(&self, _: uuid::Uuid, _: &str) -> AuthResult<usize> {
            Ok(0)
        }
        async fn remove_totp(
            &self,
            _: oxi_auth_core::external::PersonHere,
            _: &oxi_auth_core::letters::Occasion,
        ) -> AuthResult<()> {
            Ok(())
        }
        async fn list_passkeys(
            &self,
            _: uuid::Uuid,
        ) -> AuthResult<Vec<oxi_auth_core::factors::PasskeyRecord>> {
            Ok(Vec::new())
        }
        async fn add_passkey(
            &self,
            _: oxi_auth_core::factors::PasskeyRecord,
            _: &oxi_auth_core::letters::Occasion,
        ) -> AuthResult<()> {
            Ok(())
        }
        async fn remove_passkey(
            &self,
            _: oxi_auth_core::external::PersonHere,
            _: uuid::Uuid,
            _: &oxi_auth_core::letters::Occasion,
        ) -> AuthResult<()> {
            Ok(())
        }
        async fn update_passkey_after_auth(
            &self,
            _: oxi_auth_core::ports::UpdatePasskeyAuthSpec,
        ) -> AuthResult<oxi_auth_core::factors::PasskeyRecord> {
            Err(AuthError::StoreUnavailable("unused in test".to_owned()))
        }
        async fn sealed_secret_counts(
            &self,
            _: DateTime<Utc>,
        ) -> AuthResult<oxi_auth_core::ports::SealedSecretCounts> {
            if self.fail_sealing_check {
                return Err(AuthError::StoreUnavailable(
                    "postgres error: password=SealingProbeSecret host=db.example.test".to_owned(),
                ));
            }
            Ok(oxi_auth_core::ports::SealedSecretCounts::default())
        }
        async fn sealed_secret_samples(
            &self,
            _: DateTime<Utc>,
        ) -> AuthResult<Vec<oxi_auth_core::ports::SealedSecretSample>> {
            if self.fail_sealing_check {
                return Err(AuthError::StoreUnavailable(
                    "postgres error: password=SealingProbeSecret host=db.example.test".to_owned(),
                ));
            }
            Ok(Vec::new())
        }
    }

    impl KeyMetadataStore for ReloadProbe {
        async fn upsert_key_metadata(
            &self,
            _: oxi_auth_core::ports::SigningKeyMetadata,
        ) -> AuthResult<()> {
            if self.fail_signing_sync {
                return Err(AuthError::StoreUnavailable(
                    "postgres error: password=SyncProbeSecret host=db.example.test".to_owned(),
                ));
            }
            Ok(())
        }
        async fn list_key_metadata(
            &self,
            _: KeyDomain,
        ) -> AuthResult<Vec<oxi_auth_core::ports::SigningKeyMetadata>> {
            if self.fail_signing_sync {
                return Err(AuthError::StoreUnavailable(
                    "postgres error: password=SyncProbeSecret host=db.example.test".to_owned(),
                ));
            }
            Ok(Vec::new())
        }
        async fn promote_key(
            &self,
            _: KeyDomain,
            _: &str,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
        ) -> AuthResult<oxi_auth_core::ports::KeyPromotion> {
            Ok(oxi_auth_core::ports::KeyPromotion::Active)
        }
        async fn revoke_key(
            &self,
            _: &str,
            _: bool,
            _: DateTime<Utc>,
        ) -> AuthResult<oxi_auth_core::ports::KeyRevocation> {
            Err(AuthError::StoreUnavailable("unused in test".to_owned()))
        }
    }

    fn seed_hex(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn pub_hex(byte: u8, domain: KeyDomain) -> String {
        let pair = SigningKeyPair::from_seed_hex_secret(
            "tmp",
            domain,
            SigningAlgorithm::EdDsa,
            SecretString::new(seed_hex(byte)),
        )
        .unwrap();
        hex::encode(pair.public_signing_key().as_bytes())
    }

    fn pub_hex_alg(byte: u8, domain: KeyDomain, alg: SigningAlgorithm) -> String {
        let pair = SigningKeyPair::from_seed_hex_secret(
            "tmp",
            domain,
            alg,
            SecretString::new(seed_hex(byte)),
        )
        .unwrap();
        hex::encode(pair.public_signing_key().as_bytes())
    }

    fn key_json(
        access_retired: serde_json::Value,
        id_retired: serde_json::Value,
        refresh_overlaps: serde_json::Value,
    ) -> String {
        serde_json::json!({
            "access_jwt": {
                "active_kid": "access-1",
                "active_seed_hex": seed_hex(1),
                "retired_public_keys": access_retired,
            },
            "id_jwt": {
                "active_kid": "id-1",
                "active_seed_hex": seed_hex(2),
                "retired_public_keys": id_retired,
            },
            "sealing_keys": {
                "active_key_id": "seal-1",
                "active_key_hex": seed_hex(3),
            },
            "refresh_keys": {
                "active_key_id": "refresh-1",
                "active_key_hex": seed_hex(4),
                "overlap_keys": refresh_overlaps,
            },
        })
        .to_string()
    }

    #[tokio::test]
    async fn reload_validates_and_adds_missing_retired_public_keys() {
        let path = std::env::temp_dir().join(format!(
            "operator-keyfile-retired-{}.json",
            uuid::Uuid::now_v7()
        ));
        std::fs::write(
            &path,
            key_json(
                serde_json::json!([]),
                serde_json::json!([]),
                serde_json::json!([]),
            ),
        )
        .unwrap();
        let file = KeyFile::open(&path).unwrap();
        let probe = ReloadProbe {
            fail_sealing_check: false,
            fail_signing_sync: false,
        };
        let now = Utc::now();

        // 1. Invalid hex in retired_public_keys is rejected before mutating any ring.
        std::fs::write(
            &path,
            key_json(
                serde_json::json!([{ "kid": "access-0", "public_x_hex": "not-hex" }]),
                serde_json::json!([]),
                serde_json::json!([]),
            ),
        )
        .unwrap();
        let err = file
            .reload_rings(&probe, "test-realm", now)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::WrongValue);

        // 2. Cross-domain kid in retired_public_keys (reusing id-1 or colliding across both
        //    retired_public_keys lists) is rejected atomically.
        std::fs::write(
            &path,
            key_json(
                serde_json::json!([{ "kid": "id-1", "public_x_hex": pub_hex(10, KeyDomain::AccessJwt) }]),
                serde_json::json!([]),
                serde_json::json!([]),
            ),
        )
        .unwrap();
        let err = file
            .reload_rings(&probe, "test-realm", now)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::WrongValue);

        std::fs::write(
            &path,
            key_json(
                serde_json::json!([{ "kid": "shared-old", "public_x_hex": pub_hex(10, KeyDomain::AccessJwt) }]),
                serde_json::json!([{ "kid": "shared-old", "public_x_hex": pub_hex(11, KeyDomain::IdJwt) }]),
                serde_json::json!([]),
            ),
        )
        .unwrap();
        let err = file
            .reload_rings(&probe, "test-realm", now)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::WrongValue);
        assert!(!file.rings().access().read().unwrap().knows("shared-old"));

        // 3. Conflicting public key bytes for an existing kid are refused.
        std::fs::write(
            &path,
            key_json(
                serde_json::json!([{ "kid": "access-1", "public_x_hex": pub_hex(99, KeyDomain::AccessJwt) }]),
                serde_json::json!([]),
                serde_json::json!([]),
            ),
        )
        .unwrap();
        let err = file
            .reload_rings(&probe, "test-realm", now)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::KeyRefused);

        // 4. Valid missing historical verifying keys are added as KeyState::Retired on reload.
        std::fs::write(
            &path,
            key_json(
                serde_json::json!([{ "kid": "access-old-0", "public_x_hex": pub_hex(10, KeyDomain::AccessJwt) }]),
                serde_json::json!([{ "kid": "id-old-0", "public_x_hex": pub_hex(11, KeyDomain::IdJwt) }]),
                serde_json::json!([]),
            ),
        )
        .unwrap();
        file.reload_rings(&probe, "test-realm", now).await.unwrap();
        {
            let rings = file.rings();
            let access = rings.access().read().unwrap();
            let entry = access.entry("access-old-0").expect("access-old-0 added");
            assert_eq!(entry.state, KeyState::Retired);
            assert_eq!(
                hex::encode(entry.public_key.as_bytes()),
                pub_hex(10, KeyDomain::AccessJwt)
            );
            let id = rings.id().read().unwrap();
            let id_entry = id.entry("id-old-0").expect("id-old-0 added");
            assert_eq!(id_entry.state, KeyState::Retired);
        }

        // 5. Revoking access-old-0 and reloading with it still in retired_public_keys must NOT
        //    reinstate it and must NOT block adding a newer historical key.
        file.rings()
            .access()
            .write()
            .unwrap()
            .emergency_revoke_key("access-old-0")
            .unwrap();
        std::fs::write(
            &path,
            key_json(
                serde_json::json!([
                    { "kid": "access-old-0", "public_x_hex": pub_hex(10, KeyDomain::AccessJwt) },
                    { "kid": "access-old-1", "public_x_hex": pub_hex(12, KeyDomain::AccessJwt) },
                ]),
                serde_json::json!([]),
                serde_json::json!([]),
            ),
        )
        .unwrap();
        file.reload_rings(&probe, "test-realm", now).await.unwrap();
        {
            let rings = file.rings();
            let access = rings.access().read().unwrap();
            assert!(access.is_revoked("access-old-0"));
            assert!(access.entry("access-old-0").is_none());
            assert_eq!(
                access
                    .entry("access-old-1")
                    .expect("access-old-1 added")
                    .state,
                KeyState::Retired
            );
        }
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn sighup_sync_failure_after_ring_commit_logs_reloaded_and_unreadable_not_rejected() {
        let path = std::env::temp_dir().join(format!(
            "operator-keyfile-sighup-{}.json",
            uuid::Uuid::now_v7()
        ));
        std::fs::write(
            &path,
            key_json(
                serde_json::json!([]),
                serde_json::json!([]),
                serde_json::json!([]),
            ),
        )
        .unwrap();
        let file = KeyFile::open(&path).unwrap();

        // Update file with new retired key + new refresh overlap key.
        std::fs::write(
            &path,
            key_json(
                serde_json::json!([{ "kid": "access-hist-1", "public_x_hex": pub_hex(20, KeyDomain::AccessJwt) }]),
                serde_json::json!([]),
                serde_json::json!([{ "key_id": "refresh-2", "key_hex": seed_hex(21) }]),
            ),
        )
        .unwrap();

        // Sealing check succeeds, rings commit locally, then signing DB sync fails with StoreUnavailable.
        let probe = ReloadProbe {
            fail_sealing_check: false,
            fail_signing_sync: true,
        };
        let signing = file.rings().signing();
        let clock = FixedClock(Utc::now());
        let mut reported = vec![None; signing.len()];
        let log = Capture::default();
        tracing::instrument::WithSubscriber::with_subscriber(
            handle_sighup(
                &file,
                &probe,
                "test-realm",
                &signing,
                &clock,
                Duration::from_secs(5),
                &mut reported,
            ),
            log.clone(),
        )
        .await;

        // Live rings WERE committed!
        assert!(
            file.rings()
                .access()
                .read()
                .unwrap()
                .entry("access-hist-1")
                .is_some()
        );
        assert!(file.rings().refresh().read().unwrap().knows("refresh-2"));

        // Logs must accurately report key_file_reloaded + signing_keys_unreadable, NEVER
        // "rejected invalid keyring reload" or "retaining active signing keys".
        let written = log.0.lock().unwrap().clone();
        assert!(written.contains("event=key_file_reloaded"), "{written}");
        assert!(
            written.contains("event=signing_keys_unreadable"),
            "{written}"
        );
        assert!(
            !written.contains("rejected invalid keyring reload"),
            "must not claim reload was rejected after rings already changed:\n{written}"
        );
        assert!(
            !written.contains("retaining active signing keys"),
            "must not claim active rings were retained after commit:\n{written}"
        );
        assert!(!written.contains("SyncProbeSecret"), "{written}");
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn sighup_pre_commit_sealing_store_failure_retains_rings_and_reports_unreadable() {
        let path = std::env::temp_dir().join(format!(
            "operator-keyfile-precommit-{}.json",
            uuid::Uuid::now_v7()
        ));
        std::fs::write(
            &path,
            key_json(
                serde_json::json!([]),
                serde_json::json!([]),
                serde_json::json!([]),
            ),
        )
        .unwrap();
        let file = KeyFile::open(&path).unwrap();
        std::fs::write(
            &path,
            key_json(
                serde_json::json!([{ "kid": "access-uncommitted", "public_x_hex": pub_hex(30, KeyDomain::AccessJwt) }]),
                serde_json::json!([]),
                serde_json::json!([{ "key_id": "refresh-uncommitted", "key_hex": seed_hex(31) }]),
            ),
        )
        .unwrap();

        let probe = ReloadProbe {
            fail_sealing_check: true,
            fail_signing_sync: false,
        };
        let signing = file.rings().signing();
        let clock = FixedClock(Utc::now());
        let mut reported = vec![None; signing.len()];
        let log = Capture::default();
        tracing::instrument::WithSubscriber::with_subscriber(
            handle_sighup(
                &file,
                &probe,
                "test-realm",
                &signing,
                &clock,
                Duration::from_secs(5),
                &mut reported,
            ),
            log.clone(),
        )
        .await;

        assert!(
            !file
                .rings()
                .access()
                .read()
                .unwrap()
                .knows("access-uncommitted")
        );
        assert!(
            !file
                .rings()
                .refresh()
                .read()
                .unwrap()
                .knows("refresh-uncommitted")
        );
        let written = log.0.lock().unwrap().clone();
        assert!(
            written.contains("event=signing_keys_unreadable"),
            "{written}"
        );
        assert!(!written.contains("event=key_file_reloaded"), "{written}");
        assert!(!written.contains("SealingProbeSecret"), "{written}");
        let _ = std::fs::remove_file(&path);
    }

    struct SampleProbe {
        counts: oxi_auth_core::ports::SealedSecretCounts,
        samples: Vec<oxi_auth_core::ports::SealedSecretSample>,
    }

    impl FactorStore for SampleProbe {
        async fn ways_of(
            &self,
            _: uuid::Uuid,
            _: uuid::Uuid,
        ) -> AuthResult<Option<oxi_auth_core::sign_in::Ways>> {
            Ok(None)
        }
        async fn stage_pending_totp(
            &self,
            _: oxi_auth_core::totp::PendingTotpEnrollment,
        ) -> AuthResult<()> {
            Ok(())
        }
        async fn get_pending_totp(
            &self,
            _: uuid::Uuid,
            _: uuid::Uuid,
            _: DateTime<Utc>,
        ) -> AuthResult<Option<oxi_auth_core::totp::PendingTotpEnrollment>> {
            Ok(None)
        }
        async fn confirm_pending_totp(
            &self,
            _: uuid::Uuid,
            _: uuid::Uuid,
            _: u64,
            _: &oxi_auth_core::letters::Occasion,
        ) -> AuthResult<oxi_auth_core::totp::ActiveTotpCredential> {
            Err(AuthError::StoreUnavailable("unused in test".to_owned()))
        }
        async fn get_active_totp(
            &self,
            _: uuid::Uuid,
        ) -> AuthResult<Option<oxi_auth_core::totp::ActiveTotpCredential>> {
            Ok(None)
        }
        async fn record_totp_step_durable(&self, _: uuid::Uuid, _: u64, _: u64) -> AuthResult<()> {
            Ok(())
        }
        async fn burn_recovery_code(&self, _: uuid::Uuid, _: &str) -> AuthResult<usize> {
            Ok(0)
        }
        async fn remove_totp(
            &self,
            _: oxi_auth_core::external::PersonHere,
            _: &oxi_auth_core::letters::Occasion,
        ) -> AuthResult<()> {
            Ok(())
        }
        async fn list_passkeys(
            &self,
            _: uuid::Uuid,
        ) -> AuthResult<Vec<oxi_auth_core::factors::PasskeyRecord>> {
            Ok(Vec::new())
        }
        async fn add_passkey(
            &self,
            _: oxi_auth_core::factors::PasskeyRecord,
            _: &oxi_auth_core::letters::Occasion,
        ) -> AuthResult<()> {
            Ok(())
        }
        async fn remove_passkey(
            &self,
            _: oxi_auth_core::external::PersonHere,
            _: uuid::Uuid,
            _: &oxi_auth_core::letters::Occasion,
        ) -> AuthResult<()> {
            Ok(())
        }
        async fn update_passkey_after_auth(
            &self,
            _: oxi_auth_core::ports::UpdatePasskeyAuthSpec,
        ) -> AuthResult<oxi_auth_core::factors::PasskeyRecord> {
            Err(AuthError::StoreUnavailable("unused in test".to_owned()))
        }
        async fn sealed_secret_counts(
            &self,
            _: DateTime<Utc>,
        ) -> AuthResult<oxi_auth_core::ports::SealedSecretCounts> {
            Ok(self.counts.clone())
        }
        async fn sealed_secret_samples(
            &self,
            _: DateTime<Utc>,
        ) -> AuthResult<Vec<oxi_auth_core::ports::SealedSecretSample>> {
            Ok(self.samples.clone())
        }
    }

    impl KeyMetadataStore for SampleProbe {
        async fn upsert_key_metadata(
            &self,
            _: oxi_auth_core::ports::SigningKeyMetadata,
        ) -> AuthResult<()> {
            Ok(())
        }
        async fn list_key_metadata(
            &self,
            _: KeyDomain,
        ) -> AuthResult<Vec<oxi_auth_core::ports::SigningKeyMetadata>> {
            Ok(Vec::new())
        }
        async fn promote_key(
            &self,
            _: KeyDomain,
            _: &str,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
        ) -> AuthResult<oxi_auth_core::ports::KeyPromotion> {
            Ok(oxi_auth_core::ports::KeyPromotion::Active)
        }
        async fn revoke_key(
            &self,
            _: &str,
            _: bool,
            _: DateTime<Utc>,
        ) -> AuthResult<oxi_auth_core::ports::KeyRevocation> {
            Err(AuthError::StoreUnavailable("unused in test".to_owned()))
        }
    }

    #[tokio::test]
    async fn sync_and_reload_enforce_deployment_realm_on_stored_totp_samples() {
        let path = std::env::temp_dir().join(format!(
            "operator-keyfile-realm-{}.json",
            uuid::Uuid::now_v7()
        ));
        std::fs::write(
            &path,
            key_json(
                serde_json::json!([]),
                serde_json::json!([]),
                serde_json::json!([]),
            ),
        )
        .unwrap();
        let file = KeyFile::open(&path).unwrap();
        let now = Utc::now();

        let person_id = uuid::Uuid::now_v7();
        let sealing = file.rings().sealing().read().unwrap().clone();
        let env =
            oxi_auth_core::totp::TotpSecret::generate(oxi_auth_core::totp::TotpAlgorithm::Sha1)
                .seal_at_rest(&sealing, "realm-a", person_id, 1)
                .unwrap();
        let probe = SampleProbe {
            counts: oxi_auth_core::ports::SealedSecretCounts {
                active: BTreeMap::from([("seal-1".to_owned(), 1)]),
                pending: BTreeMap::new(),
                expired_pending: BTreeMap::new(),
            },
            samples: vec![oxi_auth_core::ports::SealedSecretSample {
                kind: oxi_auth_core::ports::SealedSecretKind::Active,
                person_id,
                credential_version: 1,
                encrypted_seed: env,
            }],
        };

        // Empty or padded deployment_realm is rejected immediately.
        for bad in ["", "  ", " realm-a "] {
            let err = file.sync(&probe, bad, now).await.unwrap_err();
            assert_eq!(err.problem, Problem::WrongValue);
            let err = file.reload_rings(&probe, bad, now).await.unwrap_err();
            assert_eq!(err.problem, Problem::WrongValue);
        }

        // Wrong deployment_realm fails sample decryption self-test on sync and reload.
        let sync_err = file.sync(&probe, "realm-b", now).await.unwrap_err();
        assert_eq!(sync_err.problem, Problem::KeyRefused);
        assert!(sync_err.text.contains("deployment_realm"), "{sync_err}");
        let reload_err = file.reload_rings(&probe, "realm-b", now).await.unwrap_err();
        assert_eq!(reload_err.problem, Problem::KeyRefused);
        assert!(reload_err.text.contains("deployment_realm"), "{reload_err}");

        // Matching deployment_realm succeeds cleanly.
        file.sync(&probe, "realm-a", now).await.unwrap();
        file.reload_rings(&probe, "realm-a", now).await.unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn key_file_rotates_eddsa_mldsa44_mldsa65_and_enforces_cookie_budget_on_reload() {
        let path = std::env::temp_dir().join(format!(
            "operator-keyfile-pqc-{}.json",
            uuid::Uuid::now_v7()
        ));
        let now = Utc::now();
        let probe = ReloadProbe {
            fail_sealing_check: false,
            fail_signing_sync: false,
        };

        // 1. Legacy file omitting `"alg"` defaults to EdDSA.
        std::fs::write(
            &path,
            key_json(
                serde_json::json!([]),
                serde_json::json!([]),
                serde_json::json!([]),
            ),
        )
        .unwrap();
        let file = KeyFile::open(&path).unwrap();
        assert_eq!(
            file.rings()
                .access()
                .read()
                .unwrap()
                .entry("access-1")
                .unwrap()
                .algorithm,
            SigningAlgorithm::EdDsa
        );

        // 2. Stage ML-DSA-44 and ML-DSA-65 public keys alongside active EdDSA key.
        let mldsa44_pub = pub_hex_alg(10, KeyDomain::AccessJwt, SigningAlgorithm::MlDsa44);
        let mldsa65_pub = pub_hex_alg(11, KeyDomain::AccessJwt, SigningAlgorithm::MlDsa65);
        let stage_doc = serde_json::json!({
            "access_jwt": {
                "alg": "EdDSA",
                "active_kid": "access-1",
                "active_seed_hex": seed_hex(1),
                "staged_public_keys": [
                    { "kid": "access-44", "alg": "ML-DSA-44", "public_x_hex": mldsa44_pub },
                    { "kid": "access-65", "alg": "ML-DSA-65", "public_x_hex": mldsa65_pub }
                ]
            },
            "id_jwt": {
                "active_kid": "id-1",
                "active_seed_hex": seed_hex(2)
            },
            "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": seed_hex(3) },
            "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": seed_hex(4) }
        });
        std::fs::write(&path, stage_doc.to_string()).unwrap();
        file.reload_rings(&probe, "test-realm", now).await.unwrap();
        {
            let access = file.rings();
            let guard = access.access().read().unwrap();
            assert_eq!(
                guard.entry("access-44").unwrap().algorithm,
                SigningAlgorithm::MlDsa44
            );
            assert_eq!(
                guard.entry("access-65").unwrap().algorithm,
                SigningAlgorithm::MlDsa65
            );
        }

        // 3. Hot-reload active access key to ML-DSA-44, then ML-DSA-65, then back to fresh EdDSA.
        for (alg, kid, seed_byte) in [
            ("ML-DSA-44", "access-44", 10u8),
            ("ML-DSA-65", "access-65", 11u8),
            ("EdDSA", "access-ed-2", 12u8),
        ] {
            let doc = serde_json::json!({
                "access_jwt": {
                    "alg": alg,
                    "active_kid": kid,
                    "active_seed_hex": seed_hex(seed_byte)
                },
                "id_jwt": {
                    "alg": "ML-DSA-44",
                    "active_kid": "id-44",
                    "active_seed_hex": seed_hex(20)
                },
                "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": seed_hex(3) },
                "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": seed_hex(4) }
            });
            std::fs::write(&path, doc.to_string()).unwrap();
            file.reload_rings(&probe, "test-realm", now).await.unwrap();
        }
        {
            let rings = file.rings();
            let access = rings.access().read().unwrap();
            assert!(access.knows("access-1"));
            assert!(access.knows("access-44"));
            assert!(access.knows("access-65"));
            assert!(access.knows("access-ed-2"));
            let id = rings.id().read().unwrap();
            assert_eq!(
                id.entry("id-44").unwrap().algorithm,
                SigningAlgorithm::MlDsa44
            );
        }

        // 4. Wrong public_x_hex length for declared ML-DSA-44 algorithm is rejected cleanly.
        let bad_len = serde_json::json!({
            "access_jwt": {
                "alg": "ML-DSA-44",
                "active_kid": "access-44",
                "active_seed_hex": seed_hex(10),
                "staged_public_keys": [
                    { "kid": "access-bad", "alg": "ML-DSA-44", "public_x_hex": pub_hex(99, KeyDomain::AccessJwt) }
                ]
            },
            "id_jwt": { "active_kid": "id-1", "active_seed_hex": seed_hex(2) },
            "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": seed_hex(3) },
            "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": seed_hex(4) }
        });
        std::fs::write(&path, bad_len.to_string()).unwrap();
        let err = file
            .reload_rings(&probe, "test-realm", now)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::WrongValue);

        // 5. With browser cookie budget enabled, SIGHUP reload to ML-DSA-65 fails closed and keeps
        //    existing live keys untouched.
        let cookie_guarded = KeyFile::open(&path);
        assert!(cookie_guarded.is_err()); // bad_len is currently on disk
        let valid_44 = serde_json::json!({
            "access_jwt": {
                "alg": "ML-DSA-44",
                "active_kid": "cookie-44",
                "active_seed_hex": seed_hex(30)
            },
            "id_jwt": { "active_kid": "id-1", "active_seed_hex": seed_hex(2) },
            "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": seed_hex(3) },
            "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": seed_hex(4) }
        });
        std::fs::write(&path, valid_44.to_string()).unwrap();
        let guarded = KeyFile::open(&path)
            .unwrap()
            .enforce_browser_cookie_budget(true);
        let to_65 = serde_json::json!({
            "access_jwt": {
                "alg": "ML-DSA-65",
                "active_kid": "cookie-65",
                "active_seed_hex": seed_hex(31)
            },
            "id_jwt": { "active_kid": "id-1", "active_seed_hex": seed_hex(2) },
            "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": seed_hex(3) },
            "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": seed_hex(4) }
        });
        std::fs::write(&path, to_65.to_string()).unwrap();
        let err = guarded
            .reload_rings(&probe, "test-realm", now)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::WrongValue);
        assert!(err.text.contains("ML-DSA-65"), "{err}");
        assert!(!guarded.rings().access().read().unwrap().knows("cookie-65"));

        // 6. Full `with_cookie_budget` also rejects an ML-DSA-44 key whose `kid` pushes the
        //    worst-case cookie over 4096 B, while keeping existing live keys intact.
        let policy = CookieBudgetPolicy::for_access_token_cookie(
            "__Host-oxi_access",
            "https://auth.example.test",
            "oxi-api",
            vec!["email_code".to_owned(), "recovery_code".to_owned()],
            false,
            false,
        );
        let policy_guarded = guarded.with_cookie_budget(policy);
        let oversized_kid = format!("mldsa44-{}", "k".repeat(56));
        let long_kid_doc = serde_json::json!({
            "access_jwt": {
                "alg": "ML-DSA-44",
                "active_kid": oversized_kid,
                "active_seed_hex": seed_hex(32)
            },
            "id_jwt": { "active_kid": "id-1", "active_seed_hex": seed_hex(2) },
            "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": seed_hex(3) },
            "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": seed_hex(4) }
        });
        std::fs::write(&path, long_kid_doc.to_string()).unwrap();
        let err = policy_guarded
            .reload_rings(&probe, "test-realm", now)
            .await
            .unwrap_err();
        assert_eq!(err.problem, Problem::WrongValue);
        assert!(err.text.contains("4096"), "{err}");
        assert!(
            !policy_guarded
                .rings()
                .access()
                .read()
                .unwrap()
                .knows(&oversized_kid)
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn eddsa_keyfile_serialization_omits_alg_for_021_compat_and_mldsa_writes_alg_explicitly() {
        /// Strict pre-PQC (`v0.2.1`) schema with `deny_unknown_fields` and NO `alg` field.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Legacy021Keyring {
            access_jwt: Legacy021Domain,
            id_jwt: Legacy021Domain,
            sealing_keys: SealingBundle,
            refresh_keys: SealingBundle,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Legacy021Domain {
            active_kid: String,
            active_seed_hex: SecretString,
            #[serde(default)]
            staged_public_keys: Vec<Legacy021PublicKey>,
            #[serde(default)]
            retired_public_keys: Vec<Legacy021PublicKey>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Legacy021PublicKey {
            kid: String,
            public_x_hex: String,
        }

        // 1. EdDSA-only keyring omits `"alg"` everywhere -> 100% readable by v0.2.1 servers!
        let eddsa_doc = KeyringFileSchema {
            access_jwt: DomainKeyBundle {
                alg: SigningAlgorithm::EdDsa,
                active_kid: "access-ed-1".to_owned(),
                active_seed_hex: SecretString::new(seed_hex(1)),
                staged_public_keys: vec![PublicKeyEntry {
                    kid: "access-ed-2".to_owned(),
                    alg: SigningAlgorithm::EdDsa,
                    public_x_hex: pub_hex(2, KeyDomain::AccessJwt),
                }],
                retired_public_keys: vec![PublicKeyEntry {
                    kid: "access-ed-0".to_owned(),
                    alg: SigningAlgorithm::EdDsa,
                    public_x_hex: pub_hex(3, KeyDomain::AccessJwt),
                }],
            },
            id_jwt: DomainKeyBundle {
                alg: SigningAlgorithm::EdDsa,
                active_kid: "id-ed-1".to_owned(),
                active_seed_hex: SecretString::new(seed_hex(4)),
                staged_public_keys: Vec::new(),
                retired_public_keys: Vec::new(),
            },
            sealing_keys: SealingBundle {
                active_key_id: "seal-1".to_owned(),
                active_key_hex: SecretString::new(seed_hex(5)),
                overlap_keys: Vec::new(),
            },
            refresh_keys: SealingBundle {
                active_key_id: "refresh-1".to_owned(),
                active_key_hex: SecretString::new(seed_hex(6)),
                overlap_keys: Vec::new(),
            },
        };
        let eddsa_json = serde_json::to_string(&eddsa_doc).unwrap();
        assert!(
            !eddsa_json.contains("\"alg\""),
            "EdDSA-only keyfile must omit `alg` for v0.2.1 compatibility: {eddsa_json}"
        );
        let parsed_legacy: Legacy021Keyring = serde_json::from_str(&eddsa_json)
            .expect("v0.2.1 deny_unknown_fields schema must parse EdDSA-only keyfile");
        assert_eq!(parsed_legacy.access_jwt.active_kid, "access-ed-1");
        assert_eq!(parsed_legacy.access_jwt.active_seed_hex.len(), 64);
        assert_eq!(
            parsed_legacy.access_jwt.staged_public_keys[0].kid,
            "access-ed-2"
        );
        assert_eq!(
            parsed_legacy.access_jwt.staged_public_keys[0]
                .public_x_hex
                .len(),
            64
        );
        assert_eq!(
            parsed_legacy.access_jwt.retired_public_keys[0].kid,
            "access-ed-0"
        );
        assert_eq!(parsed_legacy.id_jwt.active_kid, "id-ed-1");
        assert_eq!(parsed_legacy.id_jwt.active_seed_hex.len(), 64);
        assert_eq!(parsed_legacy.sealing_keys.active_key_id, "seal-1");
        assert_eq!(parsed_legacy.refresh_keys.active_key_id, "refresh-1");

        // 2. ML-DSA-44 and ML-DSA-65 serialize `"alg"` explicitly and round-trip cleanly.
        let pq_doc = KeyringFileSchema {
            access_jwt: DomainKeyBundle {
                alg: SigningAlgorithm::MlDsa44,
                active_kid: "access-44".to_owned(),
                active_seed_hex: SecretString::new(seed_hex(10)),
                staged_public_keys: vec![PublicKeyEntry {
                    kid: "access-65".to_owned(),
                    alg: SigningAlgorithm::MlDsa65,
                    public_x_hex: pub_hex_alg(11, KeyDomain::AccessJwt, SigningAlgorithm::MlDsa65),
                }],
                retired_public_keys: vec![PublicKeyEntry {
                    kid: "access-ed-1".to_owned(),
                    alg: SigningAlgorithm::EdDsa,
                    public_x_hex: pub_hex(1, KeyDomain::AccessJwt),
                }],
            },
            id_jwt: DomainKeyBundle {
                alg: SigningAlgorithm::MlDsa65,
                active_kid: "id-65".to_owned(),
                active_seed_hex: SecretString::new(seed_hex(12)),
                staged_public_keys: Vec::new(),
                retired_public_keys: Vec::new(),
            },
            sealing_keys: SealingBundle {
                active_key_id: "seal-1".to_owned(),
                active_key_hex: SecretString::new(seed_hex(5)),
                overlap_keys: Vec::new(),
            },
            refresh_keys: SealingBundle {
                active_key_id: "refresh-1".to_owned(),
                active_key_hex: SecretString::new(seed_hex(6)),
                overlap_keys: Vec::new(),
            },
        };
        let pq_value = serde_json::to_value(&pq_doc).unwrap();
        assert_eq!(pq_value["access_jwt"]["alg"], "ML-DSA-44");
        assert_eq!(
            pq_value["access_jwt"]["staged_public_keys"][0]["alg"],
            "ML-DSA-65"
        );
        assert!(
            pq_value["access_jwt"]["retired_public_keys"][0]
                .get("alg")
                .is_none(),
            "retired EdDSA entry must still omit alg"
        );
        assert_eq!(pq_value["id_jwt"]["alg"], "ML-DSA-65");
        let round_trip: KeyringFileSchema = serde_json::from_value(pq_value).unwrap();
        assert_eq!(round_trip.access_jwt.alg, SigningAlgorithm::MlDsa44);
        assert_eq!(
            round_trip.access_jwt.staged_public_keys[0].alg,
            SigningAlgorithm::MlDsa65
        );
        assert_eq!(
            round_trip.access_jwt.retired_public_keys[0].alg,
            SigningAlgorithm::EdDsa
        );
        assert_eq!(round_trip.id_jwt.alg, SigningAlgorithm::MlDsa65);
    }
}
